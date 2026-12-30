//! HTTP client for the Dahua CGI API: Digest authentication and the device's
//! own way of reporting errors.

use std::cell::RefCell;
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use digest_auth::{AuthContext, HttpMethod, WwwAuthenticateHeader};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::blocking::{Body, Response};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION, WWW_AUTHENTICATE};
use reqwest::{Method, StatusCode, Url};

use crate::error::{Error, Result};
use crate::table::{self, Table};

const USER_AGENT: &str = concat!("dahua-cli/", env!("CARGO_PKG_VERSION"));

const VALUE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
/// Config keys address array elements as `Name[0]`; the brackets go raw.
const KEY: &AsciiSet = &VALUE.remove(b'[').remove(b']');

const UPLOAD_TIMEOUT: Duration = Duration::from_secs(600);

pub struct Options {
    pub host: String,
    pub user: String,
    pub password: String,
    pub https: bool,
    pub insecure: bool,
    pub timeout: Duration,
}

pub struct Client {
    http: reqwest::blocking::Client,
    base: Url,
    user: String,
    password: String,
    /// The last challenge, reused with an increasing `nc` so that only the
    /// first request of a command costs an extra round trip.
    challenge: RefCell<Option<WwwAuthenticateHeader>>,
}

impl Client {
    pub fn new(options: Options) -> Result<Self> {
        let scheme = if options.https { "https" } else { "http" };
        let base = Url::parse(&format!("{scheme}://{}/", options.host))
            .ok()
            .filter(|url| url.path() == "/" && url.query().is_none() && url.username().is_empty())
            .ok_or_else(|| {
                Error::Config(format!(
                    "host must be an address with an optional port, got `{}`",
                    options.host
                ))
            })?;
        let http = reqwest::blocking::Client::builder()
            .user_agent(USER_AGENT)
            .timeout(options.timeout)
            // The device is on the local network or behind a VPN; a proxy from
            // the environment would only see its credentials.
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .tls_danger_accept_invalid_certs(options.insecure)
            .build()?;
        Ok(Self {
            http,
            base,
            user: options.user,
            password: options.password,
            challenge: RefCell::new(None),
        })
    }

    pub fn user(&self) -> &str {
        &self.user
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    /// The same device, seen by another account.
    pub fn with_credentials(&self, user: &str, password: &str) -> Self {
        Self {
            http: self.http.clone(),
            base: self.base.clone(),
            user: user.to_owned(),
            password: password.to_owned(),
            challenge: RefCell::new(None),
        }
    }

    pub fn host_and_port(&self) -> (&str, u16) {
        (
            self.base.host_str().unwrap_or_default(),
            self.base.port_or_known_default().unwrap_or(80),
        )
    }

    /// GET returning the body as it came.
    pub fn bytes(&self, path: &str, params: &[(&str, &str)]) -> Result<Vec<u8>> {
        let url = self.url(path, params)?;
        // The first 401 means a missing or an expired nonce. A 401 to a nonce the
        // device has just issued means wrong credentials, and trying further
        // would only bring the lockout closer.
        let mut nonce_is_fresh = false;
        loop {
            let mut request = self.http.get(url.clone());
            if let Some(header) = self.authorization(&Method::GET, &url)? {
                request = request.header(AUTHORIZATION, header);
            }
            let response = request.send()?;
            if response.status() != StatusCode::UNAUTHORIZED {
                return Ok(check_status(response)?.bytes()?.to_vec());
            }
            if nonce_is_fresh {
                return Err(self.auth_error(response));
            }
            *self.challenge.borrow_mut() = Some(parse_challenge(&response)?);
            nonce_is_fresh = true;
        }
    }

    /// GET returning text, with the device's `Error` body turned into an error.
    pub fn text(&self, path: &str, params: &[(&str, &str)]) -> Result<String> {
        let text = String::from_utf8_lossy(&self.bytes(path, params)?).into_owned();
        match error_body(&text) {
            Some(message) => Err(Error::Refused(message)),
            None => Ok(text),
        }
    }

    /// A write: anything but `OK` means it did not happen.
    pub fn command(&self, path: &str, params: &[(&str, &str)]) -> Result<()> {
        let text = self.text(path, params)?;
        expect_ok(&text)
    }

    pub fn config_text(&self, section: &str) -> Result<String> {
        self.text(
            "/cgi-bin/configManager.cgi",
            &[("action", "getConfig"), ("name", section)],
        )
    }

    pub fn config(&self, section: &str) -> Result<Table> {
        Ok(table::parse(&self.config_text(section)?))
    }

    pub fn set_config(&self, assignments: &[(&str, &str)]) -> Result<()> {
        let mut params = vec![("action", "setConfig")];
        params.extend_from_slice(assignments);
        self.command("/cgi-bin/configManager.cgi", &params)
    }

    /// Upload a firmware image. The device flashes it on its own once the last
    /// byte has arrived.
    pub fn upload_firmware(&self, path: &Path) -> anyhow::Result<()> {
        use anyhow::Context;

        // An authenticated GET first, so that the upload starts with an
        // answered challenge instead of being cut off by a 401.
        self.text("/cgi-bin/magicBox.cgi", &[("action", "getSystemInfo")])?;

        let file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let size = file.metadata()?.len();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().replace(['"', '\r', '\n'], "_"))
            .unwrap_or_default();
        let boundary = format!("----dahua-cli-{:016x}{size:x}", std::process::id());
        let head = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"upgrade\"; \
             filename=\"{name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        );
        let tail = format!("\r\n--{boundary}--\r\n");
        let total = head.len() as u64 + size + tail.len() as u64;
        let sent = Arc::new(AtomicU64::new(0));
        let body = Counted {
            inner: Cursor::new(head.into_bytes())
                .chain(file.take(size))
                .chain(Cursor::new(tail.into_bytes())),
            sent: Arc::clone(&sent),
        };

        let url = self.url("/cgi-bin/upgrader.cgi", &[("action", "uploadFirmware")])?;
        let mut request = self
            .http
            .post(url.clone())
            .timeout(UPLOAD_TIMEOUT)
            .header(
                CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::sized(body, total));
        if let Some(header) = self.authorization(&Method::POST, &url)? {
            request = request.header(AUTHORIZATION, header);
        }

        let progress = || {
            let sent = sent.load(Ordering::Relaxed);
            if sent < total {
                format!(
                    "the upload stopped at {sent} of {total} bytes; the image did not arrive in \
                     full, so the device has nothing to flash"
                )
            } else {
                "all bytes were sent; check `dahua upgrade --status` before trying again".to_owned()
            }
        };
        let response = request.send().map_err(Error::from).with_context(progress)?;
        if response.status() == StatusCode::UNAUTHORIZED {
            return Err(anyhow::Error::from(self.auth_error(response)).context(progress()));
        }
        let text = check_status(response).with_context(progress)?.text()?;
        match error_body(&text) {
            Some(message) => Err(Error::Refused(message).into()),
            None => Ok(expect_ok(&text)?),
        }
    }

    fn url(&self, path: &str, params: &[(&str, &str)]) -> Result<Url> {
        let mut url = self
            .base
            .join(path)
            .map_err(|e| Error::InvalidInput(format!("bad path `{path}`: {e}")))?;
        if url.origin() != self.base.origin() {
            return Err(Error::InvalidInput(format!(
                "`{path}` leads away from the device"
            )));
        }
        if !params.is_empty() {
            let query: Vec<String> = params
                .iter()
                .map(|(k, v)| {
                    format!(
                        "{}={}",
                        utf8_percent_encode(k, KEY),
                        utf8_percent_encode(v, VALUE)
                    )
                })
                .collect();
            let query = match url.query() {
                Some(existing) => format!("{existing}&{}", query.join("&")),
                None => query.join("&"),
            };
            url.set_query(Some(&query));
        }
        Ok(url)
    }

    /// Answer the stored challenge, if there is one.
    fn authorization(&self, method: &Method, url: &Url) -> Result<Option<String>> {
        let mut challenge = self.challenge.borrow_mut();
        let Some(challenge) = challenge.as_mut() else {
            return Ok(None);
        };
        // Signed exactly as it goes out on the request line.
        let uri = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let context = AuthContext::new_with_method(
            self.user.as_str(),
            self.password.as_str(),
            uri,
            None::<&[u8]>,
            HttpMethod::from(method.as_str().to_owned()),
        );
        let answer = challenge
            .respond(&context)
            .map_err(|e| Error::Auth(format!("cannot answer the device's challenge: {e}")))?;
        Ok(Some(answer.to_header_string()))
    }

    fn auth_error(&self, response: Response) -> Error {
        let detail = response.text().unwrap_or_default();
        let detail = error_body(&detail).unwrap_or(detail);
        let detail = one_line(&detail);
        let sep = if detail.is_empty() { "" } else { ": " };
        Error::Auth(format!(
            "the device rejected the password of `{}`{sep}{detail} \
             (repeated failures lock the account)",
            self.user
        ))
    }
}

struct Counted<R> {
    inner: R,
    sent: Arc<AtomicU64>,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.sent.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

fn parse_challenge(response: &Response) -> Result<WwwAuthenticateHeader> {
    let headers: Vec<&str> = response
        .headers()
        .get_all(WWW_AUTHENTICATE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    let digest = headers
        .iter()
        .find(|h| h.get(..6).is_some_and(|s| s.eq_ignore_ascii_case("digest")));
    match digest {
        Some(header) => digest_auth::parse(&header[6..])
            .map_err(|e| Error::Auth(format!("unreadable Digest challenge: {e}"))),
        // Basic would send the password itself over what is usually plain HTTP.
        None => Err(Error::Auth(
            "the device does not offer Digest authentication".to_owned(),
        )),
    }
}

fn check_status(response: Response) -> Result<Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    if status.is_redirection() {
        let target = response
            .headers()
            .get(LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("an unnamed address")
            .split('?')
            .next()
            .unwrap_or_default()
            .to_owned();
        return Err(Error::Api {
            status: status.as_u16(),
            message: format!("redirected to {target}; if that is https, add --https"),
        });
    }
    let body = response.text().unwrap_or_default();
    let message = one_line(&error_body(&body).unwrap_or(body));
    let message = if message.is_empty() {
        status.canonical_reason().unwrap_or("no details").to_owned()
    } else {
        message
    };
    Err(match status {
        StatusCode::FORBIDDEN => Error::Auth(format!("HTTP 403: {message}")),
        StatusCode::NOT_FOUND => Error::NotFound(message),
        _ => Error::Api {
            status: status.as_u16(),
            message,
        },
    })
}

/// The device reports failures as a body whose first line is `Error`, with
/// the reason, if any, on the lines below.
fn error_body(text: &str) -> Option<String> {
    let mut lines = text.trim().lines();
    if lines.next()?.trim() != "Error" {
        return None;
    }
    let rest = lines.map(str::trim).collect::<Vec<_>>().join(" ");
    Some(if rest.is_empty() {
        "Error, no reason given".to_owned()
    } else {
        rest
    })
}

fn expect_ok(text: &str) -> Result<()> {
    if text.trim().eq_ignore_ascii_case("ok") {
        Ok(())
    } else {
        Err(Error::Refused(format!(
            "expected `OK`, got `{}`",
            one_line(text)
        )))
    }
}

fn one_line(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(200)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(host: &str) -> Result<Client> {
        Client::new(Options {
            host: host.to_owned(),
            user: "admin".to_owned(),
            password: "secret".to_owned(),
            https: false,
            insecure: false,
            timeout: Duration::from_secs(1),
        })
    }

    #[test]
    fn values_are_encoded_and_key_brackets_are_not() {
        let url = client("192.168.1.108")
            .unwrap()
            .url(
                "/cgi-bin/configManager.cgi",
                &[("action", "setConfig"), ("T2UServer[0].Enable", "a b&c=+ж")],
            )
            .unwrap();
        assert_eq!(
            url.as_str(),
            "http://192.168.1.108/cgi-bin/configManager.cgi?action=setConfig\
             &T2UServer[0].Enable=a%20b%26c%3D%2B%D0%B6"
        );
    }

    #[test]
    fn host_takes_a_port_and_nothing_else() {
        assert_eq!(
            client("cam.lan:8080").unwrap().host_and_port(),
            ("cam.lan", 8080)
        );
        for bad in ["http://192.168.1.108", "192.168.1.108/x", "a@b", ""] {
            assert!(client(bad).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn paths_cannot_leave_the_device() {
        let c = client("192.168.1.108").unwrap();
        assert!(c.url("//evil.example/x", &[]).is_err());
        assert!(c.url("http://evil.example/x", &[]).is_err());
    }

    #[test]
    fn error_bodies_are_recognised() {
        assert_eq!(
            error_body("Error\r\nBad Request!\r\n").as_deref(),
            Some("Bad Request!")
        );
        assert!(error_body("Error").is_some());
        assert_eq!(error_body("ErrorCount=0\r\n"), None);
        assert_eq!(error_body("OK\r\n"), None);
    }
}
