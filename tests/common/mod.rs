//! A device to talk to: a small HTTP server that checks Digest answers and
//! keeps accounts, config and a log the way the CGI API exposes them.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex, MutexGuard};

use digest_auth::{AuthContext, AuthorizationHeader, HttpMethod};
use percent_encoding::percent_decode_str;

pub const PASSWORD: &str = "p&ss w=rd+ж";

pub struct State {
    pub users: Vec<User>,
    /// Keys without the `table.` prefix.
    pub config: Vec<(String, String)>,
    /// Keys the device answers `OK` to and leaves as they are.
    pub frozen: Vec<String>,
    /// Bodies of `items[N].` entries, `Field=value` separated by `|`.
    pub log: Vec<String>,
    /// Decoded request targets, authenticated requests only.
    pub requests: Vec<String>,
    /// Requests answered 401.
    pub rejected: usize,
    /// Store accounts, but with a password other than the one given.
    pub garble_new_passwords: bool,
    /// Expire the nonce after this many uses.
    pub nonce_uses: u32,
    pub snapshot: Vec<u8>,
    pub upload: Vec<u8>,
    /// Hang up after this many bytes of an upload.
    pub cut_upload_at: Option<usize>,
    nonce: u32,
    log_position: usize,
}

pub struct User {
    pub name: String,
    pub password: String,
    pub group: String,
}

pub struct Device {
    pub address: SocketAddr,
    state: Arc<Mutex<State>>,
}

impl Device {
    pub fn start(config: &[(&str, &str)]) -> Self {
        let state = Arc::new(Mutex::new(State {
            users: vec![user("admin", PASSWORD, "admin")],
            config: config
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
            frozen: Vec::new(),
            log: Vec::new(),
            requests: Vec::new(),
            rejected: 0,
            garble_new_passwords: false,
            nonce_uses: u32::MAX,
            snapshot: vec![0xFF, 0xD8, 0xFF, 0xE0, 1, 2, 3],
            upload: Vec::new(),
            cut_upload_at: None,
            nonce: 1,
            log_position: 0,
        }));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let shared = Arc::clone(&state);
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let state = Arc::clone(&shared);
                std::thread::spawn(move || serve(stream, &state));
            }
        });
        Self { address, state }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    pub fn config(&self, key: &str) -> Option<String> {
        let state = self.state();
        let found = state.config.iter().find(|(k, _)| k == key);
        found.map(|(_, v)| v.clone())
    }

    pub fn requests_with(&self, part: &str) -> Vec<String> {
        let state = self.state();
        let found = state.requests.iter().filter(|r| r.contains(part));
        found.cloned().collect()
    }
}

pub fn user(name: &str, password: &str, group: &str) -> User {
    User {
        name: name.to_owned(),
        password: password.to_owned(),
        group: group.to_owned(),
    }
}

fn serve(stream: TcpStream, state: &Mutex<State>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap().to_owned();
    let target = parts.next().unwrap().to_owned();
    let (mut authorization, mut length) = (None, 0);
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).unwrap();
        let Some((name, value)) = header.trim_end().split_once(": ") else {
            break;
        };
        match name.to_ascii_lowercase().as_str() {
            "authorization" => authorization = Some(value.to_owned()),
            "content-length" => length = value.parse().unwrap(),
            _ => {}
        }
    }

    if method == "POST" {
        let cut = state.lock().unwrap().cut_upload_at;
        let mut body = vec![0; cut.unwrap_or(length)];
        reader.read_exact(&mut body).unwrap();
        if cut.is_some() {
            return;
        }
        state.lock().unwrap().upload = body;
    }

    let mut state = state.lock().unwrap();
    let (status, body) = if state.accepts(&method, &target, authorization.as_deref()) {
        state.requests.push(
            percent_decode_str(&target)
                .decode_utf8()
                .unwrap()
                .into_owned(),
        );
        state.answer(&target)
    } else {
        state.rejected += 1;
        (401, b"Error\r\nInvalid Authority!\r\n".to_vec())
    };
    let challenge = if status == 401 {
        format!(
            "WWW-Authenticate: Digest realm=\"Login to TEST\", qop=\"auth\", nonce=\"{}\", opaque=\"abc\"\r\n",
            state.nonce
        )
    } else {
        String::new()
    };
    drop(state);
    let mut stream = stream;
    let _ = write!(
        stream,
        "HTTP/1.1 {status} X\r\n{challenge}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(&body);
}

impl State {
    fn accepts(&mut self, method: &str, target: &str, header: Option<&str>) -> bool {
        let Some(mut given) = header.and_then(|h| AuthorizationHeader::parse(h).ok()) else {
            return false;
        };
        if given.nonce != self.nonce.to_string() || given.nc > self.nonce_uses {
            self.nonce += 1;
            return false;
        }
        let Some(user) = self.users.iter().find(|u| u.name == given.username) else {
            return false;
        };
        let context = AuthContext::new_with_method(
            user.name.as_str(),
            user.password.as_str(),
            target,
            None::<&[u8]>,
            HttpMethod::from(method),
        );
        let response = given.response.clone();
        let uri_matches = given.uri == target;
        given.digest(&context);
        uri_matches && given.response == response
    }

    fn answer(&mut self, target: &str) -> (u16, Vec<u8>) {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let params: Vec<(String, String)> = query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(k, v)| {
                let v = percent_decode_str(v).decode_utf8().unwrap().into_owned();
                (k.to_owned(), v)
            })
            .collect();
        let get = |name: &str| {
            let found = params.iter().find(|(k, _)| k == name);
            found.map_or("", |(_, v)| v.as_str())
        };
        let ok = || (200, b"OK\r\n".to_vec());
        let bad_request = || (400, b"Error\r\nBad Request!\r\n".to_vec());
        let text = |s: String| (200, s.into_bytes());

        match (path.rsplit('/').next().unwrap(), get("action")) {
            ("magicBox.cgi", "getSystemInfo") => {
                text("deviceType=31\r\nprocessor=ST7108\r\nserialNumber=SN123\r\n".into())
            }
            ("magicBox.cgi", "getSoftwareVersion") => {
                text("version=4.000.0000000.1.R,build:2020-01-01\r\n".into())
            }
            ("magicBox.cgi", "getDeviceType") => text("type=XVR-TEST\r\n".into()),
            ("magicBox.cgi", "reboot") => ok(),
            ("userManager.cgi", "getUserInfoAll") => text(
                self.users
                    .iter()
                    .enumerate()
                    .map(|(i, u)| {
                        format!(
                            "users[{i}].Group={}\r\nusers[{i}].Name={}\r\n",
                            u.group, u.name
                        )
                    })
                    .collect(),
            ),
            ("userManager.cgi", "addUser") => {
                let password = if self.garble_new_passwords {
                    "something else"
                } else {
                    get("user.Password")
                };
                self.users
                    .push(user(get("user.Name"), password, get("user.Group")));
                ok()
            }
            ("userManager.cgi", "deleteUser") => {
                let before = self.users.len();
                self.users.retain(|u| u.name != get("name"));
                if self.users.len() < before {
                    ok()
                } else {
                    (200, b"Error\r\nNo such user\r\n".to_vec())
                }
            }
            ("userManager.cgi", "modifyPassword") => {
                self.change_password(get("name"), get("name"), get("pwdOld"), get("pwd"))
            }
            ("userManager.cgi", "modifyPasswordByManager") => self.change_password(
                get("userName"),
                get("managerName"),
                get("managerPwd"),
                get("pwd"),
            ),
            ("configManager.cgi", "getConfig") => {
                let name = get("name");
                let lines: String = self
                    .config
                    .iter()
                    .filter(|(k, _)| k.split(['.', '[']).next() == Some(name))
                    .map(|(k, v)| format!("table.{k}={v}\r\n"))
                    .collect();
                if lines.is_empty() {
                    bad_request()
                } else {
                    text(lines)
                }
            }
            ("configManager.cgi", "setConfig") => {
                for (key, value) in params.iter().skip(1) {
                    if self.frozen.contains(key) {
                        continue;
                    }
                    match self.config.iter_mut().find(|(k, _)| k == key) {
                        Some((_, old)) => old.clone_from(value),
                        // Lists grow; unknown fields are silently dropped.
                        None if key.ends_with(']') => {
                            self.config.push((key.clone(), value.clone()));
                        }
                        None => {}
                    }
                }
                ok()
            }
            ("log.cgi", "startFind") => {
                self.log_position = 0;
                let token = if self.log.is_empty() { 0 } else { 7 };
                text(format!("token={token}\r\ncount={}\r\n", self.log.len()))
            }
            ("log.cgi", "doFind") => {
                let count: usize = get("count").parse().unwrap();
                let page: Vec<&String> = self
                    .log
                    .iter()
                    .skip(self.log_position)
                    .take(count)
                    .collect();
                let mut out = format!("found={}\r\n", page.len());
                for (i, entry) in page.iter().enumerate() {
                    for field in entry.split('|') {
                        out.push_str(&format!("items[{i}].{field}\r\n"));
                    }
                }
                self.log_position += page.len();
                text(out)
            }
            ("log.cgi", "stopFind") => ok(),
            ("snapshot.cgi", _) => (200, self.snapshot.clone()),
            ("upgrader.cgi", "uploadFirmware") => ok(),
            ("upgrader.cgi", "getState") => {
                text("state.State=Upgrading\r\nstate.Progress=45\r\n".into())
            }
            _ => bad_request(),
        }
    }

    fn change_password(&mut self, name: &str, by: &str, by_pw: &str, new: &str) -> (u16, Vec<u8>) {
        let allowed = self
            .users
            .iter()
            .any(|u| u.name == by && u.password == by_pw);
        match self.users.iter_mut().find(|u| u.name == name) {
            Some(user) if allowed => {
                user.password = new.to_owned();
                (200, b"OK\r\n".to_vec())
            }
            _ => (200, b"Error\r\n".to_vec()),
        }
    }
}
