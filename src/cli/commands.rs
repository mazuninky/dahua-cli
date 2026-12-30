use std::fs::File;
use std::io::{self, BufRead, Read, Write};
use std::net::{IpAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::{Map, Value, json};

use super::args::{Cli, Command, Firewall, Log, NewPassword, P2p, Passwd, Upgrade, UserAdd};
use crate::client::{Client, Options};
use crate::error::Error;
use crate::table::{self, Table};

const MAGIC_BOX: &str = "/cgi-bin/magicBox.cgi";
const USER_MANAGER: &str = "/cgi-bin/userManager.cgi";
const LOG: &str = "/cgi-bin/log.cgi";

/// Accounts left behind by break-ins into Dahua recorders.
const SUSPICIOUS_USERS: &[&str] = &[
    "nimda",
    "nimdah",
    "admdah",
    "dahua_admin",
    "config",
    "mctccfr",
];

/// The sections behind the vendor cloud. `VSP_PaaS` is the connection DMSS
/// arrives over and the one that decides: with it on, the firmware turns
/// `T2UServer` back on at boot.
const CLOUD_SECTIONS: &[&str] = &["VSP_PaaS", "T2UServer"];

/// `log.cgi` hands out at most this many entries per request.
const LOG_PAGE: usize = 100;

pub fn run(cli: Cli) -> Result<()> {
    // Refuse before asking for a password.
    match &cli.command {
        Command::Reboot { yes: false } => {
            return Err(Error::InvalidInput(
                "a reboot interrupts recording; repeat with --yes to confirm".to_owned(),
            )
            .into());
        }
        Command::Upgrade(args) if !args.status => check_image(args)?,
        _ => {}
    }

    let client = connect(&cli)?;
    let json = cli.json;
    match cli.command {
        Command::Info => info(&client, json),
        Command::Users => users(&client, json),
        Command::UserAdd(args) => user_add(&client, &args),
        Command::UserDel { name } => {
            client.command(USER_MANAGER, &[("action", "deleteUser"), ("name", &name)])?;
            print_line(&format!("deleted {name}"))
        }
        Command::Passwd(args) => passwd(&client, &args),
        Command::Log(args) => log(&client, &args, json),
        Command::ConfigGet { name } => config_get(&client, &name, json),
        Command::ConfigSet { assignments } => config_set(&client, &assignments),
        Command::P2p(args) => p2p(&client, &args, json),
        Command::Firewall(args) => firewall(&client, &args, json),
        Command::Snapshot { channel, out } => snapshot(&client, channel, out),
        Command::Reboot { .. } => {
            client.command(MAGIC_BOX, &[("action", "reboot")])?;
            print_line("rebooting")
        }
        Command::Upgrade(args) => upgrade(&client, &args, json),
        Command::Raw { path, params } => {
            let params = params
                .iter()
                .map(|p| split_assignment(p))
                .collect::<Result<Vec<_>>>()?;
            io::stdout().write_all(&client.bytes(&path, &params)?)?;
            Ok(())
        }
    }
}

fn connect(cli: &Cli) -> Result<Client> {
    let host = cli
        .host
        .clone()
        .ok_or_else(|| Error::Config("no device: set DAHUA_HOST or pass --host".to_owned()))?;
    let password = match std::env::var("DAHUA_PASS") {
        Ok(password) if !password.is_empty() => password,
        _ => rpassword::prompt_password(format!("Password for {}@{host}: ", cli.user))
            .map_err(|e| Error::Config(format!("DAHUA_PASS is not set and asking failed: {e}")))?,
    };
    Ok(Client::new(Options {
        host,
        user: cli.user.clone(),
        password,
        https: cli.https,
        insecure: cli.insecure,
        timeout: Duration::from_secs(cli.timeout),
    })?)
}

// --------------------------------------------------------------------------
// Device
// --------------------------------------------------------------------------

fn info(client: &Client, json: bool) -> Result<()> {
    let mut info = table::parse(&client.text(MAGIC_BOX, &[("action", "getSystemInfo")])?);
    // Not every firmware serves all of these.
    for action in ["getSoftwareVersion", "getDeviceType", "getSerialNo"] {
        let Some(text) = optional(client.text(MAGIC_BOX, &[("action", action)]))? else {
            continue;
        };
        for (key, value) in table::parse(&text) {
            let key = match key.as_str() {
                "type" => "model".to_owned(),
                "sn" => "serialNumber".to_owned(),
                _ => key,
            };
            info.entry(key).or_insert(value);
        }
    }
    print_table(&info, json)
}

fn snapshot(client: &Client, channel: u32, out: Option<PathBuf>) -> Result<()> {
    let image = client.bytes(
        "/cgi-bin/snapshot.cgi",
        &[("channel", &channel.to_string())],
    )?;
    if !image.starts_with(&[0xFF, 0xD8]) {
        return Err(Error::Refused(format!(
            "channel {channel} returned {} bytes that are not a JPEG",
            image.len()
        ))
        .into());
    }
    let out = out.unwrap_or_else(|| format!("snapshot_ch{channel}.jpg").into());
    if out == Path::new("-") {
        io::stdout().write_all(&image)?;
        return Ok(());
    }
    std::fs::write(&out, &image).with_context(|| format!("cannot write {}", out.display()))?;
    print_line(&format!("saved {} ({} bytes)", out.display(), image.len()))
}

/// Everything that can be refused without touching the device.
fn check_image(args: &Upgrade) -> Result<()> {
    let Some(path) = &args.file else {
        return Ok(());
    };
    let mut file = File::open(path)
        .map_err(|e| Error::InvalidInput(format!("cannot open {}: {e}", path.display())))?;
    let size = file.metadata()?.len();
    let mut magic = [0; 4];
    let looks_right = file.read_exact(&mut magic).is_ok() && &magic == b"DH\x03\x04";
    if !looks_right && !args.force {
        return Err(Error::InvalidInput(format!(
            "{} does not start with the `DH` signature of a Dahua image; it may be repacked or \
             meant for something else. --force uploads it anyway",
            path.display()
        ))
        .into());
    }
    if !args.yes {
        return Err(Error::InvalidInput(format!(
            "this flashes {} ({size} bytes) and cannot be undone; keep the device powered and \
             repeat with --yes to confirm",
            path.display()
        ))
        .into());
    }
    Ok(())
}

fn upgrade(client: &Client, args: &Upgrade, json: bool) -> Result<()> {
    let Some(path) = &args.file else {
        let state = client.text("/cgi-bin/upgrader.cgi", &[("action", "getState")])?;
        return print_table(&table::parse(&state), json);
    };
    eprintln!("uploading {}; do not power the device off", path.display());
    client.upload_firmware(path)?;
    print_line("uploaded, the device is flashing itself; follow with `dahua upgrade --status`")
}

// --------------------------------------------------------------------------
// Accounts
// --------------------------------------------------------------------------

fn is_suspicious(name: &str) -> bool {
    SUSPICIOUS_USERS
        .iter()
        .any(|known| known.eq_ignore_ascii_case(name))
}

fn list_users(client: &Client) -> Result<Vec<Table>> {
    let text = client.text(USER_MANAGER, &[("action", "getUserInfoAll")])?;
    Ok(table::parse_indexed(&text, "users"))
}

fn users(client: &Client, json: bool) -> Result<()> {
    let users = list_users(client)?;
    let suspicious: Vec<&str> = users
        .iter()
        .map(|u| field(u, "Name"))
        .filter(|name| is_suspicious(name))
        .collect();
    if json {
        let rows = users.iter().map(|user| {
            let mut row = to_object(user);
            row.insert(
                "suspicious".to_owned(),
                is_suspicious(field(user, "Name")).into(),
            );
            Value::Object(row)
        });
        print_json(&Value::Array(rows.collect()))?;
    } else {
        for user in &users {
            let name = field(user, "Name");
            let mark = if is_suspicious(name) {
                "  <-- suspicious"
            } else {
                ""
            };
            print_line(&format!(
                "{name:<20} group={:<8} memo={}{mark}",
                field(user, "Group"),
                field(user, "Memo"),
            ))?;
        }
    }
    if !suspicious.is_empty() {
        eprintln!(
            "warning: names known from break-ins: {}. If they are not yours: dahua user-del --name <NAME>",
            suspicious.join(", ")
        );
    }
    Ok(())
}

fn user_add(client: &Client, args: &UserAdd) -> Result<()> {
    let password = new_password(&args.password, &args.name)?;
    client.command(
        USER_MANAGER,
        &[
            ("action", "addUser"),
            ("user.Name", &args.name),
            ("user.Password", &password),
            ("user.Group", args.group.as_str()),
            ("user.Sharable", "true"),
            ("user.Reserved", "false"),
            ("user.Memo", &args.memo),
        ],
    )?;
    if !list_users(client)?
        .iter()
        .any(|u| field(u, "Name") == args.name)
    {
        bail!(
            "the device answered OK but `{}` is not in its list of accounts",
            args.name
        );
    }
    print_line(&format!("created {}", args.name))?;
    check_login(client, &args.name, &password)
}

fn passwd(client: &Client, args: &Passwd) -> Result<()> {
    let name = args.name.as_deref().unwrap_or(client.user());
    let password = new_password(&args.password, name)?;
    if name == client.user() {
        client.command(
            USER_MANAGER,
            &[
                ("action", "modifyPassword"),
                ("name", name),
                ("pwd", &password),
                ("pwdOld", client.password()),
            ],
        )?;
    } else {
        client.command(
            USER_MANAGER,
            &[
                ("action", "modifyPasswordByManager"),
                ("userName", name),
                ("pwd", &password),
                ("managerName", client.user()),
                ("managerPwd", client.password()),
                ("accountType", "0"),
            ],
        )?;
    }
    print_line(&format!("changed the password of {name}"))?;
    check_login(client, name, &password)
}

/// `OK` from the device says the account was stored, not that it can log in.
fn check_login(client: &Client, name: &str, password: &str) -> Result<()> {
    let probe = client
        .with_credentials(name, password)
        .text(MAGIC_BOX, &[("action", "getSystemInfo")]);
    match probe {
        Ok(_) => print_line(&format!("checked: {name} can log in")),
        Err(Error::Auth(e)) if !e.starts_with("HTTP 403") => {
            bail!("the change was accepted, but {name} cannot log in with this password: {e}")
        }
        Err(e) => {
            eprintln!("warning: could not check that {name} can log in: {e}");
            Ok(())
        }
    }
}

fn new_password(source: &NewPassword, name: &str) -> Result<String> {
    let password = if source.password_stdin {
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        line.trim_end_matches(['\r', '\n']).to_owned()
    } else {
        let ask = |prompt: String| {
            rpassword::prompt_password(prompt).map_err(|e| {
                Error::InvalidInput(format!(
                    "cannot ask for a password ({e}); use --password-stdin"
                ))
            })
        };
        let first = ask(format!("New password for {name}: "))?;
        if ask("Repeat it: ".to_owned())? != first {
            return Err(Error::InvalidInput("the passwords differ".to_owned()).into());
        }
        first
    };
    if password.is_empty() {
        return Err(Error::InvalidInput("the new password is empty".to_owned()).into());
    }
    Ok(password)
}

// --------------------------------------------------------------------------
// Log
// --------------------------------------------------------------------------

fn log(client: &Client, args: &Log, json: bool) -> Result<()> {
    let mut params = vec![
        ("action", "startFind"),
        ("condition.StartTime", args.start.as_str()),
        ("condition.EndTime", args.end.as_str()),
    ];
    if let Some(kind) = args.kind {
        params.push(("condition.Type", kind.as_str()));
    }
    let started = table::parse(&client.text(LOG, &params)?);
    let token = started
        .get("token")
        .ok_or_else(|| Error::Refused("log.cgi returned no token".to_owned()))?;

    // Token 0 means that nothing matched.
    let (entries, more) = if token == "0" {
        (Vec::new(), false)
    } else {
        let found = read_log(client, token, args);
        if let Err(e) = client.text(LOG, &[("action", "stopFind"), ("token", token)]) {
            eprintln!("warning: could not close the log search: {e}");
        }
        found?
    };

    if json {
        let rows = entries.iter().map(|e| Value::Object(to_object(e)));
        print_json(&Value::Array(rows.collect()))?;
    } else {
        for entry in &entries {
            let details: Vec<String> = details(entry).map(|(k, v)| format!("{k}={v}")).collect();
            let line = format!(
                "{:<20} {:<22} {:<14} {}",
                field(entry, "Time"),
                field(entry, "Type"),
                field(entry, "User"),
                details.join(" ")
            );
            print_line(line.trim_end())?;
        }
    }
    eprintln!("entries: {}", entries.len());
    if more {
        eprintln!("stopped at --max {}; there may be more", args.max);
    }
    Ok(())
}

/// Read pages until the log ends or `--max` entries match. Returns whether
/// entries may have been left unread.
fn read_log(client: &Client, token: &str, args: &Log) -> Result<(Vec<Table>, bool)> {
    let max = usize::try_from(args.max)?;
    let mut entries = Vec::new();
    loop {
        let page = client.text(
            LOG,
            &[
                ("action", "doFind"),
                ("token", token),
                ("count", &LOG_PAGE.to_string()),
            ],
        )?;
        let page = table::parse_indexed(&page, "items");
        let last = page.len() < LOG_PAGE;
        for entry in page {
            if args.unauthorized && !is_unauthorized(&entry) {
                continue;
            }
            if entries.len() == max {
                return Ok((entries, true));
            }
            entries.push(entry);
        }
        if last {
            return Ok((entries, false));
        }
    }
}

/// Details come either as one `Detail` field or as `Detail.<Name>` fields.
fn details(entry: &Table) -> impl Iterator<Item = (&str, &str)> {
    entry.iter().filter_map(|(key, value)| {
        let name = key.strip_prefix("Detail")?;
        Some((name.strip_prefix('.').unwrap_or("Detail"), value.as_str()))
    })
}

fn is_unauthorized(entry: &Table) -> bool {
    let kind = field(entry, "Type").to_lowercase();
    let details = details(entry)
        .map(|(_, value)| value.to_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    kind.contains("unauth")
        || kind.contains("несанкц")
        || details.contains("unauth")
        || (kind.contains("login") && (kind.contains("fail") || details.contains("fail")))
}

// --------------------------------------------------------------------------
// Config
// --------------------------------------------------------------------------

fn split_assignment(item: &str) -> Result<(&str, &str)> {
    Ok(item
        .split_once('=')
        .filter(|(key, _)| !key.is_empty())
        .ok_or_else(|| Error::InvalidInput(format!("expected KEY=VALUE, got `{item}`")))?)
}

fn config_get(client: &Client, name: &str, json: bool) -> Result<()> {
    if json {
        return print_table(&client.config(name)?, true);
    }
    print_line(client.config_text(name)?.trim_end())
}

fn config_set(client: &Client, assignments: &[String]) -> Result<()> {
    let assignments = assignments
        .iter()
        .map(|item| split_assignment(item).map(|(k, v)| (table::strip_table(k), v)))
        .collect::<Result<Vec<_>>>()?;
    client.set_config(&assignments)?;

    let mut sections: Vec<&str> = Vec::new();
    for (key, _) in &assignments {
        let section = table::section_of(key);
        if !sections.contains(&section) {
            sections.push(section);
        }
    }
    let mut now = Table::new();
    for section in sections {
        match client.config(section) {
            Ok(table) => now.extend(table),
            // Expected after changing the device's own address.
            Err(e) => {
                eprintln!("warning: accepted, but {section} could not be read back: {e}");
                return Ok(());
            }
        }
    }

    let mut ignored = Vec::new();
    for (key, wanted) in &assignments {
        match now.get(&format!("table.{key}")).or_else(|| now.get(*key)) {
            Some(value) if value.eq_ignore_ascii_case(wanted) => {
                print_line(&format!("{key}={value}"))?;
            }
            Some(value) => ignored.push(format!("{key} is still `{value}`")),
            None => ignored.push(format!("{key} does not exist")),
        }
    }
    if !ignored.is_empty() {
        bail!(
            "the device answered OK but did not apply everything: {}",
            ignored.join("; ")
        );
    }
    Ok(())
}

// --------------------------------------------------------------------------
// Cloud
// --------------------------------------------------------------------------

struct CloudSection {
    name: &'static str,
    /// `Err` holds the reason the firmware does not serve the section.
    table: std::result::Result<Table, String>,
}

impl CloudSection {
    fn field(&self, field: &str) -> Option<(&str, &str)> {
        table::find_field(self.table.as_ref().ok()?, self.name, field)
    }

    fn enabled(&self) -> Option<bool> {
        let (_, value) = self.field("Enable")?;
        Some(value.eq_ignore_ascii_case("true"))
    }
}

fn read_cloud(client: &Client) -> Result<Vec<CloudSection>> {
    CLOUD_SECTIONS
        .iter()
        .map(|name| {
            let table = match client.config(name) {
                Ok(table) if table::find_field(&table, name, "Enable").is_some() => Ok(table),
                Ok(_) => Err("no Enable field".to_owned()),
                Err(e) if is_unsupported(&e) => Err(e.to_string()),
                Err(e) => return Err(e.into()),
            };
            Ok(CloudSection { name, table })
        })
        .collect()
}

fn p2p(client: &Client, args: &P2p, json: bool) -> Result<()> {
    let before = read_cloud(client)?;
    if before.iter().all(|s| s.table.is_err()) {
        bail!(
            "this firmware serves neither {}",
            CLOUD_SECTIONS.join(" nor ")
        );
    }
    if !args.on && !args.off {
        return print_cloud(&before, json);
    }

    let wanted = args.on;
    let value = if wanted { "true" } else { "false" };
    for section in &before {
        // One request per section, so that a refusal of one leaves the other.
        let writes: Vec<(&str, &str)> = ["Enable", "Online"]
            .iter()
            .filter_map(|field| section.field(field))
            .map(|(key, _)| (key, value))
            .collect();
        if !writes.is_empty()
            && let Err(e) = client.set_config(&writes)
        {
            eprintln!("warning: {} was not written: {e}", section.name);
        }
    }

    let after = read_cloud(client)?;
    print_cloud(&after, json)?;
    let wrong: Vec<&str> = after
        .iter()
        .filter(|s| s.enabled().is_some_and(|enabled| enabled != wanted))
        .map(|s| s.name)
        .collect();
    if !wrong.is_empty() {
        bail!("{} did not change", wrong.join(" and "));
    }
    if args.off
        && after
            .iter()
            .any(|s| s.name == "VSP_PaaS" && s.table.is_err())
    {
        eprintln!(
            "warning: this firmware has no VSP_PaaS section; T2UServer alone may come back at boot, \
             so check again after a reboot"
        );
    }
    Ok(())
}

fn print_cloud(sections: &[CloudSection], json: bool) -> Result<()> {
    if json {
        let mut out = Map::new();
        for section in sections {
            let online = section
                .field("Online")
                .map(|(_, value)| value.eq_ignore_ascii_case("true"));
            out.insert(
                section.name.to_owned(),
                json!({ "enabled": section.enabled(), "online": online }),
            );
        }
        return print_json(&Value::Object(out));
    }
    for section in sections {
        // Only the switches: the rest of these sections is the device's cloud
        // key, login and serial number.
        let state = match &section.table {
            Ok(_) => {
                let state = if section.enabled() == Some(true) {
                    "on"
                } else {
                    "off"
                };
                match section.field("Online") {
                    Some((_, online)) => format!("{state} (online: {online})"),
                    None => state.to_owned(),
                }
            }
            Err(reason) => format!("not served by this firmware ({reason})"),
        };
        print_line(&format!("{:<10} {state}", section.name))?;
    }
    Ok(())
}

// --------------------------------------------------------------------------
// Address filter
// --------------------------------------------------------------------------

fn firewall(client: &Client, args: &Firewall, json: bool) -> Result<()> {
    if args.off {
        client.set_config(&[("AccessFilter.Enable", "false")])?;
    } else if !args.allow.is_empty() {
        allow_only(client, &args.allow, args.force)?;
    }
    print_table(&client.config("AccessFilter")?, json)
}

fn allow_only(client: &Client, allow: &[IpAddr], force: bool) -> Result<()> {
    if !force {
        let own = own_address(client).context("cannot tell this computer's address")?;
        if !allow.contains(&own) {
            return Err(Error::InvalidInput(format!(
                "this computer reaches the device from {own}, which is not on the list, so the \
                 filter would lock it out. Add it, or use --force if the device sees you under \
                 another address (NAT, VPN)"
            ))
            .into());
        }
    }

    // The list first and the switch last: a list the device did not take must
    // never become active.
    let entries: Vec<(String, String)> = allow
        .iter()
        .enumerate()
        .map(|(i, ip)| (format!("AccessFilter.TrustList[{i}]"), ip.to_string()))
        .collect();
    let mut writes = vec![("AccessFilter.Type", "TrustList")];
    writes.extend(entries.iter().map(|(k, v)| (k.as_str(), v.as_str())));
    client.set_config(&writes)?;

    let now = client.config("AccessFilter")?;
    let ignored: Vec<&str> = writes
        .iter()
        .filter(|(key, value)| now.get(&format!("table.{key}")).map(String::as_str) != Some(value))
        .map(|(key, _)| *key)
        .collect();
    if !ignored.is_empty() {
        bail!(
            "the device did not store {}; the filter was not turned on",
            ignored.join(", ")
        );
    }
    let left_over: Vec<&str> = now
        .iter()
        .filter(|(key, _)| key.starts_with("table.AccessFilter.TrustList["))
        .map(|(_, value)| value.as_str())
        .filter(|value| !allow.iter().any(|ip| ip.to_string() == *value))
        .collect();
    if !left_over.is_empty() {
        eprintln!(
            "warning: older entries stay allowed: {}. Remove them in the web interface",
            left_over.join(", ")
        );
    }
    client.set_config(&[("AccessFilter.Enable", "true")])?;
    Ok(())
}

/// The local address the system would use to reach the device. Connecting a
/// UDP socket only consults the routing table; nothing is sent.
fn own_address(client: &Client) -> io::Result<IpAddr> {
    let (host, port) = client.host_and_port();
    let host = host.trim_matches(['[', ']']);
    let any = if host.contains(':') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(any)?;
    socket.connect((host, port))?;
    Ok(socket.local_addr()?.ip())
}

// --------------------------------------------------------------------------
// Output
// --------------------------------------------------------------------------

/// Whether the device answered that it does not know the request, as opposed to
/// not answering or not letting us in.
fn is_unsupported(e: &Error) -> bool {
    matches!(
        e,
        Error::Api { .. } | Error::Refused(_) | Error::NotFound(_)
    )
}

fn optional<T>(result: crate::error::Result<T>) -> crate::error::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if is_unsupported(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn field<'a>(table: &'a Table, name: &str) -> &'a str {
    table.get(name).map_or("", String::as_str)
}

fn to_object(table: &Table) -> Map<String, Value> {
    table
        .iter()
        .map(|(k, v)| (k.clone(), Value::String(v.clone())))
        .collect()
}

fn print_table(table: &Table, json: bool) -> Result<()> {
    if json {
        return print_json(&Value::Object(to_object(table)));
    }
    let width = table.keys().map(|k| k.chars().count()).max().unwrap_or(0);
    for (key, value) in table {
        print_line(&format!("{key:<width$}  {value}"))?;
    }
    Ok(())
}

fn print_json(value: &Value) -> Result<()> {
    print_line(&serde_json::to_string_pretty(value)?)
}

fn print_line(line: &str) -> Result<()> {
    writeln!(io::stdout(), "{line}")?;
    Ok(())
}
