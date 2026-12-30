mod common;

use assert_cmd::Command;
use common::{Device, PASSWORD, user};
use predicates::prelude::*;
use predicates::str::contains;

const CLOUD: &[(&str, &str)] = &[
    ("VSP_PaaS.Enable", "true"),
    ("VSP_PaaS.Online", "true"),
    ("VSP_PaaS.Key", "cloud-secret"),
    ("T2UServer[0].Enable", "true"),
    ("T2UServer[0].Key", "p2p-secret"),
];

const FILTER: &[(&str, &str)] = &[
    ("AccessFilter.Enable", "false"),
    ("AccessFilter.TrustList[0]", "10.0.0.5"),
    ("AccessFilter.Type", "BannedList"),
];

fn dahua(host: &str) -> Command {
    let mut cmd = Command::cargo_bin("dahua").unwrap();
    cmd.env_remove("DAHUA_USER")
        .env("DAHUA_HOST", host)
        .env("DAHUA_PASS", PASSWORD);
    cmd
}

fn run(device: &Device, args: &[&str]) -> assert_cmd::assert::Assert {
    dahua(&device.address.to_string()).args(args).assert()
}

// Authentication ------------------------------------------------------------

#[test]
fn wrong_password_is_tried_once() {
    let device = Device::start(&[]);
    dahua(&device.address.to_string())
        .env("DAHUA_PASS", "wrong")
        .arg("users")
        .assert()
        .code(4)
        .stderr(contains("rejected the password of `admin`"));
    // One request to get the nonce, one with the password.
    assert_eq!(device.state().rejected, 2);
}

#[test]
fn an_expired_nonce_is_renewed() {
    let device = Device::start(&[]);
    device.state().nonce_uses = 1;
    run(&device, &["info"]).success();
}

#[test]
fn a_missing_host_is_a_config_error() {
    dahua("")
        .env_remove("DAHUA_HOST")
        .arg("info")
        .assert()
        .code(3);
}

#[test]
fn errors_do_not_reveal_passwords() {
    // Port 1 refuses the connection, with the new password in the URL.
    dahua("127.0.0.1:1")
        .args(["user-add", "--name", "bob", "--password-stdin"])
        .write_stdin("TopSecret1\n")
        .assert()
        .code(1)
        .stderr(contains("connection failed").and(contains("TopSecret1").not()));
}

// Device --------------------------------------------------------------------

#[test]
fn info_merges_all_sources() {
    let device = Device::start(&[]);
    run(&device, &["info", "--json"]).success().stdout(
        contains(r#""model": "XVR-TEST""#)
            .and(contains(r#""serialNumber": "SN123""#))
            .and(contains("4.000.0000000.1.R")),
    );
}

#[test]
fn reboot_needs_confirmation() {
    let device = Device::start(&[]);
    run(&device, &["reboot"]).code(5);
    assert!(device.state().requests.is_empty());
    run(&device, &["reboot", "--yes"]).success();
    assert_eq!(device.requests_with("action=reboot").len(), 1);
}

#[test]
fn snapshot_saves_only_images() {
    let device = Device::start(&[]);
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("cam.jpg");
    let args = ["snapshot", "--channel", "3", "--out", out.to_str().unwrap()];
    run(&device, &args).success();
    assert_eq!(std::fs::read(&out).unwrap(), device.state().snapshot);
    assert_eq!(device.requests_with("snapshot.cgi?channel=3").len(), 1);

    std::fs::remove_file(&out).unwrap();
    device.state().snapshot = b"Error\r\n".to_vec();
    run(&device, &args).code(1).stderr(contains("not a JPEG"));
    assert!(!out.exists());
}

#[test]
fn raw_passes_the_answer_through() {
    let device = Device::start(&[]);
    run(
        &device,
        &[
            "raw",
            "/cgi-bin/magicBox.cgi",
            "--param",
            "action=getDeviceType",
        ],
    )
    .success()
    .stdout("type=XVR-TEST\r\n");
}

// Accounts ------------------------------------------------------------------

#[test]
fn users_points_out_known_backdoors_only() {
    let device = Device::start(&[]);
    device.state().users.push(user("Nimda", "x", "admin"));
    device.state().users.push(user("bob", "x", "user"));
    run(&device, &["users"])
        .success()
        .stdout(contains("suspicious").count(1))
        .stderr(contains("Nimda").and(contains("bob").not()));
    run(&device, &["users", "--json"])
        .success()
        .stdout(contains(r#""suspicious": true"#).count(1));
}

#[test]
fn user_add_checks_that_the_account_works() {
    let device = Device::start(&[]);
    dahua(&device.address.to_string())
        .args(["user-add", "--name", "bob", "--password-stdin"])
        .write_stdin("a&b #1%\n")
        .assert()
        .success()
        .stdout(contains("bob can log in"));
    assert_eq!(device.state().users[1].password, "a&b #1%");

    device.state().garble_new_passwords = true;
    dahua(&device.address.to_string())
        .args(["user-add", "--name", "eve", "--password-stdin"])
        .write_stdin("secret\n")
        .assert()
        .code(1)
        .stderr(contains("eve cannot log in"));
}

#[test]
fn user_del_reports_a_refusal() {
    let device = Device::start(&[]);
    run(&device, &["user-del", "--name", "ghost"])
        .code(1)
        .stderr(contains("No such user"));
}

#[test]
fn passwd_changes_own_and_other_accounts() {
    let device = Device::start(&[]);
    device.state().users.push(user("bob", "old", "user"));
    dahua(&device.address.to_string())
        .args(["passwd", "--name", "bob", "--password-stdin"])
        .write_stdin("new-bob\n")
        .assert()
        .success();
    dahua(&device.address.to_string())
        .args(["passwd", "--password-stdin"])
        .write_stdin("new-admin\n")
        .assert()
        .success();
    let state = device.state();
    assert_eq!(state.users[0].password, "new-admin");
    assert_eq!(state.users[1].password, "new-bob");
}

// Log -----------------------------------------------------------------------

#[test]
fn unauthorized_logins_are_found_past_the_first_pages() {
    let device = Device::start(&[]);
    let mut log = vec!["Time=T|Type=SaveConfig|User=admin".to_owned(); 250];
    log.push("Time=T1|Type=LogIn|User=root|Detail.Status=Failed|Detail.Address=127.0.0.1".into());
    log.push("Time=T2|Type=UnauthorizedAccess|User=admin".into());
    log.push("Time=T3|Type=LogIn|User=admin|Detail.Status=Success".into());
    device.state().log = log;
    run(&device, &["log", "--unauthorized"])
        .success()
        .stdout(
            contains("T1")
                .and(contains("Address=127.0.0.1"))
                .and(contains("T2"))
                .and(contains("T3").not()),
        )
        .stderr(contains("entries: 2"));
    assert_eq!(device.requests_with("stopFind").len(), 1);
}

#[test]
fn log_stops_at_max_and_says_so() {
    let device = Device::start(&[]);
    device.state().log = vec!["Time=T|Type=X".to_owned(); 5];
    run(&device, &["log", "--max", "3", "--type", "account"])
        .success()
        .stderr(contains("entries: 3").and(contains("there may be more")));
    assert_eq!(device.requests_with("condition.Type=Account").len(), 1);
    run(&device, &["log", "--max", "5"])
        .success()
        .stderr(contains("may be more").not());
}

#[test]
fn an_empty_log_is_not_queried() {
    let device = Device::start(&[]);
    run(&device, &["log", "--json"]).success().stdout("[]\n");
    assert!(device.requests_with("doFind").is_empty());
}

// Config --------------------------------------------------------------------

#[test]
fn config_set_reads_back_what_it_wrote() {
    let device = Device::start(&[("UPnP.Enable", "true"), ("Network.Hostname", "XVR")]);
    run(
        &device,
        &[
            "config-set",
            "table.UPnP.Enable=false",
            "Network.Hostname=a=b c",
        ],
    )
    .success()
    .stdout("UPnP.Enable=false\nNetwork.Hostname=a=b c\n");
    assert_eq!(device.config("Network.Hostname").unwrap(), "a=b c");
}

#[test]
fn config_set_fails_when_the_device_ignores_a_value() {
    let device = Device::start(&[("Network.eth0.DefaultGateway", "10.0.0.1")]);
    device.state().frozen = vec!["Network.eth0.DefaultGateway".into()];
    run(
        &device,
        &[
            "config-set",
            "Network.eth0.DefaultGateway=0.0.0.0",
            "Network.Nope=1",
        ],
    )
    .code(1)
    .stderr(contains("still `10.0.0.1`").and(contains("Network.Nope does not exist")));
}

#[test]
fn config_get_prints_the_section_or_the_reason() {
    let device = Device::start(&[("UPnP.Enable", "true")]);
    run(&device, &["config-get", "--name", "UPnP"])
        .success()
        .stdout("table.UPnP.Enable=true\n");
    run(&device, &["config-get", "--name", "Nope"])
        .code(1)
        .stderr(contains("HTTP 400: Bad Request!"));
}

// Cloud ---------------------------------------------------------------------

#[test]
fn p2p_off_cuts_the_section_that_decides() {
    let device = Device::start(CLOUD);
    run(&device, &["p2p", "--off"])
        .success()
        .stdout(contains("secret").not());
    for key in ["VSP_PaaS.Enable", "VSP_PaaS.Online", "T2UServer[0].Enable"] {
        assert_eq!(device.config(key).unwrap(), "false", "{key}");
    }
    run(&device, &["p2p", "--on"]).success();
    assert_eq!(device.config("VSP_PaaS.Enable").unwrap(), "true");
}

#[test]
fn p2p_off_fails_when_the_cloud_stays_on() {
    let device = Device::start(CLOUD);
    device.state().frozen = vec!["VSP_PaaS.Enable".into()];
    run(&device, &["p2p", "--off"])
        .code(1)
        .stderr(contains("VSP_PaaS did not change"));
}

#[test]
fn p2p_warns_when_only_t2userver_exists() {
    let device = Device::start(&[("T2UServer.Enable", "true")]);
    run(&device, &["p2p", "--off"])
        .success()
        .stderr(contains("no VSP_PaaS section"));
    assert_eq!(device.config("T2UServer.Enable").unwrap(), "false");
    run(&device, &["p2p", "--json"])
        .success()
        .stdout(contains(r#""enabled": false"#).and(contains(r#""enabled": null"#)));
}

#[test]
fn p2p_without_any_cloud_section_is_an_error() {
    let device = Device::start(&[("UPnP.Enable", "true")]);
    run(&device, &["p2p", "--off"]).code(1);
}

// Address filter ------------------------------------------------------------

#[test]
fn firewall_stores_the_list_before_turning_it_on() {
    let device = Device::start(FILTER);
    run(&device, &["firewall", "--allow", "127.0.0.1", "10.0.0.9"]).success();
    assert_eq!(device.config("AccessFilter.Type").unwrap(), "TrustList");
    assert_eq!(
        device.config("AccessFilter.TrustList[1]").unwrap(),
        "10.0.0.9"
    );
    let writes = device.requests_with("setConfig");
    assert_eq!(writes.len(), 2);
    assert!(!writes[0].contains("Enable"));
    assert!(writes[1].ends_with("AccessFilter.Enable=true"));
}

#[test]
fn firewall_stays_off_when_the_list_was_not_stored() {
    let device = Device::start(FILTER);
    device.state().frozen = vec!["AccessFilter.Type".into()];
    run(&device, &["firewall", "--allow", "127.0.0.1"])
        .code(1)
        .stderr(contains("not turned on"));
    assert_eq!(device.config("AccessFilter.Enable").unwrap(), "false");
}

#[test]
fn firewall_refuses_to_lock_this_computer_out() {
    let device = Device::start(FILTER);
    run(&device, &["firewall", "--allow", "10.0.0.9"])
        .code(5)
        .stderr(contains("127.0.0.1"));
    assert!(device.requests_with("setConfig").is_empty());
    run(&device, &["firewall", "--allow", "10.0.0.9", "--force"]).success();
}

#[test]
fn firewall_rejects_subnets_and_mentions_older_entries() {
    let device = Device::start(FILTER);
    run(&device, &["firewall", "--allow", "10.0.0.0/24"])
        .code(2)
        .stderr(contains("not subnets"));
    device
        .state()
        .config
        .push(("AccessFilter.TrustList[1]".into(), "10.0.0.6".into()));
    run(&device, &["firewall", "--allow", "127.0.0.1"])
        .success()
        .stderr(contains("older entries stay allowed: 10.0.0.6"));
}

// Upgrade -------------------------------------------------------------------

fn image(magic: &[u8], size: usize) -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().unwrap();
    let mut content = magic.to_vec();
    content.resize(size, 0x5A);
    std::fs::write(file.path(), content).unwrap();
    file
}

#[test]
fn upgrade_refuses_before_touching_the_device() {
    let device = Device::start(&[]);
    let repacked = image(b"PK\x03\x04", 64);
    let path = repacked.path().to_str().unwrap();
    run(&device, &["upgrade", "--file", path, "--yes"])
        .code(5)
        .stderr(contains("`DH` signature"));
    let good = image(b"DH\x03\x04", 64);
    run(
        &device,
        &["upgrade", "--file", good.path().to_str().unwrap()],
    )
    .code(5)
    .stderr(contains("--yes"));
    assert_eq!(device.state().rejected, 0);
}

#[test]
fn upgrade_uploads_the_image_unchanged() {
    let device = Device::start(&[]);
    let file = image(b"DH\x03\x04", 300_000);
    run(
        &device,
        &["upgrade", "--file", file.path().to_str().unwrap(), "--yes"],
    )
    .success();
    let content = std::fs::read(file.path()).unwrap();
    let state = device.state();
    let start = state
        .upload
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap()
        + 4;
    let head = String::from_utf8_lossy(&state.upload[..start]);
    assert!(head.contains(r#"name="upgrade""#));
    assert_eq!(&state.upload[start..start + content.len()], &content[..]);
}

#[test]
fn an_interrupted_upgrade_says_that_nothing_was_flashed() {
    let device = Device::start(&[]);
    device.state().cut_upload_at = Some(100_000);
    let file = image(b"DH\x03\x04", 40_000_000);
    run(
        &device,
        &["upgrade", "--file", file.path().to_str().unwrap(), "--yes"],
    )
    .code(1)
    .stderr(contains("did not arrive in full"));
}

#[test]
fn upgrade_status_shows_progress() {
    let device = Device::start(&[]);
    run(&device, &["upgrade", "--status"])
        .success()
        .stdout(contains("Upgrading").and(contains("45")));
}
