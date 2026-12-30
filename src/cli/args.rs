use std::net::IpAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Manage and monitor Dahua recorders and cameras over their HTTP CGI API.
///
/// The password is read from DAHUA_PASS, or asked for on the terminal. It is
/// never a flag: flags end up in the shell history and in `ps`.
#[derive(Debug, Parser)]
#[command(name = "dahua", version, propagate_version = true)]
pub struct Cli {
    /// Device address, with an optional port
    #[arg(long, global = true, env = "DAHUA_HOST")]
    pub host: Option<String>,

    /// Account to log in with
    #[arg(long, global = true, env = "DAHUA_USER", default_value = "admin")]
    pub user: String,

    /// Use HTTPS
    #[arg(long, global = true)]
    pub https: bool,

    /// Accept any TLS certificate (devices ship with self-signed ones)
    #[arg(long, global = true)]
    pub insecure: bool,

    /// Seconds to wait for an answer
    #[arg(long, global = true, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout: u64,

    /// Print JSON
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Show the model, serial number and firmware version
    Info,

    /// List accounts and point out names known from Dahua break-ins
    Users,

    /// Create an account and check that it can log in
    UserAdd(UserAdd),

    /// Delete an account
    UserDel {
        #[arg(long)]
        name: String,
    },

    /// Change the password of your own or, as admin, of another account
    Passwd(Passwd),

    /// Show the device log
    Log(Log),

    /// Read a config section
    ConfigGet {
        /// Section, for example Network, VSP_PaaS or AccessFilter
        #[arg(long)]
        name: String,
    },

    /// Write config values and read them back
    ConfigSet {
        /// For example Network.eth0.DefaultGateway=192.168.1.1
        #[arg(required = true, value_name = "KEY=VALUE")]
        assignments: Vec<String>,
    },

    /// Show, cut or restore the vendor cloud connection (P2P, DMSS, easy4ip)
    P2p(P2p),

    /// Show or set the list of addresses allowed to connect
    Firewall(Firewall),

    /// Save a frame of a channel as JPEG
    Snapshot {
        /// Channel number, starting from 1
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
        channel: u32,

        /// Output file, or `-` for stdout [default: snapshot_ch<CHANNEL>.jpg]
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Reboot the device
    Reboot {
        /// Confirm: recording stops until the device is back
        #[arg(long)]
        yes: bool,
    },

    /// Flash a firmware image (irreversible) or show the upgrade state
    Upgrade(Upgrade),

    /// Send any CGI request and print the answer as is
    Raw {
        /// For example /cgi-bin/magicBox.cgi
        path: String,

        #[arg(long = "param", value_name = "KEY=VALUE")]
        params: Vec<String>,
    },
}

#[derive(Debug, Args)]
pub struct UserAdd {
    #[arg(long)]
    pub name: String,

    #[arg(long, value_enum, default_value_t = Group::User)]
    pub group: Group,

    #[arg(long, default_value = "")]
    pub memo: String,

    #[command(flatten)]
    pub password: NewPassword,
}

#[derive(Debug, Args)]
pub struct Passwd {
    /// Account to change [default: the one you log in with]
    #[arg(long)]
    pub name: Option<String>,

    #[command(flatten)]
    pub password: NewPassword,
}

#[derive(Debug, Args)]
pub struct NewPassword {
    /// Read the new password from the first line of stdin instead of asking
    #[arg(long)]
    pub password_stdin: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Group {
    User,
    Admin,
}

impl Group {
    pub fn as_str(self) -> &'static str {
        match self {
            Group::User => "user",
            Group::Admin => "admin",
        }
    }
}

#[derive(Debug, Args)]
pub struct Log {
    #[arg(long, default_value = "2000-01-01 00:00:00")]
    pub start: String,

    #[arg(long, default_value = "2037-12-31 23:59:59")]
    pub end: String,

    /// Only entries of this kind, filtered by the device
    #[arg(long = "type", value_enum, value_name = "TYPE")]
    pub kind: Option<LogKind>,

    /// Stop after this many matching entries
    #[arg(long, default_value_t = 200, value_parser = clap::value_parser!(u64).range(1..))]
    pub max: u64,

    /// Only failed and unauthorized logins
    #[arg(long)]
    pub unauthorized: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LogKind {
    System,
    Config,
    Event,
    Storage,
    Account,
    Data,
    File,
}

impl LogKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LogKind::System => "System",
            LogKind::Config => "Config",
            LogKind::Event => "Event",
            LogKind::Storage => "Storage",
            LogKind::Account => "Account",
            LogKind::Data => "Data",
            LogKind::File => "File",
        }
    }
}

#[derive(Debug, Args)]
#[group(multiple = false)]
pub struct P2p {
    /// Show the state (the default)
    #[arg(long)]
    pub status: bool,

    /// Cut the cloud connection
    #[arg(long)]
    pub off: bool,

    /// Restore the cloud connection
    #[arg(long)]
    pub on: bool,
}

#[derive(Debug, Args)]
pub struct Firewall {
    /// Show the filter (the default)
    #[arg(long, conflicts_with_all = ["allow", "off"])]
    pub status: bool,

    /// Let only these addresses connect
    #[arg(long, num_args = 1.., value_name = "IP", value_parser = parse_ip, conflicts_with = "off")]
    pub allow: Vec<IpAddr>,

    /// Turn the filter off
    #[arg(long)]
    pub off: bool,

    /// Apply the list even if this computer is not on it
    #[arg(long, requires = "allow")]
    pub force: bool,
}

fn parse_ip(value: &str) -> Result<IpAddr, String> {
    if value.contains('/') {
        return Err("the API takes single addresses, not subnets; list them one by one".to_owned());
    }
    value.parse().map_err(|_| "not an IP address".to_owned())
}

#[derive(Debug, Args)]
pub struct Upgrade {
    /// Firmware image
    #[arg(long, required_unless_present = "status")]
    pub file: Option<PathBuf>,

    /// Show the state of a running upgrade
    #[arg(long, conflicts_with_all = ["file", "yes", "force"])]
    pub status: bool,

    /// Confirm: flashing cannot be undone
    #[arg(long)]
    pub yes: bool,

    /// Upload even if the file does not look like a Dahua image
    #[arg(long)]
    pub force: bool,
}
