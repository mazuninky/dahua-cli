# dahua

[![CI](https://github.com/mazuninky/dahua-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/mazuninky/dahua-cli/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Command-line tool for Dahua recorders and cameras (XVR, NVR, IPC). It talks to the HTTP CGI API that the web interface uses, with Digest authentication, and builds into a single binary.

- Accounts: list, create, delete, change passwords, point out names known from break-ins.
- Vendor cloud (P2P, DMSS, easy4ip): see whether it is on, and turn it off so that it stays off after a reboot.
- Log: find failed and unauthorized logins.
- Config: read and write any section, with every write read back.
- Snapshots, reboot, firmware upload, and `raw` for everything else.

> **Status.** Commands follow the Dahua HTTP API specification V3.26 and are tested against a fake device built from it. The Python script this tool replaces was used on an XVR5108 recorder; this version has not been run on hardware yet. Start with the read-only commands: `info`, `users`, `p2p`, `firewall`.

## Installation

Requires [rustup](https://rustup.rs); the toolchain is pinned in `rust-toolchain.toml`.

```sh
git clone https://github.com/mazuninky/dahua-cli.git
cd dahua-cli
cargo install --path . --locked
```

## Connecting

```sh
export DAHUA_HOST=192.168.1.108
export DAHUA_USER=admin        # the default
export DAHUA_PASS='…'          # asked for on the terminal if not set
dahua info
```

`--host` and `--user` override the environment. There is no password flag, because flags end up in the shell history and in `ps`. New passwords are asked for, or read with `--password-stdin`.

With `--https` the certificate is checked. Devices ship with self-signed ones, so you will usually need `--https --insecure`. Over plain HTTP, `user-add` and `passwd` send the new password in the URL, unencrypted: that is how the API works. Run them from a network you trust.

## Commands

| Command | What it does |
|---|---|
| `info` | Model, serial number, firmware version |
| `users` | List accounts, mark names known from break-ins |
| `user-add --name X [--group user\|admin] [--memo M]` | Create an account and check that it can log in |
| `user-del --name X` | Delete an account |
| `passwd [--name X]` | Change your own password or, as admin, somebody else's |
| `log [--unauthorized] [--type T] [--start …] [--end …] [--max N]` | Show the log; times are `YYYY-MM-DD hh:mm:ss` |
| `config-get --name Network` | Read a config section |
| `config-set KEY=VALUE …` | Write config values and read them back |
| `p2p [--off \| --on]` | Show, cut or restore the cloud connection |
| `firewall [--allow IP … \| --off]` | Show or set the list of addresses allowed to connect |
| `snapshot [--channel N] [--out FILE]` | Save a frame as JPEG; `--out -` writes to stdout |
| `reboot --yes` | Reboot |
| `upgrade --file FW.bin --yes`, `upgrade --status` | Flash firmware, show progress |
| `raw /cgi-bin/… --param K=V` | Send any CGI request |

`--json` works with `info`, `users`, `log`, `config-get`, `p2p`, `firewall` and `upgrade --status`. Results go to stdout, warnings to stderr.

Exit codes: `0` success, `1` the device refused or could not be reached, `2` not found or wrong usage, `3` configuration, `4` authentication, `5` rejected input.

## After a break-in

```sh
dahua users                                             # accounts that are not yours
dahua log --unauthorized --start "2026-01-01 00:00:00"  # who tried to log in, and from where
dahua p2p --off                                         # cut the cloud
dahua user-del --name nimda
dahua passwd
dahua reboot --yes
dahua p2p                                               # still off?
```

Then take the device off the internet: no port forwarding, `config-set UPnP.Enable=false`, remote access through a VPN.

## Good to know

- **The cloud is `VSP_PaaS`.** Turning off `T2UServer` alone does not stop DMSS, and on the recorder we used it came back at every boot. `p2p --off` turns off both.
- **The address filter does not stop the cloud.** Cloud logins show up in the log as `127.0.0.1`. Use `p2p --off` for that.
- **The address filter takes single addresses.** The specification has no subnets. `firewall --allow` refuses a list without the computer you run it from, unless you add `--force`.
- **`OK` does not mean applied.** Firmware may accept a value and ignore it, for example `DefaultGateway=0.0.0.0`. `config-set` reads values back and fails if they differ. Network settings may need a reboot.
- **`config-get` prints secrets.** `VSP_PaaS` and `T2UServer` contain the cloud key and serial number of the device. Do not paste them into bug reports.
- **Firmware upload over HTTP is unreliable.** On the recorder we used, the connection broke off after a few megabytes. If that happens, use a USB stick and the device's own menu.

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

`tests/common/mod.rs` is the fake device. It checks Digest answers and keeps accounts, config and a log. Versions are `YYYY.WW.BUILD`.

## License

[MIT](LICENSE)
