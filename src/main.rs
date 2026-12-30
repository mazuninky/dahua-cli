use clap::Parser;

use dahua_cli::cli::args::Cli;
use dahua_cli::cli::commands;
use dahua_cli::error::exit_code_for_error;

fn main() {
    reset_sigpipe();
    if let Err(e) = commands::run(Cli::parse()) {
        eprintln!("Error: {e:#}");
        std::process::exit(exit_code_for_error(&e));
    }
}

/// Restore the default `SIGPIPE` disposition so that piping output into `head`
/// ends in a clean exit rather than a panic.
#[cfg(unix)]
fn reset_sigpipe() {
    // SAFETY: called first thing in `main`, before any thread is spawned.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[cfg(not(unix))]
fn reset_sigpipe() {}
