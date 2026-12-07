//! `pkgw` — headless CLI. Every command is read-only in this build (permission Level 0):
//! `plan` / `apply` / `rollback` / `schedule` arrive in later phases.

mod cmd;
mod output;
mod paths;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

/// Exit codes (stable; part of the CLI contract).
pub mod exit {
    pub const OK: u8 = 0;
    pub const FINDINGS: u8 = 1;
    pub const ERROR: u8 = 2;
    pub const INCOMPLETE: u8 = 3;
    pub const UNSCANNED: u8 = 4;
}

#[derive(Parser, Debug)]
#[command(
    name = "pkgw",
    version,
    about = "Local-first package vulnerability & malware scanner (npm, pnpm, uv, pip). Zero telemetry."
)]
pub struct Cli {
    /// Emit versioned JSON on stdout instead of human-readable text.
    #[arg(long, global = true)]
    json: bool,
    /// Never use color in human output (also honoured: NO_COLOR env var).
    #[arg(long, global = true)]
    no_color: bool,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Discover installed packages and lockfiles and assess them (read-only).
    Scan(ScanArgs),
    /// Show findings from the most recent scan.
    Findings(FindingsArgs),
    /// Update local KEV and EPSS caches (network).
    SyncDb(SyncArgs),
    /// Read-only health check: state, feeds, detected managers, safety settings.
    Doctor,
}

#[derive(clap::Args, Debug)]
pub struct ScanArgs {
    /// Project roots to walk (repeatable). Default: your home directory.
    #[arg(long = "root", value_name = "PATH")]
    pub roots: Vec<PathBuf>,
    /// Zero network egress: assess only against the local database.
    #[arg(long)]
    pub offline: bool,
    /// Do not fail (exit 3) because some paths could not be inspected.
    #[arg(long)]
    pub accept_gaps: bool,
    /// Skip global installs (npm/pnpm/uv/pipx/user-site); only walk --root.
    #[arg(long)]
    pub no_globals: bool,
    /// Exit 1 only for findings at or above this priority (0 = malware only … 3 = any).
    #[arg(long, value_name = "TIER", default_value_t = 3, value_parser = clap::value_parser!(u8).range(0..=3))]
    pub fail_tier: u8,
    /// Maximum directory depth of the project walk.
    #[arg(long, default_value_t = 16)]
    pub max_depth: usize,
}

#[derive(clap::Args, Debug)]
pub struct FindingsArgs {
    /// Show only findings at this tier or more urgent (0..3).
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=3))]
    pub tier: Option<u8>,
}

#[derive(clap::Args, Debug)]
pub struct SyncArgs {
    /// Only refresh KEV.
    #[arg(long, conflicts_with = "epss_only")]
    pub kev_only: bool,
    /// Only refresh EPSS.
    #[arg(long)]
    pub epss_only: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let out = output::Out::new(cli.json, cli.no_color);
    let code = match cmd::run(&cli, &out) {
        Ok(code) => code,
        Err(e) => {
            out.error(&format!("{e:#}"));
            exit::ERROR
        }
    };
    ExitCode::from(code)
}
