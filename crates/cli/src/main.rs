//! `pkgw` — headless CLI. Permission Level 0 (monitor) is the default: every command is
//! read-only except `apply --confirm <fingerprint>` (and `rollback`, and the same two paths behind
//! the TUI's confirmation modals), which mutate only the exact plan the user confirmed.
//! `schedule` arrives in a later phase.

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
    /// Update the local KEV/EPSS caches and the offline OSV database for npm and PyPI (network).
    SyncDb(SyncArgs),
    /// Read-only health check: state, feeds, detected managers, safety settings.
    Doctor,
    /// Compute exact remediation commands/edits and a fingerprint (modifies nothing).
    Plan(PlanArgs),
    /// Apply a confirmed plan (snapshot first; automatic rollback on failure).
    Apply(ApplyArgs),
    /// Restore the files of a committed snapshot.
    Rollback(RollbackArgs),
    /// Interactive five-view terminal UI (Level 0: changes only after a typed confirmation).
    Tui(TuiArgs),
}

#[derive(clap::Args, Debug)]
pub struct TuiArgs {
    /// Rescans (`r`) use zero network egress, like `pkgw scan --offline`.
    #[arg(long)]
    pub offline: bool,
    /// Project roots for rescans (repeatable). Default: your home directory.
    #[arg(long = "root", value_name = "PATH")]
    pub roots: Vec<PathBuf>,
    /// Rescans skip global installs.
    #[arg(long)]
    pub no_globals: bool,
    /// Maximum directory depth of the rescan project walk.
    #[arg(long, default_value_t = 16)]
    pub max_depth: usize,
}

#[derive(clap::Args, Debug)]
pub struct PlanArgs {
    /// Plan findings at this tier or more urgent (0..2). Tier 0 is always reported as blocked.
    #[arg(long, default_value_t = 2, value_parser = clap::value_parser!(u8).range(0..=2))]
    pub tier: u8,
    /// Zero network egress: use only cached publish times; provenance is unavailable.
    #[arg(long)]
    pub offline: bool,
    /// Never contact npm/PyPI for release ages, provenance or parent releases (OSV is not used
    /// by `plan` either). Every cooldown is then unknown, so fixes wait (fail closed).
    #[arg(long)]
    pub no_registry: bool,
}

#[derive(clap::Args, Debug)]
pub struct ApplyArgs {
    /// Fingerprint printed by `pkgw plan` (full, or a unique prefix of at least 16 hex digits).
    #[arg(long, value_name = "FINGERPRINT")]
    pub confirm: String,
    /// Run every check (gates, preflight, TOCTOU) but write nothing.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(clap::Args, Debug)]
pub struct RollbackArgs {
    /// Snapshot id printed by `pkgw apply`.
    pub snapshot_id: String,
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
    #[arg(long, conflicts_with_all = ["epss_only", "osv_only"])]
    pub kev_only: bool,
    /// Only refresh EPSS.
    #[arg(long, conflicts_with = "osv_only")]
    pub epss_only: bool,
    /// Only refresh the offline OSV database (npm and PyPI).
    #[arg(long)]
    pub osv_only: bool,
    /// Re-download the full OSV export instead of syncing incrementally.
    #[arg(long)]
    pub osv_full: bool,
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
