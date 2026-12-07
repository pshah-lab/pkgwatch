//! What the TUI shows, and the [`Host`] boundary through which it asks for anything else.
//!
//! The TUI never opens the store, never builds an HTTP client and never starts a process. The
//! binary implements [`Host`] with the same code paths as the headless commands (`scan`, `plan`,
//! `apply --confirm`, `rollback`), so the TUI cannot drift from them.

use std::collections::BTreeSet;

use pkgw_model::{CoverageGap, Environment, Finding};
use pkgw_remediate::plan::PlanDoc;

/// The latest finished scan.
#[derive(Clone, Debug, PartialEq)]
pub struct ScanInfo {
    pub id: i64,
    /// Unix milliseconds.
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub mode: String,
    pub outcome: Option<String>,
}

/// Freshness of one local intelligence feed (KEV, EPSS).
#[derive(Clone, Debug, PartialEq)]
pub struct FeedInfo {
    pub name: String,
    /// Unix milliseconds of the last successful sync; `None` = never synced.
    pub last_success: Option<i64>,
    pub model_version: Option<String>,
}

/// One `audit_log` row (append-only, hash-chained).
#[derive(Clone, Debug, PartialEq)]
pub struct AuditEntry {
    pub seq: i64,
    /// Unix milliseconds.
    pub at: i64,
    pub actor: String,
    pub event: String,
    /// Raw JSON detail. May contain untrusted text: rendered only through the sanitizer.
    pub detail_json: String,
}

/// One remediation snapshot.
#[derive(Clone, Debug, PartialEq)]
pub struct SnapshotInfo {
    pub id: String,
    pub plan_fingerprint: String,
    pub env_id: String,
    /// `prepared` | `applying` | `committed` | `rolled_back` | `failed`.
    pub state: String,
    /// Unix milliseconds.
    pub created_at: i64,
}

impl SnapshotInfo {
    /// Only committed snapshots can be rolled back (same rule as `pkgw rollback`).
    pub fn can_roll_back(&self) -> bool {
        self.state == "committed"
    }
}

/// One remediation proposal staged by a scheduled run, waiting for review. It can never be
/// applied as-is: refreshing it re-plans now (fresh fingerprint), then the usual typed
/// confirmation applies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProposalInfo {
    pub id: i64,
    /// Unix milliseconds.
    pub created_at: i64,
    pub actions: usize,
    pub items: usize,
    /// Distinct fix tiers (numbers), most urgent first.
    pub tiers: Vec<u8>,
    pub deferred: usize,
    pub blocked: usize,
    /// Expired, older than the latest scan, or a guarded lockfile/manifest changed.
    pub refresh_needed: bool,
    /// Our own text (why a refresh is needed).
    pub stale_reasons: Vec<String>,
    /// The CLI command that refreshes it online (`pkgw plan --refresh <id>`).
    pub refresh_command: String,
}

/// Everything the five views render. Built by [`Host::load`]; pure data.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Dashboard {
    pub scan: Option<ScanInfo>,
    pub findings: Vec<Finding>,
    pub environments: Vec<Environment>,
    pub gaps: Vec<CoverageGap>,
    /// Package status counts of the latest scan (`clean`, `affected`, `unscanned`, ...).
    pub status_counts: Vec<(String, i64)>,
    pub feeds: Vec<FeedInfo>,
    pub db_schema: Option<i64>,
    /// `None` = the audit hash chain verifies; `Some(seq)` = first broken row.
    pub audit_broken_at: Option<i64>,
    pub audit: Vec<AuditEntry>,
    pub snapshots: Vec<SnapshotInfo>,
    /// The remediation queue: a full plan preview (Tier 0-2), not stored and not confirmable.
    pub queue: Option<PlanDoc>,
    /// Freshness and planner warnings (our own text, sanitized again when drawn).
    pub warnings: Vec<String>,
    /// Whether `r` rescans offline (zero sockets) or online (OSV), mirroring `pkgw scan`.
    pub offline: bool,
    /// Pending proposals staged by scheduled runs, newest first.
    pub proposals: Vec<ProposalInfo>,
}

/// Side effects the TUI asks the binary to perform. Every method is a headless-command path.
pub trait Host {
    /// Read-only: latest scan, findings, environments, audit log, snapshots, queue preview.
    fn load(&mut self) -> anyhow::Result<Dashboard>;
    /// `pkgw scan` with the TUI's flags (offline or online, exactly as the CLI decides).
    /// Returns a one-line summary.
    fn rescan(&mut self) -> anyhow::Result<String>;
    /// `pkgw plan`, restricted to the actions of `env_ids`, stored so it can be confirmed.
    /// The returned plan carries the fingerprint the user must confirm.
    fn stage(&mut self, env_ids: &BTreeSet<String>) -> anyhow::Result<PlanDoc>;
    /// `pkgw plan --refresh <id>` from the registry caches only (the TUI opens no sockets): re-plan
    /// a pending proposal now and store it so it can be confirmed. The returned plan carries the
    /// fresh fingerprint the user must confirm.
    fn refresh_proposal(&mut self, id: i64) -> anyhow::Result<PlanDoc>;
    /// `pkgw apply --confirm <confirmation> [--dry-run]`. Returns a one-line summary.
    fn apply(&mut self, confirmation: &str, dry_run: bool) -> anyhow::Result<String>;
    /// `pkgw rollback <snapshot_id>`. Returns a one-line summary.
    fn rollback(&mut self, snapshot_id: &str) -> anyhow::Result<String>;
}
