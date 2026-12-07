//! `pkgw schedule run`: the scheduled Level 0 monitor job.
//!
//! 1. Take the run lock (`<state>/schedule.lock`, an OS advisory lock: released by the kernel when
//!    the process exits, so a crashed run can never leave a stale lock behind).
//! 2. `sync-db` (KEV, EPSS, offline OSV database) through the existing `sync-db` code path.
//! 3. An online `scan` (home directory and global installs) through the existing `scan` path.
//! 4. Append one `audit_log` row with actor `schedule` recording the outcome and exit code.
//!
//! It never plans, applies, snapshots or uses the runner, and it mints no network capability of
//! its own: the only grants are the ones inside `sync-db` and `scan`.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::path::Path;

use anyhow::{Context, Result, bail};
use pkgw_store::Store;
use serde::Serialize;
use serde_json::json;

use crate::output::Out;
use crate::{ScanArgs, SyncArgs, exit, paths};

pub(crate) const LOCK_FILE: &str = "schedule.lock";

/// Exclusive, non-blocking lock on `<state>/schedule.lock`. `Ok(None)` if another run holds it.
fn try_lock(state: &Path) -> Result<Option<File>> {
    let p = state.join(LOCK_FILE);
    if let Ok(m) = fs::symlink_metadata(&p)
        && !m.is_file()
    {
        bail!(
            "{} is not a regular file; refusing to use it as a lock",
            pkgw_sanitize::sanitize_path(&p)
        );
    }
    let mut o = OpenOptions::new();
    o.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let f = o
        .open(&p)
        .with_context(|| format!("opening {}", pkgw_sanitize::sanitize_path(&p)))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e).context("locking the schedule lock file"),
    }
}

#[derive(Serialize)]
struct StepOut {
    exit_code: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    /// The step's warnings/errors (sanitized), at most [`MAX_MESSAGES`].
    messages: Vec<String>,
}

const MAX_MESSAGES: usize = 5;

#[derive(Serialize)]
struct RunData {
    /// `complete` | `incomplete` | `unscanned` | `findings` | `error` | `skipped_locked`.
    outcome: String,
    exit_code: u8,
    level: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    sync: Option<StepOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scan: Option<StepOut>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scan_id: Option<i64>,
    audit_seq: i64,
}

fn step(r: Result<u8>, cap: &Out) -> StepOut {
    let mut messages = cap.take_captured();
    messages.truncate(MAX_MESSAGES);
    match r {
        Ok(c) => StepOut {
            exit_code: c,
            error: None,
            messages,
        },
        Err(e) => StepOut {
            exit_code: exit::ERROR,
            error: Some(pkgw_sanitize::sanitize_str(&format!("{e:#}")).into_owned()),
            messages,
        },
    }
}

pub fn run(state_dir: Option<&Path>, out: &Out) -> Result<u8> {
    if let Some(d) = state_dir {
        if !d.is_absolute() {
            bail!("--state-dir must be an absolute path");
        }
        paths::set_state_dir_override(d.to_path_buf());
    }
    let state = paths::state_dir()?;
    // Opening the store creates/validates the private state directory before the lock goes in it.
    drop(Store::open(&state).context("opening state")?);
    let started = pkgw_store::now_ms();

    let Some(_lock) = try_lock(&state)? else {
        let seq = Store::open(&state)?.append_audit(
            "schedule",
            super::EV_RUN,
            &json!({"outcome": "skipped_locked", "exit_code": exit::OK, "level": 0,
                    "started_at": started, "finished_at": pkgw_store::now_ms()}),
        )?;
        let data = RunData {
            outcome: "skipped_locked".into(),
            exit_code: exit::OK,
            level: 0,
            sync: None,
            scan: None,
            scan_id: None,
            audit_seq: seq,
        };
        emit(
            out,
            &data,
            "another scheduled run is in progress; skipped this one",
        )?;
        return Ok(exit::OK);
    };

    // Same code paths as `pkgw sync-db` and `pkgw scan`, with their output captured: this
    // process prints one summary (to the scheduler's log) and the details live in the store.
    let cap = Out::capture();
    let sync_args = SyncArgs {
        kev_only: false,
        epss_only: false,
        osv_only: false,
        osv_full: false,
    };
    let sync = step(super::super::sync::run(&sync_args, &cap), &cap);
    let scan_args = ScanArgs {
        roots: vec![],
        offline: false,
        accept_gaps: false,
        no_globals: false,
        fail_tier: 3,
        max_depth: 16,
    };
    let before = Store::open(&state)?.latest_finished_scan()?.map(|s| s.id);
    let scan = step(super::super::scan::run(&scan_args, &cap), &cap);

    let mut store = Store::open(&state)?;
    let latest = store.latest_finished_scan()?;
    let scan_id = latest
        .as_ref()
        .map(|s| s.id)
        .filter(|id| Some(*id) != before);
    let scan_outcome = latest
        .filter(|s| Some(s.id) == scan_id)
        .and_then(|s| s.outcome);
    // Exit code: the scan's (0/1/3/4), except that a scan error, or a sync failure behind an
    // otherwise clean scan, is reported as an error (2) so it is never mistaken for "all clear".
    let code = if scan.error.is_some() || (sync.exit_code != exit::OK && scan.exit_code == exit::OK)
    {
        exit::ERROR
    } else {
        scan.exit_code
    };
    let outcome = if code == exit::ERROR {
        "error".to_string()
    } else if code == exit::FINDINGS {
        "findings".into()
    } else {
        scan_outcome.unwrap_or_else(|| "error".into())
    };
    let seq = store.append_audit(
        "schedule",
        super::EV_RUN,
        &json!({
            "outcome": outcome, "exit_code": code, "level": 0,
            "started_at": started, "finished_at": pkgw_store::now_ms(),
            "scan_id": scan_id,
            "sync": &sync,
            "scan": &scan,
        }),
    )?;
    let data = RunData {
        outcome,
        exit_code: code,
        level: 0,
        sync: Some(sync),
        scan: Some(scan),
        scan_id,
        audit_seq: seq,
    };
    emit(out, &data, "")?;
    Ok(code)
}

fn emit(out: &Out, d: &RunData, note: &str) -> Result<()> {
    if out.json {
        let w: Vec<String> = if note.is_empty() {
            vec![]
        } else {
            vec![note.into()]
        };
        return out.emit_json("schedule-run", d, &w);
    }
    if !note.is_empty() {
        out.warn(note);
    }
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let mut line = format!(
        "{now} pkgw schedule run: outcome {}, exit {}",
        d.outcome, d.exit_code
    );
    if let Some(id) = d.scan_id {
        line.push_str(&format!(", scan {id} (see `pkgw findings`)"));
    }
    for (name, s) in [("sync-db", &d.sync), ("scan", &d.scan)] {
        if let Some(s) = s
            && let Some(e) = &s.error
        {
            line.push_str(&format!("; {name} failed: {e}"));
        }
    }
    out.line(&line);
    Ok(())
}
