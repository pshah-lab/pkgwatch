//! `pkgw apply --confirm <fingerprint> [--dry-run]` and `pkgw rollback <snapshot-id>`.
//! The only commands that modify files. Level 0 (monitor) is the default everywhere else; an
//! explicit `--confirm` of a current plan's fingerprint is the per-invocation Level 1 elevation.

use anyhow::{Context, Result};
use pkgw_policy::PermissionLevel;
use pkgw_remediate::apply::{
    ACTOR_CLI, ApplyError, ApplyOptions, ApplyReport, apply, load_confirmed_plan, recover, rollback,
};
use pkgw_remediate::runner::{HardenedRunner, RunnerContext};
use pkgw_store::Store;
use serde::Serialize;

use super::plan::{ActionOut, action_out};
use super::remctx::Ctx;
use crate::output::Out;
use crate::{ApplyArgs, RollbackArgs, exit, paths};

#[derive(Serialize)]
struct ApplyData<'a> {
    outcome: &'static str,
    #[serde(flatten)]
    report: &'a ApplyReport,
    planned: Vec<ActionOut<'a>>,
    recovered_snapshots: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cause: Option<String>,
}

/// Result of the shared apply path (`pkgw apply --confirm` and the TUI's confirmation modal).
pub(crate) struct ApplyRun {
    pub plan: pkgw_remediate::plan::PlanDoc,
    pub report: ApplyReport,
    pub outcome: &'static str,
    pub cause: Option<String>,
    pub recovered: Vec<String>,
    pub warnings: Vec<String>,
    pub code: u8,
}

/// Crash recovery, confirmation resolution, gates, preflight, TOCTOU, snapshot, run, rollback on
/// failure, audit. `actor` is recorded in the audit log.
pub(crate) fn execute_apply(confirm: &str, dry_run: bool, actor: &str) -> Result<ApplyRun> {
    let state = paths::state_dir()?;
    let mut store = Store::open(&state).context("opening state")?;
    let recovered = recover(&mut store, &state)?;
    let (plan, known) = load_confirmed_plan(&store, confirm)?;
    let hooks = Ctx::new(Store::open(&state).context("opening state")?);
    let rctx = RunnerContext::from_process();
    let runner = HardenedRunner::from_process(rctx);
    let opts = ApplyOptions {
        confirmation: confirm,
        level: PermissionLevel::L1Staged,
        dry_run,
        actor,
        now: hooks.now,
    };
    let mut warnings: Vec<String> = recovered
        .iter()
        .map(|id| format!("recovered interrupted snapshot {id} (files restored)"))
        .collect();
    let result = apply(&mut store, &state, &plan, &known, &opts, &runner, &hooks);
    let (report, outcome, cause, code) = match result {
        Ok(r) => {
            let o = if r.dry_run { "dry_run" } else { "committed" };
            (r, o, None, exit::OK)
        }
        Err(ApplyError::RolledBack { report, cause }) => {
            (*report, "rolled_back", Some(cause), exit::ERROR)
        }
        Err(e) => return Err(e.into()),
    };
    if let Some(c) = &cause {
        warnings.push(format!("apply failed and every file was restored: {c}"));
    }
    Ok(ApplyRun {
        plan,
        report,
        outcome,
        cause,
        recovered,
        warnings,
        code,
    })
}

pub fn run_apply(a: &ApplyArgs, out: &Out) -> Result<u8> {
    let ApplyRun {
        plan,
        report,
        outcome,
        cause,
        recovered,
        warnings,
        code,
    } = execute_apply(&a.confirm, a.dry_run, ACTOR_CLI)?;
    if out.json {
        out.emit_json(
            "apply",
            ApplyData {
                outcome,
                report: &report,
                planned: plan.actions.iter().map(|a| action_out(a, None)).collect(),
                recovered_snapshots: recovered,
                cause: cause
                    .as_deref()
                    .map(|c| pkgw_sanitize::sanitize_str(c).into_owned()),
            },
            &warnings,
        )?;
    } else {
        for w in &warnings {
            out.warn(w);
        }
        for (i, act) in report.actions.iter().enumerate() {
            let step = plan
                .actions
                .get(i)
                .map(|p| {
                    p.items
                        .iter()
                        .map(|it| super::plan::step_text(&it.step))
                        .collect::<Vec<_>>()
                        .join("; ")
                })
                .unwrap_or_default();
            out.line(&format!(
                "{:?}: {step}{}",
                act.status,
                act.snapshot_id
                    .as_deref()
                    .map(|s| format!("  (snapshot {s}; undo with `pkgw rollback {s}`)"))
                    .unwrap_or_default()
            ));
        }
        out.line(match outcome {
            "dry_run" => "Dry run: all checks passed; nothing was modified.",
            "committed" => "Applied. Lockfiles were updated without installing; run your usual install (e.g. `npm ci`) to sync.",
            _ => "Apply failed; all changes were rolled back.",
        });
    }
    Ok(code)
}

#[derive(Serialize)]
struct RollbackData<'a> {
    snapshot_id: &'a str,
    outcome: &'static str,
    audit_seq: i64,
    recovered_snapshots: Vec<String>,
}

/// Crash recovery, then restore a committed snapshot and log it. Returns (audit seq, recovered).
pub(crate) fn execute_rollback(snapshot_id: &str, actor: &str) -> Result<(i64, Vec<String>)> {
    let state = paths::state_dir()?;
    let mut store = Store::open(&state).context("opening state")?;
    let recovered = recover(&mut store, &state)?;
    let seq = rollback(&mut store, &state, snapshot_id, actor)?;
    Ok((seq, recovered))
}

pub fn run_rollback(a: &RollbackArgs, out: &Out) -> Result<u8> {
    let (seq, recovered) = execute_rollback(&a.snapshot_id, ACTOR_CLI)?;
    if out.json {
        out.emit_json(
            "rollback",
            RollbackData {
                snapshot_id: &a.snapshot_id,
                outcome: "rolled_back",
                audit_seq: seq,
                recovered_snapshots: recovered,
            },
            &[],
        )?;
    } else {
        out.line(&format!(
            "Snapshot {} restored.",
            crate::output::safe(&a.snapshot_id)
        ));
    }
    Ok(exit::OK)
}
