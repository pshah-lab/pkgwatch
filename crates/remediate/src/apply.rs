//! Apply flow: confirm → gates → preflight → TOCTOU → snapshot → run → post-check → commit, or
//! automatic rollback → audit.
//!
//! 1. Load the stored plan by confirmation prefix and verify it is intact (fingerprint recomputed,
//!    edit digests checked).
//! 2. `pkgw_policy::issue_grant`: Level 0 never mutates; the confirmation must resolve uniquely to
//!    this plan; the plan must not be expired.
//! 3. Re-evaluate the cooldown/provenance gate of every action; any non-permit refuses the plan.
//! 4. Preflight every command through the hardened runner's rules and re-resolve each program
//!    (it must still be the same absolute path).
//! 5. Verify every file guard (TOCTOU). Any change aborts with nothing written.
//! 6. `--dry-run` stops here: zero writes (no snapshot, no audit row, no target file touched).
//! 7. Log each Tier 1 cooldown bypass (exactly one `bypass` audit row per grant).
//! 8. Per action: snapshot (prepare), then within the journaled apply: write edits, run commands,
//!    run the post-check. A failure restores that action's files; earlier actions of the same plan
//!    are then rolled back too, so a plan is all-or-nothing.
//! 9. One `apply` audit row with the outcome.

use std::path::{Path, PathBuf};

use pkgw_model::Timestamp;
use pkgw_policy::{
    CooldownDecision, Fingerprint, GrantDenied, MutationGrant, PermissionLevel, issue_grant,
    resolve_confirmation,
};
use pkgw_snapshot::{FileGuard, SnapshotError, Snapshotter, verify_all, write_atomic};
use pkgw_store::Store;
use serde::Serialize;
use serde_json::json;

use crate::plan::{ActionItem, PlanDoc, PlannedAction};
use crate::runner::{CommandRunner, RunError};

pub const ACTOR_CLI: &str = "cli";
/// Audit actor for confirmations typed into the interactive TUI.
pub const ACTOR_INTERACTIVE: &str = "interactive";

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("{0}")]
    Confirm(#[from] pkgw_policy::ConfirmError),
    #[error("{0}")]
    Grant(#[from] GrantDenied),
    #[error("the stored plan is corrupt or was modified; run `pkgw plan` again")]
    Integrity,
    #[error("the plan has no executable actions")]
    NothingToApply,
    #[error("an action no longer passes its cooldown/provenance gate; run `pkgw plan` again")]
    Gate {
        env_id: String,
        decision: Box<CooldownDecision>,
    },
    #[error("refused before any change: {0}")]
    Refused(RunError),
    #[error("a package-manager program changed since the plan was made; run `pkgw plan` again")]
    ProgramChanged,
    #[error("{0}")]
    Snapshot(#[from] SnapshotError),
    #[error("store: {0}")]
    Store(#[from] pkgw_store::StoreError),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("the change failed and was rolled back: {cause}")]
    RolledBack {
        report: Box<ApplyReport>,
        cause: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    WouldApply,
    Committed,
    RolledBack,
    NotStarted,
}

#[derive(Clone, Debug, Serialize)]
pub struct ActionOutcome {
    pub env_id: String,
    pub status: ActionStatus,
    pub snapshot_id: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ApplyReport {
    pub fingerprint: Fingerprint,
    pub dry_run: bool,
    pub actions: Vec<ActionOutcome>,
    /// `seq` of each audit row written by this apply.
    pub audit_seqs: Vec<i64>,
    pub bypasses: usize,
}

/// Apply-time checks that need the outside world.
pub trait ApplyHooks {
    /// Re-evaluate the gate for `item.gate_subject` now.
    fn regate(&self, item: &ActionItem) -> CooldownDecision;
    /// Static re-resolution of a program by file name (same rule as at plan time).
    fn resolve_program(&self, name: &str) -> Option<PathBuf>;
    /// After the commands ran: the lockfile must satisfy `item.post_check`.
    fn post_check(&self, item: &ActionItem) -> Result<(), String>;
}

/// Resolve a confirmation against the stored plans and load the matching plan.
pub fn load_confirmed_plan(
    store: &Store,
    confirmation: &str,
) -> Result<(PlanDoc, Vec<Fingerprint>), ApplyError> {
    let fps: Vec<Fingerprint> = store
        .plan_fingerprints()?
        .iter()
        .filter_map(|f| Fingerprint::parse(f))
        .collect();
    let fp = resolve_confirmation(confirmation, &fps)?.clone();
    let (_, json, _) = store.load_plan(fp.as_hex())?.ok_or(ApplyError::Integrity)?;
    let plan: PlanDoc = serde_json::from_str(&json).map_err(|_| ApplyError::Integrity)?;
    if plan.fingerprint != fp || !plan.is_intact() {
        return Err(ApplyError::Integrity);
    }
    Ok((plan, fps))
}

pub struct ApplyOptions<'a> {
    pub confirmation: &'a str,
    pub level: PermissionLevel,
    pub dry_run: bool,
    pub actor: &'a str,
    pub now: Timestamp,
}

fn guards_of(a: &PlannedAction) -> Result<Vec<FileGuard>, ApplyError> {
    a.guards
        .iter()
        .map(|g| g.to_guard().ok_or(ApplyError::Integrity))
        .collect()
}

/// Run the whole flow (module docs). `known_plans` are the stored fingerprints (for prefix
/// resolution).
pub fn apply(
    store: &mut Store,
    state_dir: &Path,
    plan: &PlanDoc,
    known_plans: &[Fingerprint],
    opts: &ApplyOptions<'_>,
    runner: &dyn CommandRunner,
    hooks: &dyn ApplyHooks,
) -> Result<ApplyReport, ApplyError> {
    if !plan.is_intact() {
        return Err(ApplyError::Integrity);
    }
    let grant = issue_grant(
        &opts.level,
        &plan.fingerprint,
        plan.created_at(),
        opts.confirmation,
        known_plans,
        opts.now,
    )?;
    if plan.actions.is_empty() {
        return Err(ApplyError::NothingToApply);
    }
    // 3. gates
    let mut decisions = Vec::new();
    for a in &plan.actions {
        for it in &a.items {
            let d = hooks.regate(it);
            if !d.permits_update() {
                return Err(ApplyError::Gate {
                    env_id: a.env_id.clone(),
                    decision: Box::new(d),
                });
            }
            decisions.push(d);
        }
    }
    // 4. preflight + program re-resolution
    for a in &plan.actions {
        for c in &a.commands {
            let spec = c.to_spec();
            runner.preflight(&spec).map_err(ApplyError::Refused)?;
            let name = spec
                .program
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or(ApplyError::ProgramChanged)?;
            if hooks.resolve_program(name).as_deref() != Some(spec.program.as_path()) {
                return Err(ApplyError::ProgramChanged);
            }
        }
    }
    // 5. TOCTOU
    let all_guards: Vec<Vec<FileGuard>> = plan
        .actions
        .iter()
        .map(guards_of)
        .collect::<Result<_, _>>()?;
    for g in &all_guards {
        verify_all(g)?;
    }
    let mut report = ApplyReport {
        fingerprint: plan.fingerprint.clone(),
        dry_run: opts.dry_run,
        actions: plan
            .actions
            .iter()
            .map(|a| ActionOutcome {
                env_id: a.env_id.clone(),
                status: if opts.dry_run {
                    ActionStatus::WouldApply
                } else {
                    ActionStatus::NotStarted
                },
                snapshot_id: None,
            })
            .collect(),
        audit_seqs: Vec::new(),
        bypasses: 0,
    };
    if opts.dry_run {
        return Ok(report);
    }
    execute(
        store,
        state_dir,
        plan,
        &grant,
        &decisions,
        &all_guards,
        opts,
        runner,
        hooks,
        &mut report,
    )?;
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn execute(
    store: &mut Store,
    state_dir: &Path,
    plan: &PlanDoc,
    grant: &MutationGrant,
    decisions: &[CooldownDecision],
    guards: &[Vec<FileGuard>],
    opts: &ApplyOptions<'_>,
    runner: &dyn CommandRunner,
    hooks: &dyn ApplyHooks,
    report: &mut ApplyReport,
) -> Result<(), ApplyError> {
    let fp = grant.fingerprint().as_hex().to_owned();
    // 7. bypass audit rows: exactly one per granted bypass
    for d in decisions {
        if let CooldownDecision::Bypass { bypass, .. } = d {
            let mut detail = bypass.audit_detail();
            detail["plan_fingerprint"] = json!(fp);
            let seq = store.append_audit(
                opts.actor,
                pkgw_policy::CooldownBypass::AUDIT_EVENT,
                &detail,
            )?;
            report.audit_seqs.push(seq);
            report.bypasses += 1;
        }
    }
    // 8. per action
    let mut committed: Vec<String> = Vec::new();
    let mut failure: Option<String> = None;
    for (i, a) in plan.actions.iter().enumerate() {
        let mut snapper = Snapshotter::new(store, state_dir)?;
        let snap = snapper.prepare(&fp, &a.env_id, &guards[i])?;
        report.actions[i].snapshot_id = Some(snap.id.clone());
        let outcome = snapper.apply(&snap, || {
            for e in &a.edits {
                write_atomic(&e.path.0, e.new_contents.as_bytes(), None)?;
            }
            for c in &a.commands {
                runner.run(&c.to_spec())?;
            }
            a.items
                .iter()
                .try_for_each(|it| hooks.post_check(it))
                .map_err(|m| -> pkgw_snapshot::BoxError { m.into() })
        });
        match outcome {
            Ok(()) => {
                report.actions[i].status = ActionStatus::Committed;
                committed.push(snap.id.clone());
            }
            Err(e) => {
                report.actions[i].status = ActionStatus::RolledBack;
                failure = Some(e.to_string());
                break;
            }
        }
    }
    if let Some(cause) = failure {
        // all-or-nothing: undo the actions that had already committed, newest first
        let mut snapper = Snapshotter::new(store, state_dir)?;
        for (i, id) in committed.iter().enumerate().rev() {
            snapper.rollback(id)?;
            report.actions[i].status = ActionStatus::RolledBack;
        }
        drop(snapper);
        let seq = store.append_audit(
            opts.actor,
            "apply",
            &json!({
                "plan_fingerprint": fp,
                "outcome": "rolled_back",
                "permission_level": grant.level(),
                "snapshots": report.actions.iter().filter_map(|a| a.snapshot_id.clone()).collect::<Vec<_>>(),
                "cause": pkgw_sanitize::sanitize_str(&cause),
            }),
        )?;
        report.audit_seqs.push(seq);
        return Err(ApplyError::RolledBack {
            report: Box::new(report.clone()),
            cause,
        });
    }
    let seq = store.append_audit(
        opts.actor,
        "apply",
        &json!({
            "plan_fingerprint": fp,
            "outcome": "committed",
            "permission_level": grant.level(),
            "snapshots": committed,
        }),
    )?;
    report.audit_seqs.push(seq);
    Ok(())
}

/// Roll back a committed snapshot and log it.
pub fn rollback(
    store: &mut Store,
    state_dir: &Path,
    snapshot_id: &str,
    actor: &str,
) -> Result<i64, ApplyError> {
    let plan_fp = store.snapshot_plan(snapshot_id)?.map(|(fp, _)| fp);
    Snapshotter::new(store, state_dir)?.rollback(snapshot_id)?;
    Ok(store.append_audit(
        actor,
        "rollback",
        &json!({ "snapshot_id": snapshot_id, "plan_fingerprint": plan_fp }),
    )?)
}

/// Start-up crash recovery (journal replay). Returns the recovered snapshot ids.
pub fn recover(store: &mut Store, state_dir: &Path) -> Result<Vec<String>, ApplyError> {
    Ok(Snapshotter::new(store, state_dir)?
        .recover()?
        .into_iter()
        .map(|r| r.snapshot_id)
        .collect())
}
