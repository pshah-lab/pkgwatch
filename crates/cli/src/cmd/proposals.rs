//! Remediation proposals (Phase 3c): scheduled staging with a human in the loop.
//!
//! * [`stage`]: the scheduled run's staging step. It builds the plan with the same builder as
//!   `pkgw plan` ([`super::plan::build`], online registry metadata through plan.rs's single
//!   capability) with `store_it = false`, so the plan never enters the `plans` table that
//!   `apply --confirm` resolves against. It stores a `pending` proposal instead. It spawns
//!   nothing, writes no project files and takes no snapshots.
//! * [`pending`]: list pending proposals with their staleness (`plan --pending`, the TUI).
//! * [`refresh`]: a human re-plans a proposal *now* (`plan --refresh <id>`, the TUI's `R`). That
//!   stores a fresh plan with a new fingerprint, which is then confirmed as usual.
//!
//! A proposal can never be applied: its fingerprint is not in `plans`, and the plan it carries is
//! older than the plan expiry by the time anyone reads a daily run's output anyway. This module
//! never applies, snapshots, runs commands, issues grants or mints a network capability
//! (`scripts/check-invariants.sh` §8).

use std::collections::BTreeSet;

use anyhow::{Context, Result, bail};
use pkgw_model::{Digest, NativePath, Tier, Timestamp};
use pkgw_policy::{PLAN_TTL_MINUTES, plan_expired};
use pkgw_remediate::plan::PlanDoc;
use pkgw_store::{NewProposal, ProposalRow, Store};
use serde::Serialize;
use serde_json::json;

use super::plan::Built;
use super::remctx::RegistryMode;
use crate::output::{Out, safe};
use crate::{exit, paths};

/// Proposals kept in total (any status); older ones are deleted, the audit log keeps the record.
pub(crate) const KEEP_MAX: usize = 20;
/// Scheduled staging plans the same tiers as `pkgw plan`'s default (Tier 0-2).
pub(crate) const STAGE_TIER: Tier = Tier::T2Elevated;
pub(crate) const ACTOR_SCHEDULE: &str = "schedule";
pub(crate) const EV_REFRESHED: &str = "proposal_refreshed";

/// The staging step's result (`schedule-run` JSON `staging`, and its audit row).
#[derive(Serialize, Debug, Clone)]
pub(crate) struct StageOut {
    /// `staged` | `nothing_to_stage` | `skipped` | `error`.
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub proposal_id: Option<i64>,
    /// Actions / fix items in the staged proposal (0 unless `staged`).
    pub actions: usize,
    pub items: usize,
    /// Older pending proposals for the same environment set marked `superseded`.
    pub superseded: usize,
    /// The proposal's fingerprint. Informational only: it is never confirmable.
    pub proposal_fingerprint: Option<String>,
}

impl StageOut {
    pub(crate) fn skipped(reason: &str) -> Self {
        StageOut {
            status: "skipped",
            reason: Some(reason.into()),
            proposal_id: None,
            actions: 0,
            items: 0,
            superseded: 0,
            proposal_fingerprint: None,
        }
    }
}

/// Stage a proposal from the latest finished scan (`scan_id`, this run's). Never fails the run:
/// an error is reported in the result.
pub(crate) fn stage(scan_id: i64) -> StageOut {
    match stage_inner(scan_id) {
        Ok(s) => s,
        Err(e) => StageOut {
            status: "error",
            reason: Some(pkgw_sanitize::sanitize_str(&format!("{e:#}")).into_owned()),
            ..StageOut::skipped("")
        },
    }
}

fn stage_inner(scan_id: i64) -> Result<StageOut> {
    // Read-only planning, not stored in `plans` (store_it = false): it cannot be confirmed.
    let b = super::plan::build(STAGE_TIER, None, false, RegistryMode::Online)?;
    if b.scan_id != scan_id {
        bail!(
            "the latest finished scan ({}) is not this run's ({scan_id})",
            b.scan_id
        );
    }
    let plan = &b.plan;
    if !b.executable {
        return Ok(StageOut {
            status: "nothing_to_stage",
            reason: Some(format!(
                "no actionable items at Tier 0-2 ({} deferred, {} blocked)",
                plan.deferred.len(),
                plan.blocked.len()
            )),
            ..StageOut::skipped("")
        });
    }
    let env_set = env_set_json(plan);
    let plan_json = serde_json::to_string(plan)?;
    let mut store = Store::open(&paths::state_dir()?).context("opening state")?;
    let (id, superseded) = store.insert_proposal(
        &NewProposal {
            created_at: pkgw_store::time_to_ms(plan.created_at()),
            actor: ACTOR_SCHEDULE,
            scan_id,
            env_set: &env_set,
            tier_filter: STAGE_TIER.number(),
            fingerprint: plan.fingerprint.as_hex(),
            plan_json: &plan_json,
        },
        KEEP_MAX,
    )?;
    Ok(StageOut {
        status: "staged",
        reason: None,
        proposal_id: Some(id),
        actions: plan.actions.len(),
        items: plan.actions.iter().map(|a| a.items.len()).sum(),
        superseded,
        proposal_fingerprint: Some(plan.fingerprint.as_hex().to_owned()),
    })
}

/// Canonical JSON array of the plan's sorted, distinct environment ids.
fn env_set_json(plan: &PlanDoc) -> String {
    let set: BTreeSet<&str> = plan.actions.iter().map(|a| a.env_id.as_str()).collect();
    serde_json::to_string(&set).unwrap_or_else(|_| "[]".into())
}

// ───────── staleness ─────────

/// Why a proposal needs a refresh before it can become an applicable plan.
#[derive(Serialize, Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Staleness {
    /// Older than the plan expiry (`PLAN_TTL_MINUTES`).
    pub expired: bool,
    /// A scan finished after the one it was planned from.
    pub newer_scan: bool,
    /// A lockfile/manifest it guards changed (existence or SHA-256).
    pub digests_changed: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub changed_files: Vec<NativePath>,
}

impl Staleness {
    pub fn refresh_needed(&self) -> bool {
        self.expired || self.newer_scan || self.digests_changed
    }
    pub fn reasons(&self) -> Vec<&'static str> {
        let mut r = Vec::new();
        if self.expired {
            r.push("older than the plan expiry");
        }
        if self.newer_scan {
            r.push("a newer scan finished");
        }
        if self.digests_changed {
            r.push("a lockfile/manifest changed");
        }
        r
    }
}

/// The current SHA-256 of a guarded file, never following a link (`Err`: not a regular file).
fn current_digest(p: &std::path::Path) -> std::result::Result<Option<String>, ()> {
    match std::fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(()),
        Ok(m) if !m.is_file() => Err(()),
        Ok(_) => std::fs::read(p)
            .map(|b| Some(Digest::of(&b).0))
            .map_err(|_| ()),
    }
}

/// `created_at`: when the proposal was staged (its plan's creation time).
pub(crate) fn staleness(
    plan: &PlanDoc,
    created_at: Timestamp,
    scan_id: i64,
    latest_scan: Option<i64>,
    now: Timestamp,
) -> Staleness {
    let mut changed: Vec<NativePath> = Vec::new();
    for a in &plan.actions {
        for g in &a.guards {
            let expected = g.expected.as_ref().map(|s| s.sha256.to_ascii_lowercase());
            let same = current_digest(g.path.as_path()).is_ok_and(|d| d == expected);
            if !same && !changed.contains(&g.path) {
                changed.push(g.path.clone());
            }
        }
    }
    Staleness {
        expired: plan_expired(created_at, now),
        newer_scan: latest_scan.is_some_and(|l| l > scan_id),
        digests_changed: !changed.is_empty(),
        changed_files: changed,
    }
}

// ───────── listing ─────────

/// One pending proposal (`plan --pending` JSON, and the TUI).
#[derive(Serialize, Debug, Clone)]
pub(crate) struct PendingOut {
    pub id: i64,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: time::OffsetDateTime,
    pub age_minutes: i64,
    pub actor: String,
    pub scan_id: i64,
    pub tier_filter: u8,
    pub env_ids: Vec<String>,
    pub actions: usize,
    pub items: usize,
    /// Distinct tiers of the fix items, most urgent first.
    pub tiers: Vec<u8>,
    pub deferred: usize,
    pub blocked: usize,
    /// Informational; never confirmable (`confirmable` is always false).
    pub proposal_fingerprint: String,
    pub confirmable: bool,
    pub stale: Staleness,
    pub refresh_needed: bool,
    /// The command that turns it into an applicable plan with a fresh fingerprint.
    pub refresh_command: String,
}

fn pending_out(r: &ProposalRow, latest_scan: Option<i64>, now: Timestamp) -> Result<PendingOut> {
    let plan: PlanDoc = serde_json::from_str(&r.plan_json)
        .with_context(|| format!("proposal {} is corrupt", r.id))?;
    let mut tiers: Vec<u8> = plan
        .actions
        .iter()
        .flat_map(|a| a.items.iter().map(|i| i.tier.number()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    tiers.sort_unstable();
    let stale = staleness(
        &plan,
        pkgw_store::ms_to_time(r.created_at),
        r.scan_id,
        latest_scan,
        now,
    );
    Ok(PendingOut {
        id: r.id,
        created_at: pkgw_store::ms_to_time(r.created_at),
        age_minutes: ((now - pkgw_store::ms_to_time(r.created_at)).whole_minutes()).max(0),
        actor: r.actor.clone(),
        scan_id: r.scan_id,
        tier_filter: r.tier_filter,
        env_ids: serde_json::from_str(&r.env_set).unwrap_or_default(),
        actions: plan.actions.len(),
        items: plan.actions.iter().map(|a| a.items.len()).sum(),
        tiers,
        deferred: plan.deferred.len(),
        blocked: plan.blocked.len(),
        proposal_fingerprint: r.fingerprint.clone(),
        confirmable: false,
        refresh_needed: stale.refresh_needed(),
        stale,
        refresh_command: format!("pkgw plan --refresh {}", r.id),
    })
}

/// Pending proposals, newest first, with staleness evaluated now.
pub(crate) fn pending(store: &Store) -> Result<Vec<PendingOut>> {
    let latest = store.latest_finished_scan()?.map(|s| s.id);
    let now = Timestamp::now_utc();
    store
        .proposals(Some("pending"))?
        .iter()
        .map(|r| pending_out(r, latest, now))
        .collect()
}

#[derive(Serialize)]
struct PendingData {
    proposals: Vec<PendingOut>,
    plan_ttl_minutes: i64,
    mutated: bool,
}

/// `pkgw plan --pending`: read-only.
pub(crate) fn run_pending(out: &Out) -> Result<u8> {
    let store = Store::open(&paths::state_dir()?).context("opening state")?;
    let proposals = pending(&store)?;
    if out.json {
        out.emit_json(
            "plan-pending",
            PendingData {
                proposals,
                plan_ttl_minutes: PLAN_TTL_MINUTES,
                mutated: false,
            },
            &[],
        )?;
        return Ok(exit::OK);
    }
    if proposals.is_empty() {
        out.line("No proposals waiting. Scheduled runs stage one when there is something to fix.");
        return Ok(exit::OK);
    }
    out.line(&format!(
        "{} proposal(s) waiting for review. A proposal is never applied as-is: refresh it to get a fresh plan.",
        proposals.len()
    ));
    for p in &proposals {
        let tiers: Vec<String> = p.tiers.iter().map(|t| format!("T{t}")).collect();
        out.line(&format!(
            "\n#{}  staged {} ({} min ago) by {}  ·  {} action(s), {} fix(es) [{}], {} deferred, {} blocked",
            p.id,
            p.created_at
                .format(&time::format_description::well_known::Rfc3339)
                .unwrap_or_default(),
            p.age_minutes,
            safe(&p.actor),
            p.actions,
            p.items,
            tiers.join(" "),
            p.deferred,
            p.blocked
        ));
        if p.refresh_needed {
            out.line(&format!(
                "    refresh needed: {}",
                p.stale.reasons().join("; ")
            ));
            for f in &p.stale.changed_files {
                out.line(&format!("      changed: {}", f.render()));
            }
        }
        out.line(&format!("    review: {}", p.refresh_command));
    }
    Ok(exit::OK)
}

// ───────── refresh ─────────

/// Re-plan pending proposal `id` now, over the same environments and tier, and store the fresh
/// plan (new `created_at`, so a new fingerprint) for `apply --confirm`. `mode` is the caller's:
/// `Online` from `pkgw plan --refresh`, `CacheOnly` from the TUI (which never opens sockets).
/// Marks the proposal `refreshed` and appends an audit row with `actor`.
pub(crate) fn refresh(id: i64, mode: RegistryMode, actor: &str) -> Result<Built> {
    let state = paths::state_dir()?;
    let row = Store::open(&state)
        .context("opening state")?
        .proposal(id)?
        .with_context(|| format!("no proposal #{id}; see `pkgw plan --pending`"))?;
    if row.status != "pending" {
        bail!(
            "proposal #{id} is {}, not pending; see `pkgw plan --pending` or run `pkgw plan`",
            row.status
        );
    }
    let envs: BTreeSet<String> =
        serde_json::from_str(&row.env_set).with_context(|| format!("proposal #{id} is corrupt"))?;
    let tier = Tier::from_number(row.tier_filter).unwrap_or(STAGE_TIER);
    let b = super::plan::build(tier, Some(&envs), true, mode)?;
    let fresh = b.executable.then(|| b.plan.fingerprint.as_hex().to_owned());
    let mut store = Store::open(&state).context("opening state")?;
    if !store.mark_proposal_refreshed(id, fresh.as_deref())? {
        bail!("proposal #{id} was refreshed concurrently");
    }
    store.append_audit(
        actor,
        EV_REFRESHED,
        &json!({
            "proposal_id": id,
            "proposal_fingerprint": row.fingerprint,
            "fingerprint": fresh,
            "registry_mode": mode,
        }),
    )?;
    Ok(b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pkgw_model::Manager;
    use pkgw_remediate::plan::{FileStateDoc, GuardDoc, PlannedAction};

    fn plan_at(created: Timestamp, guards: Vec<GuardDoc>) -> PlanDoc {
        let mut p: PlanDoc = serde_json::from_value(json!({
            "schema_version": 1,
            "created_at_unix_ns": created.unix_timestamp_nanos().to_string(),
            "tool_versions": {},
            "actions": [],
            "deferred": [],
            "blocked": [],
            "fingerprint": "00".repeat(32),
        }))
        .unwrap();
        if !guards.is_empty() {
            p.actions.push(PlannedAction {
                env_id: "env-1".into(),
                env_path: NativePath("/x".into()),
                manager: Manager::Npm,
                tier: Tier::T2Elevated,
                finding_ids: vec![],
                targets: vec![],
                items: vec![],
                commands: vec![],
                edits: vec![],
                guards,
            });
        }
        p
    }

    #[test]
    fn staleness_expiry_newer_scan_and_digest_change() {
        let now = Timestamp::now_utc();
        let fresh = plan_at(now - time::Duration::minutes(5), vec![]);
        assert!(!staleness(&fresh, fresh.created_at(), 3, Some(3), now).refresh_needed());
        // expiry boundary: PLAN_TTL_MINUTES old is expired
        let old = plan_at(now - time::Duration::minutes(PLAN_TTL_MINUTES), vec![]);
        let s = staleness(&old, old.created_at(), 3, Some(3), now);
        assert!(s.expired && s.refresh_needed());
        // a newer finished scan
        let s = staleness(&fresh, fresh.created_at(), 3, Some(4), now);
        assert!(s.newer_scan && !s.expired && s.refresh_needed());
        // a guarded file changed / appeared
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("package-lock.json");
        std::fs::write(&f, b"one").unwrap();
        let guard = |sha: Option<String>| GuardDoc {
            path: NativePath(f.clone()),
            expected: sha.map(|sha256| FileStateDoc {
                sha256,
                mtime_ns: "0".into(),
                len: 3,
                mode: None,
            }),
        };
        let same = plan_at(now, vec![guard(Some(Digest::of(b"one").0))]);
        assert!(!staleness(&same, same.created_at(), 3, Some(3), now).digests_changed);
        std::fs::write(&f, b"two").unwrap();
        let s = staleness(&same, same.created_at(), 3, Some(3), now);
        assert!(s.digests_changed && s.refresh_needed());
        assert_eq!(s.changed_files, vec![NativePath(f.clone())]);
        // expected absent, now present
        let absent = plan_at(now, vec![guard(None)]);
        assert!(staleness(&absent, absent.created_at(), 3, Some(3), now).digests_changed);
    }
}
