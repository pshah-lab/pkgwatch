//! `pkgw plan`: compute the exact remediation commands and edits plus a selection fingerprint.
//! Mutates nothing on disk except storing the plan in the private state DB.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use pkgw_model::*;
use pkgw_policy::PLAN_TTL_MINUTES;
use pkgw_remediate::ladder::LadderStep;
use pkgw_remediate::plan::{BlockedItem, DeferredItem, PlanDoc, PlannedAction, build_plan};
use pkgw_remediate::runner::argv::display_argv;
use pkgw_store::Store;
use serde::Serialize;

use super::remctx::Ctx;
use super::render::INCIDENT_CHECKLIST;
use crate::output::{Out, safe};
use crate::{PlanArgs, exit, paths};

#[derive(Serialize)]
pub(crate) struct CommandOut {
    /// Raw argv (lossy UTF-8 for display of non-UTF-8 bytes; the stored plan is lossless).
    pub argv: Vec<String>,
    pub display: Vec<String>,
    pub cwd: NativePath,
    pub env_set: BTreeMap<String, String>,
    pub env_remove: Vec<String>,
}

#[derive(Serialize)]
pub(crate) struct EditOut<'a> {
    pub path: &'a NativePath,
    pub sha256: &'a str,
    pub preview: &'a str,
    pub preview_display: String,
}

#[derive(Serialize)]
pub(crate) struct ActionOut<'a> {
    pub env_id: &'a str,
    pub env_path: &'a NativePath,
    pub manager: Manager,
    pub tier: Tier,
    pub finding_ids: &'a [String],
    pub items: &'a [pkgw_remediate::plan::ActionItem],
    pub targets: &'a [pkgw_remediate::plan::TargetDoc],
    pub commands: Vec<CommandOut>,
    pub edits: Vec<EditOut<'a>>,
}

pub(crate) fn action_out(a: &PlannedAction) -> ActionOut<'_> {
    ActionOut {
        env_id: &a.env_id,
        env_path: &a.env_path,
        manager: a.manager,
        tier: a.tier,
        finding_ids: &a.finding_ids,
        items: &a.items,
        targets: &a.targets,
        commands: a
            .commands
            .iter()
            .map(|c| {
                let s = c.to_spec();
                CommandOut {
                    argv: std::iter::once(s.program.as_os_str())
                        .chain(s.args.iter().map(|x| x.as_os_str()))
                        .map(|x| x.to_string_lossy().into_owned())
                        .collect(),
                    display: display_argv(&s),
                    cwd: c.cwd.clone(),
                    env_set: s
                        .env_set
                        .iter()
                        .map(|(k, v)| {
                            (
                                k.to_string_lossy().into_owned(),
                                v.to_string_lossy().into_owned(),
                            )
                        })
                        .collect(),
                    env_remove: s
                        .env_remove
                        .iter()
                        .map(|k| k.to_string_lossy().into_owned())
                        .collect(),
                }
            })
            .collect(),
        edits: a
            .edits
            .iter()
            .map(|e| EditOut {
                path: &e.path,
                sha256: &e.sha256,
                preview: &e.preview,
                preview_display: safe(&e.preview),
            })
            .collect(),
    }
}

#[derive(Serialize)]
struct DeferredOut<'a> {
    #[serde(flatten)]
    item: &'a DeferredItem,
    display: Display,
}

#[derive(Serialize)]
struct BlockedOut<'a> {
    #[serde(flatten)]
    item: &'a BlockedItem,
    display: Display,
}

#[derive(Serialize)]
struct Display {
    package: String,
    version: String,
}

#[derive(Serialize)]
struct PlanData<'a> {
    /// Full 64-hex fingerprint; `None` when nothing is executable.
    fingerprint: Option<&'a str>,
    #[serde(with = "time::serde::rfc3339")]
    created_at: time::OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    expires_at: Option<time::OffsetDateTime>,
    tier_filter: u8,
    mutated: bool,
    actions: Vec<ActionOut<'a>>,
    deferred: Vec<DeferredOut<'a>>,
    blocked: Vec<BlockedOut<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    incident_checklist: Option<&'static [&'static str]>,
}

/// The plan built by `pkgw plan` (and by the TUI's queue and staging).
pub(crate) struct Built {
    pub plan: PlanDoc,
    pub executable: bool,
    pub expires: time::OffsetDateTime,
    pub warnings: Vec<String>,
}

/// Build the plan for the latest scan. `only_envs` keeps just those environments' actions (the
/// TUI's staged selection); the plan is always built over *all* findings first so environment-wide
/// rules (an environment with malware defers every action in it) still apply, and the fingerprint
/// is recomputed over exactly the actions kept. `store_it` = save it so `apply --confirm` can find it.
pub(crate) fn build(
    max_tier: Tier,
    only_envs: Option<&std::collections::BTreeSet<String>>,
    store_it: bool,
) -> Result<Built> {
    let state = paths::state_dir()?;
    let store = Store::open(&state).context("opening state")?;
    let Some(scan) = store.latest_finished_scan()? else {
        anyhow::bail!("no completed scan yet — run `pkgw scan` first");
    };
    let findings = store.load_findings(scan.id, None)?;
    let envs = store.load_environments(scan.id)?;
    let mut warnings = Vec::new();
    super::feed_warnings(&store, &mut warnings)?;
    let ctx = Ctx::new(store);
    let mut plan = build_plan(&findings, &envs, max_tier, &ctx, ctx.now);
    if let Some(keep) = only_envs {
        plan.actions.retain(|a| keep.contains(&a.env_id));
        plan.fingerprint = plan.compute_fingerprint();
    }
    let executable = !plan.actions.is_empty();
    let expires = plan.created_at() + time::Duration::minutes(PLAN_TTL_MINUTES);
    if executable && store_it {
        ctx.store.save_plan(
            plan.fingerprint.as_hex(),
            pkgw_store::time_to_ms(plan.created_at()),
            &serde_json::to_string(&plan)?,
            pkgw_store::time_to_ms(expires),
        )?;
    }
    Ok(Built {
        plan,
        executable,
        expires,
        warnings,
    })
}

pub fn run(a: &PlanArgs, out: &Out) -> Result<u8> {
    let max_tier = Tier::from_number(a.tier).unwrap_or(Tier::T2Elevated);
    let Built {
        plan,
        executable,
        expires,
        mut warnings,
    } = build(max_tier, None, true)?;
    if plan.deferred.iter().any(|d| {
        matches!(
            &d.step,
            LadderStep::Deferred {
                why: pkgw_remediate::ladder::DeferReason::GatesNotMet { .. }
            }
        )
    }) {
        warnings.push(
            "Some fixes wait for the release-age cooldown or have no known publish time (fail closed). \
             Registry metadata is not fetched in this build."
                .into(),
        );
    }
    if out.json {
        emit_json(out, &plan, a.tier, executable, expires, &warnings)?;
    } else {
        print_human(out, &plan, executable, &warnings);
    }
    Ok(exit::OK)
}

fn emit_json(
    out: &Out,
    plan: &PlanDoc,
    tier: u8,
    executable: bool,
    expires: time::OffsetDateTime,
    warnings: &[String],
) -> Result<()> {
    let data = PlanData {
        fingerprint: executable.then(|| plan.fingerprint.as_hex()),
        created_at: plan.created_at(),
        expires_at: executable.then_some(expires),
        tier_filter: tier,
        mutated: false,
        actions: plan.actions.iter().map(action_out).collect(),
        deferred: plan
            .deferred
            .iter()
            .map(|d| DeferredOut {
                item: d,
                display: Display {
                    package: d.package.render().into_owned(),
                    version: d.version.render().into_owned(),
                },
            })
            .collect(),
        blocked: plan
            .blocked
            .iter()
            .map(|b| BlockedOut {
                item: b,
                display: Display {
                    package: b.package.render().into_owned(),
                    version: b.version.render().into_owned(),
                },
            })
            .collect(),
        incident_checklist: (!plan.blocked.is_empty()).then_some(INCIDENT_CHECKLIST),
    };
    out.emit_json("plan", data, warnings)
}

pub(crate) fn step_text(s: &LadderStep) -> String {
    match s {
        LadderStep::DirectUpgrade { package, from, to } => {
            format!(
                "upgrade direct dependency {} {} -> {}",
                safe(package),
                safe(from),
                safe(to)
            )
        }
        LadderStep::UpgradeParent {
            parent,
            parent_to,
            child,
            child_to,
            ..
        } => format!(
            "step 1: upgrade parent {} to {} (accepts {} {})",
            safe(parent),
            safe(parent_to),
            safe(child),
            safe(child_to)
        ),
        LadderStep::InRangeRefresh { child, from, to } => format!(
            "step 2: refresh {} within its declared range ({} -> {})",
            safe(child),
            safe(from),
            safe(to)
        ),
        LadderStep::ScopedOverride {
            mechanism,
            child,
            to,
            ..
        } => format!(
            "step 3: scoped override ({mechanism:?}) {} >= {}",
            safe(child),
            safe(to)
        ),
        LadderStep::Deferred { why } => {
            format!(
                "step 4: deferred: {}",
                safe(&serde_json::to_string(why).unwrap_or_default())
            )
        }
    }
}

fn print_human(out: &Out, plan: &PlanDoc, executable: bool, warnings: &[String]) {
    for w in warnings {
        out.warn(w);
    }
    out.line(&format!(
        "{} action(s), {} deferred, {} blocked (malware). Nothing was modified.",
        plan.actions.len(),
        plan.deferred.len(),
        plan.blocked.len()
    ));
    for a in &plan.actions {
        out.line(&format!("\n[{}]", a.env_path.render()));
        for it in &a.items {
            out.line(&format!(
                "  {} {}",
                out.tier_badge(it.tier),
                step_text(&it.step)
            ));
        }
        for c in &a.commands {
            out.line(&format!("    $ {}", display_argv(&c.to_spec()).join(" ")));
        }
        for e in &a.edits {
            for l in e.preview.lines() {
                out.line(&format!("    {}", safe(l)));
            }
        }
    }
    for d in &plan.deferred {
        out.line(&format!(
            "  deferred: {} {}: {}",
            d.package.render(),
            d.version.render(),
            step_text(&d.step)
        ));
    }
    if !plan.blocked.is_empty() {
        out.line(&out.paint(
            "\nMALWARE: never remediated automatically. Follow this checklist:",
            "31;1",
        ));
        for b in &plan.blocked {
            out.line(&format!(
                "  - {} {}",
                b.package.render(),
                b.version.render()
            ));
        }
        for (i, step) in INCIDENT_CHECKLIST.iter().enumerate() {
            out.line(&format!("  {}. {step}", i + 1));
        }
    }
    if executable {
        out.line(&format!(
            "\nFingerprint: {}\nReview, then run: pkgw apply --confirm {}   (valid {} minutes)",
            plan.fingerprint.as_hex(),
            &plan.fingerprint.as_hex()[..16],
            PLAN_TTL_MINUTES
        ));
    }
}
