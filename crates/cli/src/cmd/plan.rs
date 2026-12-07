//! `pkgw plan`: compute the exact remediation commands and edits plus a selection fingerprint.
//! Mutates nothing on disk except storing the plan and the registry metadata caches in the
//! private state DB.
//!
//! Registry egress (D13): the online branch below is the only place `pkgw plan` mints a
//! `NetCapability`. `--offline` and `--no-registry` never build an HTTP client.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use pkgw_intel::net::{Http, HttpConfig, NetCapability};
use pkgw_intel::registry::{self, RegistryClient, SIGNATURE_STATUS_LABEL};
use pkgw_model::*;
use pkgw_policy::{
    CooldownDecision, CooldownStatus, PLAN_TTL_MINUTES, ProvenanceVerdict, TrustRegression,
};
use pkgw_remediate::ladder::LadderStep;
use pkgw_remediate::plan::{
    BlockedItem, DeferredItem, PlanContext, PlanDoc, PlannedAction, TargetDoc, build_plan,
};
use pkgw_remediate::runner::argv::display_argv;
use pkgw_store::Store;
use serde::Serialize;

use super::regfetch::{self, FetchStats};
use super::remctx::{Ctx, RegistryMode};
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
    /// Additive (schema 1): one entry per item, index-aligned with `items`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub gates: Vec<GateOut>,
}

pub(crate) fn action_out<'a>(a: &'a PlannedAction, ctx: Option<&Ctx>) -> ActionOut<'a> {
    ActionOut {
        gates: ctx
            .map(|c| {
                a.items
                    .iter()
                    .map(|it| gate_out(c, it.tier, &it.gate_subject, &it.gate))
                    .collect()
            })
            .unwrap_or_default(),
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
    /// Additive (schema 1): present when the cooldown/provenance gate deferred the item.
    #[serde(skip_serializing_if = "Option::is_none")]
    gate: Option<GateOut>,
}

#[derive(Serialize)]
struct BlockedOut<'a> {
    #[serde(flatten)]
    item: &'a BlockedItem,
    display: Display,
}

#[derive(Serialize)]
pub(crate) struct Display {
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
    /// Additive (schema 1): how registry metadata was obtained for this plan.
    registry: RegistryOut,
    /// Additive (schema 1): the staged proposal this plan refreshes (`plan --refresh <id>`).
    #[serde(skip_serializing_if = "Option::is_none")]
    refreshed_from: Option<i64>,
}

#[derive(Serialize)]
struct RegistryOut {
    mode: RegistryMode,
    #[serde(flatten)]
    stats: FetchStats,
    /// Always `false`: provenance is read from registry metadata, signatures are not verified.
    signatures_verified: bool,
}

/// Cooldown + provenance evaluation of one gate subject, for JSON and human output.
#[derive(Serialize)]
pub(crate) struct GateOut {
    pub package: String,
    pub version: String,
    pub display: Display,
    pub decision: &'static str,
    pub cooldown: CooldownOut,
    pub provenance: ProvenanceOut,
}

#[derive(Serialize)]
pub(crate) struct CooldownOut {
    /// `aged` | `in_window` | `unknown` | `not_evaluated` (blocked before the age check).
    pub status: &'static str,
    #[serde(with = "time::serde::rfc3339::option")]
    pub published_at: Option<time::OffsetDateTime>,
    pub window_minutes: Option<u32>,
    /// Why the publish time is unknown (raw; may contain registry text).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unknown_reason: Option<String>,
    /// Sanitized one-line summary.
    pub text: String,
}

#[derive(Serialize)]
pub(crate) struct ProvenanceOut {
    /// `continuous` | `no_baseline` | `regression` | `unavailable`.
    pub verdict: &'static str,
    /// Always "claimed (unverified signature)".
    pub signature_status: &'static str,
    pub signature_verified: bool,
    /// `existing` | `recorded_this_run` (first observation, from the installed version) | `none`.
    pub baseline: &'static str,
    /// Raw detail (regression kind / unavailable reason; may contain registry text).
    pub detail: serde_json::Value,
    /// Sanitized one-line summary.
    pub text: String,
}

fn human_minutes(m: i64) -> String {
    let m = m.max(0);
    let (n, unit) = if m >= 1440 {
        (m / 1440, "day")
    } else if m >= 60 {
        (m / 60, "hour")
    } else {
        (m, "minute")
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

fn regression_text(r: &TrustRegression) -> String {
    let o = |v: &Option<Untrusted<String>>| {
        v.as_ref()
            .map(|x| x.render().into_owned())
            .unwrap_or_else(|| "(none)".into())
    };
    match r {
        TrustRegression::AttestationsDropped => "attestations dropped".into(),
        TrustRegression::RepoChanged { from, to } => {
            format!("source repository changed from {} to {}", o(from), o(to))
        }
        TrustRegression::WorkflowChanged { from, to } => {
            format!("workflow changed from {} to {}", o(from), o(to))
        }
        TrustRegression::IssuerChanged { from, to } => {
            format!("build platform changed from {} to {}", o(from), o(to))
        }
    }
}

pub(crate) fn gate_out(
    ctx: &Ctx,
    tier: Tier,
    subject: &TargetDoc,
    decision: &CooldownDecision,
) -> GateOut {
    let eco = subject.ecosystem;
    let norm = pkgw_versions::normalize_name(eco, &subject.name);
    let ver = &subject.to_version;
    let window = ctx.cooldown_policy().window_minutes(tier);
    let (dec, status) = match decision {
        CooldownDecision::Allow { status } => ("allow", Some(status)),
        CooldownDecision::Wait { status, .. } => ("wait", Some(status)),
        CooldownDecision::Bypass { status, .. } => ("bypass", Some(status)),
        CooldownDecision::Block { .. } => ("block", None),
    };
    let win = window
        .map(|w| format!("cooldown {}", human_minutes(i64::from(w))))
        .unwrap_or_else(|| "no cooldown applies".into());
    let cooldown = match status {
        Some(CooldownStatus::Aged {
            published,
            age_minutes,
        }) => CooldownOut {
            status: "aged",
            published_at: Some(*published),
            window_minutes: window,
            unknown_reason: None,
            text: format!(
                "published {} ago, {win}: passed",
                human_minutes(*age_minutes)
            ),
        },
        Some(CooldownStatus::InWindow {
            published,
            remaining_minutes,
        }) => CooldownOut {
            status: "in_window",
            published_at: Some(*published),
            window_minutes: window,
            unknown_reason: None,
            text: format!(
                "published {} ago, {win}: {} remaining",
                human_minutes((ctx.now - *published).whole_minutes()),
                human_minutes(*remaining_minutes)
            ),
        },
        Some(CooldownStatus::Unknown) => {
            let why = ctx.time_unknown_reason(eco, &norm, ver);
            CooldownOut {
                status: "unknown",
                published_at: None,
                window_minutes: window,
                text: format!("unknown: {} (fail closed: waits)", safe(&why)),
                unknown_reason: Some(why),
            }
        }
        None => CooldownOut {
            status: "not_evaluated",
            published_at: None,
            window_minutes: window,
            unknown_reason: None,
            text: "not evaluated (blocked)".into(),
        },
    };
    let verdict = ctx.provenance(eco, &norm, ver);
    let baseline = if ctx
        .baselines_recorded
        .borrow()
        .contains(&(eco, norm.clone()))
    {
        "recorded_this_run"
    } else if ctx
        .store
        .provenance_baseline(eco, &norm)
        .ok()
        .flatten()
        .is_some()
    {
        "existing"
    } else {
        "none"
    };
    let (v, text) = match &verdict {
        ProvenanceVerdict::Continuous => (
            "continuous",
            format!("{SIGNATURE_STATUS_LABEL}: same publisher as the baseline"),
        ),
        ProvenanceVerdict::NoBaseline => (
            "no_baseline",
            format!(
                "{SIGNATURE_STATUS_LABEL}: {} (not established continuity; no bypass)",
                if baseline == "recorded_this_run" {
                    "baseline first recorded in this run from the installed version"
                } else {
                    "no baseline yet (first observation)"
                }
            ),
        ),
        ProvenanceVerdict::Regression(r) => (
            "regression",
            format!(
                "TRUST REGRESSION ({SIGNATURE_STATUS_LABEL}): {}",
                regression_text(r)
            ),
        ),
        ProvenanceVerdict::Unavailable { reason } => {
            ("unavailable", format!("unavailable: {}", reason.render()))
        }
    };
    GateOut {
        package: subject.name.clone(),
        version: ver.clone(),
        display: Display {
            package: safe(&subject.name),
            version: safe(ver),
        },
        decision: dec,
        cooldown,
        provenance: ProvenanceOut {
            verdict: v,
            signature_status: SIGNATURE_STATUS_LABEL,
            signature_verified: registry::ProvenanceClaim::SIGNATURE_VERIFIED,
            baseline,
            detail: serde_json::to_value(&verdict).unwrap_or_default(),
            text: safe(&text),
        },
    }
}

/// The plan built by `pkgw plan` (and by the TUI's queue and staging, and by the scheduled run's
/// proposal staging, which passes `store_it = false` so it can never be confirmed).
pub(crate) struct Built {
    pub plan: PlanDoc,
    /// The finished scan the plan was built from.
    pub scan_id: i64,
    pub plan_tier: Tier,
    pub executable: bool,
    pub expires: time::OffsetDateTime,
    pub warnings: Vec<String>,
    pub ctx: Ctx,
    pub stats: FetchStats,
}

/// Build the plan for the latest scan. `only_envs` keeps just those environments' actions (the
/// TUI's staged selection); the plan is always built over *all* findings first so environment-wide
/// rules (an environment with malware defers every action in it) still apply, and the fingerprint
/// is recomputed over exactly the actions kept. `store_it` = save it so `apply --confirm` can find it.
pub(crate) fn build(
    max_tier: Tier,
    only_envs: Option<&std::collections::BTreeSet<String>>,
    store_it: bool,
    mode: RegistryMode,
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
    let ctx = Ctx::with_mode(store, mode);
    let mut stats = FetchStats::default();
    if mode == RegistryMode::Online {
        // The only network capability `plan` mints (scripts/check-invariants.sh). The registry
        // client sends only public package names/versions the plan itself needs.
        let cap = NetCapability::grant_for_online_run();
        let cfg = HttpConfig {
            timeout: registry::REQUEST_TIMEOUT,
            connect_timeout: registry::CONNECT_TIMEOUT,
            // Registry documents are small and capped; HTTP/2 is negotiated when offered but not
            // required (invariant 7 is about OSV's 32 MiB HTTP/1.1 truncation).
            require_http2: false,
            ..Default::default()
        };
        let client = Arc::new(
            RegistryClient::new(
                Http::new(&cap, cfg)?,
                paths::npm_registry_url(),
                paths::pypi_url(),
            )
            .map_err(|e| anyhow::anyhow!("registry endpoint override refused: {e}"))?,
        );
        let rt = super::runtime()?;
        let mut done = regfetch::Done::default();
        for _ in 0..regfetch::MAX_ROUNDS {
            // A dry planning pass records exactly what the plan needs.
            let _ = build_plan(&findings, &envs, max_tier, &ctx, ctx.now);
            if !regfetch::round(&ctx, scan.id, &client, &rt, &mut done, &mut stats)? {
                break;
            }
        }
    }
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
        scan_id: scan.id,
        plan_tier: max_tier,
        executable,
        expires,
        warnings,
        ctx,
        stats,
    })
}

pub fn run(a: &PlanArgs, out: &Out) -> Result<u8> {
    if a.pending {
        return super::proposals::run_pending(out);
    }
    let max_tier = Tier::from_number(a.tier).unwrap_or(Tier::T2Elevated);
    let mode = if a.no_registry {
        RegistryMode::Disabled
    } else if a.offline {
        RegistryMode::Offline
    } else {
        RegistryMode::Online
    };
    let built = match a.refresh {
        // A human re-plans a staged proposal now: same environments and tier, fresh fingerprint.
        Some(id) => super::proposals::refresh(id, mode, pkgw_remediate::ACTOR_CLI)?,
        None => build(max_tier, None, true, mode)?,
    };
    let tier_filter = match a.refresh {
        Some(_) => built.plan_tier.number(),
        None => a.tier,
    };
    let Built {
        plan,
        executable,
        expires,
        mut warnings,
        ctx,
        stats,
        ..
    } = built;
    match mode {
        RegistryMode::Disabled => warnings.push(
            "--no-registry: release ages and provenance are unknown, so every cooldown waits (fail closed)."
                .into(),
        ),
        RegistryMode::Offline => warnings.push(
            "offline: no registry lookups; only cached publish times are used and provenance is unavailable."
                .into(),
        ),
        _ if stats.failed_lookups > 0 => warnings.push(format!(
            "{} registry lookup(s) failed; those releases keep an unknown age / unavailable provenance (fail closed).",
            stats.failed_lookups
        )),
        _ => {}
    }
    if plan.deferred.iter().any(|d| {
        matches!(
            &d.step,
            LadderStep::Deferred {
                why: pkgw_remediate::ladder::DeferReason::GatesNotMet { .. }
            }
        )
    }) {
        warnings.push(
            "Some fixes wait for the release-age cooldown, have no known publish time, or failed the provenance gate (fail closed)."
                .into(),
        );
    }
    let reg = RegistryOut {
        mode,
        stats,
        signatures_verified: false,
    };
    if out.json {
        emit_json(
            out,
            &plan,
            tier_filter,
            executable,
            expires,
            &warnings,
            &ctx,
            reg,
            a.refresh,
        )?;
    } else {
        if let Some(id) = a.refresh {
            out.line(&format!(
                "Refreshed proposal #{id}: re-planned now with a fresh fingerprint."
            ));
        }
        print_human(out, &plan, executable, &warnings, &ctx);
    }
    Ok(exit::OK)
}

#[allow(clippy::too_many_arguments)]
fn emit_json(
    out: &Out,
    plan: &PlanDoc,
    tier: u8,
    executable: bool,
    expires: time::OffsetDateTime,
    warnings: &[String],
    ctx: &Ctx,
    registry: RegistryOut,
    refreshed_from: Option<i64>,
) -> Result<()> {
    let data = PlanData {
        fingerprint: executable.then(|| plan.fingerprint.as_hex()),
        created_at: plan.created_at(),
        expires_at: executable.then_some(expires),
        tier_filter: tier,
        mutated: false,
        actions: plan
            .actions
            .iter()
            .map(|a| action_out(a, Some(ctx)))
            .collect(),
        deferred: plan
            .deferred
            .iter()
            .map(|d| DeferredOut {
                item: d,
                display: Display {
                    package: d.package.render().into_owned(),
                    version: d.version.render().into_owned(),
                },
                gate: deferred_gate(ctx, d),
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
        registry,
        refreshed_from,
    };
    out.emit_json("plan", data, warnings)
}

fn deferred_gate(ctx: &Ctx, d: &DeferredItem) -> Option<GateOut> {
    match (&d.step, &d.gate_subject) {
        (
            LadderStep::Deferred {
                why: pkgw_remediate::ladder::DeferReason::GatesNotMet { decision },
            },
            Some(subject),
        ) => Some(gate_out(ctx, d.tier, subject, decision)),
        _ => None,
    }
}

fn gate_lines(out: &Out, g: &GateOut) {
    out.line(&format!(
        "      gate {} {}: {}",
        g.display.package, g.display.version, g.decision
    ));
    out.line(&format!("      cooldown: {}", g.cooldown.text));
    out.line(&format!("      provenance: {}", g.provenance.text));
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

fn print_human(out: &Out, plan: &PlanDoc, executable: bool, warnings: &[String], ctx: &Ctx) {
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
            gate_lines(out, &gate_out(ctx, it.tier, &it.gate_subject, &it.gate));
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
        if let Some(g) = deferred_gate(ctx, d) {
            gate_lines(out, &g);
        }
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
