use std::collections::BTreeMap;

use anyhow::{Context, Result};
use pkgw_discovery::{DiscoveryOptions, HostContext, discover};
use pkgw_intel::assess::{Mode, assess};
use pkgw_intel::net::{Http, HttpConfig, NetCapability};
use pkgw_intel::osv::OsvClient;
use pkgw_model::*;
use pkgw_store::Store;
use serde::Serialize;

use super::render::{FindingOut, INCIDENT_CHECKLIST, finding_out, print_findings};
use crate::output::{Out, safe};
use crate::{ScanArgs, exit, paths};

const OSV_CACHE_TTL_MS: i64 = 6 * 3600 * 1000;

#[derive(Serialize)]
struct Counts {
    total: usize,
    clean: usize,
    affected: usize,
    /// Could not be assessed because intelligence was unavailable (network/API/offline DB).
    unscanned: usize,
    /// Deliberately not sent to OSV (private registry / non-registry source).
    private: usize,
    /// Version string cannot be ordered (git/file specs).
    not_assessable: usize,
}

#[derive(Serialize)]
pub struct Summary {
    environments: usize,
    packages: Counts,
    findings_by_tier: BTreeMap<String, usize>,
    coverage_gaps: usize,
    informational_gaps: usize,
    flagged_startup_hooks: usize,
}

#[derive(Serialize)]
struct UnscannedOut<'a> {
    package: &'a PackageKey,
    env: &'a EnvId,
    reason: &'a UnscannedReason,
}

#[derive(Serialize)]
struct HookOut<'a> {
    env: &'a EnvId,
    #[serde(flatten)]
    hook: &'a StartupHook,
    display_path: String,
}

#[derive(Serialize)]
struct ScanData<'a> {
    scan_id: i64,
    mode: &'static str,
    outcome: &'static str,
    exit_code: u8,
    summary: Summary,
    findings: Vec<FindingOut<'a>>,
    unscanned: Vec<UnscannedOut<'a>>,
    flagged_startup_hooks: Vec<HookOut<'a>>,
    coverage_gaps: &'a [CoverageGap],
    environments: &'a [Environment],
    #[serde(skip_serializing_if = "Option::is_none")]
    incident_checklist: Option<&'static [&'static str]>,
    /// Offline scans only (additive): the offline OSV database each verdict came from.
    #[serde(skip_serializing_if = "Option::is_none")]
    offline_db: Option<Vec<super::OsvDbStatus>>,
}

pub fn run(a: &ScanArgs, out: &Out) -> Result<u8> {
    let home = paths::home_dir()?;
    let ctx = HostContext::from_process(home.clone());
    let roots = if a.roots.is_empty() {
        vec![home]
    } else {
        a.roots.clone()
    };
    let opts = DiscoveryOptions {
        roots: roots.clone(),
        include_globals: !a.no_globals,
        max_depth: a.max_depth,
        threads: 0,
    };

    let state = paths::state_dir()?;
    let mut store = Store::open(&state)
        .with_context(|| format!("opening state in {}", safe(&state.to_string_lossy())))?;
    let mut warnings = Vec::new();

    // Plane 1: static discovery (no network, no execution).
    let report = discover(&ctx, &opts);
    warnings.extend(report.notices.iter().cloned());
    let mode_name = if a.offline { "offline" } else { "online" };
    let root_strs: Vec<String> = roots
        .iter()
        .map(|r| r.to_string_lossy().into_owned())
        .collect();
    let scan_id = store.begin_scan(mode_name, &root_strs)?;
    let row_ids = store.save_discovery(
        scan_id,
        &report.environments,
        &report.packages,
        &report.gaps,
    )?;
    let rows: Vec<(i64, InstalledPackage)> = row_ids
        .into_iter()
        .zip(report.packages.iter().cloned())
        .collect();

    // Plane 2: assessment. In offline mode no HTTP client is ever constructed.
    let rt = super::runtime()?;
    let assessment = if a.offline {
        rt.block_on(assess(&mut store, &rows, Mode::Offline))?
    } else {
        let cap = NetCapability::grant_for_online_run();
        let cfg = HttpConfig {
            require_http2: !paths::allow_http1(),
            ..Default::default()
        };
        let http = Http::new(&cap, cfg)?;
        let osv = OsvClient::new(http, paths::osv_url());
        rt.block_on(assess(
            &mut store,
            &rows,
            Mode::Online {
                osv: &osv,
                cache_ttl_ms: OSV_CACHE_TTL_MS,
            },
        ))?
    };
    warnings.extend(assessment.warnings.iter().cloned());
    super::feed_warnings(&store, &mut warnings)?;
    let offline_db = if a.offline {
        let db = super::osv_db_status(&store)?;
        for d in &db {
            let used = rows.iter().any(|(_, p)| {
                p.key.ecosystem.osv_name() == d.ecosystem && p.origin.may_query_osv()
            });
            if !used {
                continue;
            }
            match (d.synced, d.age_days) {
                (false, _) => warnings.push(format!(
                    "offline mode: the {} OSV database has never been synced, so its packages are UNSCANNED. Run `pkgw sync-db`.",
                    d.ecosystem
                )),
                (true, Some(age)) if d.stale => warnings.push(format!(
                    "offline mode: the {} OSV database is {age} days old; newer advisories are missing. Run `pkgw sync-db`.",
                    d.ecosystem
                )),
                _ => {}
            }
        }
        Some(db)
    } else {
        None
    };

    let status_refs: Vec<(i64, &VulnStatus)> =
        assessment.statuses.iter().map(|(r, s)| (*r, s)).collect();
    store.set_package_statuses(&status_refs)?;
    store.save_findings(scan_id, &assessment.findings)?;

    // Summaries
    let mut counts = Counts {
        total: rows.len(),
        clean: 0,
        affected: 0,
        unscanned: 0,
        private: 0,
        not_assessable: 0,
    };
    let pkg_by_row: BTreeMap<i64, &InstalledPackage> = rows.iter().map(|(r, p)| (*r, p)).collect();
    let mut unscanned = Vec::new();
    for (row, s) in &assessment.statuses {
        match s {
            VulnStatus::Clean { .. } => counts.clean += 1,
            VulnStatus::Affected { .. } => counts.affected += 1,
            VulnStatus::Unscanned { reason } => {
                match reason {
                    UnscannedReason::PrivatePackage => counts.private += 1,
                    UnscannedReason::UnparseableVersion => counts.not_assessable += 1,
                    _ => counts.unscanned += 1,
                }
                let p = pkg_by_row[row];
                unscanned.push(UnscannedOut {
                    package: &p.key,
                    env: &p.env,
                    reason,
                });
            }
        }
    }
    let findings: Vec<&Finding> = assessment.findings.iter().map(|(_, f)| f).collect();
    let mut by_tier: BTreeMap<String, usize> = (0..=3).map(|t| (t.to_string(), 0)).collect();
    for f in &findings {
        *by_tier.entry(f.tier.number().to_string()).or_default() += 1;
    }
    let blocking_gaps = report
        .gaps
        .iter()
        .filter(|g| !g.reason.is_informational())
        .count();
    let hooks: Vec<HookOut> = report
        .environments
        .iter()
        .flat_map(|e| e.startup_hooks.iter().map(move |h| (e, h)))
        .filter(|(_, h)| h.executes_code && h.owner.is_none())
        .map(|(e, h)| HookOut {
            env: &e.id,
            hook: h,
            display_path: h.path.render().into_owned(),
        })
        .collect();

    let fail_findings = findings.iter().any(|f| f.tier.number() <= a.fail_tier);
    let (outcome, code) = if fail_findings {
        (
            if counts.unscanned > 0 {
                "unscanned"
            } else if blocking_gaps > 0 && !a.accept_gaps {
                "incomplete"
            } else {
                "complete"
            },
            exit::FINDINGS,
        )
    } else if counts.unscanned > 0 {
        ("unscanned", exit::UNSCANNED)
    } else if blocking_gaps > 0 && !a.accept_gaps {
        ("incomplete", exit::INCOMPLETE)
    } else {
        ("complete", exit::OK)
    };
    let summary = Summary {
        environments: report.environments.len(),
        packages: counts,
        findings_by_tier: by_tier,
        coverage_gaps: blocking_gaps,
        informational_gaps: report.gaps.len() - blocking_gaps,
        flagged_startup_hooks: hooks.len(),
    };
    store.finish_scan(scan_id, outcome, &serde_json::to_value(&summary)?)?;

    let has_malware = findings.iter().any(|f| f.tier == Tier::T0Malware);
    if out.json {
        let data = ScanData {
            scan_id,
            mode: mode_name,
            outcome,
            exit_code: code,
            findings: findings
                .iter()
                .map(|f| finding_out(f, &report.environments))
                .collect(),
            summary,
            unscanned,
            flagged_startup_hooks: hooks,
            coverage_gaps: &report.gaps,
            environments: &report.environments,
            incident_checklist: has_malware.then_some(INCIDENT_CHECKLIST),
            offline_db,
        };
        out.emit_json("scan", data, &warnings)?;
    } else {
        for w in &warnings {
            out.warn(w);
        }
        let p = &summary.packages;
        out.line(&format!(
            "Scanned {} environments, {} packages ({} mode): {} clean, {} affected, {} unscanned, {} private (not sent), {} not assessable.",
            summary.environments, p.total, mode_name, p.clean, p.affected, p.unscanned, p.private, p.not_assessable
        ));
        out.line(&format!(
            "Findings: T0 malware {} · T1 KEV {} · T2 elevated {} · T3 routine {}",
            summary.findings_by_tier["0"],
            summary.findings_by_tier["1"],
            summary.findings_by_tier["2"],
            summary.findings_by_tier["3"]
        ));
        if let Some(db) = &offline_db {
            let parts: Vec<String> = db
                .iter()
                .map(|d| match (&d.db_as_of, d.age_days) {
                    (Some(t), Some(age)) => format!(
                        "{} as of {} ({age} day(s) old)",
                        d.ecosystem,
                        t.format(&time::format_description::well_known::Rfc3339)
                            .unwrap_or_default()
                    ),
                    _ => format!("{} not synced", d.ecosystem),
                })
                .collect();
            out.line(&format!("Offline OSV database: {}.", parts.join(", ")));
        }
        let mut reasons: Vec<String> = Vec::new();
        for u in &unscanned {
            let r = match u.reason {
                UnscannedReason::OsvUnavailable { detail } => {
                    format!("OSV unavailable: {}", detail.render())
                }
                UnscannedReason::OsvRejected { http_status } => {
                    format!("OSV rejected the query (HTTP {http_status})")
                }
                UnscannedReason::OfflineNoData => {
                    "no complete offline OSV database for this ecosystem (run `pkgw sync-db`)"
                        .into()
                }
                _ => continue,
            };
            if !reasons.contains(&r) {
                reasons.push(r);
            }
        }
        for r in reasons.iter().take(3) {
            out.line(&format!("  unscanned because: {r}"));
        }
        if blocking_gaps > 0 {
            out.line(&format!(
                "Coverage gaps: {blocking_gaps} path(s) could not be inspected{} — see `pkgw scan --json` (coverage_gaps).",
                if a.accept_gaps { " (accepted)" } else { "" }
            ));
        }
        for h in &summary_hooks_text(&report.environments) {
            out.warn(h);
        }
        if !findings.is_empty() {
            out.line("");
            let owned: Vec<Finding> = findings.iter().map(|f| (*f).clone()).collect();
            print_findings(out, &owned, &report.environments);
        }
        out.line("");
        out.line(&format!(
            "Outcome: {outcome} (exit {code}). Nothing was modified."
        ));
    }
    Ok(code)
}

fn summary_hooks_text(envs: &[Environment]) -> Vec<String> {
    envs.iter()
        .flat_map(|e| e.startup_hooks.iter())
        .filter(|h| h.executes_code && h.owner.is_none())
        .map(|h| {
            format!(
                "unowned interpreter startup hook executes code at every Python start: {}",
                h.path.render()
            )
        })
        .collect()
}
