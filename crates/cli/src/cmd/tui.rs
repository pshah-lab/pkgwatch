//! `pkgw tui`: the interactive UI. This module is the TUI's [`Host`]: every action runs the exact
//! headless code path (`scan::run`, `plan::build`, `apply::execute_apply`,
//! `apply::execute_rollback`), with printing captured instead of written to the raw terminal.
//! Rescan is online or offline exactly as `pkgw scan [--offline]` decides; this module never
//! touches the network capability itself.

use std::collections::BTreeSet;
use std::io::IsTerminal;

use anyhow::{Context, Result};
use pkgw_model::Tier;
use pkgw_remediate::apply::ACTOR_INTERACTIVE;
use pkgw_remediate::plan::PlanDoc;
use pkgw_store::Store;
use pkgw_tui::{AuditEntry, Dashboard, FeedInfo, Host, ProposalInfo, ScanInfo, SnapshotInfo};

// The TUI never opens registry sockets: it reads the caches the last online `pkgw plan` filled.
use super::remctx::RegistryMode;

use crate::output::{Out, safe};
use crate::{ScanArgs, TuiArgs, exit, paths};

pub fn run(a: &TuiArgs, out: &Out) -> Result<u8> {
    if out.json {
        anyhow::bail!(
            "`pkgw tui` is interactive and has no JSON output; use `scan`, `findings` or `plan` with --json"
        );
    }
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        anyhow::bail!("`pkgw tui` needs an interactive terminal (stdin and stdout must be a TTY)");
    }
    let mut host = CliHost {
        scan: ScanArgs {
            roots: a.roots.clone(),
            offline: a.offline,
            accept_gaps: false,
            no_globals: a.no_globals,
            fail_tier: 3,
            max_depth: a.max_depth,
        },
    };
    pkgw_tui::run(&mut host)?;
    Ok(exit::OK)
}

struct CliHost {
    scan: ScanArgs,
}

fn outcome_name(code: u8) -> &'static str {
    match code {
        exit::OK => "complete, no findings at the fail tier",
        exit::FINDINGS => "findings",
        exit::INCOMPLETE => "incomplete: coverage gaps",
        exit::UNSCANNED => "some public packages unscanned",
        _ => "error",
    }
}

impl Host for CliHost {
    fn load(&mut self) -> Result<Dashboard> {
        let state = paths::state_dir()?;
        let store = Store::open(&state)
            .with_context(|| format!("opening state in {}", safe(&state.to_string_lossy())))?;
        let mut d = Dashboard {
            offline: self.scan.offline,
            db_schema: Some(store.schema_version()?),
            ..Default::default()
        };
        if let Some(sc) = store.latest_finished_scan()? {
            d.findings = store.load_findings(sc.id, None)?;
            d.environments = store.load_environments(sc.id)?;
            d.gaps = store.load_gaps(sc.id)?;
            d.status_counts = store.package_status_counts(sc.id)?;
            d.scan = Some(ScanInfo {
                id: sc.id,
                started_at: sc.started_at,
                finished_at: sc.finished_at,
                mode: sc.mode,
                outcome: sc.outcome,
            });
        }
        for feed in ["kev", "epss"] {
            let st = store.sync_state(feed)?;
            d.feeds.push(FeedInfo {
                name: feed.to_ascii_uppercase(),
                last_success: st.as_ref().and_then(|s| s.last_success),
                model_version: st.and_then(|s| s.model_version),
            });
        }
        for feed in ["osv:npm", "osv:PyPI"] {
            let st = store.sync_state(feed)?;
            d.feeds.push(FeedInfo {
                name: format!("OSV {} (offline)", &feed[4..]),
                last_success: st.as_ref().and_then(|s| s.last_success),
                model_version: None,
            });
        }
        super::feed_warnings(&store, &mut d.warnings)?;
        d.audit_broken_at = store.verify_audit_chain()?;
        d.audit = store
            .audit_entries()?
            .into_iter()
            .map(|r| AuditEntry {
                seq: r.seq,
                at: r.at,
                actor: r.actor,
                event: r.event,
                detail_json: r.detail_json,
            })
            .collect();
        d.snapshots = store
            .list_snapshots()?
            .into_iter()
            .map(|r| SnapshotInfo {
                id: r.id,
                plan_fingerprint: r.plan_fingerprint,
                env_id: r.env_id,
                state: r.state,
                created_at: r.created_at,
            })
            .collect();
        match super::proposals::pending(&store) {
            Ok(ps) => {
                d.proposals = ps
                    .into_iter()
                    .map(|p| ProposalInfo {
                        id: p.id,
                        created_at: pkgw_store::time_to_ms(p.created_at),
                        actions: p.actions,
                        items: p.items,
                        deferred: p.deferred,
                        blocked: p.blocked,
                        refresh_needed: p.refresh_needed,
                        stale_reasons: p.stale.reasons().into_iter().map(String::from).collect(),
                        refresh_command: p.refresh_command,
                        tiers: p.tiers,
                    })
                    .collect()
            }
            Err(e) => d
                .warnings
                .push(format!("could not read the staged proposals: {e:#}")),
        }
        drop(store);
        if d.scan.is_some() {
            // Preview only (not stored, so it cannot be confirmed): same planner as `pkgw plan`.
            match super::plan::build(Tier::T2Elevated, None, false, RegistryMode::CacheOnly) {
                Ok(b) => d.queue = Some(b.plan),
                Err(e) => d
                    .warnings
                    .push(format!("could not build the remediation queue: {e:#}")),
            }
        }
        Ok(d)
    }

    fn rescan(&mut self) -> Result<String> {
        let out = Out::capture();
        let code = super::scan::run(&self.scan, &out)?;
        let w = out.take_captured();
        Ok(format!(
            "Scan finished (exit {code}: {}){}",
            outcome_name(code),
            match w.first() {
                Some(first) => format!("; {} warning(s), first: {first}", w.len()),
                None => String::new(),
            }
        ))
    }

    fn stage(&mut self, env_ids: &BTreeSet<String>) -> Result<PlanDoc> {
        Ok(super::plan::build(
            Tier::T2Elevated,
            Some(env_ids),
            true,
            RegistryMode::CacheOnly,
        )?
        .plan)
    }

    fn refresh_proposal(&mut self, id: i64) -> Result<PlanDoc> {
        // Cache-only, like `stage`: the TUI never opens registry sockets. `pkgw plan --refresh`
        // is the online refresh. Either way the result is a fresh plan to confirm, never an apply.
        Ok(super::proposals::refresh(id, RegistryMode::CacheOnly, ACTOR_INTERACTIVE)?.plan)
    }

    fn apply(&mut self, confirmation: &str, dry_run: bool) -> Result<String> {
        let r = super::apply::execute_apply(confirmation, dry_run, ACTOR_INTERACTIVE)?;
        let snaps: Vec<&str> = r
            .report
            .actions
            .iter()
            .filter_map(|a| a.snapshot_id.as_deref())
            .collect();
        let mut msg = match r.outcome {
            "dry_run" => "Dry run: every check passed; nothing was modified.".to_owned(),
            "committed" => format!(
                "Applied {} action(s); lockfiles updated without installing (run your usual install).{}",
                r.report.actions.len(),
                if snaps.is_empty() {
                    String::new()
                } else {
                    format!(" Snapshot(s): {}", snaps.join(", "))
                }
            ),
            _ => format!(
                "Apply failed; every file was restored: {}",
                r.cause.as_deref().unwrap_or("unknown cause")
            ),
        };
        if !r.recovered.is_empty() {
            msg.push_str(&format!(
                " (recovered {} interrupted snapshot(s))",
                r.recovered.len()
            ));
        }
        Ok(msg)
    }

    fn rollback(&mut self, snapshot_id: &str) -> Result<String> {
        let (seq, recovered) = super::apply::execute_rollback(snapshot_id, ACTOR_INTERACTIVE)?;
        Ok(format!(
            "Snapshot {snapshot_id} restored (audit #{seq}){}.",
            if recovered.is_empty() {
                String::new()
            } else {
                format!("; recovered {} interrupted snapshot(s)", recovered.len())
            }
        ))
    }
}
