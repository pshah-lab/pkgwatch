use anyhow::{Context, Result};
use pkgw_intel::feeds;
use pkgw_intel::net::{Http, HttpConfig, NetCapability};
use pkgw_intel::osv::bulk::{self, BulkLimits, EcosystemSync};
use pkgw_model::Ecosystem;
use pkgw_store::Store;
use serde::Serialize;

use crate::output::Out;
use crate::{SyncArgs, exit, paths};

#[derive(Serialize, Default)]
struct FeedResult {
    feed: &'static str,
    ok: bool,
    entries: usize,
    version: Option<String>,
    error: Option<String>,
    /// OSV feeds only (additive): how the offline database was updated.
    #[serde(skip_serializing_if = "Option::is_none")]
    osv: Option<EcosystemSync>,
}

pub fn run(a: &SyncArgs, out: &Out) -> Result<u8> {
    let mut store = Store::open(&paths::state_dir()?).context("opening state")?;
    // `sync-db` is always an online command (it has no --offline): this is its only network grant.
    let cap = NetCapability::grant_for_online_run();
    // Feed CDNs and Cloud Storage are not guaranteed to speak HTTP/2. The 32 MiB HTTP/1.1 cap that
    // makes OSV's API require HTTP/2 is a Cloud Run limit and does not apply to these downloads.
    let http = Http::new(
        &cap,
        HttpConfig {
            require_http2: false,
            ..Default::default()
        },
    )?;
    let rt = super::runtime()?;
    let mut results = Vec::new();
    if !a.epss_only && !a.osv_only {
        let mut r = FeedResult {
            feed: "kev",
            ..Default::default()
        };
        match rt.block_on(feeds::fetch_kev(&http, &paths::kev_url())) {
            Ok((version, entries)) => {
                store.replace_kev(&entries, &version)?;
                (r.ok, r.entries, r.version) = (true, entries.len(), Some(version));
            }
            Err(e) => r.error = Some(e.to_string()),
        }
        results.push(r);
    }
    if !a.kev_only && !a.osv_only {
        let mut r = FeedResult {
            feed: "epss",
            ..Default::default()
        };
        match rt.block_on(feeds::fetch_epss(&http, &paths::epss_url())) {
            Ok(d) => {
                store.replace_epss(&d.rows, &d.model_version, &d.score_date)?;
                (r.ok, r.entries, r.version) = (true, d.rows.len(), Some(d.model_version));
            }
            Err(e) => r.error = Some(e.to_string()),
        }
        results.push(r);
    }
    let mut warnings = Vec::new();
    if !a.kev_only && !a.epss_only {
        let base = paths::osv_data_url();
        let limits = BulkLimits::default();
        for (eco, feed) in [(Ecosystem::Npm, "osv:npm"), (Ecosystem::PyPI, "osv:PyPI")] {
            let mut r = FeedResult {
                feed,
                ..Default::default()
            };
            match rt.block_on(bulk::sync_ecosystem(
                &http, &mut store, &base, eco, a.osv_full, &limits,
            )) {
                Ok(s) => {
                    if s.skipped > 0 {
                        warnings.push(format!("{feed}: skipped {} malformed record(s)", s.skipped));
                    }
                    if let Some(f) = &s.fallback {
                        warnings.push(format!(
                            "{feed}: incremental sync failed ({f}); downloaded the full export instead"
                        ));
                    }
                    (r.ok, r.entries, r.version) = (true, s.records, s.cursor.clone());
                    r.osv = Some(s);
                }
                // The previous database for this ecosystem is left exactly as it was.
                Err(e) => r.error = Some(e.to_string()),
            }
            results.push(r);
        }
    }
    let failed = results.iter().any(|r| !r.ok);
    if out.json {
        out.emit_json("sync-db", &results, &warnings)?;
    } else {
        for w in &warnings {
            out.warn(w);
        }
        for r in &results {
            match &r.error {
                None if r.osv.is_some() => {
                    let s = r.osv.as_ref().expect("checked");
                    out.line(&format!(
                        "{}: {} sync, {} record(s) read, {} updated, {} removed (newest record {})",
                        r.feed,
                        match s.kind {
                            bulk::SyncKind::Full => "full",
                            bulk::SyncKind::Incremental => "incremental",
                        },
                        s.records,
                        s.upserted,
                        s.removed,
                        crate::output::safe(s.cursor.as_deref().unwrap_or("?"))
                    ))
                }
                None => out.line(&format!(
                    "{}: {} entries (version {})",
                    r.feed,
                    r.entries,
                    crate::output::safe(r.version.as_deref().unwrap_or("?"))
                )),
                Some(e) => out.error(&format!("{}: {e}", r.feed)),
            }
        }
    }
    Ok(if failed { exit::ERROR } else { exit::OK })
}
