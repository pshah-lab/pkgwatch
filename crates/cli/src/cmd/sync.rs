use anyhow::{Context, Result};
use pkgw_intel::feeds;
use pkgw_intel::net::{Http, HttpConfig, NetCapability};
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
}

pub fn run(a: &SyncArgs, out: &Out) -> Result<u8> {
    let mut store = Store::open(&paths::state_dir()?).context("opening state")?;
    let cap = NetCapability::grant_for_online_run();
    // Feed CDNs are not guaranteed to speak HTTP/2 and responses are far below 32 MiB.
    let http = Http::new(
        &cap,
        HttpConfig {
            require_http2: false,
            ..Default::default()
        },
    )?;
    let rt = super::runtime()?;
    let mut results = Vec::new();
    if !a.epss_only {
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
    if !a.kev_only {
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
    let warnings = vec!["Offline OSV database sync (gs://osv-vulnerabilities) arrives in Phase 3; this command currently refreshes KEV and EPSS.".to_string()];
    let failed = results.iter().any(|r| !r.ok);
    if out.json {
        out.emit_json("sync-db", &results, &warnings)?;
    } else {
        for w in &warnings {
            out.warn(w);
        }
        for r in &results {
            match &r.error {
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
