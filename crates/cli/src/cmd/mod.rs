mod apply;
mod doctor;
mod findings;
mod plan;
mod regfetch;
mod remctx;
mod render;
mod scan;
mod sync;
mod tui;

use anyhow::Result;

use crate::output::Out;
use crate::{Cli, Command};

pub fn run(cli: &Cli, out: &Out) -> Result<u8> {
    match &cli.cmd {
        Command::Scan(a) => scan::run(a, out),
        Command::Findings(a) => findings::run(a, out),
        Command::SyncDb(a) => sync::run(a, out),
        Command::Doctor => doctor::run(out),
        Command::Plan(a) => plan::run(a, out),
        Command::Apply(a) => apply::run_apply(a, out),
        Command::Rollback(a) => apply::run_rollback(a, out),
        Command::Tui(a) => tui::run(a, out),
    }
}

/// Single-threaded runtime: our async work is network-bound and sequential by design.
pub(crate) fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}

pub(crate) const STALE_FEED_MS: i64 = 7 * 24 * 3600 * 1000;

/// Freshness warnings for the KEV/EPSS caches.
pub(crate) fn feed_warnings(store: &pkgw_store::Store, warnings: &mut Vec<String>) -> Result<()> {
    let now = pkgw_store::now_ms();
    for (feed, what) in [
        ("kev", "CISA KEV (tier 1)"),
        ("epss", "FIRST EPSS (tier 2)"),
    ] {
        match store.sync_state(feed)?.and_then(|s| s.last_success) {
            None => warnings.push(format!(
                "{what} data has never been synced; those tiers cannot fire. Run `pkgw sync-db`."
            )),
            Some(t) if now - t > STALE_FEED_MS => warnings.push(format!(
                "{what} data is {} days old. Run `pkgw sync-db`.",
                (now - t) / 86_400_000
            )),
            Some(_) => {}
        }
    }
    Ok(())
}
