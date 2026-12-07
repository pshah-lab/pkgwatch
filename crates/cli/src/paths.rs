use std::path::PathBuf;

use anyhow::{Context, Result};

/// Set once by `pkgw schedule run --state-dir` (the scheduler passes the state directory as an
/// argument because Task Scheduler actions cannot carry environment variables). Wins over
/// `PKGW_STATE_DIR`. A process-wide `OnceLock` rather than `set_var`, which is `unsafe` in
/// edition 2024 (and this workspace forbids unsafe code).
static STATE_DIR_OVERRIDE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

pub fn set_state_dir_override(p: PathBuf) {
    let _ = STATE_DIR_OVERRIDE.set(p);
}

/// Private per-user state directory.
/// Linux `$XDG_STATE_HOME/pkgwatch` (~/.local/state/pkgwatch); macOS
/// `~/Library/Application Support/pkgwatch`; Windows `%LOCALAPPDATA%\pkgwatch`.
/// Override with `PKGW_STATE_DIR` (tests, portable installs).
pub fn state_dir() -> Result<PathBuf> {
    if let Some(p) = STATE_DIR_OVERRIDE.get() {
        return Ok(p.clone());
    }
    if let Some(p) = std::env::var_os("PKGW_STATE_DIR").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(p));
    }
    let base = if cfg!(target_os = "linux") {
        dirs::state_dir()
    } else {
        dirs::data_local_dir()
    };
    Ok(base
        .context("cannot determine a per-user state directory (set PKGW_STATE_DIR)")?
        .join("pkgwatch"))
}

pub fn home_dir() -> Result<PathBuf> {
    dirs::home_dir().context("cannot determine the home directory")
}

/// Endpoint overrides (mirrors, air-gapped setups, tests).
pub fn osv_url() -> Option<String> {
    std::env::var("PKGW_OSV_URL").ok().filter(|s| !s.is_empty())
}
pub fn kev_url() -> String {
    std::env::var("PKGW_KEV_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| pkgw_intel::feeds::DEFAULT_KEV_URL.into())
}
pub fn epss_url() -> String {
    std::env::var("PKGW_EPSS_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| pkgw_intel::feeds::DEFAULT_EPSS_URL.into())
}
/// Offline OSV database export (the `osv-vulnerabilities` bucket over HTTPS, or a mirror of its
/// `<ECOSYSTEM>/all.zip`, `<ECOSYSTEM>/modified_id.csv` and `<ECOSYSTEM>/<ID>.json` layout).
pub fn osv_data_url() -> String {
    std::env::var("PKGW_OSV_DATA_URL")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| pkgw_intel::osv::bulk::DEFAULT_OSV_DATA_URL.into())
}
/// Registry metadata endpoints (D13). Tests point these at local mock servers. Values with
/// credentials, a query or a fragment are refused by `RegistryClient::new`.
pub fn npm_registry_url() -> Option<String> {
    std::env::var("PKGW_NPM_REGISTRY_URL")
        .ok()
        .filter(|s| !s.is_empty())
}
pub fn pypi_url() -> Option<String> {
    std::env::var("PKGW_PYPI_URL")
        .ok()
        .filter(|s| !s.is_empty())
}
/// Tests point the client at plain-HTTP mock servers. Compiled out of release builds, so the
/// shipped binary always requires HTTP/2.
pub fn allow_http1() -> bool {
    cfg!(debug_assertions) && std::env::var("PKGW_TEST_ALLOW_HTTP1").is_ok_and(|v| v == "1")
}

/// Directory that receives the scheduler files (`pkgw schedule install`). `--dir` wins, then
/// `PKGW_SCHEDULE_DIR` (tests: never the real home), then the platform's per-user location.
pub fn schedule_dir_override() -> Option<PathBuf> {
    std::env::var_os("PKGW_SCHEDULE_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}
