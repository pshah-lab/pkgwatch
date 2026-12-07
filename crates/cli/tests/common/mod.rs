//! Shared helpers for the CLI integration tests.

use std::ffi::OsString;

/// The variables a child process cannot work without after `env_clear()`.
///
/// Windows needs `SystemRoot` to load its socket provider: without it every socket fails,
/// including the one to the test's local mock server. Elsewhere this is empty.
pub fn base_env() -> Vec<(&'static str, OsString)> {
    if cfg!(windows) {
        ["SystemRoot"]
            .into_iter()
            .filter_map(|k| std::env::var_os(k).map(|v| (k, v)))
            .collect()
    } else {
        Vec::new()
    }
}
