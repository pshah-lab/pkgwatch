//! The single process spawn in the workspace. argv only, cleared environment, pinned cwd,
//! stdin closed, bounded output, hard timeout.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Read;
use std::process::{Child, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use pkgw_policy::CommandSpec;
use pkgw_sanitize::Untrusted;

use super::{RunError, RunLimits, RunOutput};

fn reader<R: Read + Send + 'static>(mut r: R, cap: usize) -> JoinHandle<(Vec<u8>, bool)> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        let mut truncated = false;
        let mut buf = [0u8; 8192];
        loop {
            match r.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let room = cap.saturating_sub(kept.len());
                    if n > room {
                        truncated = true;
                    }
                    kept.extend_from_slice(&buf[..n.min(room)]);
                }
            }
        }
        (kept, truncated)
    })
}

#[allow(clippy::disallowed_methods)] // the one permitted spawn site (CLAUDE.md invariant 1)
fn spawn(spec: &CommandSpec, env: &BTreeMap<OsString, OsString>) -> std::io::Result<Child> {
    std::process::Command::new(&spec.program)
        .args(&spec.args)
        .env_clear()
        .envs(env)
        .current_dir(&spec.cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

/// Run `spec` with exactly `env`. Does not validate: callers go through `check_command` first.
pub fn run_command(
    spec: &CommandSpec,
    env: &BTreeMap<OsString, OsString>,
    limits: &RunLimits,
) -> Result<RunOutput, RunError> {
    let program = || Untrusted::new(spec.program.clone());
    let mut child = spawn(spec, env).map_err(|source| RunError::Spawn {
        program: program(),
        source,
    })?;
    let out_h = child.stdout.take().map(|s| reader(s, limits.max_output));
    let err_h = child.stderr.take().map(|s| reader(s, limits.max_output));
    let deadline = Instant::now() + limits.timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                // Readers are detached: a grandchild may still hold the pipes open.
                return Err(RunError::Timeout {
                    program: program(),
                    secs: limits.timeout.as_secs(),
                });
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(source) => {
                let _ = child.kill();
                return Err(RunError::Spawn {
                    program: program(),
                    source,
                });
            }
        }
    };
    let join =
        |h: Option<JoinHandle<(Vec<u8>, bool)>>| h.and_then(|h| h.join().ok()).unwrap_or_default();
    let (so, t1) = join(out_h);
    let (se, t2) = join(err_h);
    Ok(RunOutput {
        exit_code: status.code(),
        stdout: Untrusted::new(String::from_utf8_lossy(&so).into_owned()),
        stderr: Untrusted::new(String::from_utf8_lossy(&se).into_owned()),
        truncated: t1 || t2,
    })
}
