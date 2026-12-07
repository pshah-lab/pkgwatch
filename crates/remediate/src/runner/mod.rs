//! Hardened package-manager runners. The ONLY module in the workspace allowed to start processes
//! (see `clippy.toml`, `scripts/check-invariants.sh`); the spawn itself lives in [`exec`].
//!
//! Every command is argv-only (never a shell), runs with a cleared environment plus an explicit
//! allow-list ([`INHERIT_ALLOWLIST`]) and the spec's own `env_set`, in a pinned working directory,
//! with a timeout and bounded captured output. [`check_command`] refuses, before anything runs:
//!
//! * npm without `--ignore-scripts`, and any npm `--force` (so never `npm audit fix --force`);
//! * pnpm `add`/`install`/`update` without `--ignore-scripts`, and any mutating `pnpm -g` while
//!   running as root or under sudo;
//! * pip installs without `--only-binary :all:` (and without `--require-hashes` when the
//!   requirements use hashes), and any pip/uv-pip install into an `EXTERNALLY-MANAGED` (PEP 668)
//!   environment;
//! * `--break-system-packages` / `PIP_BREAK_SYSTEM_PACKAGES` for every manager;
//! * uv's cache subcommand, always (D14); `uv pip install` without `--only-binary :all:`;
//!   `uv lock`/`uv sync` without `--no-build` (uv's project commands have no `--only-binary`;
//!   `--no-build` is their binary-only switch);
//! * Windows `.cmd`/`.bat` shims (they need `cmd.exe`, i.e. a shell).
//!
//! Unverified tool facts (CLAUDE.md #12: `UV_MALWARE_CHECK`, `PIP_UPLOADED_PRIOR_TO`, npm
//! `min-release-age`, pnpm v13) are NOT added here. They would come only from
//! `pkgw_policy::toolflags::VERIFIED_FLAGS`, which is empty until a primary source confirms them.
//! TODO(V2, V3, V4, V7): append verified flags from `toolflags::flags_for` once that table has rows.

pub mod argv;
mod exec;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pkgw_policy::CommandSpec;
use pkgw_sanitize::Untrusted;

pub use exec::run_command;

/// Variables copied from the parent environment when present. Nothing else is inherited: no
/// tokens (`NPM_TOKEN`, `UV_INDEX_*_PASSWORD`, cloud keys) and no code-loading hooks
/// (`NODE_OPTIONS`, `PYTHONPATH`, `PYTHONSTARTUP`). `PATH` is never inherited; see [`final_env`].
pub const INHERIT_ALLOWLIST: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "PNPM_HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "SYSTEMROOT",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
];

/// Recorded in every spec's `env_remove` so the plan shows (and fingerprints) what is stripped.
/// The environment is cleared anyway; this list documents the most dangerous ones.
pub const ALWAYS_REMOVED: &[&str] = &[
    "NODE_OPTIONS",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PIP_BREAK_SYSTEM_PACKAGES",
];

#[cfg(unix)]
const BASE_PATH: &[&str] = &["/usr/bin", "/bin"];
#[cfg(not(unix))]
const BASE_PATH: &[&str] = &[];

/// Process facts that decide refusals. Built once per run, never from untrusted input.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunnerContext {
    /// Effective uid 0.
    pub is_root: bool,
    /// `SUDO_USER` is set.
    pub under_sudo: bool,
    /// The target interpreter carries a PEP 668 `EXTERNALLY-MANAGED` marker.
    pub externally_managed: bool,
    /// The requirements being installed use `--hash` pins.
    pub require_hashes: bool,
}

impl RunnerContext {
    /// Facts about this process. Root is detected from the owner of a file we create (no libc,
    /// no `unsafe`, nothing executed).
    pub fn from_process() -> Self {
        RunnerContext {
            is_root: effective_uid_is_root(),
            under_sudo: std::env::var_os("SUDO_USER").is_some_and(|v| !v.is_empty()),
            externally_managed: false,
            require_hashes: false,
        }
    }
}

#[cfg(unix)]
fn effective_uid_is_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let p = std::env::temp_dir().join(format!(
        ".pkgw-uid-probe-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let uid = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&p)
        .and_then(|f| f.metadata())
        .map(|m| m.uid());
    let _ = std::fs::remove_file(&p);
    // If the probe fails we cannot tell; fail closed (treat as root, which only adds refusals).
    uid.map_or(true, |u| u == 0)
}
#[cfg(not(unix))]
fn effective_uid_is_root() -> bool {
    false
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the program path must be absolute")]
    RelativeProgram,
    #[error("refusing to run an unknown program (only npm, pnpm, uv, pip and python -m pip)")]
    UnknownProgram,
    #[error("refusing a .cmd/.bat program: it would need a shell")]
    ShellShim,
    #[error("npm must always run with --ignore-scripts")]
    NpmScriptsAllowed,
    #[error("npm --force is never used (this includes `npm audit fix --force`)")]
    NpmForce,
    #[error("pnpm must run with --ignore-scripts")]
    PnpmScriptsAllowed,
    #[error("refusing to modify global pnpm packages as root or under sudo")]
    PnpmGlobalAsRoot,
    #[error("pip installs must use --only-binary :all:")]
    PipSourceBuilds,
    #[error("these requirements use hashes, so pip must run with --require-hashes")]
    PipHashesRequired,
    #[error("uv installs must use --only-binary :all:")]
    UvPipSourceBuilds,
    #[error("uv lock/sync must use --no-build")]
    UvSourceBuilds,
    #[error("pkgwatch never runs uv's cache subcommand (D14)")]
    UvCache,
    #[error("--break-system-packages is never used")]
    BreakSystemPackages,
    #[error("refusing to install into an EXTERNALLY-MANAGED (PEP 668) environment")]
    ExternallyManaged,
}

/// Which manager a program is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tool {
    Npm,
    Pnpm,
    Uv,
    Pip,
    /// `python -m pip`
    PythonPip,
}

pub fn tool_of(spec: &CommandSpec) -> Result<Tool, Refusal> {
    if !spec.program.is_absolute() {
        return Err(Refusal::RelativeProgram);
    }
    let name = spec
        .program
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or(Refusal::UnknownProgram)?
        .to_ascii_lowercase();
    if name.ends_with(".cmd") || name.ends_with(".bat") {
        return Err(Refusal::ShellShim);
    }
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    Ok(match stem {
        "npm" => Tool::Npm,
        "pnpm" => Tool::Pnpm,
        "uv" => Tool::Uv,
        "pip" | "pip3" => Tool::Pip,
        s if s == "python" || s == "python3" || is_versioned_python(s) => {
            let a = args_str(spec);
            if a.first().map(String::as_str) == Some("-m")
                && a.get(1).map(String::as_str) == Some("pip")
            {
                Tool::PythonPip
            } else {
                return Err(Refusal::UnknownProgram);
            }
        }
        _ => return Err(Refusal::UnknownProgram),
    })
}

fn is_versioned_python(s: &str) -> bool {
    s.strip_prefix("python3.")
        .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
}

fn args_str(spec: &CommandSpec) -> Vec<String> {
    spec.args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

fn has(a: &[String], flag: &str) -> bool {
    a.iter().any(|x| x == flag)
}

/// `--only-binary :all:` or `--only-binary=:all:`.
fn has_only_binary_all(a: &[String]) -> bool {
    a.iter().any(|x| x == "--only-binary=:all:")
        || a.windows(2)
            .any(|w| w[0] == "--only-binary" && w[1] == ":all:")
}

/// First argument that is not a flag (the subcommand).
fn subcommand(a: &[String]) -> Option<&str> {
    a.iter().find(|x| !x.starts_with('-')).map(String::as_str)
}

/// Subcommand pkgwatch never sends to uv (D14). Kept on its own line on purpose.
const FORBIDDEN_SUBCOMMAND: &str = "cache";

/// Validate a command against every hardening rule. Pure; runs before any process or write.
pub fn check_command(spec: &CommandSpec, ctx: &RunnerContext) -> Result<Tool, Refusal> {
    let tool = tool_of(spec)?;
    let a = args_str(spec);
    if has(&a, "--break-system-packages")
        || a.iter().any(|x| x.starts_with("--break-system-packages="))
        || spec
            .env_set
            .keys()
            .any(|k| k.eq_ignore_ascii_case("PIP_BREAK_SYSTEM_PACKAGES"))
    {
        return Err(Refusal::BreakSystemPackages);
    }
    match tool {
        Tool::Npm => {
            if !has(&a, "--ignore-scripts") {
                return Err(Refusal::NpmScriptsAllowed);
            }
            if has(&a, "--force") || has(&a, "-f") || a.iter().any(|x| x.starts_with("--force=")) {
                return Err(Refusal::NpmForce);
            }
        }
        Tool::Pnpm => {
            let sub = subcommand(&a);
            let mutating = matches!(
                sub,
                Some(
                    "add"
                        | "install"
                        | "i"
                        | "update"
                        | "up"
                        | "upgrade"
                        | "remove"
                        | "rm"
                        | "uninstall"
                )
            );
            if mutating && (has(&a, "-g") || has(&a, "--global")) && (ctx.is_root || ctx.under_sudo)
            {
                return Err(Refusal::PnpmGlobalAsRoot);
            }
            if mutating && !has(&a, "--ignore-scripts") {
                return Err(Refusal::PnpmScriptsAllowed);
            }
        }
        Tool::Uv => {
            let sub = subcommand(&a);
            if sub == Some(FORBIDDEN_SUBCOMMAND) {
                return Err(Refusal::UvCache);
            }
            match sub {
                Some("pip") => {
                    let pip_sub = a
                        .iter()
                        .skip_while(|x| x.as_str() != "pip")
                        .skip(1)
                        .find(|x| !x.starts_with('-'))
                        .map(String::as_str);
                    if matches!(pip_sub, Some("install" | "sync")) {
                        if ctx.externally_managed {
                            return Err(Refusal::ExternallyManaged);
                        }
                        if !has_only_binary_all(&a) {
                            return Err(Refusal::UvPipSourceBuilds);
                        }
                    }
                }
                Some("lock" | "sync" | "add") if !has(&a, "--no-build") => {
                    return Err(Refusal::UvSourceBuilds);
                }
                _ => {}
            }
        }
        Tool::Pip | Tool::PythonPip => {
            let rest: Vec<String> = if tool == Tool::PythonPip {
                a[2..].to_vec()
            } else {
                a.clone()
            };
            if subcommand(&rest) == Some("install") {
                if ctx.externally_managed {
                    return Err(Refusal::ExternallyManaged);
                }
                if !has_only_binary_all(&rest) {
                    return Err(Refusal::PipSourceBuilds);
                }
                if ctx.require_hashes && !has(&rest, "--require-hashes") {
                    return Err(Refusal::PipHashesRequired);
                }
            }
        }
    }
    Ok(tool)
}

/// The exact environment the child gets: allow-listed parent values, then `PATH` = the program's
/// directory followed by the base system dirs (so `#!/usr/bin/env node` finds the node that
/// ships with this npm), then the spec's `env_set` (which wins). `env_remove` is applied last.
pub fn final_env(
    spec: &CommandSpec,
    inherit: &dyn Fn(&str) -> Option<OsString>,
) -> BTreeMap<OsString, OsString> {
    let mut env = BTreeMap::new();
    for k in INHERIT_ALLOWLIST {
        if let Some(v) = inherit(k) {
            env.insert(OsString::from(k), v);
        }
    }
    let mut path_dirs: Vec<PathBuf> = Vec::new();
    if let Some(dir) = spec.program.parent() {
        path_dirs.push(dir.to_path_buf());
    }
    for d in BASE_PATH {
        let d = PathBuf::from(d);
        if !path_dirs.contains(&d) {
            path_dirs.push(d);
        }
    }
    if let Ok(p) = std::env::join_paths(&path_dirs) {
        env.insert(OsString::from("PATH"), p);
    }
    for (k, v) in &spec.env_set {
        env.insert(k.clone(), v.clone());
    }
    for k in &spec.env_remove {
        env.remove(k);
    }
    env
}

/// Static `PATH` lookup (no execution). Returns the first regular, executable file named `name`.
pub fn resolve_program(name: &str, search_path: &OsStr) -> Option<PathBuf> {
    if name.is_empty() || name.contains(['/', '\\']) {
        return None;
    }
    for dir in std::env::split_paths(search_path) {
        if !dir.is_absolute() {
            continue; // never resolve against the working directory
        }
        let cand = dir.join(name);
        if is_executable_file(&cand) {
            return Some(cand);
        }
        #[cfg(windows)]
        {
            let exe = dir.join(format!("{name}.exe"));
            if is_executable_file(&exe) {
                return Some(exe);
            }
        }
    }
    None
}

fn is_executable_file(p: &Path) -> bool {
    // `metadata` follows the link: npm under nvm is a symlink to npm-cli.js. Running it is fine;
    // what matters is that the target is a regular executable file.
    match std::fs::metadata(p) {
        #[cfg(unix)]
        Ok(m) => {
            use std::os::unix::fs::PermissionsExt;
            m.is_file() && m.permissions().mode() & 0o111 != 0
        }
        #[cfg(not(unix))]
        Ok(m) => m.is_file(),
        Err(_) => false,
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RunLimits {
    pub timeout: Duration,
    /// Bytes kept per stream; the rest is drained and dropped.
    pub max_output: usize,
}

impl Default for RunLimits {
    fn default() -> Self {
        RunLimits {
            timeout: Duration::from_secs(600),
            max_output: 64 * 1024,
        }
    }
}

/// Captured result. Output is untrusted (package names, registry messages) and is only shown
/// through `pkgw_sanitize`.
#[derive(Clone, Debug)]
pub struct RunOutput {
    pub exit_code: Option<i32>,
    pub stdout: Untrusted<String>,
    pub stderr: Untrusted<String>,
    pub truncated: bool,
}

impl RunOutput {
    pub fn success(&self) -> bool {
        self.exit_code == Some(0)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("refused: {0}")]
    Refused(#[from] Refusal),
    #[error("could not start {}: {source}", .program.render())]
    Spawn {
        program: Untrusted<PathBuf>,
        #[source]
        source: std::io::Error,
    },
    #[error("{} timed out after {secs}s and was killed", .program.render())]
    Timeout {
        program: Untrusted<PathBuf>,
        secs: u64,
    },
    #[error("{} exited with status {code:?}: {}", .program.render(), .stderr_tail.render())]
    Failed {
        program: Untrusted<PathBuf>,
        code: Option<i32>,
        stderr_tail: Untrusted<String>,
    },
}

/// What the apply flow calls for each command. The real implementation is [`HardenedRunner`].
pub trait CommandRunner {
    /// Validate only (no process). Called for every command before the first write.
    fn preflight(&self, spec: &CommandSpec) -> Result<(), RunError>;
    fn run(&self, spec: &CommandSpec) -> Result<RunOutput, RunError>;
}

/// Parent-environment lookup.
pub type EnvLookup = Box<dyn Fn(&str) -> Option<OsString>>;

pub struct HardenedRunner {
    pub ctx: RunnerContext,
    pub limits: RunLimits,
    /// Parent-environment lookup (tests inject a fixed map).
    pub inherit: EnvLookup,
}

impl HardenedRunner {
    pub fn from_process(ctx: RunnerContext) -> Self {
        HardenedRunner {
            ctx,
            limits: RunLimits::default(),
            inherit: Box::new(|k| std::env::var_os(k)),
        }
    }
}

impl CommandRunner for HardenedRunner {
    fn preflight(&self, spec: &CommandSpec) -> Result<(), RunError> {
        check_command(spec, &self.ctx)?;
        Ok(())
    }
    fn run(&self, spec: &CommandSpec) -> Result<RunOutput, RunError> {
        check_command(spec, &self.ctx)?;
        let env = final_env(spec, &*self.inherit);
        let out = run_command(spec, &env, &self.limits)?;
        if out.success() {
            Ok(out)
        } else {
            let tail: String = {
                let s = out.stderr.as_logic_str();
                let start = s.len().saturating_sub(2000);
                let start = (start..=s.len())
                    .find(|i| s.is_char_boundary(*i))
                    .unwrap_or(s.len());
                s[start..].to_owned()
            };
            Err(RunError::Failed {
                program: Untrusted::new(spec.program.clone()),
                code: out.exit_code,
                stderr_tail: Untrusted::new(tail),
            })
        }
    }
}
