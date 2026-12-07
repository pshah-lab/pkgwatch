//! Pure argv builders for the four managers. Every builder emits the mandatory hardening flags, so
//! a plan can only contain commands that [`super::check_command`] accepts.
//!
//! Flags used, each checked against the tool's own docs (2026-12): npm `install`/`update`
//! `--ignore-scripts`, `--package-lock-only`; pnpm `add`/`update`/`install` `--lockfile-only`,
//! `--ignore-scripts`; uv `lock --upgrade-package <name>` and `--no-build`; pip `install
//! --only-binary :all:` and `--require-hashes`. Project commands are lockfile-only on purpose: they
//! change only the manifest and lockfile, which the snapshot covers byte for byte (D6).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

use pkgw_model::Ecosystem;
use pkgw_policy::CommandSpec;

use super::ALWAYS_REMOVED;

fn spec(program: &Path, cwd: &Path, args: &[&str], env: &[(&str, &str)]) -> CommandSpec {
    CommandSpec {
        program: program.to_path_buf(),
        args: args.iter().map(OsString::from).collect(),
        env_set: env
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect::<BTreeMap<_, _>>(),
        env_remove: ALWAYS_REMOVED.iter().map(OsString::from).collect(),
        cwd: cwd.to_path_buf(),
    }
}

/// npm config through its documented `npm_config_*` environment mapping (belt and braces next
/// to the CLI flags).
const NPM_ENV: &[(&str, &str)] = &[
    ("npm_config_ignore_scripts", "true"),
    ("npm_config_audit", "false"),
    ("npm_config_fund", "false"),
    ("npm_config_update_notifier", "false"),
];

const PIP_ENV: &[(&str, &str)] = &[
    ("PIP_DISABLE_PIP_VERSION_CHECK", "1"),
    ("PIP_NO_INPUT", "1"),
    ("PYTHONNOUSERSITE", "1"),
    ("PYTHONDONTWRITEBYTECODE", "1"),
];

/// Names that can safely be a single argv element: never a flag, no whitespace or control
/// characters, conservative per-ecosystem character sets.
pub fn valid_package_name(eco: Ecosystem, name: &str) -> bool {
    if name.is_empty() || name.len() > 214 || name.starts_with(['-', '.', '_']) {
        return false;
    }
    match eco {
        Ecosystem::Npm => {
            let body = match name.strip_prefix('@') {
                Some(scoped) => match scoped.split_once('/') {
                    Some((scope, pkg)) if !scope.is_empty() && !pkg.is_empty() => {
                        return [scope, pkg].iter().all(|p| {
                            !p.starts_with(['-', '.', '_'])
                                && p.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
                        });
                    }
                    _ => return false,
                },
                None => name,
            };
            body.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
        }
        _ => {
            name.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
                && name.as_bytes()[0].is_ascii_alphanumeric()
        }
    }
}

/// A version that is safe as (part of) one argv element.
pub fn valid_version(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.as_bytes()[0].is_ascii_alphanumeric()
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+-!".contains(&b))
}

pub fn npm_install_exact(program: &Path, cwd: &Path, name: &str, version: &str) -> CommandSpec {
    let pkg = format!("{name}@{version}");
    spec(
        program,
        cwd,
        &["install", "--ignore-scripts", "--package-lock-only", &pkg],
        NPM_ENV,
    )
}

pub fn npm_update(program: &Path, cwd: &Path, name: &str) -> CommandSpec {
    spec(
        program,
        cwd,
        &["update", "--ignore-scripts", "--package-lock-only", name],
        NPM_ENV,
    )
}

/// Re-resolve the lockfile after a manifest edit (e.g. new `overrides`).
pub fn npm_relock(program: &Path, cwd: &Path) -> CommandSpec {
    spec(
        program,
        cwd,
        &["install", "--ignore-scripts", "--package-lock-only"],
        NPM_ENV,
    )
}

pub fn pnpm_add_exact(program: &Path, cwd: &Path, name: &str, version: &str) -> CommandSpec {
    let pkg = format!("{name}@{version}");
    spec(
        program,
        cwd,
        &["add", "--lockfile-only", "--ignore-scripts", &pkg],
        &[],
    )
}

pub fn pnpm_update(program: &Path, cwd: &Path, name: &str) -> CommandSpec {
    spec(
        program,
        cwd,
        &["update", "--lockfile-only", "--ignore-scripts", name],
        &[],
    )
}

pub fn pnpm_relock(program: &Path, cwd: &Path) -> CommandSpec {
    spec(
        program,
        cwd,
        &["install", "--lockfile-only", "--ignore-scripts"],
        &[],
    )
}

pub fn uv_lock_upgrade(program: &Path, cwd: &Path, name: &str) -> CommandSpec {
    spec(
        program,
        cwd,
        &["lock", "--no-build", "--upgrade-package", name],
        &[],
    )
}

pub fn uv_relock(program: &Path, cwd: &Path) -> CommandSpec {
    spec(program, cwd, &["lock", "--no-build"], &[])
}

/// `python -m pip install --only-binary :all: [--require-hashes] -r <requirements>`.
pub fn pip_install_requirements(
    python: &Path,
    cwd: &Path,
    requirements: &Path,
    require_hashes: bool,
) -> CommandSpec {
    let req = requirements.to_string_lossy().into_owned();
    let mut args = vec!["-m", "pip", "install", "--only-binary", ":all:"];
    if require_hashes {
        args.push("--require-hashes");
    }
    args.extend(["-r", &req]);
    let mut s = spec(python, cwd, &args, PIP_ENV);
    // keep a non-UTF-8 path lossless
    if let Some(last) = s.args.last_mut() {
        *last = requirements.as_os_str().to_owned();
    }
    s
}

/// `uv pip install --only-binary :all: -r <requirements>`.
pub fn uv_pip_install_requirements(program: &Path, cwd: &Path, requirements: &Path) -> CommandSpec {
    let mut s = spec(
        program,
        cwd,
        &["pip", "install", "--only-binary", ":all:", "-r", "REQ"],
        &[],
    );
    if let Some(last) = s.args.last_mut() {
        *last = requirements.as_os_str().to_owned();
    }
    s
}

/// The program each manager runs (resolved statically from `PATH` by the caller).
pub fn program_name(m: pkgw_model::Manager) -> Option<&'static str> {
    use pkgw_model::Manager::*;
    match m {
        Npm => Some("npm"),
        Pnpm => Some("pnpm"),
        Uv => Some("uv"),
        Pip => Some("python3"),
        Pipx => None,
    }
}

/// Sanitized argv for human display.
pub fn display_argv(s: &CommandSpec) -> Vec<String> {
    std::iter::once(s.program.as_os_str())
        .chain(s.args.iter().map(|a| a.as_os_str()))
        .map(|a| pkgw_sanitize::sanitize_os(a).into_owned())
        .collect()
}
