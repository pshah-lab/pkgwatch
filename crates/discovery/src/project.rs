//! Turn a lockfile (or venv / node_modules tree) found by the walker into an environment.

use std::path::Path;

use pkgw_model::*;

use crate::Collector;
use crate::fsutil::*;
use crate::host::HostContext;
use crate::lockfiles::{self, pnpm::PnpmError};

type Rows = Vec<(PackageKey, Relation, RegistryOrigin, String)>;

fn push_rows(out: &mut Collector, env: &Environment, lock: &Path, rows: Rows) {
    for (key, relation, origin, lock_key) in rows {
        out.packages.push(InstalledPackage {
            env: env.id.clone(),
            key,
            relation,
            evidence: Evidence::LockEntry {
                lockfile: lock.into(),
                key: Untrusted::new(lock_key),
            },
            origin,
        });
    }
}

fn lockref(lock: &Path, format: LockFormat, bytes: &[u8]) -> LockfileRef {
    LockfileRef {
        path: lock.into(),
        format,
        sha256: Digest::of(bytes),
    }
}

/// `global_group`: direct deps of a pnpm global group are global tools.
pub fn parse_pnpm_lock_into(
    ctx: &HostContext,
    out: &mut Collector,
    env: &mut Environment,
    lock: &Path,
    global_group: bool,
) {
    let bytes = match read_capped(ctx, lock, MAX_FILE_BYTES) {
        Ok(b) => b,
        Err(g) => return out.gaps.push(g),
    };
    let text = String::from_utf8_lossy(&bytes);
    match lockfiles::pnpm::parse(&text) {
        Ok(p) => {
            env.lockfile = Some(lockref(lock, p.format, &bytes));
            let rows = p
                .packages
                .into_iter()
                .map(|(k, r, o, id)| {
                    let r = if global_group && r == Relation::Direct {
                        Relation::GlobalTool
                    } else {
                        r
                    };
                    (k, r, o, id)
                })
                .collect();
            push_rows(out, env, lock, rows);
        }
        Err(PnpmError::Unsupported(v)) => out.gaps.push(CoverageGap {
            path: lock.into(),
            reason: GapReason::UnsupportedLockVersion {
                found: Untrusted::new(v),
            },
            os_error: None,
            detail: Untrusted::new("pnpm lockfileVersion not supported by this build".into()),
        }),
        Err(PnpmError::Parse(e)) => out.gaps.push(parse_gap(lock, "pnpm-lock.yaml", e)),
    }
}

pub fn collect_npm_project(ctx: &HostContext, out: &mut Collector, lock: &Path) {
    let dir = lock.parent().unwrap_or(lock);
    let bytes = match read_capped(ctx, lock, MAX_FILE_BYTES) {
        Ok(b) => b,
        Err(g) => return out.gaps.push(g),
    };
    let manifest = dir.join("package.json");
    let direct = read_string_capped(ctx, &manifest, MAX_SMALL_FILE_BYTES)
        .ok()
        .map(|t| lockfiles::npm::manifest_direct_deps(&t));
    let mut env = Environment::new(EnvKind::NpmProject, Manager::Npm, dir.into());
    if manifest.is_file() {
        env.manifest = Some(manifest.into());
    }
    match lockfiles::npm::parse(&String::from_utf8_lossy(&bytes), direct.as_ref()) {
        Ok(p) => {
            env.lockfile = Some(lockref(lock, p.format, &bytes));
            push_rows(out, &env, lock, p.packages);
            out.environments.push(env);
        }
        Err(e) => out.gaps.push(parse_gap(lock, "package-lock.json", e)),
    }
}

pub fn collect_pnpm_project(ctx: &HostContext, out: &mut Collector, lock: &Path) {
    let dir = lock.parent().unwrap_or(lock);
    let mut env = Environment::new(EnvKind::PnpmProject, Manager::Pnpm, dir.into());
    let manifest = dir.join("package.json");
    if manifest.is_file() {
        env.manifest = Some(manifest.into());
    }
    parse_pnpm_lock_into(ctx, out, &mut env, lock, false);
    if env.lockfile.is_some() {
        out.environments.push(env);
    }
}

pub fn collect_uv_project(ctx: &HostContext, out: &mut Collector, lock: &Path) {
    let dir = lock.parent().unwrap_or(lock);
    let bytes = match read_capped(ctx, lock, MAX_FILE_BYTES) {
        Ok(b) => b,
        Err(g) => return out.gaps.push(g),
    };
    match lockfiles::uv::parse(&String::from_utf8_lossy(&bytes)) {
        Ok(p) => {
            let mut env = Environment::new(EnvKind::UvProject, Manager::Uv, dir.into());
            let manifest = dir.join("pyproject.toml");
            if manifest.is_file() {
                env.manifest = Some(manifest.into());
            }
            env.lockfile = Some(lockref(lock, p.format, &bytes));
            push_rows(out, &env, lock, p.packages);
            out.environments.push(env);
        }
        Err(e) => out.gaps.push(parse_gap(lock, "uv.lock", e)),
    }
}

pub fn collect_pylock(ctx: &HostContext, out: &mut Collector, lock: &Path) {
    let dir = lock.parent().unwrap_or(lock);
    let bytes = match read_capped(ctx, lock, MAX_FILE_BYTES) {
        Ok(b) => b,
        Err(g) => return out.gaps.push(g),
    };
    match lockfiles::pylock::parse(&String::from_utf8_lossy(&bytes)) {
        Ok(rows) => {
            // one env per lock file: pylock.dev.toml and pylock.toml are distinct sets
            let mut env = Environment::new(EnvKind::PipProject, Manager::Pip, lock.into());
            env.path = dir.into();
            env.id = EnvId(stable_id(&[
                b"pip_project",
                &NativePath::from(lock).to_native_bytes(),
            ]));
            env.lockfile = Some(lockref(lock, LockFormat::Pylock, &bytes));
            push_rows(out, &env, lock, rows);
            out.environments.push(env);
        }
        Err(e) => out.gaps.push(parse_gap(lock, "pylock.toml", e)),
    }
}

pub fn collect_requirements(ctx: &HostContext, out: &mut Collector, file: &Path) {
    let dir = file.parent().unwrap_or(file);
    let bytes = match read_capped(ctx, file, MAX_FILE_BYTES) {
        Ok(b) => b,
        Err(g) => return out.gaps.push(g),
    };
    let p = lockfiles::requirements::parse(&String::from_utf8_lossy(&bytes));
    if p.packages.is_empty() {
        return; // unpinned requirements describe nothing installed
    }
    let mut env = Environment::new(EnvKind::PipProject, Manager::Pip, dir.into());
    env.id = EnvId(stable_id(&[
        b"pip_project",
        &NativePath::from(file).to_native_bytes(),
    ]));
    env.lockfile = Some(lockref(
        file,
        LockFormat::RequirementsTxt { hashed: p.hashed },
        &bytes,
    ));
    push_rows(out, &env, file, p.packages);
    out.environments.push(env);
}

pub fn collect_node_modules_tree(ctx: &HostContext, out: &mut Collector, nm: &Path) {
    let env = Environment::new(EnvKind::NodeModulesTree, Manager::Npm, nm.into());
    crate::node::scan_node_modules(ctx, out, &env.id, nm, Relation::Unknown);
    out.environments.push(env);
}
