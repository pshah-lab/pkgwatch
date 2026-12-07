//! Installed `node_modules` trees (npm globals, lockfile-less projects): read `package.json`
//! files only. Lifecycle scripts are never run; symlinked packages (`npm link`) are not followed.

use std::path::Path;

use pkgw_model::*;

use crate::Collector;
use crate::fsutil::*;
use crate::host::HostContext;

const MAX_NESTING: usize = 32;

/// Read `name`/`version` from a package.json.
pub fn read_package_json(ctx: &HostContext, path: &Path) -> Result<(String, String), CoverageGap> {
    let text = read_string_capped(ctx, path, MAX_SMALL_FILE_BYTES)?;
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| parse_gap(path, "package.json", e.to_string()))?;
    let name = v.get("name").and_then(|n| n.as_str());
    let version = v.get("version").and_then(|n| n.as_str());
    match (name, version) {
        (Some(n), Some(v)) => Ok((n.to_owned(), v.to_owned())),
        _ => Err(parse_gap(path, "package.json", "missing name/version")),
    }
}

/// Package directories directly inside a node_modules dir (expanding `@scope/`).
fn package_dirs(ctx: &HostContext, nm: &Path, out: &mut Collector) -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    let entries = match list_dir(ctx, nm) {
        Ok(e) => e,
        Err(g) => {
            out.gaps.push(g);
            return dirs;
        }
    };
    for e in entries {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') {
            continue; // .bin, .package-lock.json, .pnpm, .cache
        }
        let p = e.path();
        if is_symlink(&p) {
            out.gaps.push(CoverageGap {
                path: p.as_path().into(),
                reason: GapReason::SymlinkSkipped,
                os_error: None,
                detail: Untrusted::new("linked package (npm link / workspace) not followed".into()),
            });
            continue;
        }
        if !is_real_dir(&p) {
            continue;
        }
        if name.starts_with('@') {
            for se in list_dir(ctx, &p).unwrap_or_default() {
                let sp = se.path();
                if is_symlink(&sp) {
                    out.gaps.push(CoverageGap {
                        path: sp.as_path().into(),
                        reason: GapReason::SymlinkSkipped,
                        os_error: None,
                        detail: Untrusted::new("linked package not followed".into()),
                    });
                } else if is_real_dir(&sp) {
                    dirs.push(sp);
                }
            }
        } else {
            dirs.push(p);
        }
    }
    dirs
}

/// Walk a node_modules tree. Top-level packages get `top_relation`; nested ones are transitive
/// with the nesting chain as their dependency path.
pub fn scan_node_modules(
    ctx: &HostContext,
    out: &mut Collector,
    env: &EnvId,
    nm: &Path,
    top_relation: Relation,
) {
    walk(ctx, out, env, nm, &top_relation, &mut Vec::new());
}

fn walk(
    ctx: &HostContext,
    out: &mut Collector,
    env: &EnvId,
    nm: &Path,
    top: &Relation,
    chain: &mut Vec<ChainLink>,
) {
    if chain.len() > MAX_NESTING {
        out.gaps.push(CoverageGap {
            path: nm.into(),
            reason: GapReason::DepthLimit,
            os_error: None,
            detail: Untrusted::new(format!("node_modules nesting deeper than {MAX_NESTING}")),
        });
        return;
    }
    for dir in package_dirs(ctx, nm, out) {
        let pj = dir.join("package.json");
        let (name, version) = match read_package_json(ctx, &pj) {
            Ok(nv) => nv,
            Err(g) => {
                out.gaps.push(g);
                continue;
            }
        };
        let relation = if chain.is_empty() {
            top.clone()
        } else {
            Relation::Transitive {
                paths: vec![chain.clone()],
            }
        };
        out.packages.push(InstalledPackage {
            env: env.clone(),
            key: PackageKey::new(Ecosystem::Npm, &name, &version),
            relation,
            evidence: Evidence::PackageJson { path: pj.into() },
            origin: RegistryOrigin::Unknown,
        });
        let nested = dir.join("node_modules");
        if is_real_dir(&nested) {
            chain.push(ChainLink {
                name: name.into(),
                version: version.into(),
            });
            walk(ctx, out, env, &nested, top, chain);
            chain.pop();
        }
    }
}
