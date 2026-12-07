//! Static Python discovery. Invariant A: we NEVER run `python`, `pip list` or `pip show` —
//! a malicious wheel's `.pth`/`sitecustomize.py` would execute on interpreter start. Everything
//! here reads `*.dist-info/METADATA`, `RECORD`, `PKG-INFO`, `pyvenv.cfg` and receipts as text.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use pkgw_model::*;

use crate::Collector;
use crate::fsutil::*;
use crate::host::HostContext;

/// Read RFC 822-style headers (METADATA / PKG-INFO) up to the first blank line.
pub fn parse_core_metadata(text: &str) -> (Option<String>, Option<String>) {
    let mut name = None;
    let mut version = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            continue; // folded continuation of a previous header
        }
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "name" if name.is_none() => name = Some(v.trim().to_owned()),
                "version" if version.is_none() => version = Some(v.trim().to_owned()),
                _ => {}
            }
        }
    }
    (name, version)
}

/// `foo_bar-1.2.3.dist-info` → (`foo_bar`, `1.2.3`). Used only as a fallback.
fn split_dist_dir_name(stem: &str) -> Option<(String, String)> {
    let (n, v) = stem.split_once('-')?;
    let v = v.split('-').next()?; // egg-info may carry "-py3.11"
    Some((n.to_owned(), v.to_owned()))
}

/// Paths (relative to site-packages) listed in a RECORD file.
fn record_paths(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter_map(|l| {
        let first = if let Some(rest) = l.strip_prefix('"') {
            rest.split_once('"').map(|(p, _)| p)?
        } else {
            l.split(',').next()?
        };
        (!first.is_empty()).then_some(first)
    })
}

/// Owner recorded for the standard `_virtualenv.pth` written by venv creators.
pub const VENV_CREATOR_OWNER: &str = "(venv creator: virtualenv/uv)";

#[derive(Default)]
pub struct SiteScan {
    pub packages: Vec<(PackageKey, Evidence, RegistryOrigin)>,
    pub hooks: Vec<StartupHook>,
}

/// Locate site-packages dirs of a Python prefix (venv, pyenv version, conda env, uv tool…).
pub fn site_packages_dirs(ctx: &HostContext, prefix: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for lib in ["Lib", "lib"] {
        let win = prefix.join(lib).join("site-packages");
        if lib == "Lib" && is_real_dir(&win) {
            out.push(win);
        }
    }
    if let Ok(entries) = list_dir(ctx, &prefix.join("lib")) {
        for e in entries {
            let n = e.file_name();
            let n = n.to_string_lossy();
            if (n.starts_with("python") || n.starts_with("pypy")) && is_real_dir(&e.path()) {
                let sp = e.path().join("site-packages");
                if is_real_dir(&sp) {
                    out.push(sp);
                }
            }
        }
    }
    out.dedup();
    out
}

/// PEP 668 marker in the stdlib dir (`<prefix>/lib/pythonX.Y/EXTERNALLY-MANAGED`).
pub fn prefix_externally_managed(ctx: &HostContext, prefix: &Path) -> bool {
    if prefix.join("Lib").join("EXTERNALLY-MANAGED").is_file() {
        return true;
    }
    list_dir(ctx, &prefix.join("lib"))
        .unwrap_or_default()
        .iter()
        .any(|e| e.path().join("EXTERNALLY-MANAGED").is_file())
}

/// Statically inventory one site-packages directory.
pub fn scan_site_packages(ctx: &HostContext, dir: &Path, gaps: &mut Vec<CoverageGap>) -> SiteScan {
    let mut scan = SiteScan::default();
    let entries = match list_dir(ctx, dir) {
        Ok(e) => e,
        Err(g) => {
            gaps.push(g);
            return scan;
        }
    };
    // relative hook path → owning distribution (from RECORD)
    let mut hook_owner: HashMap<String, String> = HashMap::new();
    let mut hook_files: Vec<(PathBuf, StartupHookKind)> = Vec::new();

    for e in &entries {
        let path = e.path();
        let fname = e.file_name();
        let fname_s = fname.to_string_lossy();
        let Ok(ft) = e.file_type() else { continue };

        if ft.is_dir() && fname_s.ends_with(".dist-info") {
            let stem = &fname_s[..fname_s.len() - ".dist-info".len()];
            let meta_path = path.join("METADATA");
            let (mut name, mut version) = (None, None);
            match read_capped(ctx, &meta_path, MAX_SMALL_FILE_BYTES) {
                Ok(bytes) => {
                    // METADATA should be UTF-8; tolerate junk by lossy decoding of headers.
                    let text = String::from_utf8_lossy(&bytes);
                    (name, version) = parse_core_metadata(&text);
                }
                Err(g) => gaps.push(g),
            }
            if (name.is_none() || version.is_none())
                && let Some((n, v)) = split_dist_dir_name(stem)
            {
                name.get_or_insert(n);
                version.get_or_insert(v);
            }
            let (Some(name), Some(version)) = (name, version) else {
                gaps.push(parse_gap(&meta_path, "METADATA", "missing Name/Version"));
                continue;
            };
            if let Ok(rec) = read_capped(ctx, &path.join("RECORD"), MAX_FILE_BYTES) {
                let rec = String::from_utf8_lossy(&rec);
                for p in record_paths(&rec) {
                    let lower = p.to_ascii_lowercase();
                    if !p.contains('/')
                        && (lower.ends_with(".pth")
                            || lower == "sitecustomize.py"
                            || lower == "usercustomize.py")
                    {
                        hook_owner.insert(p.to_owned(), name.clone());
                    }
                }
            }
            // direct_url.json ⇒ installed from a URL/VCS/local path, not from an index.
            let origin = if path.join("direct_url.json").is_file() {
                RegistryOrigin::Private {
                    rule: Untrusted::new("direct_url.json (non-index install)".into()),
                }
            } else {
                RegistryOrigin::Unknown
            };
            scan.packages.push((
                PackageKey::new(Ecosystem::PyPI, &name, &version),
                Evidence::DistInfo {
                    metadata: meta_path.into(),
                },
                origin,
            ));
        } else if let Some(stem) = fname_s.strip_suffix(".egg-info") {
            let pkg_info = if ft.is_dir() {
                path.join("PKG-INFO")
            } else {
                path.clone()
            };
            let parsed = read_capped(ctx, &pkg_info, MAX_SMALL_FILE_BYTES)
                .map(|b| parse_core_metadata(&String::from_utf8_lossy(&b)));
            let (mut name, mut version) = parsed.unwrap_or_default();
            if let Some((n, v)) = split_dist_dir_name(stem) {
                name.get_or_insert(n);
                version.get_or_insert(v);
            }
            if let (Some(n), Some(v)) = (name, version) {
                scan.packages.push((
                    PackageKey::new(Ecosystem::PyPI, &n, &v),
                    Evidence::EggInfo {
                        pkg_info: pkg_info.into(),
                    },
                    RegistryOrigin::Unknown,
                ));
            }
        } else if ft.is_file() {
            let lower = fname_s.to_ascii_lowercase();
            if lower.ends_with(".pth") {
                hook_files.push((path, StartupHookKind::Pth));
            } else if lower == "sitecustomize.py" {
                hook_files.push((path, StartupHookKind::Sitecustomize));
            } else if lower == "usercustomize.py" {
                hook_files.push((path, StartupHookKind::Usercustomize));
            }
        }
    }

    for (path, kind) in hook_files {
        let rel = path
            .file_name()
            .map(|f| f.to_string_lossy().into_owned())
            .unwrap_or_default();
        let content = match kind {
            StartupHookKind::Pth => read_capped(ctx, &path, MAX_SMALL_FILE_BYTES)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).into_owned()),
            _ => None,
        };
        let executes_code = match (kind, &content) {
            (StartupHookKind::Pth, Some(c)) => c
                .lines()
                .any(|l| l.starts_with("import ") || l.starts_with("import\t")),
            _ => true, // sitecustomize/usercustomize always run; unreadable .pth: assume the worst
        };
        let mut owner = hook_owner.get(&rel).map(|o| Untrusted::new(o.clone()));
        // virtualenv and uv write `_virtualenv.pth` (exactly `import _virtualenv`) into every venv
        // they create. Recognise only that exact content; anything else stays unowned.
        if owner.is_none()
            && rel == "_virtualenv.pth"
            && content.as_deref().map(str::trim) == Some("import _virtualenv")
        {
            owner = Some(Untrusted::new(VENV_CREATOR_OWNER.into()));
        }
        scan.hooks.push(StartupHook {
            path: path.into(),
            kind,
            owner,
            executes_code,
        });
    }
    scan
}

/// Inventory a Python prefix as one environment: every site-packages under it.
/// `direct` names (from receipts) become `GlobalTool`; with `direct` given, others are transitive.
pub fn collect_prefix(
    ctx: &HostContext,
    out: &mut Collector,
    mut env: Environment,
    direct: Option<&BTreeSet<String>>,
) {
    let prefix = env.path.0.clone();
    env.externally_managed = env.externally_managed || prefix_externally_managed(ctx, &prefix);
    for sp in site_packages_dirs(ctx, &prefix) {
        let scan = scan_site_packages(ctx, &sp, &mut out.gaps);
        env.startup_hooks.extend(scan.hooks);
        for (key, evidence, origin) in scan.packages {
            let relation = match direct {
                Some(set) if set.contains(key.normalized.as_logic_str()) => Relation::GlobalTool,
                Some(_) => Relation::Transitive { paths: Vec::new() },
                None => Relation::Unknown,
            };
            out.packages.push(InstalledPackage {
                env: env.id.clone(),
                key,
                relation,
                evidence,
                origin,
            });
        }
    }
    out.environments.push(env);
}

/// Parse `pyvenv.cfg` for the interpreter version (`version`/`version_info`).
pub fn pyvenv_version(ctx: &HostContext, cfg: &Path) -> Option<String> {
    let text = read_string_capped(ctx, cfg, MAX_SMALL_FILE_BYTES).ok()?;
    text.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        matches!(k.trim(), "version" | "version_info").then(|| v.trim().to_owned())
    })
}

pub fn collect_venv(ctx: &HostContext, out: &mut Collector, venv_dir: &Path) {
    let env = Environment::new(EnvKind::Venv, Manager::Pip, venv_dir.into());
    // PEP 668 does not apply inside virtual environments.
    collect_prefix(ctx, out, env, None);
}

/// Direct requirement names recorded by `uv tool install` in `uv-receipt.toml`.
pub fn uv_receipt_requirements(ctx: &HostContext, tool_dir: &Path) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let Ok(text) = read_string_capped(ctx, &tool_dir.join("uv-receipt.toml"), MAX_SMALL_FILE_BYTES)
    else {
        return set;
    };
    if let Ok(v) = text.parse::<toml::Table>()
        && let Some(reqs) = v
            .get("tool")
            .and_then(|t| t.get("requirements"))
            .and_then(|r| r.as_array())
    {
        for r in reqs {
            let name = r
                .get("name")
                .and_then(|n| n.as_str())
                .or_else(|| r.as_str());
            if let Some(n) = name {
                // a bare string requirement may carry a specifier: "ruff>=0.5"
                let n = n
                    .split(|c: char| !(c.is_alphanumeric() || "-_.".contains(c)))
                    .next()
                    .unwrap_or(n);
                set.insert(pkgw_versions::normalize_name(Ecosystem::PyPI, n));
            }
        }
    }
    set
}

/// Main package of a pipx venv from `pipx_metadata.json`.
pub fn pipx_main_package(ctx: &HostContext, venv: &Path) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Ok(text) =
        read_string_capped(ctx, &venv.join("pipx_metadata.json"), MAX_SMALL_FILE_BYTES)
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&text)
    {
        if let Some(p) = v.pointer("/main_package/package").and_then(|p| p.as_str()) {
            set.insert(pkgw_versions::normalize_name(Ecosystem::PyPI, p));
        }
        if let Some(inj) = v.get("injected_packages").and_then(|i| i.as_object()) {
            for k in inj.keys() {
                set.insert(pkgw_versions::normalize_name(Ecosystem::PyPI, k));
            }
        }
    }
    set
}
