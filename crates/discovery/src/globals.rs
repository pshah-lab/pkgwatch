//! Workstation-wide global installs, located statically per OS. Nothing here runs `npm root -g`,
//! `pnpm root -g`, `uv tool dir` or any interpreter (decision D12): locations come from
//! environment variables, config files and documented defaults.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use pkgw_model::*;

use crate::Collector;
use crate::fsutil::*;
use crate::host::{HostContext, Os};
use crate::{node, python};

/// Directories owned by global-install discovery. The project walker prunes them so nothing
/// is double counted and caches/stores are never mistaken for installs.
pub fn owned_roots(ctx: &HostContext) -> Vec<PathBuf> {
    let mut v = vec![
        nvm_dir(ctx),
        fnm_dir(ctx),
        mise_dir(ctx),
        asdf_dir(ctx),
        pnpm_home(ctx),
        uv_tool_dir(ctx),
        uv_python_dir(ctx),
        pyenv_root(ctx),
    ];
    v.extend(pipx_venv_dirs(ctx));
    v.extend(conda_roots(ctx));
    v.extend(npm_prefixes(ctx).into_iter().map(|(p, _)| p));
    // caches and package stores that contain unpacked-but-not-installed packages
    match ctx.os {
        Os::Windows => {
            v.push(ctx.appdata());
            v.push(ctx.local_appdata());
        }
        Os::MacOs => {
            v.push(ctx.home_join("Library"));
            v.push(ctx.home_join(".cache"));
            v.push(ctx.home_join(".local"));
            v.push(ctx.home_join(".Trash"));
        }
        Os::Linux => {
            v.push(ctx.home_join(".cache"));
            v.push(ctx.home_join(".local"));
            v.push(ctx.xdg_data_home());
        }
    }
    for rel in [
        ".npm",
        ".pnpm-store",
        ".cargo",
        ".rustup",
        ".m2",
        ".gradle",
        "go/pkg",
        ".nvm",
        ".pyenv",
        ".asdf",
        ".conda",
    ] {
        v.push(ctx.home_join(rel));
    }
    if let Some(c) = ctx.var_path("XDG_CACHE_HOME") {
        v.push(c);
    }
    if let Some(s) = ctx
        .var_path("npm_config_cache")
        .or_else(|| ctx.var_path("NPM_CONFIG_CACHE"))
    {
        v.push(s);
    }
    v.sort();
    v.dedup();
    v
}

// ───────────── npm (+ version managers) ─────────────

fn npmrc_prefix(ctx: &HostContext) -> Option<PathBuf> {
    let text = read_string_capped(ctx, &ctx.home.join(".npmrc"), MAX_SMALL_FILE_BYTES).ok()?;
    text.lines().find_map(|l| {
        let (k, v) = l.split_once('=')?;
        if k.trim() != "prefix" {
            return None;
        }
        let v = v.trim().trim_matches('"');
        let v = v.replace("${HOME}", &ctx.home.to_string_lossy());
        Some(match v.strip_prefix("~/") {
            Some(rest) => ctx.home.join(rest),
            None => PathBuf::from(v),
        })
    })
}

/// (prefix, node_modules dir) of system / configured npm installs.
fn npm_prefixes(ctx: &HostContext) -> Vec<(PathBuf, PathBuf)> {
    let mut prefixes: Vec<PathBuf> = Vec::new();
    if let Some(p) = ctx
        .var_path("npm_config_prefix")
        .or_else(|| ctx.var_path("NPM_CONFIG_PREFIX"))
    {
        prefixes.push(p);
    }
    if let Some(p) = npmrc_prefix(ctx) {
        prefixes.push(p);
    }
    match ctx.os {
        Os::Windows => prefixes.push(ctx.appdata().join("npm")),
        Os::MacOs => {
            prefixes.push(ctx.sys("/usr/local"));
            prefixes.push(ctx.sys("/opt/homebrew"));
        }
        Os::Linux => {
            prefixes.push(ctx.sys("/usr/local"));
            prefixes.push(ctx.sys("/usr"));
        }
    }
    prefixes.dedup();
    prefixes
        .into_iter()
        .map(|p| {
            let nm = if ctx.os == Os::Windows {
                p.join("node_modules")
            } else {
                p.join("lib").join("node_modules")
            };
            (p, nm)
        })
        .collect()
}

fn nvm_dir(ctx: &HostContext) -> PathBuf {
    ctx.var_path("NVM_DIR")
        .unwrap_or_else(|| ctx.home_join(".nvm"))
}
fn fnm_dir(ctx: &HostContext) -> PathBuf {
    ctx.var_path("FNM_DIR").unwrap_or_else(|| match ctx.os {
        Os::Windows => ctx.appdata().join("fnm"),
        Os::MacOs => ctx.home_join("Library/Application Support/fnm"),
        Os::Linux => ctx.xdg_data_home().join("fnm"),
    })
}
fn mise_dir(ctx: &HostContext) -> PathBuf {
    ctx.var_path("MISE_DATA_DIR")
        .unwrap_or_else(|| match ctx.os {
            Os::Windows => ctx.local_appdata().join("mise"),
            _ => ctx.xdg_data_home().join("mise"),
        })
}
fn asdf_dir(ctx: &HostContext) -> PathBuf {
    ctx.var_path("ASDF_DATA_DIR")
        .unwrap_or_else(|| ctx.home_join(".asdf"))
}
fn nvm_windows_dir(ctx: &HostContext) -> PathBuf {
    ctx.var_path("NVM_HOME")
        .unwrap_or_else(|| ctx.appdata().join("nvm"))
}

struct NodeInstall {
    source: RuntimeSource,
    version: Option<String>,
    root: PathBuf,
    node_modules: PathBuf,
    bin: PathBuf,
}

fn versions_under(ctx: &HostContext, dir: &Path, out: &mut Collector) -> Vec<(String, PathBuf)> {
    match list_dir(ctx, dir) {
        Ok(es) => es
            .into_iter()
            .filter(|e| is_real_dir(&e.path())) // version aliases are symlinks: skip
            .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
            .collect(),
        Err(g) => {
            out.gaps.push(g);
            Vec::new()
        }
    }
}

fn node_installs(ctx: &HostContext, out: &mut Collector) -> Vec<NodeInstall> {
    let win = ctx.os == Os::Windows;
    let layout = |root: &Path| -> (PathBuf, PathBuf) {
        if win {
            (root.join("node_modules"), root.to_path_buf())
        } else {
            (root.join("lib/node_modules"), root.join("bin"))
        }
    };
    let mut v = Vec::new();
    for (prefix, nm) in npm_prefixes(ctx) {
        let bin = if win {
            prefix.clone()
        } else {
            prefix.join("bin")
        };
        v.push(NodeInstall {
            source: RuntimeSource::System,
            version: None,
            root: prefix,
            node_modules: nm,
            bin,
        });
    }
    let mut managed = |source, base: PathBuf, sub: &str| {
        for (ver, dir) in versions_under(ctx, &base, out) {
            let root = if sub.is_empty() { dir } else { dir.join(sub) };
            let (nm, bin) = layout(&root);
            v.push(NodeInstall {
                source,
                version: Some(ver),
                root,
                node_modules: nm,
                bin,
            });
        }
    };
    managed(RuntimeSource::Nvm, nvm_dir(ctx).join("versions/node"), "");
    managed(
        RuntimeSource::Fnm,
        fnm_dir(ctx).join("node-versions"),
        "installation",
    );
    managed(RuntimeSource::Mise, mise_dir(ctx).join("installs/node"), "");
    managed(
        RuntimeSource::Asdf,
        asdf_dir(ctx).join("installs/nodejs"),
        "",
    );
    if win {
        managed(RuntimeSource::NvmWindows, nvm_windows_dir(ctx), "");
    }
    v
}

pub fn collect_npm_globals(ctx: &HostContext, out: &mut Collector) {
    // nvm-windows activates a version through a symlink (NVM_SYMLINK); read_link is static.
    let nvmw_active = ctx
        .var_path("NVM_SYMLINK")
        .and_then(|l| std::fs::read_link(l).ok());
    for inst in node_installs(ctx, out) {
        if !is_real_dir(&inst.node_modules) {
            continue;
        }
        let active = ctx.on_path(&inst.bin) || nvmw_active.as_deref() == Some(inst.root.as_path());
        let runtime = RuntimeRef {
            source: inst.source,
            version: inst.version.map(Untrusted::new),
            root: inst.root.as_path().into(),
        };
        let env = Environment::new(
            EnvKind::NpmGlobal { runtime, active },
            Manager::Npm,
            inst.node_modules.as_path().into(),
        );
        node::scan_node_modules(ctx, out, &env.id, &inst.node_modules, Relation::GlobalTool);
        out.environments.push(env);
    }
}

// ───────────── pnpm ─────────────

pub fn pnpm_home(ctx: &HostContext) -> PathBuf {
    ctx.var_path("PNPM_HOME").unwrap_or_else(|| match ctx.os {
        Os::Windows => ctx.local_appdata().join("pnpm"),
        Os::MacOs => ctx.home_join("Library/pnpm"),
        Os::Linux => ctx.xdg_data_home().join("pnpm"),
    })
}

/// pnpm global install groups live in `$PNPM_HOME/global/<n>/` (one package.json + lockfile
/// each). The content-addressable store (`$PNPM_HOME/store`, `storeDir`) holds deduplicated
/// historical blobs and is NEVER treated as installed.
pub fn collect_pnpm_globals(ctx: &HostContext, out: &mut Collector) {
    let global = pnpm_home(ctx).join("global");
    let groups: Vec<PathBuf> = match list_dir(ctx, &global) {
        Ok(es) => es
            .into_iter()
            .map(|e| e.path())
            .filter(|p| is_real_dir(p))
            .collect(),
        Err(g) => {
            out.gaps.push(g);
            return;
        }
    };
    for group in groups {
        let lock = group.join("pnpm-lock.yaml");
        if !lock.is_file() {
            continue;
        }
        let mut env = Environment::new(
            EnvKind::PnpmGlobalGroup,
            Manager::Pnpm,
            group.as_path().into(),
        );
        env.manifest = Some(group.join("package.json").into());
        crate::project::parse_pnpm_lock_into(ctx, out, &mut env, &lock, true);
        out.environments.push(env);
    }
}

// ───────────── uv ─────────────

pub fn uv_tool_dir(ctx: &HostContext) -> PathBuf {
    ctx.var_path("UV_TOOL_DIR").unwrap_or_else(|| match ctx.os {
        Os::Windows => ctx.appdata().join("uv/data/tools"),
        _ => ctx.xdg_data_home().join("uv/tools"),
    })
}
pub fn uv_python_dir(ctx: &HostContext) -> PathBuf {
    ctx.var_path("UV_PYTHON_INSTALL_DIR")
        .unwrap_or_else(|| match ctx.os {
            Os::Windows => ctx.appdata().join("uv/data/python"),
            _ => ctx.xdg_data_home().join("uv/python"),
        })
}

pub fn collect_uv(ctx: &HostContext, out: &mut Collector) {
    for e in list_dir(ctx, &uv_tool_dir(ctx)).unwrap_or_else(|g| {
        out.gaps.push(g);
        Vec::new()
    }) {
        let dir = e.path();
        if !is_real_dir(&dir) || e.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let tool = e.file_name().to_string_lossy().into_owned();
        let direct = python::uv_receipt_requirements(ctx, &dir);
        let env = Environment::new(
            EnvKind::UvTool {
                tool: Untrusted::new(tool),
            },
            Manager::Uv,
            dir.as_path().into(),
        );
        python::collect_prefix(ctx, out, env, Some(&direct));
    }
    for e in list_dir(ctx, &uv_python_dir(ctx)).unwrap_or_else(|g| {
        out.gaps.push(g);
        Vec::new()
    }) {
        let dir = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        if !is_real_dir(&dir) || name.starts_with('.') {
            continue;
        }
        // cpython-3.12.7-linux-x86_64-gnu
        let version = name.split('-').nth(1).map(|v| Untrusted::new(v.to_owned()));
        let runtime = RuntimeRef {
            source: RuntimeSource::UvManaged,
            version,
            root: dir.as_path().into(),
        };
        let env = Environment::new(
            EnvKind::UvManagedPython { runtime },
            Manager::Uv,
            dir.as_path().into(),
        );
        python::collect_prefix(ctx, out, env, None);
    }
}

// ───────────── pip / pipx / pyenv / conda ─────────────

fn pipx_venv_dirs(ctx: &HostContext) -> Vec<PathBuf> {
    if let Some(h) = ctx.var_path("PIPX_HOME") {
        return vec![h.join("venvs")];
    }
    let mut v = vec![ctx.home_join(".local/pipx/venvs")];
    match ctx.os {
        Os::Windows => {
            v.push(ctx.home_join("pipx/venvs"));
            v.push(ctx.local_appdata().join("pipx/pipx/venvs"));
        }
        Os::MacOs => v.push(ctx.home_join("Library/Application Support/pipx/venvs")),
        Os::Linux => v.push(ctx.xdg_data_home().join("pipx/venvs")),
    }
    v
}

fn pyenv_root(ctx: &HostContext) -> PathBuf {
    ctx.var_path("PYENV_ROOT").unwrap_or_else(|| match ctx.os {
        Os::Windows => ctx.home_join(".pyenv/pyenv-win"),
        _ => ctx.home_join(".pyenv"),
    })
}

fn conda_roots(ctx: &HostContext) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = [
        "miniconda3",
        "anaconda3",
        "miniforge3",
        "mambaforge",
        "micromamba",
        "opt/miniconda3",
        "opt/anaconda3",
    ]
    .iter()
    .map(|r| ctx.home_join(r))
    .collect();
    v.push(ctx.home_join(".conda"));
    v
}

/// Python X.Y versions of user site dirs, mapped to the site-packages path.
fn user_sites(ctx: &HostContext, out: &mut Collector) -> Vec<(String, PathBuf)> {
    let mut v = Vec::new();
    let userbase = ctx.var_path("PYTHONUSERBASE");
    match ctx.os {
        Os::Windows => {
            let base = userbase.unwrap_or_else(|| ctx.appdata().join("Python"));
            for (name, dir) in versions_under(ctx, &base, out) {
                if let Some(xy) = name.strip_prefix("Python") {
                    v.push((xy.to_owned(), dir.join("site-packages")));
                }
            }
        }
        Os::MacOs | Os::Linux => {
            let base = userbase.clone().unwrap_or_else(|| ctx.home_join(".local"));
            for (name, dir) in versions_under(ctx, &base.join("lib"), out) {
                if let Some(xy) = name.strip_prefix("python") {
                    v.push((xy.to_owned(), dir.join("site-packages")));
                }
            }
            if ctx.os == Os::MacOs && userbase.is_none() {
                for (xy, dir) in versions_under(ctx, &ctx.home_join("Library/Python"), out) {
                    v.push((xy, dir.join("lib/python/site-packages")));
                }
            }
        }
    }
    v.retain(|(_, sp)| is_real_dir(sp));
    v
}

pub fn collect_python_globals(ctx: &HostContext, out: &mut Collector) {
    for (xy, sp) in user_sites(ctx, out) {
        let mut env = Environment::new(
            EnvKind::UserSite {
                python: Untrusted::new(xy.clone()),
            },
            Manager::Pip,
            sp.as_path().into(),
        );
        // The user site belongs to a base interpreter; PEP 668 is declared next to its stdlib.
        env.externally_managed = ctx.os != Os::Windows
            && (ctx
                .sys(&format!("/usr/lib/python{xy}/EXTERNALLY-MANAGED"))
                .is_file()
                || ctx
                    .sys(&format!("/usr/local/lib/python{xy}/EXTERNALLY-MANAGED"))
                    .is_file());
        let scan = python::scan_site_packages(ctx, &sp, &mut out.gaps);
        env.startup_hooks = scan.hooks;
        for (key, evidence, origin) in scan.packages {
            out.packages.push(InstalledPackage {
                env: env.id.clone(),
                key,
                relation: Relation::Unknown,
                evidence,
                origin,
            });
        }
        out.environments.push(env);
    }
    for venvs in pipx_venv_dirs(ctx) {
        for e in list_dir(ctx, &venvs).unwrap_or_else(|g| {
            out.gaps.push(g);
            Vec::new()
        }) {
            let dir = e.path();
            if !is_real_dir(&dir) {
                continue;
            }
            let app = e.file_name().to_string_lossy().into_owned();
            let direct = python::pipx_main_package(ctx, &dir);
            let env = Environment::new(
                EnvKind::PipxVenv {
                    app: Untrusted::new(app),
                },
                Manager::Pipx,
                dir.as_path().into(),
            );
            python::collect_prefix(ctx, out, env, Some(&direct));
        }
    }
    for (ver, dir) in versions_under(ctx, &pyenv_root(ctx).join("versions"), out) {
        let runtime = RuntimeRef {
            source: RuntimeSource::Pyenv,
            version: Some(Untrusted::new(ver)),
            root: dir.as_path().into(),
        };
        let env = Environment::new(
            EnvKind::RuntimeSite { runtime },
            Manager::Pip,
            dir.as_path().into(),
        );
        python::collect_prefix(ctx, out, env, None);
    }
    let mut prefixes: BTreeSet<PathBuf> = BTreeSet::new();
    for root in conda_roots(ctx) {
        if is_real_dir(&root.join("conda-meta")) {
            prefixes.insert(root.clone());
        }
        for (_, env_dir) in versions_under(ctx, &root.join("envs"), out) {
            prefixes.insert(env_dir);
        }
    }
    for p in prefixes {
        let runtime = RuntimeRef {
            source: RuntimeSource::Conda,
            version: None,
            root: p.as_path().into(),
        };
        let env = Environment::new(
            EnvKind::RuntimeSite { runtime },
            Manager::Pip,
            p.as_path().into(),
        );
        python::collect_prefix(ctx, out, env, None);
    }
}
