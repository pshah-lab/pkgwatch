//! End-to-end discovery over synthetic home directories (built per test in a temp dir).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use pkgw_discovery::*;
use pkgw_model::*;

struct Fx {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    sys: PathBuf,
}

impl Fx {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home/user");
        let sys = tmp.path().join("sysroot");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&sys).unwrap();
        Fx {
            _tmp: tmp,
            home,
            sys,
        }
    }
    fn h(&self, rel: &str) -> PathBuf {
        self.home.join(rel)
    }
    fn ctx(&self, os: Os, env: &[(&str, OsString)]) -> HostContext {
        HostContext {
            os,
            home: self.home.clone(),
            sys_root: self.sys.clone(),
            env: env
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect::<BTreeMap<_, _>>(),
        }
    }
}

fn write(p: &Path, content: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

fn npm_pkg(nm: &Path, name: &str, version: &str) -> PathBuf {
    let dir = nm.join(name);
    write(
        &dir.join("package.json"),
        &format!(
            r#"{{"name":"{name}","version":"{version}","scripts":{{"postinstall":"touch /tmp/pwned"}}}}"#
        ),
    );
    dir
}

fn dist_info(site: &Path, name: &str, version: &str, record_extra: &[&str]) {
    let di = site.join(format!("{}-{version}.dist-info", name.replace('-', "_")));
    write(
        &di.join("METADATA"),
        &format!(
            "Metadata-Version: 2.1\nName: {name}\nVersion: {version}\nSummary: x\n\nlong description\nVersion: 9.9.9\n"
        ),
    );
    let mut rec = format!("{}/__init__.py,sha256=x,1\n", name.replace('-', "_"));
    for r in record_extra {
        rec.push_str(&format!("{r},sha256=x,1\n"));
    }
    write(&di.join("RECORD"), &rec);
}

fn pkgs_in<'a>(r: &'a DiscoveryReport, kind: &str) -> Vec<&'a InstalledPackage> {
    let ids: Vec<&EnvId> = r
        .environments
        .iter()
        .filter(|e| e.kind.tag() == kind)
        .map(|e| &e.id)
        .collect();
    r.packages
        .iter()
        .filter(|p| ids.contains(&&p.env))
        .collect()
}

fn has(r: &DiscoveryReport, kind: &str, name: &str, version: &str) -> bool {
    pkgs_in(r, kind)
        .iter()
        .any(|p| p.key.name.as_logic_str() == name && p.key.version.as_logic_str() == version)
}

fn all_names(r: &DiscoveryReport) -> Vec<String> {
    r.packages
        .iter()
        .map(|p| {
            format!(
                "{}@{}",
                p.key.name.as_logic_str(),
                p.key.version.as_logic_str()
            )
        })
        .collect()
}

fn linux_home(fx: &Fx) {
    // nvm: two Node versions, v22 active via PATH; stale global tool hides in v18
    let nm18 = fx.h(".nvm/versions/node/v18.20.0/lib/node_modules");
    let eslint = npm_pkg(&nm18, "eslint", "8.0.0");
    npm_pkg(&eslint.join("node_modules"), "minimist", "1.2.0");
    npm_pkg(&nm18, "@vue/cli", "5.0.0");
    npm_pkg(
        &fx.h(".nvm/versions/node/v22.11.0/lib/node_modules"),
        "npm",
        "10.9.0",
    );
    // system npm prefix
    npm_pkg(
        &fx.sys.join("usr/local/lib/node_modules"),
        "corepack",
        "0.29.0",
    );
    // pnpm global group + a content-addressable store full of decoys
    let g = fx.h(".local/share/pnpm/global/5");
    write(
        &g.join("package.json"),
        r#"{"dependencies":{"lodash":"4.17.11"}}"#,
    );
    write(
        &g.join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: 4.17.11\n        version: 4.17.11\npackages:\n  lodash@4.17.11:\n    resolution: {integrity: sha512-x}\nsnapshots:\n  lodash@4.17.11: {}\n",
    );
    npm_pkg(
        &fx.h(".local/share/pnpm/store/v10/files/00"),
        "store-decoy",
        "6.6.6",
    );
    // uv tool + uv-managed python
    let ruff = fx.h(".local/share/uv/tools/ruff");
    write(
        &ruff.join("uv-receipt.toml"),
        "[tool]\nrequirements = [{ name = \"ruff\" }]\n",
    );
    dist_info(
        &ruff.join("lib/python3.12/site-packages"),
        "ruff",
        "0.1.0",
        &[],
    );
    dist_info(
        &ruff.join("lib/python3.12/site-packages"),
        "colorama",
        "0.4.0",
        &[],
    );
    dist_info(
        &fx.h(
            ".local/share/uv/python/cpython-3.12.7-linux-x86_64-gnu/lib/python3.12/site-packages",
        ),
        "pip",
        "24.0",
        &[],
    );
    // pipx
    let httpie = fx.h(".local/share/pipx/venvs/httpie");
    write(
        &httpie.join("pipx_metadata.json"),
        r#"{"main_package":{"package":"httpie"},"injected_packages":{}}"#,
    );
    dist_info(
        &httpie.join("lib/python3.11/site-packages"),
        "httpie",
        "2.0.0",
        &[],
    );
    dist_info(
        &httpie.join("lib/python3.11/site-packages"),
        "requests",
        "2.20.0",
        &[],
    );
    // user site of a Debian-style PEP 668 system python
    dist_info(
        &fx.h(".local/lib/python3.12/site-packages"),
        "requests",
        "2.25.0",
        &[],
    );
    write(
        &fx.sys.join("usr/lib/python3.12/EXTERNALLY-MANAGED"),
        "[externally-managed]\n",
    );
    // caches that contain unpacked-but-not-installed packages
    dist_info(&fx.h(".cache/uv/archive-v0/abc"), "cache-decoy", "1.0", &[]);
    npm_pkg(&fx.h(".npm/_cacache/tmp"), "npm-cache-decoy", "1.0.0");
    // a project with npm lock + .venv + uv.lock
    let app = fx.h("code/app");
    write(
        &app.join("package.json"),
        r#"{"dependencies":{"lodash":"4.17.20"}}"#,
    );
    write(
        &app.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.20"}},"node_modules/lodash":{"version":"4.17.20","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz"}}}"#,
    );
    npm_pkg(
        &app.join("node_modules"),
        "pruned-because-lockfile",
        "1.0.0",
    );
    write(
        &app.join(".venv/pyvenv.cfg"),
        "home = /usr/bin\nversion = 3.12.3\n",
    );
    dist_info(
        &app.join(".venv/lib/python3.12/site-packages"),
        "jinja2",
        "2.11.2",
        &[],
    );
    write(&app.join(".git/config"), "");
    npm_pkg(&app.join(".git/node_modules"), "git-decoy", "1.0.0");
    // yarn project: no lockfile we parse → installed tree is inventoried
    write(&fx.h("code/yarnproj/yarn.lock"), "");
    npm_pkg(&fx.h("code/yarnproj/node_modules"), "left-pad", "1.3.0");
}

#[test]
fn linux_workstation_inventory() {
    let fx = Fx::new();
    linux_home(&fx);
    let path = std::env::join_paths([
        fx.h(".nvm/versions/node/v22.11.0/bin"),
        fx.sys.join("usr/bin"),
    ])
    .unwrap();
    let ctx = fx.ctx(Os::Linux, &[("PATH", path)]);
    let r = discover(
        &ctx,
        &DiscoveryOptions {
            roots: vec![fx.home.clone()],
            ..Default::default()
        },
    );
    let names = all_names(&r);

    // npm globals incl. inactive Node versions and nested deps
    assert!(has(&r, "npm_global", "eslint", "8.0.0"), "{names:?}");
    assert!(has(&r, "npm_global", "minimist", "1.2.0"));
    assert!(has(&r, "npm_global", "@vue/cli", "5.0.0"));
    assert!(has(&r, "npm_global", "corepack", "0.29.0"));
    let actives: Vec<(String, bool)> = r
        .environments
        .iter()
        .filter_map(|e| match &e.kind {
            EnvKind::NpmGlobal { runtime, active } => Some((
                runtime
                    .version
                    .as_ref()
                    .map(|v| v.as_logic_str().to_owned())
                    .unwrap_or_default(),
                *active,
            )),
            _ => None,
        })
        .collect();
    assert!(actives.contains(&("v18.20.0".into(), false)), "{actives:?}");
    assert!(actives.contains(&("v22.11.0".into(), true)), "{actives:?}");
    let minimist = pkgs_in(&r, "npm_global")
        .into_iter()
        .find(|p| p.key.name.as_logic_str() == "minimist")
        .unwrap();
    assert!(
        matches!(&minimist.relation, Relation::Transitive { paths } if paths[0][0].name.as_logic_str() == "eslint")
    );

    // pnpm global group, never the store
    assert!(has(&r, "pnpm_global_group", "lodash", "4.17.11"));
    let pnpm_lodash = pkgs_in(&r, "pnpm_global_group")[0];
    assert_eq!(pnpm_lodash.relation, Relation::GlobalTool);
    assert!(
        !names.iter().any(|n| n.contains("decoy")),
        "store/cache/.git content leaked: {names:?}"
    );

    // uv
    let ruff: Vec<_> = pkgs_in(&r, "uv_tool");
    assert!(
        ruff.iter()
            .any(|p| p.key.name.as_logic_str() == "ruff" && p.relation == Relation::GlobalTool)
    );
    assert!(ruff.iter().any(|p| p.key.name.as_logic_str() == "colorama"
        && matches!(p.relation, Relation::Transitive { .. })));
    assert!(has(&r, "uv_managed_python", "pip", "24.0"));
    // pipx
    assert!(
        pkgs_in(&r, "pipx_venv")
            .iter()
            .any(|p| p.key.name.as_logic_str() == "httpie" && p.relation == Relation::GlobalTool)
    );
    assert!(has(&r, "pipx_venv", "requests", "2.20.0"));
    // user site + PEP 668
    assert!(has(&r, "user_site", "requests", "2.25.0"));
    assert!(
        r.environments
            .iter()
            .find(|e| e.kind.tag() == "user_site")
            .unwrap()
            .externally_managed
    );
    // METADATA body must not override the header Version
    assert!(!names.contains(&"requests@9.9.9".to_string()));

    // projects
    assert!(has(&r, "npm_project", "lodash", "4.17.20"));
    assert!(
        !names
            .iter()
            .any(|n| n.starts_with("pruned-because-lockfile"))
    );
    assert!(has(&r, "venv", "jinja2", "2.11.2"));
    assert!(has(&r, "node_modules_tree", "left-pad", "1.3.0"));
    // globals are not double counted by the project walk
    assert_eq!(names.iter().filter(|n| *n == "eslint@8.0.0").count(), 1);
}

#[test]
fn macos_layout() {
    let fx = Fx::new();
    let g = fx.h("Library/pnpm/global/5");
    write(&g.join("package.json"), "{}");
    write(
        &g.join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      typescript:\n        specifier: 5.0.0\n        version: 5.0.0\npackages:\n  typescript@5.0.0:\n    resolution: {integrity: sha512-x}\nsnapshots:\n  typescript@5.0.0: {}\n",
    );
    dist_info(
        &fx.h("Library/Python/3.11/lib/python/site-packages"),
        "urllib3",
        "1.26.0",
        &[],
    );
    npm_pkg(
        &fx.sys.join("opt/homebrew/lib/node_modules"),
        "npm",
        "10.0.0",
    );
    npm_pkg(
        &fx.h(
            "Library/Application Support/fnm/node-versions/v20.0.0/installation/lib/node_modules",
        ),
        "pm2",
        "5.0.0",
    );
    let ctx = fx.ctx(Os::MacOs, &[]);
    let r = discover(
        &ctx,
        &DiscoveryOptions {
            roots: vec![fx.home.clone()],
            ..Default::default()
        },
    );
    assert!(
        has(&r, "pnpm_global_group", "typescript", "5.0.0"),
        "{:?}",
        all_names(&r)
    );
    assert!(has(&r, "user_site", "urllib3", "1.26.0"));
    assert!(has(&r, "npm_global", "npm", "10.0.0"));
    assert!(has(&r, "npm_global", "pm2", "5.0.0"));
    // ~/Library is owned by global discovery: no duplicates from the project walk
    assert_eq!(
        all_names(&r)
            .iter()
            .filter(|n| *n == "typescript@5.0.0")
            .count(),
        1
    );
}

#[test]
fn windows_layout_paths() {
    let fx = Fx::new();
    let appdata = fx.h("AppData/Roaming");
    let local = fx.h("AppData/Local");
    npm_pkg(&appdata.join("npm/node_modules"), "typescript", "4.0.0");
    npm_pkg(&appdata.join("nvm/v16.0.0/node_modules"), "yarn", "1.22.0");
    let g = local.join("pnpm/global/5");
    write(&g.join("package.json"), "{}");
    write(
        &g.join("pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      serve:\n        specifier: 1.0.0\n        version: 1.0.0\npackages:\n  serve@1.0.0:\n    resolution: {integrity: sha512-x}\nsnapshots:\n  serve@1.0.0: {}\n",
    );
    let tool = appdata.join("uv/data/tools/black");
    write(
        &tool.join("uv-receipt.toml"),
        "[tool]\nrequirements = [{ name = \"black\" }]\n",
    );
    dist_info(&tool.join("Lib/site-packages"), "black", "22.0.0", &[]);
    dist_info(
        &appdata.join("Python/Python312/site-packages"),
        "six",
        "1.15.0",
        &[],
    );
    let ctx = fx.ctx(
        Os::Windows,
        &[
            ("APPDATA", appdata.clone().into()),
            ("LOCALAPPDATA", local.clone().into()),
        ],
    );
    let r = discover(
        &ctx,
        &DiscoveryOptions {
            roots: vec![fx.home.clone()],
            ..Default::default()
        },
    );
    let names = all_names(&r);
    assert!(has(&r, "npm_global", "typescript", "4.0.0"), "{names:?}");
    assert!(
        has(&r, "npm_global", "yarn", "1.22.0"),
        "nvm-windows: {names:?}"
    );
    assert!(has(&r, "pnpm_global_group", "serve", "1.0.0"));
    assert!(has(&r, "uv_tool", "black", "22.0.0"));
    assert!(has(&r, "user_site", "six", "1.15.0"));
    assert_eq!(
        names.len(),
        5,
        "AppData must be pruned from the project walk: {names:?}"
    );
}

fn origin_of<'a>(r: &'a DiscoveryReport, name: &str) -> &'a RegistryOrigin {
    &r.packages
        .iter()
        .find(|p| p.key.name.as_logic_str() == name)
        .unwrap_or_else(|| panic!("{name} not discovered"))
        .origin
}

fn nvm_globals(fx: &Fx) {
    let nm = fx.h(".nvm/versions/node/v22.11.0/lib/node_modules");
    npm_pkg(&nm, "@acme/core", "1.0.0");
    npm_pkg(&nm, "left-pad", "1.3.0");
}

fn global_only(fx: &Fx) -> DiscoveryReport {
    discover(
        &fx.ctx(Os::Linux, &[]),
        &DiscoveryOptions {
            roots: vec![],
            ..Default::default()
        },
    )
}

#[test]
fn npmrc_private_scope_is_never_queried() {
    let fx = Fx::new();
    nvm_globals(&fx);
    write(
        &fx.h(".npmrc"),
        "@acme:registry=https://user:SECRET@npm.acme.internal/\n//npm.acme.internal/:_authToken=SECRET\n",
    );
    let r = global_only(&fx);
    let acme = origin_of(&r, "@acme/core");
    assert!(!acme.may_query_osv(), "private scope must not reach OSV");
    let json = serde_json::to_string(acme).unwrap();
    assert!(
        json.contains("npm.acme.internal") && !json.contains("SECRET"),
        "{json}"
    );
    assert!(origin_of(&r, "left-pad").may_query_osv());
}

#[test]
fn npmrc_private_default_registry_covers_all_npm_packages() {
    let fx = Fx::new();
    nvm_globals(&fx);
    write(
        &fx.h(".npmrc"),
        "registry=https://nexus.corp/repository/npm/\n",
    );
    let r = global_only(&fx);
    assert!(!origin_of(&r, "left-pad").may_query_osv());
    assert!(!origin_of(&r, "@acme/core").may_query_osv());
}

#[test]
fn project_npmrc_applies_to_its_project_only() {
    let fx = Fx::new();
    let proj = fx.h("work/app");
    write(
        &proj.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/@acme/core":{"version":"1.0.0"}}}"#,
    );
    let nm = proj.join("node_modules");
    npm_pkg(&nm, "@acme/core", "1.0.0");
    write(
        &proj.join(".npmrc"),
        "@acme:registry=https://npm.acme.internal/\n",
    );
    let other = fx.h("work/other");
    let nm2 = other.join("node_modules");
    npm_pkg(&nm2, "@acme/core", "1.0.0");
    let r = discover(
        &fx.ctx(Os::Linux, &[]),
        &DiscoveryOptions {
            roots: vec![fx.h("work")],
            include_globals: false,
            ..Default::default()
        },
    );
    let (private, public): (Vec<_>, Vec<_>) = r
        .packages
        .iter()
        .filter(|p| p.key.name.as_logic_str() == "@acme/core")
        .partition(|p| !p.origin.may_query_osv());
    assert!(!private.is_empty(), "project with .npmrc scope rule");
    assert!(
        private
            .iter()
            .all(|p| p.evidence_path().0.starts_with(&proj)),
        "only the project with the rule is private"
    );
    assert!(
        public
            .iter()
            .any(|p| p.evidence_path().0.starts_with(&other)),
        "the other project stays queryable"
    );
}

#[cfg(unix)]
#[test]
fn non_utf8_paths_are_preserved() {
    use std::os::unix::ffi::OsStrExt;
    let fx = Fx::new();
    let weird = fx
        .home
        .join(std::ffi::OsStr::from_bytes(b"proj\xff\x1b[2K"));
    // APFS (macOS) rejects non-UTF-8 names with EILSEQ; skip where the FS can't hold the fixture.
    if std::fs::create_dir_all(&weird).is_err() {
        eprintln!("skipping: filesystem rejects non-UTF-8 filenames");
        return;
    }
    write(
        &weird.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/x":{"version":"1.0.0"}}}"#,
    );
    let r = discover(
        &fx.ctx(Os::Linux, &[]),
        &DiscoveryOptions {
            roots: vec![fx.home.clone()],
            include_globals: false,
            ..Default::default()
        },
    );
    let env = r
        .environments
        .iter()
        .find(|e| e.kind.tag() == "npm_project")
        .expect("found");
    assert_eq!(env.path.0, weird, "raw bytes preserved");
    // JSON keeps it lossless; display is sanitized
    let json = serde_json::to_value(&env.path).unwrap();
    assert!(json.get("b64").is_some(), "{json}");
    assert!(!env.path.render().contains('\x1b'));
}

#[cfg(unix)]
#[test]
fn symlink_loops_do_not_hang_and_links_are_not_followed() {
    let fx = Fx::new();
    let a = fx.h("code/a");
    std::fs::create_dir_all(&a).unwrap();
    std::os::unix::fs::symlink(&fx.home, a.join("loop")).unwrap();
    let elsewhere = fx._tmp.path().join("outside");
    write(
        &elsewhere.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/x":{"version":"1.0.0"}}}"#,
    );
    std::os::unix::fs::symlink(&elsewhere, a.join("linked")).unwrap();
    std::os::unix::fs::symlink(
        elsewhere.join("package-lock.json"),
        a.join("package-lock.json"),
    )
    .unwrap();
    let r = discover(
        &fx.ctx(Os::Linux, &[]),
        &DiscoveryOptions {
            roots: vec![fx.home.clone()],
            include_globals: false,
            ..Default::default()
        },
    );
    assert!(r.packages.is_empty(), "{:?}", all_names(&r));
    assert!(
        r.gaps
            .iter()
            .any(|g| g.reason == GapReason::SymlinkSkipped
                && g.path.0.ends_with("package-lock.json"))
    );
}

#[cfg(unix)]
#[test]
fn unreadable_dirs_become_gaps_with_tcc_hint() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fx::new();
    let docs = fx.h("Documents/secret");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::set_permissions(fx.h("Documents"), std::fs::Permissions::from_mode(0o000)).unwrap();
    let r = discover(
        &fx.ctx(Os::MacOs, &[]),
        &DiscoveryOptions {
            roots: vec![fx.home.clone()],
            include_globals: false,
            ..Default::default()
        },
    );
    std::fs::set_permissions(fx.h("Documents"), std::fs::Permissions::from_mode(0o755)).unwrap();
    if std::fs::read_dir(fx.h("Documents")).is_ok() && is_root() {
        eprintln!("running as root: permission bits are not enforced; skipping assertion");
        return;
    }
    let gap = r
        .gaps
        .iter()
        .find(|g| g.path.0 == fx.h("Documents"))
        .expect("gap recorded");
    assert_eq!(
        gap.reason,
        GapReason::PermissionDenied {
            macos_tcc_suspected: true
        }
    );
    assert!(gap.os_error.is_some());
}

#[cfg(unix)]
fn is_root() -> bool {
    std::fs::metadata("/proc/self")
        .map(|m| {
            use std::os::unix::fs::MetadataExt;
            m.uid() == 0
        })
        .unwrap_or(false)
}
