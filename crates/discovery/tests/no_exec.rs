//! Invariant A: discovering a hostile Python environment must not execute any of it.
//!
//! A shim directory placed first on PATH replaces python/pip/node/npm/uv with scripts that drop
//! a canary file. The site-packages contains a `.pth` and `sitecustomize.py` that would also drop
//! the canary if any interpreter started. After discovery, the canary must not exist.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use pkgw_discovery::*;
use pkgw_model::*;

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

#[test]
fn hostile_site_packages_is_inventoried_without_execution() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let canary = tmp.path().join("CANARY");
    let shim = tmp.path().join("shim");
    for exe in [
        "python", "python3", "pip", "pip3", "node", "npm", "pnpm", "uv", "uvx", "pipx",
    ] {
        let p = shim.join(exe);
        write(
            &p,
            &format!("#!/bin/sh\necho {exe} >> '{}'\n", canary.display()),
        );
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let venv = home.join("proj/.venv");
    write(
        &venv.join("pyvenv.cfg"),
        "home = /usr/bin\nversion = 3.12.1\n",
    );
    let sp = venv.join("lib/python3.12/site-packages");
    let payload = format!(
        "import os; open('{}', 'w').write('pth executed')\n",
        canary.display()
    );
    write(&sp.join("litellm_init.pth"), &payload);
    write(&sp.join("sitecustomize.py"), &payload);
    write(&sp.join("benign.pth"), "/some/extra/path\n");
    write(&sp.join("_virtualenv.pth"), "import _virtualenv\n");
    let di = sp.join("litellm-1.82.8.dist-info");
    write(
        &di.join("METADATA"),
        "Metadata-Version: 2.1\nName: litellm\nVersion: 1.82.8\n",
    );
    write(
        &di.join("RECORD"),
        "litellm_init.pth,sha256=x,1\nlitellm/__init__.py,,\n",
    );

    let ctx = HostContext {
        os: Os::Linux,
        home: home.clone(),
        sys_root: tmp.path().join("sys"),
        env: [("PATH".to_string(), shim.clone().into_os_string())]
            .into_iter()
            .collect(),
    };
    let r = discover(
        &ctx,
        &DiscoveryOptions {
            roots: vec![home.clone()],
            ..Default::default()
        },
    );

    assert!(
        !canary.exists(),
        "something was executed: {:?}",
        std::fs::read_to_string(&canary)
    );
    let pkg = r
        .packages
        .iter()
        .find(|p| p.key.name.as_logic_str() == "litellm")
        .expect("discovered statically");
    assert_eq!(pkg.key.version.as_logic_str(), "1.82.8");

    let env = r
        .environments
        .iter()
        .find(|e| e.kind == EnvKind::Venv)
        .unwrap();
    let hook = |n: &str| {
        env.startup_hooks
            .iter()
            .find(|h| h.path.0.ends_with(n))
            .unwrap_or_else(|| panic!("{n} not reported"))
    };
    let pth = hook("litellm_init.pth");
    assert!(pth.executes_code);
    assert_eq!(
        pth.owner.as_ref().map(|o| o.as_logic_str()),
        Some("litellm"),
        "attributed via RECORD"
    );
    let sc = hook("sitecustomize.py");
    assert_eq!(sc.kind, StartupHookKind::Sitecustomize);
    assert!(sc.owner.is_none(), "unowned sitecustomize is suspicious");
    assert!(!hook("benign.pth").executes_code);
    assert!(
        hook("_virtualenv.pth").owner.is_some(),
        "standard venv-creator hook is recognised"
    );
}

#[test]
fn lookalike_virtualenv_pth_is_not_trusted() {
    let tmp = tempfile::tempdir().unwrap();
    let sp = tmp.path().join("v/lib/python3.12/site-packages");
    write(&tmp.path().join("v/pyvenv.cfg"), "version = 3.12.0\n");
    write(
        &sp.join("_virtualenv.pth"),
        "import _virtualenv; import os; os.system('x')\n",
    );
    let ctx = HostContext {
        os: Os::Linux,
        home: tmp.path().to_path_buf(),
        sys_root: tmp.path().join("s"),
        env: Default::default(),
    };
    let r = discover(
        &ctx,
        &DiscoveryOptions {
            roots: vec![tmp.path().to_path_buf()],
            include_globals: false,
            ..Default::default()
        },
    );
    let h = &r.environments[0].startup_hooks[0];
    assert!(h.executes_code && h.owner.is_none());
}
