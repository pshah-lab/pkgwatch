//! Runner tests. Every program here is a harmless `/bin/sh` shim written into a tempdir that
//! records its argv, environment and cwd. Real npm/pnpm/uv/pip are never invoked, and nothing
//! touches the network.
#![cfg(unix)]
#![allow(clippy::disallowed_methods)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use pkgw_policy::CommandSpec;
use pkgw_remediate::runner::argv::*;
use pkgw_remediate::runner::*;

struct Shim {
    _tmp: tempfile::TempDir,
    bin: PathBuf,
    cwd: PathBuf,
    rec: PathBuf,
}

impl Shim {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let bin = tmp.path().join("bin");
        let cwd = tmp.path().join("proj");
        let rec = tmp.path().join("rec");
        for d in [&bin, &cwd, &rec] {
            std::fs::create_dir_all(d).unwrap();
        }
        Shim {
            _tmp: tmp,
            bin,
            cwd,
            rec,
        }
    }
    /// A shim named `name` that records argv/env/cwd, then runs `tail` (shell text).
    fn tool(&self, name: &str, tail: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = self.bin.join(name);
        let r = self.rec.display();
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done > '{r}/args'\nexport -p > '{r}/env'\npwd > '{r}/cwd'\n{tail}\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }
    fn args(&self) -> Option<Vec<String>> {
        std::fs::read_to_string(self.rec.join("args"))
            .ok()
            .map(|s| s.lines().map(str::to_owned).collect())
    }
    fn env(&self) -> BTreeMap<String, String> {
        let s = std::fs::read_to_string(self.rec.join("env")).unwrap();
        s.lines()
            .filter_map(|l| l.strip_prefix("export ").or(l.strip_prefix("declare -x ")))
            .filter_map(|l| {
                let (k, v) = l.split_once('=')?;
                Some((k.to_owned(), v.trim_matches(['"', '\'']).to_owned()))
            })
            .collect()
    }
}

fn parent_env() -> impl Fn(&str) -> Option<OsString> {
    let m: BTreeMap<&str, &str> = BTreeMap::from([
        ("HOME", "/home/u"),
        ("LANG", "C.UTF-8"),
        ("PATH", "/evil/bin:/usr/bin"),
        ("NPM_TOKEN", "npm_SECRET"),
        ("NODE_OPTIONS", "--require /tmp/evil.js"),
        ("PYTHONPATH", "/tmp/evil"),
        ("AWS_SECRET_ACCESS_KEY", "s3cr3t"),
        ("HTTPS_PROXY", "http://proxy:3128"),
    ]);
    move |k| m.get(k).map(OsString::from)
}

fn runner(ctx: RunnerContext) -> HardenedRunner {
    HardenedRunner {
        ctx,
        limits: RunLimits {
            timeout: Duration::from_secs(20),
            max_output: 64 * 1024,
        },
        inherit: Box::new(parent_env()),
    }
}

/// A shim is written, then executed. If another test's `fork` lands between this thread opening the
/// file for writing and the child's `exec` closing the inherited descriptor, `exec` of the shim fails
/// with ETXTBSY ("Text file busy") for a few microseconds. That is a test-harness race, not a runner
/// bug, so only the tests retry; the production runner reports the error as is.
trait RunRetry {
    fn run_retry(&self, spec: &CommandSpec) -> Result<RunOutput, RunError>;
}

impl RunRetry for HardenedRunner {
    fn run_retry(&self, spec: &CommandSpec) -> Result<RunOutput, RunError> {
        for _ in 0..50 {
            match self.run(spec) {
                Err(RunError::Spawn { source, .. })
                    if source.kind() == std::io::ErrorKind::ExecutableFileBusy =>
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
                other => return other,
            }
        }
        self.run(spec)
    }
}

/// Variables a POSIX shell adds on its own.
const SHELL_OWN: &[&str] = &["PWD", "OLDPWD", "SHLVL", "_"];

fn assert_env(sh: &Shim, extra: &[(&str, &str)]) {
    let env = sh.env();
    let keys: BTreeSet<&str> = env
        .keys()
        .map(String::as_str)
        .filter(|k| !SHELL_OWN.contains(k))
        .collect();
    let mut want: BTreeSet<&str> = ["HOME", "LANG", "PATH", "HTTPS_PROXY"].into();
    want.extend(extra.iter().map(|(k, _)| *k));
    assert_eq!(keys, want, "exact child environment");
    assert_eq!(env["HOME"], "/home/u");
    assert_eq!(env["PATH"], format!("{}:/usr/bin:/bin", sh.bin.display()));
    for (k, v) in extra {
        assert_eq!(env[*k], *v, "{k}");
    }
    let cwd = std::fs::read_to_string(sh.rec.join("cwd")).unwrap();
    assert_eq!(
        Path::new(cwd.trim()).canonicalize().unwrap(),
        sh.cwd.canonicalize().unwrap()
    );
}

#[test]
fn npm_exact_argv_and_env() {
    let sh = Shim::new();
    let npm = sh.tool("npm", "exit 0");
    let spec = npm_install_exact(&npm, &sh.cwd, "left-pad", "1.3.1");
    runner(RunnerContext::default()).run_retry(&spec).unwrap();
    assert_eq!(
        sh.args().unwrap(),
        [
            "install",
            "--ignore-scripts",
            "--package-lock-only",
            "left-pad@1.3.1"
        ]
    );
    assert_env(
        &sh,
        &[
            ("npm_config_ignore_scripts", "true"),
            ("npm_config_audit", "false"),
            ("npm_config_fund", "false"),
            ("npm_config_update_notifier", "false"),
        ],
    );
    let sh2 = Shim::new();
    let npm2 = sh2.tool("npm", "exit 0");
    runner(RunnerContext::default())
        .run_retry(&npm_update(&npm2, &sh2.cwd, "minimist"))
        .unwrap();
    assert_eq!(
        sh2.args().unwrap(),
        [
            "update",
            "--ignore-scripts",
            "--package-lock-only",
            "minimist"
        ]
    );
}

#[test]
fn pnpm_exact_argv_and_env() {
    let sh = Shim::new();
    let pnpm = sh.tool("pnpm", "exit 0");
    runner(RunnerContext::default())
        .run_retry(&pnpm_add_exact(&pnpm, &sh.cwd, "@scope/pkg", "2.0.1"))
        .unwrap();
    assert_eq!(
        sh.args().unwrap(),
        [
            "add",
            "--lockfile-only",
            "--ignore-scripts",
            "@scope/pkg@2.0.1"
        ]
    );
    assert_env(&sh, &[]);
    let sh2 = Shim::new();
    let p2 = sh2.tool("pnpm", "exit 0");
    runner(RunnerContext::default())
        .run_retry(&pnpm_relock(&p2, &sh2.cwd))
        .unwrap();
    assert_eq!(
        sh2.args().unwrap(),
        ["install", "--lockfile-only", "--ignore-scripts"]
    );
}

#[test]
fn uv_exact_argv_and_env() {
    let sh = Shim::new();
    let uv = sh.tool("uv", "exit 0");
    runner(RunnerContext::default())
        .run_retry(&uv_lock_upgrade(&uv, &sh.cwd, "jinja2"))
        .unwrap();
    assert_eq!(
        sh.args().unwrap(),
        ["lock", "--no-build", "--upgrade-package", "jinja2"]
    );
    assert_env(&sh, &[]);
    let sh2 = Shim::new();
    let uv2 = sh2.tool("uv", "exit 0");
    let req = sh2.cwd.join("requirements.txt");
    runner(RunnerContext::default())
        .run_retry(&uv_pip_install_requirements(&uv2, &sh2.cwd, &req))
        .unwrap();
    assert_eq!(
        sh2.args().unwrap(),
        [
            "pip",
            "install",
            "--only-binary",
            ":all:",
            "-r",
            req.to_str().unwrap()
        ]
    );
}

#[test]
fn pip_exact_argv_and_env() {
    let sh = Shim::new();
    let py = sh.tool("python3", "exit 0");
    let req = sh.cwd.join("requirements.txt");
    let ctx = RunnerContext {
        require_hashes: true,
        ..Default::default()
    };
    runner(ctx)
        .run_retry(&pip_install_requirements(&py, &sh.cwd, &req, true))
        .unwrap();
    assert_eq!(
        sh.args().unwrap(),
        [
            "-m",
            "pip",
            "install",
            "--only-binary",
            ":all:",
            "--require-hashes",
            "-r",
            req.to_str().unwrap()
        ]
    );
    assert_env(
        &sh,
        &[
            ("PIP_DISABLE_PIP_VERSION_CHECK", "1"),
            ("PIP_NO_INPUT", "1"),
            ("PYTHONNOUSERSITE", "1"),
            ("PYTHONDONTWRITEBYTECODE", "1"),
        ],
    );
}

fn custom(program: &Path, cwd: &Path, args: &[&str]) -> CommandSpec {
    CommandSpec {
        program: program.to_path_buf(),
        args: args.iter().map(OsString::from).collect(),
        env_set: BTreeMap::new(),
        env_remove: vec![],
        cwd: cwd.to_path_buf(),
    }
}

#[test]
fn refusals_happen_before_anything_runs() {
    let sh = Shim::new();
    let npm = sh.tool("npm", "exit 0");
    let pnpm = sh.tool("pnpm", "exit 0");
    let uv = sh.tool("uv", "exit 0");
    let pip = sh.tool("pip", "exit 0");
    let py = sh.tool("python3", "exit 0");
    let cmd = sh.tool("npm.cmd", "exit 0");
    let other = sh.tool("bash", "exit 0");
    let c = &sh.cwd;
    let root = RunnerContext {
        is_root: true,
        ..Default::default()
    };
    let sudo = RunnerContext {
        under_sudo: true,
        ..Default::default()
    };
    let pep668 = RunnerContext {
        externally_managed: true,
        ..Default::default()
    };
    let hashed = RunnerContext {
        require_hashes: true,
        ..Default::default()
    };
    let d = RunnerContext::default();
    let mut bsp = custom(&pip, c, &["install", "--only-binary", ":all:", "x"]);
    bsp.env_set
        .insert("PIP_BREAK_SYSTEM_PACKAGES".into(), "1".into());
    let cases: Vec<(CommandSpec, RunnerContext, Refusal)> = vec![
        (
            custom(&npm, c, &["install", "x"]),
            d.clone(),
            Refusal::NpmScriptsAllowed,
        ),
        (
            custom(&npm, c, &["audit", "fix", "--force", "--ignore-scripts"]),
            d.clone(),
            Refusal::NpmForce,
        ),
        (
            custom(&pnpm, c, &["add", "x"]),
            d.clone(),
            Refusal::PnpmScriptsAllowed,
        ),
        (
            custom(&pnpm, c, &["add", "-g", "--ignore-scripts", "x"]),
            root.clone(),
            Refusal::PnpmGlobalAsRoot,
        ),
        (
            custom(&pnpm, c, &["update", "--global", "--ignore-scripts"]),
            sudo,
            Refusal::PnpmGlobalAsRoot,
        ),
        (
            custom(&uv, c, &["cache", "clean"]),
            d.clone(),
            Refusal::UvCache,
        ),
        (
            custom(&uv, c, &["--quiet", "cache", "prune"]),
            d.clone(),
            Refusal::UvCache,
        ),
        (
            custom(&uv, c, &["lock"]),
            d.clone(),
            Refusal::UvSourceBuilds,
        ),
        (
            custom(&uv, c, &["pip", "install", "x"]),
            d.clone(),
            Refusal::UvPipSourceBuilds,
        ),
        (
            custom(&uv, c, &["pip", "install", "--only-binary", ":all:", "x"]),
            pep668.clone(),
            Refusal::ExternallyManaged,
        ),
        (
            custom(&pip, c, &["install", "x"]),
            d.clone(),
            Refusal::PipSourceBuilds,
        ),
        (
            custom(
                &py,
                c,
                &[
                    "-m",
                    "pip",
                    "install",
                    "--only-binary",
                    ":all:",
                    "-r",
                    "r.txt",
                ],
            ),
            hashed,
            Refusal::PipHashesRequired,
        ),
        (
            custom(&pip, c, &["install", "--only-binary", ":all:", "x"]),
            pep668,
            Refusal::ExternallyManaged,
        ),
        (
            custom(
                &pip,
                c,
                &[
                    "install",
                    "--only-binary",
                    ":all:",
                    "--break-system-packages",
                    "x",
                ],
            ),
            d.clone(),
            Refusal::BreakSystemPackages,
        ),
        (bsp, d.clone(), Refusal::BreakSystemPackages),
        (
            custom(&cmd, c, &["install", "--ignore-scripts"]),
            d.clone(),
            Refusal::ShellShim,
        ),
        (
            custom(&other, c, &["-c", "id"]),
            d.clone(),
            Refusal::UnknownProgram,
        ),
        (
            custom(&py, c, &["-c", "print(1)"]),
            d.clone(),
            Refusal::UnknownProgram,
        ),
        (
            custom(Path::new("npm"), c, &["install", "--ignore-scripts"]),
            d,
            Refusal::RelativeProgram,
        ),
    ];
    for (spec, ctx, want) in cases {
        assert_eq!(
            check_command(&spec, &ctx),
            Err(want.clone()),
            "{:?}",
            spec.args
        );
        match runner(ctx).run_retry(&spec) {
            Err(RunError::Refused(r)) => assert_eq!(r, want),
            other => panic!("expected refusal {want:?}, got {other:?}"),
        }
        assert!(sh.args().is_none(), "a refused command must never start");
    }
    // pnpm -g is fine for a normal user (read-only listing is fine even as root)
    let ok = custom(&pnpm, c, &["add", "-g", "--ignore-scripts", "x"]);
    assert!(check_command(&ok, &RunnerContext::default()).is_ok());
    assert!(check_command(&custom(&pnpm, c, &["list", "-g"]), &root).is_ok());
}

#[test]
fn every_builder_passes_its_own_checks() {
    let p = |n: &str| PathBuf::from(format!("/opt/bin/{n}"));
    let c = Path::new("/w");
    let r = Path::new("/w/requirements.txt");
    let specs = [
        npm_install_exact(&p("npm"), c, "a", "1.0.0"),
        npm_update(&p("npm"), c, "a"),
        npm_relock(&p("npm"), c),
        pnpm_add_exact(&p("pnpm"), c, "a", "1.0.0"),
        pnpm_update(&p("pnpm"), c, "a"),
        pnpm_relock(&p("pnpm"), c),
        uv_lock_upgrade(&p("uv"), c, "a"),
        uv_relock(&p("uv"), c),
        uv_pip_install_requirements(&p("uv"), c, r),
        pip_install_requirements(&p("python3"), c, r, false),
    ];
    for s in &specs {
        check_command(s, &RunnerContext::default()).unwrap();
        for k in ["NODE_OPTIONS", "PYTHONPATH", "NPM_TOKEN"] {
            assert!(s.env_remove.iter().any(|x| x == k));
        }
    }
    let hashed = RunnerContext {
        require_hashes: true,
        ..Default::default()
    };
    assert!(
        check_command(
            &pip_install_requirements(&p("python3"), c, r, false),
            &hashed
        )
        .is_err()
    );
    check_command(
        &pip_install_requirements(&p("python3"), c, r, true),
        &hashed,
    )
    .unwrap();
}

#[test]
fn timeout_kills_the_child() {
    let sh = Shim::new();
    let npm = sh.tool("npm", "sleep 30");
    let mut r = runner(RunnerContext::default());
    r.limits.timeout = Duration::from_millis(300);
    let t = std::time::Instant::now();
    let e = r.run_retry(&npm_relock(&npm, &sh.cwd)).unwrap_err();
    assert!(matches!(e, RunError::Timeout { .. }), "{e:?}");
    assert!(t.elapsed() < Duration::from_secs(10));
}

#[test]
fn output_is_bounded_and_failures_are_sanitized() {
    let sh = Shim::new();
    let npm = sh.tool(
        "npm",
        "i=0; while [ $i -lt 2000 ]; do printf 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\n'; i=$((i+1)); done; exit 0",
    );
    let mut r = runner(RunnerContext::default());
    r.limits.max_output = 100;
    let out = r.run_retry(&npm_relock(&npm, &sh.cwd)).unwrap();
    assert!(out.truncated);
    assert!(out.stdout.as_logic_str().len() <= 100);

    let sh2 = Shim::new();
    let npm2 = sh2.tool(
        "npm",
        "printf 'bad \\033]52;c;eA==\\007 \\033[2K\\r' >&2; exit 3",
    );
    let e = runner(RunnerContext::default())
        .run_retry(&npm_relock(&npm2, &sh2.cwd))
        .unwrap_err();
    let msg = e.to_string();
    assert!(matches!(e, RunError::Failed { code: Some(3), .. }));
    assert!(!msg.chars().any(pkgw_sanitize::is_dangerous), "{msg:?}");
}

#[test]
fn static_program_resolution() {
    let sh = Shim::new();
    let npm = sh.tool("npm", "exit 0");
    let other = sh.bin.join("pnpm");
    std::fs::write(&other, "not executable").unwrap();
    let path = std::env::join_paths([PathBuf::from("relative/bin"), sh.bin.clone()]).unwrap();
    assert_eq!(resolve_program("npm", &path), Some(npm));
    assert_eq!(
        resolve_program("pnpm", &path),
        None,
        "non-executable files are skipped"
    );
    assert_eq!(resolve_program("../npm", &path), None);
    assert!(sh.args().is_none(), "resolution never executes anything");
}

#[test]
fn name_and_version_validation_blocks_argv_injection() {
    use pkgw_model::Ecosystem::*;
    for ok in ["left-pad", "@scope/pkg", "lodash.merge"] {
        assert!(valid_package_name(Npm, ok), "{ok}");
    }
    for bad in [
        "--registry=http://x",
        "-g",
        "a b",
        "evil\u{1b}[2K",
        "@scope",
        "../x",
        "",
    ] {
        assert!(!valid_package_name(Npm, bad), "{bad:?}");
    }
    assert!(valid_package_name(PyPI, "Jinja2"));
    assert!(!valid_package_name(PyPI, "--index-url=x"));
    assert!(valid_version("1.0.0-rc.1+b"));
    assert!(!valid_version("-1"));
    assert!(!valid_version("1.0 ; rm"));
}
