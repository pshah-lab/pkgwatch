//! Black-box tests of the `pkgw` binary. (Spawning processes is fine in tests; the
//! `disallowed_methods` lint protects production crates.)
#![allow(clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers};

const BIN: &str = env!("CARGO_BIN_EXE_pkgw");

struct Env {
    tmp: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        let e = Env {
            tmp: tempfile::tempdir().unwrap(),
        };
        std::fs::create_dir_all(e.home()).unwrap();
        e
    }
    fn home(&self) -> PathBuf {
        self.tmp.path().join("home")
    }
    fn state(&self) -> PathBuf {
        self.tmp.path().join("state")
    }
    fn cmd(&self, args: &[&str], osv: Option<&str>) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env_clear()
            .envs(common::base_env())
            .env("HOME", self.home())
            .env("PATH", self.tmp.path().join("shim"))
            .env("PKGW_STATE_DIR", self.state())
            .env("PKGW_TEST_ALLOW_HTTP1", "1")
            // Never the real registries: a closed local port (connection refused → fail closed).
            .env("PKGW_NPM_REGISTRY_URL", "http://127.0.0.1:9")
            .env("PKGW_PYPI_URL", "http://127.0.0.1:9");
        if let Some(u) = osv {
            c.env("PKGW_OSV_URL", u);
        }
        c
    }
    fn run(&self, args: &[&str], osv: Option<&str>) -> Output {
        self.cmd(args, osv).output().unwrap()
    }
}

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

const HOSTILE_NAME: &str = "evil\u{1b}[2K\rlodash";
const HOSTILE_SUMMARY: &str =
    "Steal \u{1b}]52;c;cm0gLXJmIH4=\u{7} clipboard \u{9b}31m and \u{202e}spoof";

fn project(e: &Env) {
    let lock = json!({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {HOSTILE_NAME: "1.0.0", "@triflarefox/rc-miner": "1.0.0", "safe-pkg": "2.0.0"}},
            format!("node_modules/{HOSTILE_NAME}"): {"version": "1.0.0", "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz"},
            "node_modules/@triflarefox/rc-miner": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/y/-/y-1.0.0.tgz"},
            "node_modules/safe-pkg": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/z/-/z-2.0.0.tgz"},
            "node_modules/@corp/internal": {"version": "1.0.0", "resolved": "https://npm.corp.example/@corp/internal/-/internal-1.0.0.tgz"}
        }
    });
    write(
        &e.home().join("code/app/package-lock.json"),
        &lock.to_string(),
    );
}

struct FakeOsv;
impl Respond for FakeOsv {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let results: Vec<Value> = body["queries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| {
                assert_ne!(q["package"]["name"], "@corp/internal", "private package leaked to OSV");
                match q["package"]["name"].as_str().unwrap() {
                    n if n == HOSTILE_NAME && q["version"] == "1.0.0" => json!({"vulns": [{"id": "GHSA-test-0001", "modified": "2026-01-01T00:00:00Z"}]}),
                    "@triflarefox/rc-miner" => json!({"vulns": [{"id": "MAL-2026-21161", "modified": "2026-12-06T14:30:05.965986993Z"}]}),
                    _ => json!({}),
                }
            })
            .collect();
        ResponseTemplate::new(200).set_body_json(json!({"results": results}))
    }
}

async fn fake_osv() -> MockServer {
    let s = MockServer::start().await;
    Mock::given(matchers::method("POST"))
        .and(matchers::path("/v1/querybatch"))
        .respond_with(FakeOsv)
        .mount(&s)
        .await;
    let hostile = json!({
        "id": "GHSA-test-0001", "modified": "2026-01-01T00:00:00Z", "aliases": ["CVE-2099-0001"],
        "summary": HOSTILE_SUMMARY,
        "affected": [{"package": {"ecosystem": "npm", "name": HOSTILE_NAME},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}]
    });
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/v1/vulns/GHSA-test-0001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(hostile))
        .mount(&s)
        .await;
    let mal = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/osv/MAL-2026-21161.json"),
    )
    .unwrap();
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/v1/vulns/MAL-2026-21161"))
        .respond_with(ResponseTemplate::new(200).set_body_string(mal))
        .mount(&s)
        .await;
    s
}

fn assert_terminal_safe(bytes: &[u8]) {
    let s = String::from_utf8_lossy(bytes);
    for c in s.chars() {
        assert!(
            c == '\n' || !pkgw_sanitize::is_dangerous(c),
            "dangerous {c:?} reached the terminal:\n{s}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn scan_json_contract_and_terminal_safety() {
    let e = Env::new();
    project(&e);
    let osv = fake_osv().await;
    let out = e.run(
        &[
            "scan",
            "--json",
            "--no-globals",
            "--root",
            e.home().to_str().unwrap(),
        ],
        Some(&osv.uri()),
    );
    assert_terminal_safe(&out.stdout);
    let v: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|err| panic!("{err}: {}", String::from_utf8_lossy(&out.stdout)));
    assert_eq!(
        out.status.code(),
        Some(1),
        "findings → exit 1; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["command"], "scan");
    let d = &v["data"];
    assert_eq!(d["summary"]["packages"]["total"], 4);
    assert_eq!(d["summary"]["packages"]["private"], 1);
    assert_eq!(d["summary"]["packages"]["clean"], 1);
    assert_eq!(d["summary"]["findings_by_tier"]["0"], 1);
    assert!(d["incident_checklist"].as_array().unwrap().len() >= 5);
    let hostile = d["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["group"]["canonical"] == "CVE-2099-0001")
        .unwrap();
    // lossless raw value for machines…
    assert_eq!(
        hostile["package"]["key"]["name"], HOSTILE_NAME,
        "{hostile:#}"
    );
    assert_eq!(hostile["group"]["summary"], HOSTILE_SUMMARY);
    // …and a sanitized display value for humans
    let disp = hostile["display"]["summary"].as_str().unwrap();
    assert!(
        disp.contains("\\x1b]52;") && !disp.chars().any(pkgw_sanitize::is_dangerous),
        "{disp}"
    );
    assert_eq!(hostile["fix"]["fix"], "fixed");

    // `findings` reads the stored scan
    let f = e.run(&["findings", "--json", "--tier", "0"], None);
    let fv: Value = serde_json::from_slice(&f.stdout).unwrap();
    assert_eq!(fv["data"]["findings"].as_array().unwrap().len(), 1);
    assert_eq!(fv["data"]["findings"][0]["tier"], "0");
}

#[tokio::test(flavor = "multi_thread")]
async fn human_output_is_sanitized() {
    let e = Env::new();
    project(&e);
    let osv = fake_osv().await;
    let out = e.run(
        &["scan", "--no-globals", "--root", e.home().to_str().unwrap()],
        Some(&osv.uri()),
    );
    assert_terminal_safe(&out.stdout);
    assert_terminal_safe(&out.stderr);
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("evil\\x1b[2K\\x0dlodash"), "{text}");
    assert!(text.contains("MALWARE INCIDENT"), "{text}");
    assert!(text.contains("Nothing was modified"));
}

#[test]
fn network_failure_is_unscanned_exit_4() {
    let e = Env::new();
    project(&e);
    let out = e.run(
        &[
            "scan",
            "--json",
            "--no-globals",
            "--root",
            e.home().to_str().unwrap(),
        ],
        Some("http://127.0.0.1:9"),
    );
    assert_eq!(
        out.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        v["data"]["summary"]["packages"]["clean"], 0,
        "a failed lookup is never clean"
    );
    assert_eq!(v["data"]["outcome"], "unscanned");
}

#[test]
fn coverage_gaps_make_headless_scans_incomplete_unless_accepted() {
    let e = Env::new();
    write(&e.home().join("p/pnpm-lock.yaml"), "lockfileVersion: 5.4\n");
    let root = e.home();
    let out = e.run(
        &[
            "scan",
            "--offline",
            "--json",
            "--no-globals",
            "--root",
            root.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(3));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        v["data"]["coverage_gaps"][0]["reason"],
        "unsupported_lock_version"
    );
    let out = e.run(
        &[
            "scan",
            "--offline",
            "--accept-gaps",
            "--no-globals",
            "--root",
            root.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(0));
}

#[test]
fn doctor_is_read_only_and_reports_invariants() {
    let e = Env::new();
    let out = e.run(&["doctor", "--json"], None);
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["data"]["invariants"].as_array().unwrap().len() >= 5);
    assert!(
        v["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["name"] == "feed:kev" && c["ok"] == false)
    );
}

/// Linux only: trace the real process. `--offline` must create no AF_INET/AF_INET6 socket,
/// and no scan may execve anything but pkgw itself (no python/pip/node/npm/uv).
#[cfg(target_os = "linux")]
#[test]
fn offline_scan_opens_no_sockets_and_executes_nothing() {
    let strace = ["/usr/bin/strace", "/bin/strace"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.exists());
    let Some(strace) = strace else {
        // CI sets PKGW_REQUIRE_STRACE=1 so this invariant test cannot silently skip there.
        assert!(
            std::env::var_os("PKGW_REQUIRE_STRACE").is_none(),
            "PKGW_REQUIRE_STRACE is set but strace is not installed"
        );
        eprintln!("strace not installed; skipping");
        return;
    };
    let e = Env::new();
    project(&e);
    // hostile venv + global tool dirs so the scan touches Python and Node layouts
    let sp = e.home().join("code/app/.venv/lib/python3.12/site-packages");
    write(
        &e.home().join("code/app/.venv/pyvenv.cfg"),
        "version = 3.12.0\n",
    );
    write(
        &sp.join("evil.pth"),
        "import os; os.system('touch /tmp/pwned')\n",
    );
    write(
        &sp.join("x-1.0.dist-info/METADATA"),
        "Name: x\nVersion: 1.0\n",
    );
    let trace = e.tmp.path().join("trace.txt");
    let status = Command::new(&strace)
        .args(["-f", "-qq", "-e", "trace=socket,connect,execve", "-o"])
        .arg(&trace)
        .arg(BIN)
        .args(["scan", "--offline", "--json", "--root"])
        .arg(e.home())
        .env_clear()
        .env("HOME", e.home())
        .env("PATH", "/usr/bin:/bin")
        .env("PKGW_STATE_DIR", e.state())
        .output()
        .unwrap();
    let t = std::fs::read_to_string(&trace).unwrap_or_default();
    if t.is_empty() || t.contains("Operation not permitted") {
        eprintln!(
            "ptrace unavailable here; skipping ({})",
            String::from_utf8_lossy(&status.stderr)
        );
        return;
    }
    let inet: Vec<&str> = t
        .lines()
        .filter(|l| l.contains("AF_INET") || l.contains("AF_INET6"))
        .collect();
    assert!(
        inet.is_empty(),
        "offline scan opened internet sockets:\n{}",
        inet.join("\n")
    );
    let execs: Vec<&str> = t.lines().filter(|l| l.contains("execve(")).collect();
    assert_eq!(
        execs.len(),
        1,
        "only pkgw itself may be executed:\n{}",
        execs.join("\n")
    );
    assert!(execs[0].contains("pkgw"));
    assert!(!Path::new("/tmp/pwned").exists());
}

/// `pkgw tui` needs a real terminal: with pipes it must fail fast (exit 2) without entering raw
/// mode or writing escape sequences, and it has no JSON mode.
#[test]
fn tui_refuses_without_a_terminal() {
    let e = Env::new();
    for args in [&["tui", "--offline"][..], &["--json", "tui"][..]] {
        let o = e
            .cmd(args, None)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(o.stdout.is_empty());
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!err.contains('\x1b'), "{err:?}");
        assert!(err.contains("tui"), "{err}");
    }
}
