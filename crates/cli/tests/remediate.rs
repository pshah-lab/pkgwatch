//! Black-box tests of `pkgw plan` / `apply` / `rollback`. The npm on PATH is a `/bin/sh` shim in
//! a tempdir (real package managers are never run); OSV is a local wiremock server.
#![cfg(unix)]
#![allow(clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers};

const BIN: &str = env!("CARGO_BIN_EXE_pkgw");
const CRIT: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";

struct Env {
    tmp: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        let e = Env {
            tmp: tempfile::tempdir().unwrap(),
        };
        for d in [e.home(), e.shim(), e.rec()] {
            std::fs::create_dir_all(d).unwrap();
        }
        e
    }
    fn home(&self) -> PathBuf {
        self.tmp.path().join("home")
    }
    fn shim(&self) -> PathBuf {
        self.tmp.path().join("shim")
    }
    fn rec(&self) -> PathBuf {
        self.tmp.path().join("rec")
    }
    fn state(&self) -> PathBuf {
        self.tmp.path().join("state")
    }
    fn proj(&self) -> PathBuf {
        self.home().join("code/app")
    }
    fn run(&self, args: &[&str], osv: Option<&str>) -> Output {
        let mut c = Command::new(BIN);
        c.args(args)
            .env_clear()
            .envs(common::base_env())
            .env("HOME", self.home())
            .env("PATH", self.shim())
            .env("PKGW_STATE_DIR", self.state())
            .env("PKGW_TEST_ALLOW_HTTP1", "1")
            // Never the real registries: a closed local port (connection refused → fail closed).
            .env("PKGW_NPM_REGISTRY_URL", "http://127.0.0.1:9")
            .env("PKGW_PYPI_URL", "http://127.0.0.1:9");
        if let Some(u) = osv {
            c.env("PKGW_OSV_URL", u);
        }
        c.output().unwrap()
    }
    fn npm_shim(&self, tail: &str) {
        use std::os::unix::fs::PermissionsExt;
        let p = self.shim().join("npm");
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done >> '{}/args'\n{tail}\n",
                self.rec().display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    fn shim_ran(&self) -> bool {
        self.rec().join("args").exists()
    }
    fn files(&self) -> (Vec<u8>, Vec<u8>) {
        (
            std::fs::read(self.proj().join("package.json")).unwrap(),
            std::fs::read(self.proj().join("package-lock.json")).unwrap(),
        )
    }
    fn lock_path(&self) -> PathBuf {
        self.proj().join("package-lock.json")
    }
}

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

fn lock_json(ver: &str, extra: bool) -> String {
    let mut pk = json!({
        "": {"name": "app", "dependencies": {"left-pad": "1.0.0"}},
        "node_modules/left-pad": {"version": ver, "resolved": format!("https://registry.npmjs.org/left-pad/-/left-pad-{ver}.tgz")}
    });
    if extra {
        pk["node_modules/@triflarefox/rc-miner"] =
            json!({"version": "1.0.0", "resolved": "https://registry.npmjs.org/y/-/y-1.0.0.tgz"});
        pk[""]["dependencies"]["@triflarefox/rc-miner"] = json!("1.0.0");
    }
    json!({"name": "app", "lockfileVersion": 3, "packages": pk}).to_string()
}

fn project(e: &Env, malware: bool) {
    write(
        &e.proj().join("package.json"),
        "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"left-pad\": \"1.0.0\"\n  }\n}\n",
    );
    write(&e.lock_path(), &lock_json("1.0.0", malware));
}

struct FakeOsv;
impl Respond for FakeOsv {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let results: Vec<Value> = body["queries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|q| match (q["package"]["name"].as_str().unwrap(), q["version"].as_str()) {
                ("left-pad", Some("1.0.0")) => {
                    json!({"vulns": [{"id": "GHSA-lp-0001", "modified": "2026-01-01T00:00:00Z"}]})
                }
                ("@triflarefox/rc-miner", _) => {
                    json!({"vulns": [{"id": "MAL-2026-21161", "modified": "2026-12-06T14:30:05.965986993Z"}]})
                }
                _ => json!({}),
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
    let adv = json!({
        "id": "GHSA-lp-0001", "modified": "2026-01-01T00:00:00Z", "aliases": ["CVE-2099-0101"],
        "summary": "left-pad \u{1b}[2K bad",
        "severity": [{"type": "CVSS_V3", "score": CRIT}],
        "affected": [{"package": {"ecosystem": "npm", "name": "left-pad"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}]
    });
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/v1/vulns/GHSA-lp-0001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(adv))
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

/// Scan, then record an old publish time for left-pad 1.0.1 (the registry cache a later phase
/// fills), so the fix is past its cooldown.
async fn scanned(e: &Env, malware: bool) {
    project(e, malware);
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
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let store = pkgw_store::Store::open(&e.state()).unwrap();
    let old = pkgw_store::now_ms() - 30 * 86_400_000;
    store
        .conn()
        .execute(
            "INSERT INTO release_times(ecosystem, normalized, version, published_at, fetched_at) VALUES ('npm','left-pad','1.0.1',?1,?1)",
            [old],
        )
        .unwrap();
}

fn json_of(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "{err}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn assert_terminal_safe(bytes: &[u8]) {
    let s = String::from_utf8_lossy(bytes);
    assert!(
        s.chars()
            .all(|c| c == '\n' || !pkgw_sanitize::is_dangerous(c)),
        "{s}"
    );
}

fn plan_fp(e: &Env) -> String {
    let p = e.run(&["plan", "--json"], None);
    assert_eq!(
        p.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&p.stderr)
    );
    json_of(&p)["data"]["fingerprint"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn plan_dry_run_apply_rollback_roundtrip() {
    let e = Env::new();
    scanned(&e, false).await;
    let lock = e.lock_path();
    e.npm_shim(&format!(
        "printf '%s' '{}' > '{}'",
        lock_json("1.0.1", false),
        lock.display()
    ));
    let original = e.files();

    // plan: exact commands + fingerprint, no mutation
    let p = e.run(&["plan", "--json"], None);
    assert_eq!(
        p.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&p.stderr)
    );
    let v = json_of(&p);
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["command"], "plan");
    let d = &v["data"];
    let fp = d["fingerprint"].as_str().unwrap().to_owned();
    assert_eq!(fp.len(), 64);
    assert_eq!(d["mutated"], false);
    assert_eq!(d["tier_filter"], 2);
    assert!(d["expires_at"].is_string());
    let act = &d["actions"][0];
    assert_eq!(act["manager"], "npm");
    assert_eq!(act["items"][0]["step"]["kind"], "direct_upgrade");
    assert_eq!(act["items"][0]["step"]["to"], "1.0.1");
    assert_eq!(act["items"][0]["tier"], "2");
    assert_eq!(act["items"][0]["gate"]["decision"], "allow");
    let argv: Vec<&str> = act["commands"][0]["argv"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap())
        .collect();
    assert_eq!(
        argv,
        [
            e.shim().join("npm").to_str().unwrap(),
            "install",
            "--ignore-scripts",
            "--package-lock-only",
            "left-pad@1.0.1"
        ]
    );
    assert_eq!(
        act["commands"][0]["env_set"]["npm_config_ignore_scripts"],
        "true"
    );
    assert!(!e.shim_ran(), "plan never executes anything");
    assert_eq!(e.files(), original);

    // human plan output is terminal-safe and shows the confirm hint
    let h = e.run(&["plan"], None);
    assert_terminal_safe(&h.stdout);
    let text = String::from_utf8_lossy(&h.stdout);
    // a new plan run makes a new plan (fresh timestamp → fresh fingerprint)
    assert!(text.contains("pkgw apply --confirm "), "{text}");
    assert!(!text.contains(&fp), "{text}");

    // dry run: every check, zero writes
    let dr = e.run(
        &["apply", "--json", "--dry-run", "--confirm", &fp[..16]],
        None,
    );
    assert_eq!(
        dr.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dr.stderr)
    );
    let dv = json_of(&dr);
    assert_eq!(dv["command"], "apply");
    assert_eq!(dv["data"]["outcome"], "dry_run");
    assert_eq!(dv["data"]["actions"][0]["status"], "would_apply");
    assert!(!e.shim_ran());
    assert_eq!(e.files(), original);

    // apply
    let ap = e.run(&["apply", "--json", "--confirm", &fp], None);
    assert_eq!(
        ap.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ap.stderr)
    );
    let av = json_of(&ap);
    assert_eq!(av["data"]["outcome"], "committed");
    assert_eq!(av["data"]["fingerprint"], fp);
    assert_eq!(av["data"]["actions"][0]["status"], "committed");
    let snap = av["data"]["actions"][0]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(e.shim_ran());
    assert_ne!(e.files().1, original.1);

    // rollback
    let rb = e.run(&["rollback", "--json", &snap], None);
    assert_eq!(
        rb.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rb.stderr)
    );
    let rv = json_of(&rb);
    assert_eq!(rv["command"], "rollback");
    assert_eq!(rv["data"]["outcome"], "rolled_back");
    assert_eq!(rv["data"]["snapshot_id"], snap);
    assert_eq!(e.files(), original, "byte-identical after rollback");
    // second rollback of the same snapshot is an error
    assert_eq!(e.run(&["rollback", &snap], None).status.code(), Some(2));

    let store = pkgw_store::Store::open(&e.state()).unwrap();
    let events: Vec<String> = store
        .audit_entries()
        .unwrap()
        .into_iter()
        .map(|r| r.event)
        .collect();
    assert_eq!(events, ["apply", "rollback"]);
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_or_missing_confirmation_mutates_nothing() {
    let e = Env::new();
    scanned(&e, false).await;
    e.npm_shim("exit 0");
    let original = e.files();
    // no plan yet
    let o = e.run(&["apply", "--confirm", "0123456789abcdef"], None);
    assert_eq!(o.status.code(), Some(2));
    let fp = plan_fp(&e);
    let wrong = if fp.starts_with('0') { "1" } else { "0" }.repeat(16);
    for c in [wrong.as_str(), &fp[..8], "not-hex-at-all-xx"] {
        let o = e.run(&["apply", "--json", "--confirm", c], None);
        assert_eq!(o.status.code(), Some(2), "{c}");
        assert!(o.stdout.is_empty());
        assert_terminal_safe(&o.stderr);
    }
    // --confirm is mandatory
    assert_eq!(e.run(&["apply"], None).status.code(), Some(2));
    // tier filter is 0..=2
    assert_eq!(e.run(&["plan", "--tier", "3"], None).status.code(), Some(2));
    assert!(!e.shim_ran());
    assert_eq!(e.files(), original);
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_apply_rolls_back_and_exits_2() {
    let e = Env::new();
    scanned(&e, false).await;
    e.npm_shim(&format!(
        "printf 'GARBAGE' > '{}'; exit 1",
        e.lock_path().display()
    ));
    let original = e.files();
    let fp = plan_fp(&e);
    let o = e.run(&["apply", "--json", "--confirm", &fp], None);
    assert_eq!(o.status.code(), Some(2));
    let v = json_of(&o);
    assert_eq!(v["data"]["outcome"], "rolled_back");
    assert_eq!(v["data"]["actions"][0]["status"], "rolled_back");
    assert!(e.shim_ran());
    assert_eq!(
        e.files(),
        original,
        "byte-identical after automatic rollback"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn mutated_lockfile_after_plan_aborts_with_no_writes() {
    let e = Env::new();
    scanned(&e, false).await;
    e.npm_shim("exit 0");
    let fp = plan_fp(&e);
    let mutated = lock_json("1.0.0", false).replace("\"app\"", "\"app2\"");
    std::fs::write(e.lock_path(), &mutated).unwrap();
    let o = e.run(&["apply", "--confirm", &fp], None);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("changed since the plan"));
    assert!(!e.shim_ran());
    assert_eq!(e.files().1, mutated.as_bytes());
}

#[tokio::test(flavor = "multi_thread")]
async fn malware_is_blocked_with_incident_checklist() {
    let e = Env::new();
    scanned(&e, true).await;
    e.npm_shim("exit 0");
    let p = e.run(&["plan", "--json", "--tier", "0"], None);
    assert_eq!(p.status.code(), Some(0));
    let d = &json_of(&p)["data"];
    assert!(d["fingerprint"].is_null(), "nothing executable");
    assert!(d["actions"].as_array().unwrap().is_empty());
    assert_eq!(d["blocked"][0]["package"], "@triflarefox/rc-miner");
    assert!(d["incident_checklist"].as_array().unwrap().len() >= 5);
    // the env's other fix is deferred, not executed
    let p2 = json_of(&e.run(&["plan", "--json"], None));
    assert_eq!(p2["data"]["deferred"][0]["step"]["kind"], "deferred");
    assert_eq!(
        p2["data"]["deferred"][0]["step"]["reason"],
        "environment_has_malware"
    );
    let h = e.run(&["plan"], None);
    assert_terminal_safe(&h.stdout);
    assert!(String::from_utf8_lossy(&h.stdout).contains("MALWARE"));
    assert!(!e.shim_ran());
}
