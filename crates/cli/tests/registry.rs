//! Black-box tests of `pkgw plan`'s registry metadata (D13): cooldown and provenance from a local
//! wiremock "registry". The real registries are never contacted: every run points
//! `PKGW_NPM_REGISTRY_URL` / `PKGW_PYPI_URL` at a mock or at a closed local port.
//!
//! All registry and OSV responses here are HAND-WRITTEN (built with `json!`); the client's
//! parsing of real registry responses is covered by `crates/intel/tests/registry.rs`.
#![cfg(unix)]
#![allow(clippy::disallowed_methods)]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers};

const BIN: &str = env!("CARGO_BIN_EXE_pkgw");
const CRIT: &str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
const DEAD: &str = "http://127.0.0.1:9";

struct Env {
    tmp: tempfile::TempDir,
}

impl Env {
    fn new() -> Self {
        let e = Env {
            tmp: tempfile::tempdir().unwrap(),
        };
        std::fs::create_dir_all(e.home()).unwrap();
        std::fs::create_dir_all(e.shim()).unwrap();
        e
    }
    fn home(&self) -> PathBuf {
        self.tmp.path().join("home")
    }
    fn shim(&self) -> PathBuf {
        self.tmp.path().join("shim")
    }
    fn state(&self) -> PathBuf {
        self.tmp.path().join("state")
    }
    fn cmd(&self, args: &[&str], osv: &str, registry: &str) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env_clear()
            .envs(common::base_env())
            .env("HOME", self.home())
            .env("PATH", self.shim())
            .env("PKGW_STATE_DIR", self.state())
            .env("PKGW_TEST_ALLOW_HTTP1", "1")
            .env("PKGW_OSV_URL", osv)
            .env("PKGW_NPM_REGISTRY_URL", registry)
            .env("PKGW_PYPI_URL", registry);
        c
    }
    fn run(&self, args: &[&str], registry: &str) -> Output {
        self.cmd(args, DEAD, registry).output().unwrap()
    }
    fn store(&self) -> pkgw_store::Store {
        pkgw_store::Store::open(&self.state()).unwrap()
    }
}

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

/// An npm project with a vulnerable direct `left-pad@1.0.0` and an unrelated `is-odd`.
fn project(dir: &Path, left_pad_host: &str) {
    write(
        &dir.join("package.json"),
        "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"left-pad\": \"1.0.0\",\n    \"is-odd\": \"3.0.1\"\n  }\n}\n",
    );
    let lock = json!({"name": "app", "lockfileVersion": 3, "packages": {
        "": {"name": "app", "dependencies": {"left-pad": "1.0.0", "is-odd": "3.0.1"}},
        "node_modules/left-pad": {"version": "1.0.0",
            "resolved": format!("https://{left_pad_host}/left-pad/-/left-pad-1.0.0.tgz")},
        "node_modules/is-odd": {"version": "3.0.1",
            "resolved": "https://registry.npmjs.org/is-odd/-/is-odd-3.0.1.tgz"}
    }});
    write(&dir.join("package-lock.json"), &lock.to_string());
    // a real-looking npm on PATH that must never run during `plan`
    use std::os::unix::fs::PermissionsExt;
    let shim = dir.ancestors().nth(3).unwrap().join("shim/npm");
    write(&shim, "#!/bin/sh\nexit 99\n");
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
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
        "severity": [{"type": "CVSS_V3", "score": CRIT}],
        "affected": [{"package": {"ecosystem": "npm", "name": "left-pad"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}]
    });
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/v1/vulns/GHSA-lp-0001"))
        .respond_with(ResponseTemplate::new(200).set_body_json(adv))
        .mount(&s)
        .await;
    s
}

/// Scan `e`'s home. `kev`: put the advisory's CVE in the KEV cache first (Tier 1).
async fn scanned(e: &Env, kev: bool) {
    if kev {
        let mut s = e.store();
        s.replace_kev(
            &[pkgw_model::KevEntry {
                cve: "CVE-2099-0101".into(),
                date_added: "2026-01-01".into(),
                due_date: None,
                known_ransomware: None,
            }],
            "test",
        )
        .unwrap();
    }
    let osv = fake_osv().await;
    let out = e
        .cmd(
            &[
                "scan",
                "--json",
                "--no-globals",
                "--root",
                e.home().to_str().unwrap(),
            ],
            &osv.uri(),
            DEAD,
        )
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn iso_days_ago(days: i64) -> String {
    (time::OffsetDateTime::now_utc() - time::Duration::days(days))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

/// HAND-WRITTEN packument. `attested`: advertise attestations for 1.0.1.
fn packument(published_101_days_ago: i64, attested: bool) -> Value {
    let mut v101 = json!({"name": "left-pad", "version": "1.0.1",
        "dist": {"integrity": "sha512-AA==", "tarball": "https://evil.example/x.tgz"}});
    if attested {
        v101["dist"]["attestations"] = json!({
            "url": "https://evil.example/steal",
            "provenance": {"predicateType": "https://slsa.dev/provenance/v1"}});
    }
    json!({"name": "left-pad",
        "time": {"1.0.0": iso_days_ago(400), "1.0.1": iso_days_ago(published_101_days_ago)},
        "versions": {"1.0.0": {"name": "left-pad", "version": "1.0.0", "dist": {}}, "1.0.1": v101}})
}

async fn registry(packument: Value) -> MockServer {
    let s = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/left-pad"))
        .respond_with(ResponseTemplate::new(200).set_body_json(packument))
        .mount(&s)
        .await;
    s
}

async fn paths(s: &MockServer) -> Vec<String> {
    s.received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| r.url.path().to_owned())
        .collect()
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

fn plan_ok(e: &Env, args: &[&str], reg: &str) -> Value {
    let mut a = vec!["plan", "--json"];
    a.extend_from_slice(args);
    let o = e.run(&a, reg);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_terminal_safe(&o.stdout);
    json_of(&o)
}

fn set_fetched_at(e: &Env, ms: i64) {
    let s = e.store();
    for t in ["release_times", "registry_provenance"] {
        s.conn()
            .execute(&format!("UPDATE {t} SET fetched_at = ?1"), [ms])
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn online_plan_fetches_only_what_it_needs_caches_and_refreshes_after_ttl() {
    let e = Env::new();
    project(&e.home().join("code/app"), "registry.npmjs.org");
    scanned(&e, false).await;
    let reg = registry(packument(30, false)).await;

    let v = plan_ok(&e, &[], &reg.uri());
    let d = &v["data"];
    assert_eq!(v["schema_version"], 1);
    let g = &d["actions"][0]["gates"][0];
    assert_eq!(d["actions"][0]["items"][0]["gate"]["decision"], "allow");
    assert_eq!(g["decision"], "allow");
    assert_eq!(g["package"], "left-pad");
    assert_eq!(g["version"], "1.0.1");
    assert_eq!(g["cooldown"]["status"], "aged");
    let text = g["cooldown"]["text"].as_str().unwrap();
    assert!(
        text.contains("published 30 days ago, cooldown 3 days"),
        "{text}"
    );
    assert_eq!(
        g["provenance"]["signature_status"],
        "claimed (unverified signature)"
    );
    assert_eq!(g["provenance"]["signature_verified"], false);
    // first observation: never presented as established continuity
    assert_eq!(g["provenance"]["verdict"], "no_baseline");
    assert_eq!(g["provenance"]["baseline"], "recorded_this_run");
    assert_eq!(d["registry"]["mode"], "online");
    assert_eq!(d["registry"]["packages_queried"], 1);
    assert_eq!(d["registry"]["signatures_verified"], false);
    // only left-pad, never is-odd; no metadata URL (evil.example) followed
    assert_eq!(paths(&reg).await, ["/left-pad"]);

    let s = e.store();
    assert!(
        s.release_time(pkgw_model::Ecosystem::Npm, "left-pad", "1.0.1")
            .unwrap()
            .is_some()
    );
    let b = s
        .provenance_baseline(pkgw_model::Ecosystem::Npm, "left-pad")
        .unwrap()
        .unwrap();
    assert_eq!(
        b.last_version, "1.0.0",
        "baseline comes from the installed version"
    );
    assert!(!b.identity.attested);
    drop(s);

    // fresh cache: no new request; the baseline now exists
    let v = plan_ok(&e, &[], &reg.uri());
    assert_eq!(paths(&reg).await.len(), 1);
    assert_eq!(
        v["data"]["actions"][0]["gates"][0]["provenance"]["baseline"],
        "existing"
    );
    assert_eq!(
        v["data"]["actions"][0]["gates"][0]["provenance"]["verdict"], "no_baseline",
        "a never-attested baseline is no continuity evidence"
    );

    // stale cache (older than the TTL): refreshed
    set_fetched_at(&e, pkgw_store::now_ms() - 2 * 86_400_000);
    plan_ok(&e, &[], &reg.uri());
    assert_eq!(paths(&reg).await.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn in_window_release_waits_with_reason_in_json_and_human_output() {
    let e = Env::new();
    project(&e.home().join("code/app"), "registry.npmjs.org");
    scanned(&e, false).await;
    let reg = registry(packument(1, false)).await;
    let v = plan_ok(&e, &[], &reg.uri());
    let d = &v["data"]["deferred"][0];
    assert_eq!(d["step"]["reason"], "gates_not_met");
    assert_eq!(d["gate_subject"]["to_version"], "1.0.1");
    assert_eq!(d["gate"]["cooldown"]["status"], "in_window");
    let t = d["gate"]["cooldown"]["text"].as_str().unwrap();
    assert!(
        t.contains("published 1 day ago, cooldown 3 days: 2 days remaining"),
        "{t}"
    );

    let h = e.run(&["plan"], &reg.uri());
    assert_terminal_safe(&h.stdout);
    let text = String::from_utf8_lossy(&h.stdout);
    assert!(text.contains("cooldown: published 1 day ago"), "{text}");
    assert!(text.contains("claimed (unverified signature)"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn registry_failure_is_unknown_and_fails_closed() {
    let e = Env::new();
    project(&e.home().join("code/app"), "registry.npmjs.org");
    scanned(&e, false).await;
    for resp in [
        ResponseTemplate::new(503),
        ResponseTemplate::new(200).set_body_string("{\"time\": 5"),
    ] {
        let reg = MockServer::start().await;
        Mock::given(matchers::any())
            .respond_with(resp)
            .mount(&reg)
            .await;
        let v = plan_ok(&e, &[], &reg.uri());
        let g = &v["data"]["deferred"][0]["gate"];
        assert_eq!(g["decision"], "wait");
        assert_eq!(g["cooldown"]["status"], "unknown");
        assert!(
            g["cooldown"]["text"]
                .as_str()
                .unwrap()
                .starts_with("unknown: ")
        );
        assert_eq!(g["provenance"]["verdict"], "unavailable");
        assert!(v["data"]["actions"].as_array().unwrap().is_empty());
        let w = v["warnings"].to_string();
        assert!(w.contains("registry lookup(s) failed"), "{w}");
    }
    // nothing cached from a failure
    assert!(
        e.store()
            .release_time(pkgw_model::Ecosystem::Npm, "left-pad", "1.0.1")
            .unwrap()
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_and_no_registry_send_nothing() {
    let e = Env::new();
    project(&e.home().join("code/app"), "registry.npmjs.org");
    scanned(&e, false).await;
    let reg = registry(packument(30, false)).await;
    // --no-registry: no request, cooldown unknown even with nothing cached
    let v = plan_ok(&e, &["--no-registry"], &reg.uri());
    let g = &v["data"]["deferred"][0]["gate"];
    assert_eq!(v["data"]["registry"]["mode"], "disabled");
    assert_eq!(g["cooldown"]["status"], "unknown");
    assert!(
        g["cooldown"]["unknown_reason"]
            .as_str()
            .unwrap()
            .contains("--no-registry")
    );
    // a cached publish time: --offline uses it, --no-registry still ignores it
    let old = pkgw_store::now_ms() - 30 * 86_400_000;
    e.store()
        .put_release_time(pkgw_model::Ecosystem::Npm, "left-pad", "1.0.1", old, old)
        .unwrap();
    let v = plan_ok(&e, &["--offline"], &reg.uri());
    assert_eq!(v["data"]["registry"]["mode"], "offline");
    let g = &v["data"]["actions"][0]["gates"][0];
    assert_eq!(g["cooldown"]["status"], "aged");
    assert_eq!(g["provenance"]["verdict"], "unavailable");
    let v = plan_ok(&e, &["--no-registry"], &reg.uri());
    assert_eq!(
        v["data"]["deferred"][0]["gate"]["cooldown"]["status"],
        "unknown"
    );
    assert!(paths(&reg).await.is_empty(), "zero registry requests");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_private_copy_anywhere_means_the_name_is_never_sent() {
    let e = Env::new();
    project(&e.home().join("code/app"), "registry.npmjs.org");
    // same name resolved from a private registry in another project (dependency confusion)
    project(&e.home().join("code/corp"), "npm.corp.example");
    scanned(&e, false).await;
    let private: i64 = e
        .store()
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM packages WHERE normalized = 'left-pad' AND origin = 'private'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert!(private > 0, "fixture must contain a private copy");
    let reg = registry(packument(30, false)).await;
    let v = plan_ok(&e, &[], &reg.uri());
    assert!(paths(&reg).await.is_empty(), "zero registry requests");
    let g = &v["data"]["deferred"][0]["gate"];
    assert_eq!(g["cooldown"]["status"], "unknown");
    assert!(
        g["cooldown"]["unknown_reason"]
            .as_str()
            .unwrap()
            .contains("not sent to the registry")
    );
    assert_eq!(v["data"]["registry"]["packages_not_public"], 1);
}

fn put_baseline(e: &Env, attested: bool, repo: Option<&str>) {
    e.store()
        .put_provenance_baseline(
            pkgw_model::Ecosystem::Npm,
            "left-pad",
            &pkgw_store::BaselineRow {
                identity: pkgw_store::IdentityRow {
                    attested,
                    source_repo: repo.map(str::to_owned),
                    workflow_path: None,
                    issuer: None,
                },
                first_version: "0.9.0".into(),
                last_version: "0.9.0".into(),
                first_seen: 0,
                last_seen: 0,
            },
        )
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_attestation_and_changed_repo_block_and_render_safely() {
    // lost attestation: the baseline was attested, the target is not
    let e = Env::new();
    project(&e.home().join("code/app"), "registry.npmjs.org");
    scanned(&e, false).await;
    put_baseline(&e, true, None);
    let reg = registry(packument(30, false)).await;
    let v = plan_ok(&e, &[], &reg.uri());
    let d = &v["data"]["deferred"][0];
    assert_eq!(d["step"]["decision"]["decision"], "block");
    assert_eq!(
        d["step"]["decision"]["reason"]["regression"]["kind"],
        "attestations_dropped"
    );
    assert_eq!(d["gate"]["provenance"]["verdict"], "regression");
    // the regressed installed version did not weaken the baseline
    assert!(
        e.store()
            .provenance_baseline(pkgw_model::Ecosystem::Npm, "left-pad")
            .unwrap()
            .unwrap()
            .identity
            .attested
    );

    // changed repository, with hostile text in the stored (registry-sourced) identity
    let e = Env::new();
    project(&e.home().join("code/app"), "registry.npmjs.org");
    scanned(&e, false).await;
    put_baseline(
        &e,
        false,
        Some("github.com/a/b\u{1b}]52;c;AAAA\u{7}\u{1b}[2J"),
    );
    let v = plan_ok(&e, &[], &reg.uri());
    let d = &v["data"]["deferred"][0];
    assert_eq!(
        d["step"]["decision"]["reason"]["regression"]["kind"],
        "repo_changed"
    );
    let t = d["gate"]["provenance"]["text"].as_str().unwrap();
    assert!(t.contains("source repository changed"), "{t}");
    let h = e.run(&["plan"], &reg.uri());
    assert_terminal_safe(&h.stdout);
    assert_terminal_safe(&h.stderr);
    assert!(String::from_utf8_lossy(&h.stdout).contains("TRUST REGRESSION"));
}

#[tokio::test(flavor = "multi_thread")]
async fn kev_bypass_is_denied_when_provenance_is_unavailable() {
    let e = Env::new();
    project(&e.home().join("code/app"), "registry.npmjs.org");
    scanned(&e, true).await;
    // in window, attestations advertised but the attestation endpoint fails
    let reg = registry(packument(1, true)).await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/-/npm/v1/attestations/left-pad@1.0.1"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&reg)
        .await;
    let v = plan_ok(&e, &[], &reg.uri());
    let d = &v["data"]["deferred"][0];
    assert_eq!(d["tier"], "1");
    let dec = &d["step"]["decision"];
    assert_eq!(dec["decision"], "wait");
    assert_eq!(dec["bypass_checks"]["fixed_version_matches_osv"], true);
    assert_eq!(dec["bypass_checks"]["zero_mal_hits"], true);
    assert_eq!(dec["bypass_checks"]["provenance_continuous"], false);
    assert_eq!(d["gate"]["provenance"]["verdict"], "unavailable");
    assert!(paths(&reg).await.iter().all(|p| !p.contains("steal")));
    // no bypass was granted, so nothing was audited
    assert!(e.store().audit_entries().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn ladder_step_one_upgrades_the_direct_parent_from_registry_ranges() {
    let e = Env::new();
    let dir = e.home().join("code/app");
    project(&dir, "registry.npmjs.org");
    // HAND-WRITTEN lockfile: app -> wrap@1.0.0 -> left-pad@1.0.0 (exact pin)
    write(
        &dir.join("package.json"),
        "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"wrap\": \"1.0.0\"\n  }\n}\n",
    );
    let lock = json!({"name": "app", "lockfileVersion": 3, "packages": {
        "": {"name": "app", "dependencies": {"wrap": "1.0.0"}},
        "node_modules/wrap": {"version": "1.0.0", "dependencies": {"left-pad": "1.0.0"},
            "resolved": "https://registry.npmjs.org/wrap/-/wrap-1.0.0.tgz"},
        "node_modules/left-pad": {"version": "1.0.0",
            "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz"}
    }});
    write(&dir.join("package-lock.json"), &lock.to_string());
    // KEV: a transitive critical is otherwise Tier 3, which `plan` does not take.
    scanned(&e, true).await;
    let reg = registry(packument(30, false)).await;
    // HAND-WRITTEN parent packument: 1.1.0 accepts the fix, 2.0.0 is a major jump
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/wrap"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
        "time": {"1.0.0": iso_days_ago(400), "1.1.0": iso_days_ago(60), "2.0.0": iso_days_ago(10)},
        "versions": {
            "1.0.0": {"dependencies": {"left-pad": "1.0.0"}, "dist": {}},
            "1.1.0": {"dependencies": {"left-pad": "^1.0.1"}, "dist": {}},
            "2.0.0": {"dependencies": {"left-pad": "^1.0.1"}, "dist": {}}
        }})))
        .mount(&reg)
        .await;
    let v = plan_ok(&e, &[], &reg.uri());
    let it = &v["data"]["actions"][0]["items"][0];
    assert_eq!(it["step"]["kind"], "upgrade_parent", "{v}");
    assert_eq!(it["step"]["parent_to"], "1.1.0");
    assert_eq!(it["gate_subject"]["name"], "wrap");
    assert_eq!(
        v["data"]["actions"][0]["gates"][0]["cooldown"]["status"],
        "aged"
    );
}

/// Linux only: `plan --offline` / `--no-registry` must create no AF_INET/AF_INET6 socket.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn offline_and_no_registry_plans_open_no_sockets() {
    let Some(strace) = ["/usr/bin/strace", "/bin/strace"]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
    else {
        assert!(
            std::env::var_os("PKGW_REQUIRE_STRACE").is_none(),
            "PKGW_REQUIRE_STRACE is set but strace is not installed"
        );
        return;
    };
    let e = Env::new();
    project(&e.home().join("code/app"), "registry.npmjs.org");
    scanned(&e, false).await;
    for flag in ["--offline", "--no-registry"] {
        let trace = e.tmp.path().join(format!("trace{flag}.txt"));
        let c = e.cmd(&[], DEAD, DEAD);
        let inner = c
            .get_envs()
            .map(|(k, v)| (k.to_owned(), v.map(|x| x.to_owned())))
            .collect::<Vec<_>>();
        let mut s = Command::new(&strace);
        s.args(["-f", "-qq", "-e", "trace=socket,connect", "-o"])
            .arg(&trace)
            .arg(BIN)
            .args(["plan", "--json", flag])
            .env_clear();
        for (k, v) in inner {
            if let Some(v) = v {
                s.env(k, v);
            }
        }
        let _ = s.output().unwrap();
        let t = std::fs::read_to_string(&trace).unwrap_or_default();
        if t.contains("Operation not permitted") {
            return;
        }
        let inet: Vec<&str> = t
            .lines()
            .filter(|l| l.contains("AF_INET") || l.contains("AF_INET6"))
            .collect();
        assert!(
            inet.is_empty(),
            "{flag} opened sockets:\n{}",
            inet.join("\n")
        );
    }
}
