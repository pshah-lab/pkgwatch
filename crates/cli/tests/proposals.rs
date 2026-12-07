//! Phase 3c end to end: `pkgw schedule run` stages a pending proposal (human in the loop), which
//! `pkgw plan --pending` lists with its staleness and `pkgw plan --refresh <id>` turns into a fresh
//! plan. A proposal can never be applied; nothing in the scheduled run mutates a project.
//!
//! Every network endpoint is a local wiremock server. All feed, OSV and registry payloads are
//! HAND-WRITTEN fixtures (`json!`); ids use year 2099.
#![cfg(unix)]
#![allow(clippy::disallowed_methods)] // runs the pkgw binary (test only)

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
    fn app(&self) -> PathBuf {
        self.home().join("code/app")
    }
    fn lockfile(&self) -> PathBuf {
        self.app().join("package-lock.json")
    }
    fn shim_ran(&self) -> bool {
        self.tmp.path().join("shim-ran").exists()
    }
    /// `uri`: the mock serving OSV, feeds and the npm registry (or [`DEAD`]).
    fn cmd(&self, args: &[&str], uri: &str) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env_clear()
            .envs(common::base_env())
            .env("HOME", self.home())
            .env("PATH", self.shim())
            .env("PKGW_STATE_DIR", self.state())
            .env("PKGW_SCHEDULE_DIR", self.tmp.path().join("sched"))
            .env("PKGW_TEST_ALLOW_HTTP1", "1")
            .env("PKGW_OSV_URL", uri)
            .env("PKGW_OSV_DATA_URL", format!("{uri}/data"))
            .env("PKGW_KEV_URL", format!("{uri}/kev.json"))
            .env("PKGW_EPSS_URL", format!("{uri}/epss.csv"))
            .env("PKGW_NPM_REGISTRY_URL", uri)
            .env("PKGW_PYPI_URL", uri);
        c
    }
    fn schedule_run(&self, uri: &str) -> Output {
        let state = self.state();
        self.cmd(
            &[
                "--json",
                "schedule",
                "run",
                "--state-dir",
                state.to_str().unwrap(),
            ],
            uri,
        )
        .env_remove("PKGW_STATE_DIR")
        .output()
        .unwrap()
    }
    fn run(&self, args: &[&str], uri: &str) -> Output {
        self.cmd(args, uri).output().unwrap()
    }
    fn store(&self) -> pkgw_store::Store {
        pkgw_store::Store::open(&self.state()).unwrap()
    }
    fn project_files(&self) -> (Vec<u8>, Vec<u8>) {
        (
            std::fs::read(self.app().join("package.json")).unwrap(),
            std::fs::read(self.lockfile()).unwrap(),
        )
    }
}

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

/// An npm project with a vulnerable direct `left-pad@1.0.0` (CVSS 9.8 → Tier 2), and an `npm`
/// on PATH that records any execution (it must never run).
fn project(e: &Env) {
    write(
        &e.app().join("package.json"),
        "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"left-pad\": \"1.0.0\"\n  }\n}\n",
    );
    let lock = json!({"name": "app", "lockfileVersion": 3, "packages": {
        "": {"name": "app", "dependencies": {"left-pad": "1.0.0"}},
        "node_modules/left-pad": {"version": "1.0.0",
            "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.0.0.tgz"}
    }});
    write(&e.lockfile(), &lock.to_string());
    use std::os::unix::fs::PermissionsExt;
    let shim = e.shim().join("npm");
    write(
        &shim,
        &format!(
            "#!/bin/sh\ntouch '{}'\nexit 99\n",
            e.tmp.path().join("shim-ran").display()
        ),
    );
    std::fs::set_permissions(&shim, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn zip_records(recs: &[Value]) -> Vec<u8> {
    use std::io::Write;
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for r in recs {
        w.start_file(format!("{}.json", r["id"].as_str().unwrap()), opts)
            .unwrap();
        w.write_all(r.to_string().as_bytes()).unwrap();
    }
    w.finish().unwrap().into_inner()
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
                    json!({"vulns": [{"id": "GHSA-2099-lp01", "modified": "2099-01-01T00:00:00Z"}]})
                }
                _ => json!({}),
            })
            .collect();
        ResponseTemplate::new(200).set_body_json(json!({"results": results}))
    }
}

fn iso_days_ago(days: i64) -> String {
    (time::OffsetDateTime::now_utc() - time::Duration::days(days))
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap()
}

/// Feeds, OSV (online and the offline database download) and the npm registry on one server.
/// `fix_age_days`: how long ago left-pad 1.0.1 was published (30 → past the cooldown).
async fn server(fix_age_days: i64) -> MockServer {
    let s = MockServer::start().await;
    Mock::given(matchers::path("/kev.json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "catalogVersion": "2099.01.01",
            "vulnerabilities": [{"cveID": "CVE-2099-0001", "dateAdded": "2099-01-01"}]
        })))
        .mount(&s)
        .await;
    Mock::given(matchers::path("/epss.csv"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "#model_version:v2099.01.01,score_date:2099-01-01T00:00:00+0000\ncve,epss,percentile\nCVE-2099-0001,0.5,0.9\n",
        ))
        .mount(&s)
        .await;
    for eco in ["npm", "PyPI"] {
        let rec = json!({"id": format!("GHSA-2099-{eco}"), "modified": "2099-01-01T00:00:00Z",
            "summary": "hand-written fixture",
            "affected": [{"package": {"ecosystem": eco, "name": "nothing-installed"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]});
        Mock::given(matchers::path(format!("/data/{eco}/all.zip")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(zip_records(&[rec])))
            .mount(&s)
            .await;
    }
    Mock::given(matchers::method("POST"))
        .and(matchers::path("/v1/querybatch"))
        .respond_with(FakeOsv)
        .mount(&s)
        .await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/v1/vulns/GHSA-2099-lp01"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "GHSA-2099-lp01", "modified": "2099-01-01T00:00:00Z",
            "severity": [{"type": "CVSS_V3", "score": CRIT}],
            "affected": [{"package": {"ecosystem": "npm", "name": "left-pad"},
                          "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}]
        })))
        .mount(&s)
        .await;
    Mock::given(matchers::method("GET"))
        .and(matchers::path("/left-pad"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"name": "left-pad",
            "time": {"1.0.0": iso_days_ago(400), "1.0.1": iso_days_ago(fix_age_days)},
            "versions": {"1.0.0": {"name": "left-pad", "version": "1.0.0", "dist": {}},
                         "1.0.1": {"name": "left-pad", "version": "1.0.1", "dist": {}}}})),
        )
        .mount(&s)
        .await;
    s
}

fn json_of(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|err| {
        panic!(
            "{err}: stdout={} stderr={}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn pending(e: &Env) -> Vec<Value> {
    let o = e.run(&["--json", "plan", "--pending"], DEAD);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let v = json_of(&o);
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["command"], "plan-pending");
    assert_eq!(v["data"]["mutated"], false);
    v["data"]["proposals"].as_array().unwrap().clone()
}

/// Apply with this confirmation must be refused without touching anything.
fn assert_apply_refused(e: &Env, fp: &str) {
    let before = e.project_files();
    let o = e.run(&["apply", "--confirm", fp], DEAD);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(
        stderr(&o).contains("does not match any current plan"),
        "{}",
        stderr(&o)
    );
    assert_eq!(e.project_files(), before);
    assert!(!e.shim_ran());
    assert_eq!(e.store().count("snapshots").unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn scheduled_run_stages_a_proposal_that_can_never_be_applied() {
    let s = server(30).await;
    let e = Env::new();
    project(&e);
    let original = e.project_files();

    let o = e.schedule_run(&s.uri());
    let v = json_of(&o);
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["command"], "schedule-run");
    let d = &v["data"];
    assert_eq!(o.status.code(), Some(1), "{d} {}", stderr(&o));
    assert_eq!(d["outcome"], "findings");
    assert_eq!(d["level"], 0);
    let st = &d["staging"];
    assert_eq!(st["status"], "staged", "{st}");
    assert_eq!(st["actions"], 1);
    assert_eq!(st["items"], 1);
    assert_eq!(st["superseded"], 0);
    let id = st["proposal_id"].as_i64().unwrap();
    let pfp = st["proposal_fingerprint"].as_str().unwrap().to_owned();
    assert_eq!(pfp.len(), 64);

    // zero project changes, nothing spawned, no snapshot, no confirmable plan
    assert_eq!(e.project_files(), original);
    assert!(!e.shim_ran(), "staging never executes anything");
    let store = e.store();
    assert_eq!(store.count("snapshots").unwrap(), 0);
    assert_eq!(store.count("plans").unwrap(), 0, "a proposal is not a plan");
    assert_eq!(store.count("proposals").unwrap(), 1);
    assert_eq!(store.verify_audit_chain().unwrap(), None);
    let rows = store.audit_entries().unwrap();
    assert_eq!(rows.len(), 1, "one audit row per run");
    assert_eq!(
        (rows[0].actor.as_str(), rows[0].event.as_str()),
        ("schedule", "schedule_run")
    );
    let detail: Value = serde_json::from_str(&rows[0].detail_json).unwrap();
    assert_eq!(detail["staging"]["status"], "staged");
    assert_eq!(detail["staging"]["proposal_id"], id);
    assert_eq!(detail["staged_items"], 1);
    drop(store);

    // review surface
    let ps = pending(&e);
    assert_eq!(ps.len(), 1);
    let p = &ps[0];
    assert_eq!(p["id"], id);
    assert_eq!(p["actor"], "schedule");
    assert_eq!(p["items"], 1);
    assert_eq!(p["tiers"], json!([2]));
    assert_eq!(p["confirmable"], false);
    assert_eq!(p["proposal_fingerprint"], pfp.as_str());
    assert_eq!(p["refresh_needed"], false, "{p}");
    assert_eq!(p["refresh_command"], format!("pkgw plan --refresh {id}"));
    let h = e.run(&["plan", "--pending"], DEAD);
    let text = String::from_utf8_lossy(&h.stdout);
    assert!(text.contains("1 proposal(s) waiting"), "{text}");
    assert!(
        text.contains(&format!("pkgw plan --refresh {id}")),
        "{text}"
    );

    // a proposal can never be applied, fresh or not, full fingerprint or prefix
    assert_apply_refused(&e, &pfp);
    assert_apply_refused(&e, &pfp[..16]);

    // schedule status reports it
    let st = json_of(&e.run(
        &["--json", "schedule", "status", "--platform", "systemd"],
        DEAD,
    ));
    assert_eq!(st["data"]["pending_proposals"], 1);

    // the next run supersedes it (same environment set); the old one is kept, not deleted
    let o = e.schedule_run(&s.uri());
    let d = json_of(&o)["data"].clone();
    assert_eq!(d["staging"]["status"], "staged", "{d}");
    assert_eq!(d["staging"]["superseded"], 1);
    let id2 = d["staging"]["proposal_id"].as_i64().unwrap();
    assert_ne!(id2, id);
    let ps = pending(&e);
    assert_eq!(ps.len(), 1);
    assert_eq!(ps[0]["id"], id2);
    let old = e.store().proposal(id).unwrap().unwrap();
    assert_eq!(old.status, "superseded");
    assert_eq!(e.project_files(), original);
    assert!(!e.shim_ran());
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_proposals_are_flagged_and_refresh_makes_a_fresh_plan() {
    let s = server(30).await;
    let e = Env::new();
    project(&e);
    let original = e.project_files();
    let d = json_of(&e.schedule_run(&s.uri()))["data"].clone();
    let id = d["staging"]["proposal_id"].as_i64().unwrap();
    let pfp = d["staging"]["proposal_fingerprint"]
        .as_str()
        .unwrap()
        .to_owned();
    let stale = |e: &Env| pending(e)[0].clone();

    // older than the 1 h plan expiry
    e.store()
        .conn()
        .execute(
            "UPDATE proposals SET created_at = created_at - 7200000 WHERE id = ?1",
            [id],
        )
        .unwrap();
    let p = stale(&e);
    assert_eq!(p["stale"]["expired"], true, "{p}");
    assert_eq!(p["refresh_needed"], true);
    assert!(p["age_minutes"].as_i64().unwrap() >= 120);
    assert_apply_refused(&e, &pfp);
    e.store()
        .conn()
        .execute(
            "UPDATE proposals SET created_at = created_at + 7200000 WHERE id = ?1",
            [id],
        )
        .unwrap();
    assert_eq!(stale(&e)["refresh_needed"], false);

    // a guarded lockfile changed (and changed back: digests, not mtimes, decide)
    std::fs::write(e.lockfile(), b"{}").unwrap();
    let p = stale(&e);
    assert_eq!(p["stale"]["digests_changed"], true, "{p}");
    assert_eq!(p["stale"]["expired"], false);
    let changed = p["stale"]["changed_files"].to_string();
    assert!(changed.contains("package-lock.json"), "{changed}");
    assert_eq!(p["refresh_needed"], true);
    let h = String::from_utf8_lossy(&e.run(&["plan", "--pending"], DEAD).stdout).into_owned();
    assert!(
        h.contains("refresh needed: a lockfile/manifest changed"),
        "{h}"
    );
    std::fs::write(e.lockfile(), &original.1).unwrap();
    assert_eq!(stale(&e)["stale"]["digests_changed"], false);

    // a newer scan finished
    let o = e.run(
        &[
            "scan",
            "--json",
            "--no-globals",
            "--root",
            e.home().to_str().unwrap(),
        ],
        &s.uri(),
    );
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    let p = stale(&e);
    assert_eq!(p["stale"]["newer_scan"], true, "{p}");
    assert_eq!(p["refresh_needed"], true);
    assert_apply_refused(&e, &pfp);

    // refresh: re-plan now (online registry), store it, fresh fingerprint
    let o = e.run(&["--json", "plan", "--refresh", &id.to_string()], &s.uri());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let v = json_of(&o);
    assert_eq!(v["command"], "plan");
    let d = &v["data"];
    assert_eq!(d["refreshed_from"], id);
    assert_eq!(d["mutated"], false);
    assert_eq!(d["tier_filter"], 2);
    let fresh = d["fingerprint"].as_str().unwrap().to_owned();
    assert_eq!(fresh.len(), 64);
    assert_ne!(fresh, pfp, "refresh yields a fresh fingerprint");
    assert_eq!(e.project_files(), original);
    let store = e.store();
    assert_eq!(store.count("plans").unwrap(), 1);
    let row = store.proposal(id).unwrap().unwrap();
    assert_eq!(row.status, "refreshed");
    assert_eq!(row.refreshed_fingerprint.as_deref(), Some(fresh.as_str()));
    let last = store.audit_entries().unwrap().pop().unwrap();
    assert_eq!(
        (last.actor.as_str(), last.event.as_str()),
        ("cli", "proposal_refreshed")
    );
    let detail: Value = serde_json::from_str(&last.detail_json).unwrap();
    assert_eq!(detail["proposal_id"], id);
    assert_eq!(detail["fingerprint"], fresh.as_str());
    drop(store);
    assert!(pending(&e).is_empty());

    // the old proposal fingerprint still never applies; only the fresh plan resolves
    assert_apply_refused(&e, &pfp);
    let o = e.run(
        &["--json", "apply", "--dry-run", "--confirm", &fresh[..16]],
        DEAD,
    );
    let dv = json_of(&o);
    assert_eq!(o.status.code(), Some(0), "{dv} {}", stderr(&o));
    assert_eq!(dv["data"]["outcome"], "dry_run");
    assert_eq!(e.project_files(), original);
    assert!(!e.shim_ran(), "a dry run executes nothing");

    // a refreshed proposal cannot be refreshed again
    let o = e.run(&["plan", "--refresh", &id.to_string()], &s.uri());
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("not pending"), "{}", stderr(&o));
    let o = e.run(&["plan", "--refresh", "999"], &s.uri());
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("no proposal #999"), "{}", stderr(&o));
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_actionable_stages_nothing() {
    // The fix was published 1 day ago: inside the Tier 2 cooldown, so it is deferred.
    let s = server(1).await;
    let e = Env::new();
    project(&e);
    let o = e.schedule_run(&s.uri());
    let d = json_of(&o)["data"].clone();
    assert_eq!(o.status.code(), Some(1), "{d}");
    assert_eq!(d["staging"]["status"], "nothing_to_stage", "{d}");
    assert!(
        d["staging"]["reason"]
            .as_str()
            .unwrap()
            .contains("1 deferred"),
        "{d}"
    );
    assert!(d["staging"]["proposal_id"].is_null());
    assert_eq!(e.store().count("proposals").unwrap(), 0);
    assert_eq!(e.store().count("plans").unwrap(), 0);
    assert!(pending(&e).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_sync_stages_nothing() {
    let s = server(30).await;
    let e = Env::new();
    project(&e);
    let state = e.state();
    let o = e
        .cmd(
            &[
                "--json",
                "schedule",
                "run",
                "--state-dir",
                state.to_str().unwrap(),
            ],
            &s.uri(),
        )
        .env_remove("PKGW_STATE_DIR")
        .env("PKGW_KEV_URL", DEAD)
        .output()
        .unwrap();
    let d = json_of(&o)["data"].clone();
    assert_eq!(o.status.code(), Some(1), "findings still win: {d}");
    assert_eq!(d["sync"]["exit_code"], 2);
    assert_eq!(d["staging"]["status"], "skipped", "{d}");
    assert!(
        d["staging"]["reason"]
            .as_str()
            .unwrap()
            .contains("sync-db failed"),
        "{d}"
    );
    assert_eq!(e.store().count("proposals").unwrap(), 0);
    let reg: Vec<_> = s
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.url.path() == "/left-pad")
        .collect();
    assert!(
        reg.is_empty(),
        "no registry lookups when staging is skipped"
    );
    let rows = e.store().audit_entries().unwrap();
    let detail: Value = serde_json::from_str(&rows.last().unwrap().detail_json).unwrap();
    assert_eq!(detail["staging"]["status"], "skipped");
    assert_eq!(detail["staged_items"], 0);
}
