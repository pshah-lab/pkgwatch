//! End to end: `pkgw sync-db --osv-only` against a local mock of the OSV bucket, then
//! `pkgw scan --offline`. OSV records here are HAND-WRITTEN fixtures (ids use year 2099).
#![allow(clippy::disallowed_methods)]

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::{Value, json};
use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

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
    fn run(&self, args: &[&str], data_url: &str) -> Output {
        Command::new(BIN)
            .args(args)
            .env_clear()
            .envs(common::base_env())
            .env("HOME", self.home())
            .env("PATH", self.tmp.path().join("shim"))
            .env("PKGW_STATE_DIR", self.tmp.path().join("state"))
            .env("PKGW_OSV_DATA_URL", data_url)
            // never the real endpoints
            .env("PKGW_OSV_URL", "http://127.0.0.1:9")
            .env("PKGW_KEV_URL", "http://127.0.0.1:9")
            .env("PKGW_EPSS_URL", "http://127.0.0.1:9")
            .output()
            .unwrap()
    }
}

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

fn zip_records(recs: &[Value]) -> Vec<u8> {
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

fn npm_zip() -> Vec<u8> {
    zip_records(&[
        json!({"id": "GHSA-2099-left-0001", "modified": "2099-01-01T00:00:00Z",
               "aliases": ["CVE-2099-0001"], "summary": "hand-written fixture",
               "affected": [{"package": {"ecosystem": "npm", "name": "left-pad"},
                             "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.0"}]}]}]}),
        json!({"id": "MAL-2099-0001", "modified": "2099-01-01T00:00:00Z",
               "summary": "hand-written fixture: malicious package",
               "affected": [{"package": {"ecosystem": "npm", "name": "evil-pkg"},
                             "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}]}),
    ])
}

fn project(e: &Env) {
    let lock = json!({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"left-pad": "1.2.0", "evil-pkg": "1.0.0", "safe-pkg": "2.0.0"}},
            "node_modules/left-pad": {"version": "1.2.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.2.0.tgz"},
            "node_modules/evil-pkg": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/evil-pkg/-/evil-pkg-1.0.0.tgz"},
            "node_modules/safe-pkg": {"version": "2.0.0", "resolved": "https://registry.npmjs.org/safe-pkg/-/safe-pkg-2.0.0.tgz"}
        }
    });
    write(
        &e.home().join("code/app/package-lock.json"),
        &lock.to_string(),
    );
    let sp = e.home().join("code/app/.venv/lib/python3.12/site-packages");
    write(
        &e.home().join("code/app/.venv/pyvenv.cfg"),
        "version = 3.12.0\n",
    );
    write(
        &sp.join("requests-2.0.0.dist-info/METADATA"),
        "Metadata-Version: 2.1\nName: requests\nVersion: 2.0.0\n",
    );
}

fn json_of(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

fn status_of<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    v["data"]["unscanned"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["package"]["name"] == name)
}

#[tokio::test(flavor = "multi_thread")]
async fn sync_db_then_offline_scan() {
    let server = MockServer::start().await;
    Mock::given(matchers::path("/npm/all.zip"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(npm_zip()))
        .mount(&server)
        .await;
    // PyPI export unavailable: that ecosystem must stay UNSCANNED offline
    Mock::given(matchers::path("/PyPI/all.zip"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let e = Env::new();
    project(&e);
    let uri = server.uri();

    let o = e.run(&["--json", "sync-db", "--osv-only"], &uri);
    assert_eq!(o.status.code(), Some(2), "one feed failed");
    let v = json_of(&o);
    let feeds = v["data"].as_array().unwrap();
    assert_eq!(feeds.len(), 2, "only the OSV feeds: {feeds:?}");
    assert_eq!(feeds[0]["feed"], "osv:npm");
    assert_eq!(feeds[0]["ok"], true);
    assert_eq!(feeds[0]["osv"]["kind"], "full");
    assert_eq!(feeds[0]["osv"]["records"], 2);
    assert_eq!(feeds[1]["feed"], "osv:PyPI");
    assert_eq!(feeds[1]["ok"], false);

    let root = e.home().join("code");
    let o = e.run(
        &[
            "--json",
            "scan",
            "--offline",
            "--no-globals",
            "--root",
            root.to_str().unwrap(),
        ],
        // offline: no URL is ever contacted; a dead one proves it
        "http://127.0.0.1:9",
    );
    let v = json_of(&o);
    assert_eq!(v["schema_version"], 1);
    let d = &v["data"];
    assert_eq!(o.status.code(), Some(1), "findings: {d}");
    // findings: T0 malware and the left-pad advisory
    let tiers: Vec<(String, String)> = d["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["display"]["package"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
                f["tier"].to_string(),
            )
        })
        .collect();
    assert!(
        tiers
            .iter()
            .any(|(n, t)| n == "evil-pkg@1.0.0" && t == "\"0\""),
        "{tiers:?}"
    );
    assert!(
        tiers
            .iter()
            .any(|(n, t)| n == "left-pad@1.2.0" && t == "\"3\""),
        "{tiers:?}"
    );
    assert_eq!(d["summary"]["packages"]["affected"], 2);
    assert_eq!(d["summary"]["packages"]["clean"], 1, "safe-pkg: {d}");
    // the never-synced ecosystem
    let req = status_of(&v, "requests").expect("requests is unscanned");
    assert_eq!(req["reason"]["reason"], "offline_no_data");
    // additive DB status block
    let db = d["offline_db"].as_array().unwrap();
    let npm = db.iter().find(|x| x["ecosystem"] == "npm").unwrap();
    assert_eq!(npm["synced"], true);
    assert_eq!(npm["stale"], false);
    assert_eq!(npm["age_days"], 0);
    assert!(npm["db_as_of"].is_string());
    let pypi = db.iter().find(|x| x["ecosystem"] == "PyPI").unwrap();
    assert_eq!(pypi["synced"], false);
    assert!(pypi["db_as_of"].is_null());
    let warnings = v["warnings"].to_string();
    assert!(
        warnings.contains("PyPI OSV database has never been synced"),
        "{warnings}"
    );
    assert!(!warnings.contains("Phase 3"), "{warnings}");
}
