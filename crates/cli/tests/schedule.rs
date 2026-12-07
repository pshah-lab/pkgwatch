//! `pkgw schedule …` end to end. Every test points PKGW_SCHEDULE_DIR / --dir and HOME at a temp
//! dir, so nothing is written to the real ~/Library/LaunchAgents, ~/.config/systemd/user or Task
//! Scheduler, and nothing here runs launchctl/systemctl/schtasks (pkgw never does either).
//! Feed and OSV payloads are HAND-WRITTEN fixtures (ids use year 2099).
#![allow(clippy::disallowed_methods)]

mod common;

use std::io::Write;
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
    fn sched(&self) -> PathBuf {
        self.tmp.path().join("sched")
    }
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(BIN);
        c.args(args)
            .env_clear()
            .envs(common::base_env())
            .env("HOME", self.home())
            .env("PATH", self.tmp.path().join("shim"))
            .env("PKGW_STATE_DIR", self.state())
            .env("PKGW_SCHEDULE_DIR", self.sched())
            .env("PKGW_TEST_ALLOW_HTTP1", "1")
            // never the real endpoints
            .env("PKGW_OSV_URL", "http://127.0.0.1:9")
            .env("PKGW_OSV_DATA_URL", "http://127.0.0.1:9")
            .env("PKGW_KEV_URL", "http://127.0.0.1:9")
            .env("PKGW_EPSS_URL", "http://127.0.0.1:9")
            .env("PKGW_NPM_REGISTRY_URL", "http://127.0.0.1:9")
            .env("PKGW_PYPI_URL", "http://127.0.0.1:9");
        c
    }
    fn run(&self, args: &[&str]) -> Output {
        self.cmd(args).output().unwrap()
    }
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

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[cfg(unix)]
fn mode(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
}

fn audit_rows(e: &Env) -> Vec<(String, String, Value)> {
    let store = pkgw_store::Store::open(&e.state()).unwrap();
    store
        .audit_entries()
        .unwrap()
        .into_iter()
        .map(|r| {
            (
                r.actor,
                r.event,
                serde_json::from_str(&r.detail_json).unwrap(),
            )
        })
        .collect()
}

#[test]
fn install_status_uninstall_roundtrip_every_platform() {
    for (platform, files) in [
        ("launchd", vec!["pkgwatch.monitor.plist"]),
        (
            "systemd",
            vec!["pkgwatch-monitor.service", "pkgwatch-monitor.timer"],
        ),
        ("windows", vec!["pkgwatch-monitor.xml"]),
    ] {
        // Each format is generated only from paths valid for it: Unix paths cannot go into a
        // Task Scheduler XML (golden tests in units.rs cover Windows output from any host).
        if (platform == "windows") != cfg!(windows) {
            continue;
        }
        let e = Env::new();
        let o = e.run(&[
            "--json",
            "schedule",
            "install",
            "--platform",
            platform,
            "--every",
            "6",
        ]);
        assert_eq!(o.status.code(), Some(0), "{platform}: {}", stderr(&o));
        let v = json_of(&o);
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["command"], "schedule-install");
        let d = &v["data"];
        assert_eq!(d["every_hours"], 6);
        assert!(d["offset_minutes"].as_u64().unwrap() < 360);
        assert_eq!(d["tested_on_real_os"], platform != "windows");
        let activate: Vec<&str> = d["activate"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        match platform {
            "launchd" => assert!(
                activate[0].starts_with("launchctl bootstrap gui/"),
                "{activate:?}"
            ),
            "systemd" => assert_eq!(
                activate,
                [
                    "systemctl --user daemon-reload",
                    "systemctl --user enable --now pkgwatch-monitor.timer"
                ]
            ),
            _ => assert!(activate[0].starts_with("schtasks /Create /TN pkgwatch-monitor /XML \"")),
        }
        for f in &files {
            let p = e.sched().join(f);
            let bytes = std::fs::read(&p).unwrap();
            let text = if platform == "windows" {
                assert_eq!(&bytes[..2], &[0xFF, 0xFE], "UTF-16LE BOM");
                let u: Vec<u16> = bytes[2..]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16(&u).unwrap()
            } else {
                String::from_utf8(bytes).unwrap()
            };
            assert!(
                text.contains("pkgwatch-managed: schedule v1 every=6h"),
                "{text}"
            );
            if f == &files[0] {
                assert!(text.contains(BIN), "exe path is embedded");
            }
            assert!(text.contains("schedule"));
            #[cfg(unix)]
            assert_eq!(
                mode(&p),
                if platform == "windows" { 0o600 } else { 0o644 },
                "{f}"
            );
        }
        // status: static, reads files + store
        let v = json_of(&e.run(&["--json", "schedule", "status", "--platform", platform]));
        let d = &v["data"];
        assert_eq!(d["installed"], true, "{d}");
        assert_eq!(d["scheduler_queried"], false);
        assert_eq!(d["files"][0]["every_hours"], 6);
        assert!(d["last_run"].is_null());
        // re-install over our own files is fine
        let o = e.run(&["--json", "schedule", "install", "--platform", platform]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        assert_eq!(
            json_of(&o)["data"]["replaced"].as_array().unwrap().len(),
            files.len()
        );
        // uninstall
        let o = e.run(&["--json", "schedule", "uninstall", "--platform", platform]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let d = json_of(&o)["data"].clone();
        assert_eq!(d["removed"].as_array().unwrap().len(), files.len());
        assert!(!d["deactivate"].as_array().unwrap().is_empty());
        for f in &files {
            assert!(!e.sched().join(f).exists());
        }
        let v = json_of(&e.run(&["--json", "schedule", "status", "--platform", platform]));
        assert_eq!(v["data"]["installed"], false);
        // audit: two installs, one uninstall, all actor `cli`
        let rows = audit_rows(&e);
        let events: Vec<_> = rows.iter().map(|r| (r.0.as_str(), r.1.as_str())).collect();
        assert_eq!(
            events,
            [
                ("cli", "schedule_install"),
                ("cli", "schedule_install"),
                ("cli", "schedule_uninstall")
            ]
        );
    }
}

/// A generated scheduler file as text: Task Scheduler XML is UTF-16LE with a BOM, the rest UTF-8.
fn read_unit(p: &std::path::Path) -> String {
    let bytes = std::fs::read(p).unwrap();
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let u: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&u).unwrap()
    } else {
        String::from_utf8(bytes).unwrap()
    }
}

#[test]
fn refuses_foreign_files_and_symlinks() {
    // Each OS only generates its own scheduler format: a Windows exe path is not a valid
    // systemd path, so on Windows this runs against the Task Scheduler file instead.
    let (platform, foreign_name) = if cfg!(windows) {
        ("windows", "pkgwatch-monitor.xml")
    } else {
        ("systemd", "pkgwatch-monitor.service")
    };
    let e = Env::new();
    std::fs::create_dir_all(e.sched()).unwrap();
    let svc = e.sched().join(foreign_name);
    std::fs::write(&svc, "[Unit]\nDescription=someone else's\n").unwrap();
    let o = e.run(&["schedule", "install", "--platform", platform]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("not written by pkgw"), "{}", stderr(&o));
    if !cfg!(windows) {
        assert!(
            !e.sched().join("pkgwatch-monitor.timer").exists(),
            "nothing is written when any target is refused"
        );
    }
    assert_eq!(
        std::fs::read_to_string(&svc).unwrap(),
        "[Unit]\nDescription=someone else's\n"
    );
    // uninstall leaves the foreign file alone (exit 2)
    let o = e.run(&["--json", "schedule", "uninstall", "--platform", platform]);
    assert_eq!(o.status.code(), Some(2));
    assert_eq!(json_of(&o)["data"]["kept"][0], foreign_name);
    assert!(svc.exists());
    // --force overwrites a regular foreign file
    let o = e.run(&["schedule", "install", "--platform", platform, "--force"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(read_unit(&svc).contains("pkgwatch-managed"));

    #[cfg(unix)]
    {
        // a symlink at the target is never written through, even with --force
        let victim = e.tmp.path().join("victim");
        std::fs::write(&victim, "precious").unwrap();
        let timer = e.sched().join("pkgwatch-monitor.timer");
        std::fs::remove_file(&timer).unwrap();
        std::os::unix::fs::symlink(&victim, &timer).unwrap();
        let o = e.run(&["schedule", "install", "--platform", "systemd", "--force"]);
        assert_eq!(o.status.code(), Some(2));
        assert!(stderr(&o).contains("symlink"), "{}", stderr(&o));
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");
        // and uninstall leaves the link (and its target) alone
        let o = e.run(&["--json", "schedule", "uninstall", "--platform", "systemd"]);
        assert_eq!(o.status.code(), Some(2));
        assert!(
            std::fs::symlink_metadata(&timer)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "precious");

        // a symlinked target directory is refused
        let real = e.tmp.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let linked = e.tmp.path().join("linked");
        std::os::unix::fs::symlink(&real, &linked).unwrap();
        let o = e.run(&[
            "schedule",
            "install",
            "--platform",
            "launchd",
            "--dir",
            linked.to_str().unwrap(),
        ]);
        assert_eq!(o.status.code(), Some(2));
        assert!(stderr(&o).contains("symlink"));
        assert_eq!(std::fs::read_dir(&real).unwrap().count(), 0);
    }
}

#[cfg(unix)]
#[test]
fn uninstall_removes_only_our_systemd_enable_link() {
    let e = Env::new();
    assert!(
        e.run(&["schedule", "install", "--platform", "systemd"])
            .status
            .success()
    );
    let wants = e.sched().join("timers.target.wants");
    std::fs::create_dir_all(&wants).unwrap();
    let link = wants.join("pkgwatch-monitor.timer");
    std::os::unix::fs::symlink(e.sched().join("pkgwatch-monitor.timer"), &link).unwrap();
    let other = wants.join("other.timer");
    std::os::unix::fs::symlink("/elsewhere/other.timer", &other).unwrap();
    let o = e.run(&["--json", "schedule", "uninstall", "--platform", "systemd"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(json_of(&o)["data"]["removed_enable_link"], true);
    assert!(std::fs::symlink_metadata(&link).is_err());
    assert!(
        std::fs::symlink_metadata(&other).is_ok(),
        "other links untouched"
    );
}

#[test]
fn print_writes_nothing_and_needs_no_dir() {
    let e = Env::new();
    for platform in ["launchd", "systemd", "windows"] {
        if (platform == "windows") != cfg!(windows) {
            let o = e.run(&["schedule", "print", "--platform", platform]);
            assert_eq!(
                o.status.code(),
                Some(2),
                "host paths are not valid for {platform}"
            );
            assert!(stderr(&o).contains("must be absolute"), "{}", stderr(&o));
            continue;
        }
        let o = e.run(&[
            "--json",
            "schedule",
            "print",
            "--platform",
            platform,
            "--every",
            "500",
        ]);
        assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
        let v = json_of(&o);
        assert_eq!(v["command"], "schedule-print");
        assert_eq!(v["data"]["every_hours"], 168, "clamped");
        assert!(v["warnings"][0].as_str().unwrap().contains("using 168"));
        assert!(
            v["data"]["files"][0]["text"]
                .as_str()
                .unwrap()
                .contains("pkgwatch-managed")
        );
        let o = e.run(&["schedule", "print", "--platform", platform]);
        assert!(String::from_utf8_lossy(&o.stdout).contains("==> pkgwatch"));
    }
    assert!(!e.sched().exists(), "print never touches disk");
    assert!(
        !e.state().exists(),
        "print does not even create the state dir"
    );
}

#[test]
fn hostile_state_dir_is_refused() {
    // The native format only: a Windows exe path is refused for systemd before the state dir.
    let platform = if cfg!(windows) { "windows" } else { "systemd" };
    let e = Env::new();
    for bad in [
        "/tmp/a\nExecStartPre=/bin/sh",
        "/tmp/a\u{1b}]52;c;x\u{7}",
        "relative/state",
    ] {
        let o = e
            .cmd(&["schedule", "print", "--platform", platform])
            .env("PKGW_STATE_DIR", bad)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(2), "{bad:?}");
        assert!(stderr(&o).contains("state directory"), "{}", stderr(&o));
        assert!(
            !String::from_utf8_lossy(&o.stderr).contains('\u{1b}'),
            "error output is sanitized"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let o = e
            .cmd(&["schedule", "print", "--platform", "launchd"])
            .env(
                "PKGW_STATE_DIR",
                std::ffi::OsStr::from_bytes(b"/tmp/\xff\xfe"),
            )
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(2));
        assert!(stderr(&o).contains("not valid UTF-8"), "{}", stderr(&o));
    }
    // A Unix state path is not an absolute Windows path: refused for Task Scheduler output.
    let o = e
        .cmd(&["schedule", "print", "--platform", "windows"])
        .env("PKGW_STATE_DIR", "/tmp/x")
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(2),
        "a Unix path is not an absolute Windows path"
    );
}

// ───────── schedule run ─────────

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

struct CleanOsv;
impl Respond for CleanOsv {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let n = body["queries"].as_array().unwrap().len();
        ResponseTemplate::new(200).set_body_json(json!({"results": vec![json!({}); n]}))
    }
}

async fn mock_all() -> MockServer {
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
        .respond_with(CleanOsv)
        .mount(&s)
        .await;
    s
}

fn project(e: &Env) {
    let lock = json!({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"left-pad": "1.2.0"}},
            "node_modules/left-pad": {"version": "1.2.0", "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.2.0.tgz"}
        }
    });
    let p = e.home().join("code/app/package-lock.json");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, lock.to_string()).unwrap();
}

fn run_cmd(e: &Env, uri: &str) -> Command {
    let mut c = e.cmd(&[
        "--json",
        "schedule",
        "run",
        "--state-dir",
        e.state().to_str().unwrap(),
    ]);
    c.env_remove("PKGW_STATE_DIR")
        .env("PKGW_OSV_URL", uri)
        .env("PKGW_OSV_DATA_URL", format!("{uri}/data"))
        .env("PKGW_KEV_URL", format!("{uri}/kev.json"))
        .env("PKGW_EPSS_URL", format!("{uri}/epss.csv"));
    c
}

#[tokio::test(flavor = "multi_thread")]
async fn schedule_run_syncs_scans_and_records_an_audit_row() {
    let server = mock_all().await;
    let e = Env::new();
    project(&e);
    let lockfile = e.home().join("code/app/package-lock.json");
    let before = std::fs::read(&lockfile).unwrap();

    let o = run_cmd(&e, &server.uri()).output().unwrap();
    let v = json_of(&o);
    assert_eq!(v["schema_version"], 1);
    assert_eq!(v["command"], "schedule-run");
    let d = &v["data"];
    assert_eq!(o.status.code(), Some(0), "{d} {}", stderr(&o));
    assert_eq!(d["outcome"], "complete");
    assert_eq!(d["level"], 0);
    assert_eq!(d["sync"]["exit_code"], 0, "{d}");
    assert_eq!(d["scan"]["exit_code"], 0, "{d}");
    let scan_id = d["scan_id"].as_i64().expect("a new scan was recorded");

    // read-only toward projects
    assert_eq!(std::fs::read(&lockfile).unwrap(), before);
    // the store has the feeds and the scan
    let store = pkgw_store::Store::open(&e.state()).unwrap();
    assert!(
        store
            .sync_state("kev")
            .unwrap()
            .unwrap()
            .last_success
            .is_some()
    );
    assert!(
        store
            .sync_state("osv:npm")
            .unwrap()
            .unwrap()
            .last_success
            .is_some()
    );
    assert_eq!(store.latest_finished_scan().unwrap().unwrap().id, scan_id);
    assert_eq!(store.count("snapshots").unwrap(), 0, "no snapshots");
    assert_eq!(store.count("plans").unwrap(), 0, "no plans");
    assert_eq!(store.verify_audit_chain().unwrap(), None);
    drop(store);
    let rows = audit_rows(&e);
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].0.as_str(), rows[0].1.as_str()),
        ("schedule", "schedule_run")
    );
    assert_eq!(rows[0].2["exit_code"], 0);
    assert_eq!(rows[0].2["scan_id"], scan_id);

    // status shows the last run
    let v = json_of(&e.run(&["--json", "schedule", "status", "--platform", "systemd"]));
    assert_eq!(v["data"]["last_run"]["detail"]["outcome"], "complete");
    let o = e.run(&["schedule", "status", "--platform", "systemd"]);
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("outcome complete, exit 0"),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn schedule_run_reports_a_failed_sync_as_an_error() {
    let server = mock_all().await;
    let e = Env::new();
    project(&e);
    let o = run_cmd(&e, &server.uri())
        // KEV unreachable: the scan is still clean, but the run must not read as "all clear"
        .env("PKGW_KEV_URL", "http://127.0.0.1:9")
        .output()
        .unwrap();
    let d = json_of(&o)["data"].clone();
    assert_eq!(o.status.code(), Some(2), "{d}");
    assert_eq!(d["outcome"], "error");
    assert_eq!(d["sync"]["exit_code"], 2);
    assert!(!d["sync"]["messages"].as_array().unwrap().is_empty(), "{d}");
    assert_eq!(d["scan"]["exit_code"], 0);
    let rows = audit_rows(&e);
    assert_eq!(rows.last().unwrap().2["outcome"], "error");
}

#[tokio::test(flavor = "multi_thread")]
async fn overlapping_runs_are_skipped_via_the_lock() {
    let server = mock_all().await;
    let e = Env::new();
    project(&e);
    std::fs::create_dir_all(e.state()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(e.state(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    // Another "run" holds the lock.
    let held = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(e.state().join("schedule.lock"))
        .unwrap();
    held.try_lock().unwrap();
    let o = run_cmd(&e, &server.uri()).output().unwrap();
    let v = json_of(&o);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(v["data"]["outcome"], "skipped_locked");
    assert!(v["data"]["scan_id"].is_null());
    assert_eq!(
        server.received_requests().await.unwrap().len(),
        0,
        "a skipped run makes no network requests"
    );
    // Released (as the kernel does when a holder exits, even by crashing): the next run proceeds.
    drop(held);
    let o = run_cmd(&e, &server.uri()).output().unwrap();
    assert_eq!(json_of(&o)["data"]["outcome"], "complete", "{}", stderr(&o));
    let rows = audit_rows(&e);
    let outcomes: Vec<_> = rows.iter().map(|r| r.2["outcome"].clone()).collect();
    assert_eq!(outcomes, [json!("skipped_locked"), json!("complete")]);
}
