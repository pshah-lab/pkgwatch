//! Offline OSV database: bulk sync (full + incremental) against a local mock of the
//! `osv-vulnerabilities` bucket, then offline assessment against the synced store.
//!
//! All OSV records here are HAND-WRITTEN fixtures (minimal, schema-shaped; ids use the reserved
//! year 2099 so they can never be mistaken for real advisories).

use std::io::Write;

use pkgw_intel::assess::{Assessment, Mode, assess};
use pkgw_intel::net::{Http, HttpConfig, NetCapability};
use pkgw_intel::osv::bulk::{BulkError, BulkLimits, SyncKind, changed_since, sync_ecosystem};
use pkgw_model::*;
use pkgw_store::{Store, osv_feed};
use serde_json::{Value, json};
use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

// ───────── hand-written fixtures ─────────

fn rec(id: &str, modified: &str, eco: &str, name: &str, ranges: Value, versions: Value) -> Value {
    json!({
        "schema_version": "1.6.0",
        "id": id,
        "modified": modified,
        "summary": format!("hand-written fixture {id}"),
        "affected": [{
            "package": {"ecosystem": eco, "name": name},
            "ranges": ranges,
            "versions": versions
        }]
    })
}

fn eco_range(events: Value) -> Value {
    json!([{"type": "ECOSYSTEM", "events": events}])
}

fn npm_records() -> Vec<Value> {
    let mut withdrawn = rec(
        "GHSA-2099-wdrn-0001",
        "2099-01-02T00:00:00Z",
        "npm",
        "safe-lib",
        eco_range(json!([{"introduced": "0"}])),
        json!([]),
    );
    withdrawn["withdrawn"] = json!("2099-01-02T00:00:00Z");
    vec![
        rec(
            "GHSA-2099-left-0001",
            "2099-01-01T00:00:00Z",
            "npm",
            "left-pad",
            json!([{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.3.0"}]}]),
            json!([]),
        ),
        rec(
            "MAL-2099-0001",
            "2099-01-01T00:00:00Z",
            "npm",
            "evil-pkg",
            eco_range(json!([{"introduced": "0"}])),
            json!([]),
        ),
        withdrawn,
        // range edge cases
        rec(
            "GHSA-2099-edge-0001",
            "2099-01-01T00:00:00Z",
            "npm",
            "edge-npm",
            json!([
                {"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"last_affected": "1.5.0"}]},
                {"type": "SEMVER", "events": [{"introduced": "2.0.0-alpha.1"}, {"fixed": "2.0.0-beta.2"}]}
            ]),
            json!(["0.9.9"]),
        ),
    ]
}

fn pypi_records() -> Vec<Value> {
    vec![
        // OSV names PyPI packages by their PEP 503 normalized name; installed names may differ.
        rec(
            "PYSEC-2099-0001",
            "2099-01-01T00:00:00Z",
            "PyPI",
            "django-thing",
            eco_range(json!([{"introduced": "0"}, {"fixed": "1!1.0"}])),
            json!([]),
        ),
        rec(
            "PYSEC-2099-0002",
            "2099-01-01T00:00:00Z",
            "PyPI",
            "pre-pkg",
            eco_range(json!([{"introduced": "1.0"}, {"fixed": "2.0rc1"}])),
            json!([]),
        ),
    ]
}

fn zip_of(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, body) in entries {
        w.start_file(name.as_str(), opts).unwrap();
        w.write_all(body).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn zip_records(recs: &[Value]) -> Vec<u8> {
    let entries: Vec<(String, Vec<u8>)> = recs
        .iter()
        .map(|r| {
            (
                format!("{}.json", r["id"].as_str().unwrap()),
                r.to_string().into_bytes(),
            )
        })
        .collect();
    zip_of(&entries)
}

// ───────── harness ─────────

fn http() -> Http {
    Http::new(
        &NetCapability::grant_for_online_run(),
        HttpConfig {
            require_http2: false,
            ..Default::default()
        },
    )
    .unwrap()
}

async fn serve(server: &MockServer, path: &str, body: Vec<u8>) {
    Mock::given(matchers::method("GET"))
        .and(matchers::path(path))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .mount(server)
        .await;
}

fn pkg(eco: Ecosystem, name: &str, version: &str, origin: RegistryOrigin) -> InstalledPackage {
    InstalledPackage {
        env: EnvId("env1".into()),
        key: PackageKey::new(eco, name, version),
        relation: Relation::Direct,
        evidence: Evidence::LockEntry {
            lockfile: std::path::PathBuf::from("/p/package-lock.json").into(),
            key: "k".into(),
        },
        origin,
    }
}

fn status(a: &Assessment, row: i64) -> &VulnStatus {
    &a.statuses.iter().find(|(r, _)| *r == row).unwrap().1
}

fn affected_ids(a: &Assessment, row: i64) -> Vec<String> {
    match status(a, row) {
        VulnStatus::Affected { advisories } => advisories.clone(),
        other => panic!("row {row}: expected affected, got {other:?}"),
    }
}

fn assert_clean_offline(a: &Assessment, row: i64) {
    assert!(
        matches!(
            status(a, row),
            VulnStatus::Clean {
                source: IntelSource::OsvOffline { .. }
            }
        ),
        "row {row}: {:?}",
        status(a, row)
    );
}

async fn offline(store: &mut Store, pkgs: &[(i64, InstalledPackage)]) -> Assessment {
    assess(store, pkgs, Mode::Offline).await.unwrap()
}

// ───────── tests ─────────

#[tokio::test]
async fn first_sync_then_offline_scan_clean_affected_t0_withdrawn_private_unsynced() {
    let server = MockServer::start().await;
    let mut entries: Vec<(String, Vec<u8>)> = npm_records()
        .iter()
        .map(|r| {
            (
                format!("{}.json", r["id"].as_str().unwrap()),
                r.to_string().into_bytes(),
            )
        })
        .collect();
    entries.push(("GHSA-2099-brkn-0001.json".into(), b"{not json".to_vec()));
    entries.push((
        "GHSA-2099-brkn-0002.json".into(),
        br#"{"id":"GHSA-2099-brkn-0002","modified":"yesterday"}"#.to_vec(),
    ));
    serve(&server, "/npm/all.zip", zip_of(&entries)).await;

    let mut store = Store::open_in_memory().unwrap();
    let r = sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        false,
        &BulkLimits::default(),
    )
    .await
    .unwrap();
    assert_eq!(r.kind, SyncKind::Full);
    assert_eq!(r.records, 4);
    assert_eq!(r.skipped, 2, "malformed entries are skipped and counted");
    assert_eq!(r.cursor.as_deref(), Some("2099-01-02T00:00:00Z"));
    assert!(
        store
            .sync_state(&osv_feed(Ecosystem::Npm))
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .sync_state(&osv_feed(Ecosystem::PyPI))
            .unwrap()
            .is_none()
    );
    // stored compressed, readable back
    let codec: String = store
        .conn()
        .query_row(
            "SELECT codec FROM advisories WHERE id = 'MAL-2099-0001'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(codec, "zstd");
    assert!(
        store
            .advisory_raw("MAL-2099-0001")
            .unwrap()
            .unwrap()
            .contains("evil-pkg")
    );

    let private = RegistryOrigin::Private {
        rule: Untrusted::new("@corp".into()),
    };
    let pkgs = vec![
        (
            1,
            pkg(Ecosystem::Npm, "left-pad", "1.2.0", RegistryOrigin::Public),
        ),
        (
            2,
            pkg(Ecosystem::Npm, "left-pad", "1.3.0", RegistryOrigin::Public),
        ),
        (
            3,
            pkg(Ecosystem::Npm, "evil-pkg", "9.9.9", RegistryOrigin::Unknown),
        ),
        (
            4,
            pkg(Ecosystem::Npm, "safe-lib", "1.0.0", RegistryOrigin::Public),
        ),
        (5, pkg(Ecosystem::Npm, "left-pad", "1.2.0", private)),
        (
            6,
            pkg(
                Ecosystem::PyPI,
                "Django_Thing",
                "0.5",
                RegistryOrigin::Public,
            ),
        ),
        (
            7,
            pkg(Ecosystem::Npm, "untouched", "1.0.0", RegistryOrigin::Public),
        ),
    ];
    let a = offline(&mut store, &pkgs).await;
    assert_eq!(affected_ids(&a, 1), vec!["GHSA-2099-left-0001"]);
    assert_clean_offline(&a, 2);
    assert_eq!(affected_ids(&a, 3), vec!["MAL-2099-0001"]);
    assert_clean_offline(&a, 4); // withdrawn advisory excluded
    assert_eq!(
        status(&a, 5),
        &VulnStatus::Unscanned {
            reason: UnscannedReason::PrivatePackage
        }
    );
    assert_eq!(
        status(&a, 6),
        &VulnStatus::Unscanned {
            reason: UnscannedReason::OfflineNoData
        },
        "a never-synced ecosystem stays UNSCANNED"
    );
    assert_clean_offline(&a, 7);
    // T0 for MAL-, T3 for the plain advisory (no KEV/EPSS, CVSS absent); fix found offline.
    let tiers: Vec<(i64, Tier)> = a.findings.iter().map(|(r, f)| (*r, f.tier)).collect();
    assert!(tiers.contains(&(3, Tier::T0Malware)), "{tiers:?}");
    assert!(tiers.contains(&(1, Tier::T3Routine)), "{tiers:?}");
    assert!(
        !tiers.iter().any(|(r, _)| *r == 5),
        "private never reported"
    );
    let lp = a.findings.iter().find(|(r, _)| *r == 1).unwrap();
    assert!(
        matches!(&lp.1.fix, FixAssessment::Fixed { version, chain_checked: true } if version == "1.3.0"),
        "{:?}",
        lp.1.fix
    );
    // db_as_of is the sync time
    if let VulnStatus::Clean {
        source: IntelSource::OsvOffline { db_as_of },
    } = status(&a, 2)
    {
        let age = time::OffsetDateTime::now_utc() - *db_as_of;
        assert!(age.whole_minutes() < 5, "{db_as_of}");
    }

    // now sync PyPI too: PEP 503 normalization matches the online path
    serve(&server, "/PyPI/all.zip", zip_records(&pypi_records())).await;
    sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::PyPI,
        false,
        &BulkLimits::default(),
    )
    .await
    .unwrap();
    let a = offline(&mut store, &pkgs).await;
    assert_eq!(affected_ids(&a, 6), vec!["PYSEC-2099-0001"]);
}

#[tokio::test]
async fn range_edge_cases_offline() {
    let server = MockServer::start().await;
    serve(&server, "/npm/all.zip", zip_records(&npm_records())).await;
    serve(&server, "/PyPI/all.zip", zip_records(&pypi_records())).await;
    let mut store = Store::open_in_memory().unwrap();
    for eco in [Ecosystem::Npm, Ecosystem::PyPI] {
        sync_ecosystem(
            &http(),
            &mut store,
            &server.uri(),
            eco,
            false,
            &BulkLimits::default(),
        )
        .await
        .unwrap();
    }
    let cases: &[(Ecosystem, &str, &str, bool)] = &[
        // explicit versions list
        (Ecosystem::Npm, "edge-npm", "0.9.9", true),
        (Ecosystem::Npm, "edge-npm", "0.9.8", false),
        // introduced is inclusive, last_affected is inclusive
        (Ecosystem::Npm, "edge-npm", "1.0.0", true),
        (Ecosystem::Npm, "edge-npm", "1.5.0", true),
        (Ecosystem::Npm, "edge-npm", "1.5.1", false),
        // pre-release bounds: fixed is exclusive
        (Ecosystem::Npm, "edge-npm", "2.0.0-alpha.0", false),
        (Ecosystem::Npm, "edge-npm", "2.0.0-alpha.1", true),
        (Ecosystem::Npm, "edge-npm", "2.0.0-beta.1", true),
        (Ecosystem::Npm, "edge-npm", "2.0.0-beta.2", false),
        (Ecosystem::Npm, "edge-npm", "2.0.0", false),
        // PEP 440 epochs: any epoch-0 version sorts before 1!1.0
        (Ecosystem::PyPI, "django-thing", "99.0", true),
        (Ecosystem::PyPI, "django-thing", "1!0.9", true),
        (Ecosystem::PyPI, "django-thing", "1!1.0", false),
        (Ecosystem::PyPI, "django-thing", "1!1.0.post1", false),
        // PEP 440 pre-releases: 2.0b1 < 2.0rc1 (fixed) < 2.0
        (Ecosystem::PyPI, "pre-pkg", "2.0b1", true),
        (Ecosystem::PyPI, "pre-pkg", "2.0rc1", false),
        (Ecosystem::PyPI, "pre-pkg", "1.0", true),
        (Ecosystem::PyPI, "pre-pkg", "1.0a1", false),
        // name normalization (installed spelling differs from OSV's)
        (Ecosystem::PyPI, "Pre_Pkg", "1.5", true),
    ];
    let pkgs: Vec<(i64, InstalledPackage)> = cases
        .iter()
        .enumerate()
        .map(|(i, (e, n, v, _))| (i as i64, pkg(*e, n, v, RegistryOrigin::Public)))
        .collect();
    let a = offline(&mut store, &pkgs).await;
    for (i, (_, n, v, want)) in cases.iter().enumerate() {
        let got = matches!(status(&a, i as i64), VulnStatus::Affected { .. });
        assert_eq!(got, *want, "{n} {v}: {:?}", status(&a, i as i64));
        if !want {
            assert_clean_offline(&a, i as i64);
        }
    }
}

#[tokio::test]
async fn incremental_sync_fetches_only_changed_records() {
    let server = MockServer::start().await;
    serve(&server, "/npm/all.zip", zip_records(&npm_records())).await;
    let mut store = Store::open_in_memory().unwrap();
    let lim = BulkLimits::default();
    sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        false,
        &lim,
    )
    .await
    .unwrap();
    let first_sync = store
        .sync_state(&osv_feed(Ecosystem::Npm))
        .unwrap()
        .unwrap();

    // a new record, an updated record (left-pad now fixed later), an unchanged one inside the
    // overlap window, and an old line far below the cursor that must not even be considered
    let new = rec(
        "GHSA-2099-newr-0001",
        "2099-02-01T00:00:00.123456789Z",
        "npm",
        "fresh-lib",
        eco_range(json!([{"introduced": "0"}])),
        json!([]),
    );
    let updated = rec(
        "GHSA-2099-left-0001",
        "2099-01-20T00:00:00Z",
        "npm",
        "left-pad",
        json!([{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.4.0"}]}]),
        json!([]),
    );
    let csv = "2099-02-01T00:00:00.123456789Z,GHSA-2099-newr-0001\n\
               2099-01-20T00:00:00Z,GHSA-2099-left-0001\n\
               2099-01-02T00:00:00Z,GHSA-2099-wdrn-0001\n\
               2098-01-01T00:00:00Z,GHSA-2098-oldr-0001\n";
    serve(&server, "/npm/modified_id.csv", csv.as_bytes().to_vec()).await;
    serve(
        &server,
        "/npm/GHSA-2099-newr-0001.json",
        new.to_string().into_bytes(),
    )
    .await;
    serve(
        &server,
        "/npm/GHSA-2099-left-0001.json",
        updated.to_string().into_bytes(),
    )
    .await;

    let r = sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        false,
        &lim,
    )
    .await
    .unwrap();
    assert_eq!(r.kind, SyncKind::Incremental, "{:?}", r.fallback);
    assert_eq!(r.records, 2);
    assert_eq!(r.cursor.as_deref(), Some("2099-02-01T00:00:00.123456789Z"));
    let got: Vec<String> = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|q| q.url.path().to_owned())
        .collect();
    assert_eq!(
        got.iter().filter(|p| p.ends_with("all.zip")).count(),
        1,
        "no second full download: {got:?}"
    );
    assert!(
        !got.iter().any(|p| p.contains("wdrn") || p.contains("oldr")),
        "{got:?}"
    );
    let now = store
        .sync_state(&osv_feed(Ecosystem::Npm))
        .unwrap()
        .unwrap();
    assert!(now.last_success >= first_sync.last_success);

    let pkgs = vec![
        (
            1,
            pkg(Ecosystem::Npm, "fresh-lib", "1.0.0", RegistryOrigin::Public),
        ),
        (
            2,
            pkg(Ecosystem::Npm, "left-pad", "1.3.0", RegistryOrigin::Public),
        ),
    ];
    let a = offline(&mut store, &pkgs).await;
    assert_eq!(affected_ids(&a, 1), vec!["GHSA-2099-newr-0001"]);
    assert_eq!(affected_ids(&a, 2), vec!["GHSA-2099-left-0001"]);

    // a third run with nothing new fetches no records
    let before = server.received_requests().await.unwrap().len();
    let r = sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        false,
        &lim,
    )
    .await
    .unwrap();
    assert_eq!((r.kind, r.records), (SyncKind::Incremental, 0));
    assert_eq!(server.received_requests().await.unwrap().len(), before + 1); // the CSV only
}

#[tokio::test]
async fn failed_incremental_falls_back_to_full() {
    let server = MockServer::start().await;
    serve(&server, "/npm/all.zip", zip_records(&npm_records())).await;
    let mut store = Store::open_in_memory().unwrap();
    let lim = BulkLimits::default();
    sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        false,
        &lim,
    )
    .await
    .unwrap();
    serve(
        &server,
        "/npm/modified_id.csv",
        b"2099-03-01T00:00:00Z,GHSA-2099-gone-0001\n".to_vec(),
    )
    .await; // the record itself 404s
    let r = sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        false,
        &lim,
    )
    .await
    .unwrap();
    assert_eq!(r.kind, SyncKind::Full);
    assert!(
        r.fallback.as_deref().unwrap().contains("404"),
        "{:?}",
        r.fallback
    );
}

#[tokio::test]
async fn zip_bomb_and_oversize_are_rejected_and_previous_db_survives() {
    let server = MockServer::start().await;
    let mut store = Store::open_in_memory().unwrap();
    // previous good state
    serve(&server, "/npm/all.zip", zip_records(&npm_records())).await;
    sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        false,
        &BulkLimits::default(),
    )
    .await
    .unwrap();
    let before = store
        .sync_state(&osv_feed(Ecosystem::Npm))
        .unwrap()
        .unwrap();
    let n_before = store.count("advisories").unwrap();
    server.reset().await;

    // 1. one entry inflating far past the per-entry cap (valid JSON padded with whitespace)
    let mut bomb = rec(
        "GHSA-2099-bomb-0001",
        "2099-05-01T00:00:00Z",
        "npm",
        "left-pad",
        eco_range(json!([{"introduced": "0"}])),
        json!([]),
    )
    .to_string()
    .into_bytes();
    bomb.splice(1..1, std::iter::repeat_n(b' ', 4 * 1024 * 1024));
    let mut entries: Vec<(String, Vec<u8>)> = vec![("GHSA-2099-bomb-0001.json".into(), bomb)];
    let good = &npm_records()[1];
    entries.insert(
        0,
        ("MAL-2099-0001.json".into(), good.to_string().into_bytes()),
    );
    let bomb_zip = zip_of(&entries);
    assert!(
        bomb_zip.len() < 64 * 1024,
        "compresses small: {}",
        bomb_zip.len()
    );
    serve(&server, "/npm/all.zip", bomb_zip).await;
    let small = BulkLimits {
        max_entry_bytes: 1024 * 1024,
        ..Default::default()
    };
    let e = sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        true,
        &small,
    )
    .await
    .unwrap_err();
    assert!(matches!(e, BulkError::Limit(_)), "{e}");

    // 2. total decompressed cap
    let tiny_total = BulkLimits {
        max_total_bytes: 1024,
        ..Default::default()
    };
    server.reset().await;
    serve(&server, "/npm/all.zip", zip_records(&npm_records())).await;
    let e = sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        true,
        &tiny_total,
    )
    .await
    .unwrap_err();
    assert!(matches!(e, BulkError::Limit(_)), "{e}");

    // 3. download larger than the cap
    let tiny_zip = BulkLimits {
        max_zip_bytes: 100,
        ..Default::default()
    };
    let e = sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        true,
        &tiny_zip,
    )
    .await
    .unwrap_err();
    assert!(e.to_string().contains("exceeded"), "{e}");

    // 4. too many entries
    let few = BulkLimits {
        max_entries: 2,
        ..Default::default()
    };
    let e = sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        true,
        &few,
    )
    .await
    .unwrap_err();
    assert!(matches!(e, BulkError::Limit(_)), "{e}");

    // 5. entry names outside the flat `<ID>.json` layout are never used
    server.reset().await;
    serve(
        &server,
        "/npm/all.zip",
        zip_of(&[(
            "../../etc/MAL-2099-0009.json".into(),
            good.to_string().into_bytes(),
        )]),
    )
    .await;
    let e = sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        true,
        &BulkLimits::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(e, BulkError::Empty), "{e}");

    let after = store
        .sync_state(&osv_feed(Ecosystem::Npm))
        .unwrap()
        .unwrap();
    assert_eq!(after.last_success, before.last_success);
    assert_eq!(after.cursor, before.cursor);
    assert_eq!(store.count("advisories").unwrap(), n_before);
    assert!(
        store
            .advisory_modified("GHSA-2099-bomb-0001")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn partial_failure_leaves_previous_db_intact() {
    let server = MockServer::start().await;
    let mut store = Store::open_in_memory().unwrap();
    serve(&server, "/npm/all.zip", zip_records(&npm_records())).await;
    let lim = BulkLimits::default();
    sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        false,
        &lim,
    )
    .await
    .unwrap();
    let before = store
        .sync_state(&osv_feed(Ecosystem::Npm))
        .unwrap()
        .unwrap();
    server.reset().await;

    // truncated archive (as after a dropped connection)
    let mut z = zip_records(&npm_records());
    z.truncate(z.len() / 2);
    serve(&server, "/npm/all.zip", z).await;
    let e = sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        true,
        &lim,
    )
    .await
    .unwrap_err();
    assert!(matches!(e, BulkError::Archive(_)), "{e}");

    // incremental record fetch fails and the full export is unavailable too
    server.reset().await;
    serve(
        &server,
        "/npm/modified_id.csv",
        b"2099-04-01T00:00:00Z,GHSA-2099-newr-0002\n".to_vec(),
    )
    .await;
    Mock::given(matchers::method("GET"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    let e = sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        false,
        &lim,
    )
    .await
    .unwrap_err();
    assert!(matches!(e, BulkError::Net(_)), "{e}");

    let after = store
        .sync_state(&osv_feed(Ecosystem::Npm))
        .unwrap()
        .unwrap();
    assert_eq!(after.last_success, before.last_success);
    assert_eq!(after.cursor, before.cursor);
    let pkgs = vec![(
        1,
        pkg(Ecosystem::Npm, "evil-pkg", "1.0.0", RegistryOrigin::Public),
    )];
    let a = offline(&mut store, &pkgs).await;
    assert_eq!(affected_ids(&a, 1), vec!["MAL-2099-0001"]);
}

#[tokio::test]
async fn full_resync_drops_records_no_longer_exported() {
    let server = MockServer::start().await;
    let mut store = Store::open_in_memory().unwrap();
    serve(&server, "/npm/all.zip", zip_records(&npm_records())).await;
    let lim = BulkLimits::default();
    sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        false,
        &lim,
    )
    .await
    .unwrap();
    server.reset().await;
    serve(&server, "/npm/all.zip", zip_records(&npm_records()[1..2])).await;
    let r = sync_ecosystem(
        &http(),
        &mut store,
        &server.uri(),
        Ecosystem::Npm,
        true,
        &lim,
    )
    .await
    .unwrap();
    assert_eq!(r.removed, 3);
    assert!(
        store
            .advisory_modified("GHSA-2099-left-0001")
            .unwrap()
            .is_none()
    );
}

#[test]
fn modified_csv_parsing() {
    let t = |s: &str| pkgw_intel::osv::schema::parse_time(s).unwrap();
    let csv = "2099-01-03T00:00:00.5Z,MAL-2099-3\r\n2099-01-02T00:00:00Z,GHSA-2099-xxxx-0002\n2099-01-01T00:00:00Z,PYSEC-2099-1\n";
    let got = changed_since(csv, t("2099-01-02T00:00:00Z")).unwrap();
    assert_eq!(
        got.iter().map(|(_, i)| i.as_str()).collect::<Vec<_>>(),
        ["MAL-2099-3", "GHSA-2099-xxxx-0002"]
    );
    assert!(changed_since("garbage\n", t("2099-01-01T00:00:00Z")).is_err());
    assert!(changed_since("2099-01-01T00:00:00Z,../x\n", t("2098-01-01T00:00:00Z")).is_err());
}
