mod common;

use common::*;
use pkgw_intel::assess::{Mode, assess};
use pkgw_model::*;
use pkgw_store::Store;

fn pkg(
    eco: Ecosystem,
    name: &str,
    version: &str,
    relation: Relation,
    origin: RegistryOrigin,
) -> InstalledPackage {
    InstalledPackage {
        env: EnvId("env1".into()),
        key: PackageKey::new(eco, name, version),
        relation,
        evidence: Evidence::LockEntry {
            lockfile: std::path::PathBuf::from("/p/package-lock.json").into(),
            key: "k".into(),
        },
        origin,
    }
}

fn status(a: &pkgw_intel::assess::Assessment, row: i64) -> &VulnStatus {
    &a.statuses.iter().find(|(r, _)| *r == row).unwrap().1
}

#[tokio::test]
async fn end_to_end_online_assessment() {
    let server = fake_osv(Behaviour {
        fail: vec!["flaky-pkg".into()],
        ..Default::default()
    })
    .await;
    let osv = client(&server);
    let mut store = Store::open_in_memory().unwrap();
    store
        .replace_kev(
            &[KevEntry {
                cve: "CVE-2021-28957".into(),
                date_added: "2026-01-01".into(),
                due_date: None,
                known_ransomware: None,
            }],
            "t",
        )
        .unwrap();
    store
        .replace_epss(
            &[("CVE-2021-23337".into(), 0.42, 0.99)],
            "v2026.06.15",
            "2026-12-05",
        )
        .unwrap();

    let pkgs = vec![
        (
            1,
            pkg(
                Ecosystem::Npm,
                "lodash",
                "4.17.11",
                Relation::Direct,
                RegistryOrigin::Public,
            ),
        ),
        (
            2,
            pkg(
                Ecosystem::Npm,
                "@triflarefox/rc-miner",
                "1.0.0",
                Relation::Transitive { paths: vec![] },
                RegistryOrigin::Unknown,
            ),
        ),
        (
            3,
            pkg(
                Ecosystem::PyPI,
                "LXML",
                "4.6.2",
                Relation::Unknown,
                RegistryOrigin::Public,
            ),
        ),
        (
            4,
            pkg(
                Ecosystem::Npm,
                "@corp/secret",
                "1.0.0",
                Relation::Direct,
                RegistryOrigin::Private { rule: "x".into() },
            ),
        ),
        (
            5,
            pkg(
                Ecosystem::Npm,
                "gitdep",
                "github:a/b#c",
                Relation::Direct,
                RegistryOrigin::Unknown,
            ),
        ),
        (
            6,
            pkg(
                Ecosystem::Npm,
                "flaky-pkg",
                "1.0.0",
                Relation::Direct,
                RegistryOrigin::Public,
            ),
        ),
        (
            7,
            pkg(
                Ecosystem::Npm,
                "lodash",
                "4.17.21",
                Relation::Direct,
                RegistryOrigin::Public,
            ),
        ),
    ];
    // Note: flaky-pkg makes its whole batch fail → everything in that batch is UNSCANNED (correct,
    // conservative). Assess it separately so the other assertions see a healthy batch.
    let (flaky, healthy): (Vec<_>, Vec<_>) = pkgs.into_iter().partition(|(r, _)| *r == 6);
    let a = assess(
        &mut store,
        &healthy,
        Mode::Online {
            osv: &osv,
            cache_ttl_ms: 3_600_000,
        },
    )
    .await
    .unwrap();

    assert!(matches!(status(&a, 1), VulnStatus::Affected { advisories } if advisories.len() == 3));
    assert!(matches!(
        status(&a, 4),
        VulnStatus::Unscanned {
            reason: UnscannedReason::PrivatePackage
        }
    ));
    assert!(matches!(
        status(&a, 5),
        VulnStatus::Unscanned {
            reason: UnscannedReason::UnparseableVersion
        }
    ));
    assert!(matches!(
        status(&a, 7),
        VulnStatus::Clean {
            source: IntelSource::OsvOnline { .. }
        }
    ));

    let f = |row: i64, canon: &str| {
        a.findings
            .iter()
            .find(|(r, f)| *r == row && f.group.canonical == canon)
            .map(|x| &x.1)
            .unwrap_or_else(|| panic!("{row} {canon}"))
    };

    // Tier 0: malware, never "upgrade"
    let mal = f(2, "MAL-2026-21161");
    assert_eq!(mal.tier, Tier::T0Malware);
    assert_eq!(mal.fix, FixAssessment::NoFix);
    // Tier 1: KEV via the merged PYSEC+GHSA group (2 records → 1 finding)
    let lx = f(3, "CVE-2021-28957");
    assert_eq!(lx.tier, Tier::T1Kev);
    assert_eq!(lx.group.records.len(), 2);
    assert_eq!(a.findings.iter().filter(|(r, _)| *r == 3).count(), 1);
    // Tier 2: EPSS 0.42 on CVE-2021-23337
    let ci = f(1, "CVE-2021-23337");
    assert_eq!(ci.tier, Tier::T2Elevated);
    assert_eq!(
        ci.signals.epss.as_ref().unwrap().model_version,
        "v2026.06.15"
    );
    assert_eq!(
        ci.fix,
        FixAssessment::Fixed {
            version: "4.17.21".into(),
            chain_checked: true
        }
    );
    // Chained fix: CVE-2019-10744 is fixed in 4.17.12, but 4.17.12 is itself vulnerable → 4.17.21
    let chained = f(1, "CVE-2019-10744");
    match &chained.fix {
        FixAssessment::FixedAfterChain {
            first_fix,
            version,
            via,
        } => {
            assert_eq!(first_fix, "4.17.12");
            assert_eq!(version.as_deref(), Some("4.17.21"));
            assert!(via.contains(&"GHSA-p6mc-m468-83gw".to_string()));
        }
        other => panic!("expected chained fix, got {other:?}"),
    }
    // Findings ordered by tier
    let tiers: Vec<Tier> = a.findings.iter().map(|(_, f)| f.tier).collect();
    assert!(tiers.windows(2).all(|w| w[0] <= w[1]));

    // Failure path: 5xx → UNSCANNED, and nothing is cached for it
    let b = assess(
        &mut store,
        &flaky,
        Mode::Online {
            osv: &osv,
            cache_ttl_ms: 3_600_000,
        },
    )
    .await
    .unwrap();
    assert!(matches!(
        status(&b, 6),
        VulnStatus::Unscanned {
            reason: UnscannedReason::OsvUnavailable { .. }
        }
    ));
    assert!(
        store
            .cached_query(Ecosystem::Npm, "flaky-pkg", "1.0.0")
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn second_run_uses_cache_and_skips_unchanged_records() {
    let b = Behaviour::default();
    let server = fake_osv(b.clone()).await;
    let osv = client(&server);
    let mut store = Store::open_in_memory().unwrap();
    let pkgs = vec![(
        1,
        pkg(
            Ecosystem::PyPI,
            "lxml",
            "4.6.2",
            Relation::Direct,
            RegistryOrigin::Public,
        ),
    )];
    assess(
        &mut store,
        &pkgs,
        Mode::Online {
            osv: &osv,
            cache_ttl_ms: 3_600_000,
        },
    )
    .await
    .unwrap();
    let calls_after_first = b.batch_calls.lock().unwrap().len();
    let gets_after_first = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method.as_str() == "GET")
        .count();
    let a = assess(
        &mut store,
        &pkgs,
        Mode::Online {
            osv: &osv,
            cache_ttl_ms: 3_600_000,
        },
    )
    .await
    .unwrap();
    assert_eq!(a.findings.len(), 1);
    // the original query is cached; only the fix re-check (4.6.3) may be asked again
    let new_batches = b.batch_calls.lock().unwrap()[calls_after_first..].to_vec();
    assert!(
        new_batches.is_empty(),
        "both the package and its fix version were cached: {new_batches:?}"
    );
    let gets = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.method.as_str() == "GET")
        .count();
    assert_eq!(
        gets, gets_after_first,
        "records with unchanged `modified` are not re-fetched"
    );
}

#[tokio::test]
async fn offline_without_synced_db_is_unscanned() {
    let mut store = Store::open_in_memory().unwrap();
    let pkgs = vec![(
        1,
        pkg(
            Ecosystem::Npm,
            "lodash",
            "4.17.11",
            Relation::Direct,
            RegistryOrigin::Public,
        ),
    )];
    let a = assess(&mut store, &pkgs, Mode::Offline).await.unwrap();
    assert!(matches!(
        status(&a, 1),
        VulnStatus::Unscanned {
            reason: UnscannedReason::OfflineNoData
        }
    ));
    assert!(a.findings.is_empty());
}
