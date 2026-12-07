mod common;

use common::*;
use pkgw_intel::osv::QueryKey;
use pkgw_model::*;

fn k(eco: Ecosystem, name: &str, version: &str) -> QueryKey {
    QueryKey {
        ecosystem: eco,
        name: name.into(),
        version: version.into(),
    }
}

fn ids(o: &pkgw_intel::osv::QueryOutcome) -> Vec<String> {
    o.as_ref().unwrap().iter().map(|(i, _)| i.clone()).collect()
}

#[tokio::test]
async fn index_alignment_and_empty_results() {
    let s = fake_osv(Behaviour::default()).await;
    let c = client(&s);
    let keys = [
        k(Ecosystem::Npm, "left-pad", "1.3.0"),
        k(Ecosystem::Npm, "lodash", "4.17.11"),
        k(Ecosystem::PyPI, "lxml", "4.6.2"),
    ];
    let r = c.query_batch(&keys).await;
    assert_eq!(
        ids(&r[0]),
        Vec::<String>::new(),
        "200 {{}} is a clean answer for that index"
    );
    assert_eq!(
        ids(&r[1]),
        vec![
            "GHSA-35jh-r3h4-6jhm",
            "GHSA-jf85-cpcp-j695",
            "GHSA-p6mc-m468-83gw"
        ]
    );
    assert_eq!(ids(&r[2]), vec!["GHSA-jq4v-f5q6-mjqq", "PYSEC-2021-19"]);
}

#[tokio::test]
async fn per_index_pagination() {
    let b = Behaviour {
        paginate: true,
        ..Default::default()
    };
    let s = fake_osv(b.clone()).await;
    let r = client(&s)
        .query_batch(&[
            k(Ecosystem::PyPI, "lxml", "4.6.2"),
            k(Ecosystem::Npm, "lodash", "4.17.11"),
            k(Ecosystem::Npm, "x", "1.0.0"),
        ])
        .await;
    assert_eq!(ids(&r[0]).len(), 2);
    assert_eq!(ids(&r[1]).len(), 3);
    assert!(ids(&r[2]).is_empty());
    // follow-up pages only re-query the indices that had a token
    assert_eq!(*b.batch_calls.lock().unwrap(), vec![3, 2, 1]);
}

#[tokio::test]
async fn bad_request_is_bisected_to_the_offending_item() {
    let b = Behaviour {
        reject: vec!["bad name!".into()],
        ..Default::default()
    };
    let s = fake_osv(b).await;
    let r = client(&s)
        .query_batch(&[
            k(Ecosystem::Npm, "lodash", "4.17.11"),
            k(Ecosystem::Npm, "bad name!", "1.0.0"),
            k(Ecosystem::Npm, "ok", "1.0.0"),
        ])
        .await;
    assert_eq!(ids(&r[0]).len(), 3);
    assert_eq!(r[1], Err(UnscannedReason::OsvRejected { http_status: 400 }));
    assert!(r[2].as_ref().unwrap().is_empty());
}

#[tokio::test]
async fn server_errors_are_unscanned_never_clean() {
    let b = Behaviour {
        fail: vec!["lodash".into()],
        ..Default::default()
    };
    let s = fake_osv(b.clone()).await;
    let r = client(&s)
        .query_batch(&[k(Ecosystem::Npm, "lodash", "4.17.11")])
        .await;
    assert!(
        matches!(&r[0], Err(UnscannedReason::OsvUnavailable { .. })),
        "{r:?}"
    );
    assert_eq!(
        b.batch_calls.lock().unwrap().len(),
        4,
        "retried with backoff"
    );
}

#[tokio::test]
async fn transport_failure_is_unscanned() {
    let cap = pkgw_intel::net::NetCapability::grant_for_online_run();
    let cfg = pkgw_intel::net::HttpConfig {
        require_http2: false,
        connect_timeout: std::time::Duration::from_millis(200),
        ..Default::default()
    };
    let http = pkgw_intel::net::Http::new(&cap, cfg).unwrap();
    // port 9 (discard) on localhost: connection refused
    let c = pkgw_intel::osv::OsvClient::new(http, Some("http://127.0.0.1:9".into()));
    let r = c
        .query_batch(&[k(Ecosystem::Npm, "lodash", "4.17.11")])
        .await;
    assert!(matches!(&r[0], Err(UnscannedReason::OsvUnavailable { .. })));
}

#[tokio::test]
async fn http1_is_refused_when_http2_is_required() {
    let s = fake_osv(Behaviour::default()).await; // wiremock speaks HTTP/1.1
    let cap = pkgw_intel::net::NetCapability::grant_for_online_run();
    let http = pkgw_intel::net::Http::new(&cap, Default::default()).unwrap();
    let c = pkgw_intel::osv::OsvClient::new(http, Some(s.uri()));
    let r = c
        .query_batch(&[k(Ecosystem::Npm, "lodash", "4.17.11")])
        .await;
    match &r[0] {
        Err(UnscannedReason::OsvUnavailable { detail }) => {
            assert!(detail.as_logic_str().contains("HTTP/2"), "{detail:?}")
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn production_default_requires_http2() {
    assert!(pkgw_intel::net::HttpConfig::default().require_http2);
}
