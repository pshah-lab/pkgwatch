//! Registry metadata client against wiremock (never the real network).
//!
//! Fixtures under `fixtures/registry/` are trimmed REAL responses (registry.npmjs.org `sigstore`,
//! pypi.org `sampleproject`, fetched 2026-12-07). Responses built inline with `json!` in this file
//! are HAND-WRITTEN and marked as such.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use pkgw_intel::net::{Http, HttpConfig, NetCapability};
use pkgw_intel::registry::{PackageQuery, ProvenanceClaim, RegistryClient};
use pkgw_model::Ecosystem;
use serde_json::{Value, json};
use wiremock::{Mock, MockServer, ResponseTemplate, matchers};

fn fixture(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../fixtures/registry")
            .join(rel),
    )
    .unwrap()
}

fn client(base: &str, timeout: Duration) -> Arc<RegistryClient> {
    let cap = NetCapability::grant_for_online_run();
    let http = Http::new(
        &cap,
        HttpConfig {
            timeout,
            connect_timeout: Duration::from_secs(2),
            require_http2: false,
            ..Default::default()
        },
    )
    .unwrap();
    Arc::new(RegistryClient::new(http, Some(base.to_owned()), Some(base.to_owned())).unwrap())
}

fn q(eco: Ecosystem, name: &str, times: &[&str], claims: &[&str]) -> PackageQuery {
    let mut q = PackageQuery::new(eco, name);
    q.times = times.iter().map(|s| s.to_string()).collect();
    q.claims = claims.iter().map(|s| s.to_string()).collect();
    q
}

async fn mount(s: &MockServer, p: &str, r: ResponseTemplate) {
    Mock::given(matchers::method("GET"))
        .and(matchers::path(p))
        .respond_with(r)
        .mount(s)
        .await;
}

async fn npm_server() -> MockServer {
    let s = MockServer::start().await;
    mount(
        &s,
        "/sigstore",
        ResponseTemplate::new(200).set_body_string(fixture("npm/sigstore.packument.json")),
    )
    .await;
    mount(
        &s,
        "/-/npm/v1/attestations/sigstore@5.0.1",
        ResponseTemplate::new(200).set_body_string(fixture("npm/sigstore@5.0.1.attestations.json")),
    )
    .await;
    s
}

#[tokio::test]
async fn npm_success_times_claims_and_parent_candidates() {
    let s = npm_server().await;
    let c = client(&s.uri(), Duration::from_secs(5));
    let mut query = q(Ecosystem::Npm, "sigstore", &["5.0.1"], &["5.0.1"]);
    query
        .children
        .insert(("@sigstore/core".into(), "4.1.0".into()));
    let a = c.lookup(&query).await;
    let t = a.times["5.0.1"].as_ref().unwrap();
    assert_eq!(
        t.0,
        time::macros::datetime!(2026-11-05 00:20:42.798 UTC),
        "publish time from the packument `time` map"
    );
    let claim = a.claims["5.0.1"].as_ref().unwrap();
    assert!(claim.attested);
    assert_eq!(
        claim.source_repo.as_ref().unwrap().as_logic_str(),
        "https://github.com/sigstore/sigstore-js"
    );
    assert_eq!(
        claim.workflow_path.as_ref().unwrap().as_logic_str(),
        ".github/workflows/release.yml"
    );
    assert_eq!(
        claim.issuer.as_ref().unwrap().as_logic_str(),
        "builder:https://github.com/actions/runner/github-hosted"
    );
    const { assert!(!ProvenanceClaim::SIGNATURE_VERIFIED) };
    // same major only: 4.1.1 (5.x is a major jump)
    let p = a.children[&("@sigstore/core".to_string(), "4.1.0".to_string())]
        .as_ref()
        .unwrap();
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].version, "4.1.1");
    assert_eq!(p[0].child_range.as_deref(), Some("^3.2.1"));
    // the attestation URL in the metadata is never followed: we built our own path
    let paths: BTreeSet<String> = s
        .received_requests()
        .await
        .unwrap()
        .iter()
        .map(|r| r.url.path().to_owned())
        .collect();
    assert_eq!(
        paths,
        BTreeSet::from([
            "/sigstore".to_owned(),
            "/-/npm/v1/attestations/sigstore@5.0.1".to_owned()
        ])
    );
    for r in s.received_requests().await.unwrap() {
        assert!(r.url.query().is_none(), "no query strings");
        assert!(r.headers.get("cookie").is_none());
        assert!(r.headers.get("authorization").is_none());
        let ua = r.headers.get("user-agent").unwrap().to_str().unwrap();
        assert!(ua.starts_with("pkgwatch/"), "{ua}");
    }
}

#[tokio::test]
async fn npm_unattested_release_is_a_claim_not_a_failure() {
    let s = MockServer::start().await;
    // HAND-WRITTEN: packument with no dist.attestations.
    let doc = json!({"name": "x", "time": {"1.0.0": "2020-01-01T00:00:00.000Z"},
                     "versions": {"1.0.0": {"dist": {"integrity": "sha512-AA=="}}}});
    mount(&s, "/x", ResponseTemplate::new(200).set_body_json(doc)).await;
    let a = client(&s.uri(), Duration::from_secs(5))
        .lookup(&q(Ecosystem::Npm, "x", &[], &["1.0.0"]))
        .await;
    assert_eq!(
        a.claims["1.0.0"].as_ref().unwrap(),
        &ProvenanceClaim::unattested()
    );
}

/// Every failure mode yields `Err` (= unknown/unavailable), never a value.
#[tokio::test]
async fn npm_failures_fail_closed() {
    // 404
    let s = MockServer::start().await;
    mount(&s, "/gone", ResponseTemplate::new(404)).await;
    // 5xx (retried, then fails)
    mount(&s, "/down", ResponseTemplate::new(503)).await;
    // malformed JSON
    mount(
        &s,
        "/bad",
        ResponseTemplate::new(200).set_body_string("{not json"),
    )
    .await;
    // HAND-WRITTEN: version present, `time` missing entirely
    mount(
        &s,
        "/notime",
        ResponseTemplate::new(200).set_body_json(json!({"versions": {"1.0.0": {}}})),
    )
    .await;
    // HAND-WRITTEN: `time` has other versions only
    mount(
        &s,
        "/othertime",
        ResponseTemplate::new(200).set_body_json(
            json!({"time": {"0.9.0": "2020-01-01T00:00:00Z"}, "versions": {"1.0.0": {}}}),
        ),
    )
    .await;
    // slow (timeout)
    mount(
        &s,
        "/slow",
        ResponseTemplate::new(200)
            .set_delay(Duration::from_secs(3))
            .set_body_json(json!({})),
    )
    .await;
    let c = client(&s.uri(), Duration::from_millis(400));
    for name in ["gone", "down", "bad", "notime", "othertime", "slow"] {
        let a = c
            .lookup(&q(Ecosystem::Npm, name, &["1.0.0"], &["1.0.0"]))
            .await;
        assert!(a.times["1.0.0"].is_err(), "{name}: time must be unknown");
        if name != "notime" && name != "othertime" {
            assert!(
                a.claims["1.0.0"].is_err(),
                "{name}: claim must be unavailable"
            );
        }
    }
    let n503 = s
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/down")
        .count();
    assert_eq!(
        n503,
        pkgw_intel::registry::MAX_ATTEMPTS as usize,
        "bounded retries"
    );
}

#[tokio::test]
async fn npm_tampered_or_odd_attestations_are_unavailable() {
    let att: Value =
        serde_json::from_str(&fixture("npm/sigstore@5.0.1.attestations.json")).unwrap();
    let mut pk: Value = serde_json::from_str(&fixture("npm/sigstore.packument.json")).unwrap();
    // Derived from the real packument: change the tarball integrity so the attestation subject
    // digest no longer matches.
    pk["versions"]["5.0.1"]["dist"]["integrity"] = json!("sha512-AAAA");
    let s = MockServer::start().await;
    mount(
        &s,
        "/sigstore",
        ResponseTemplate::new(200).set_body_json(pk),
    )
    .await;
    mount(
        &s,
        "/-/npm/v1/attestations/sigstore@5.0.1",
        ResponseTemplate::new(200).set_body_json(att.clone()),
    )
    .await;
    let c = client(&s.uri(), Duration::from_secs(5));
    let a = c
        .lookup(&q(Ecosystem::Npm, "sigstore", &[], &["5.0.1"]))
        .await;
    assert!(a.claims["5.0.1"].is_err(), "digest mismatch → unavailable");

    // Advertised but not served → unavailable (not "unattested").
    let s2 = MockServer::start().await;
    mount(
        &s2,
        "/sigstore",
        ResponseTemplate::new(200).set_body_string(fixture("npm/sigstore.packument.json")),
    )
    .await;
    mount(
        &s2,
        "/-/npm/v1/attestations/sigstore@5.0.1",
        ResponseTemplate::new(404),
    )
    .await;
    let a = client(&s2.uri(), Duration::from_secs(5))
        .lookup(&q(Ecosystem::Npm, "sigstore", &[], &["5.0.1"]))
        .await;
    assert!(a.claims["5.0.1"].is_err());
}

#[tokio::test]
async fn invalid_names_never_produce_a_request() {
    let s = MockServer::start().await;
    let c = client(&s.uri(), Duration::from_secs(5));
    for name in ["../etc/passwd", "a/b", "x?y=1", "@s/a/b"] {
        let a = c.lookup(&q(Ecosystem::Npm, name, &["1.0.0"], &[])).await;
        assert!(a.times["1.0.0"].is_err());
    }
    let a = c
        .lookup(&q(Ecosystem::PyPI, "Not_Normalized", &["1.0"], &[]))
        .await;
    assert!(a.times["1.0"].is_err());
    assert!(s.received_requests().await.unwrap().is_empty());
}

async fn pypi_server() -> MockServer {
    let s = MockServer::start().await;
    mount(
        &s,
        "/pypi/sampleproject/4.0.0/json",
        ResponseTemplate::new(200).set_body_string(fixture("pypi/sampleproject-4.0.0.json")),
    )
    .await;
    mount(
        &s,
        "/integrity/sampleproject/4.0.0/sampleproject-4.0.0.tar.gz/provenance",
        ResponseTemplate::new(200)
            .set_body_string(fixture("pypi/sampleproject-4.0.0.tar.gz.provenance.json")),
    )
    .await;
    mount(
        &s,
        "/simple/sampleproject/",
        ResponseTemplate::new(200).set_body_string(fixture("pypi/sampleproject.simple.json")),
    )
    .await;
    s
}

#[tokio::test]
async fn pypi_success_time_is_latest_file_and_claim_from_integrity_api() {
    let s = pypi_server().await;
    let c = client(&s.uri(), Duration::from_secs(5));
    let a = c
        .lookup(&q(Ecosystem::PyPI, "sampleproject", &["4.0.0"], &["4.0.0"]))
        .await;
    assert_eq!(
        a.times["4.0.0"].as_ref().unwrap().0,
        time::macros::datetime!(2024-11-06 22:37:10.868088 UTC)
    );
    let claim = a.claims["4.0.0"].as_ref().unwrap();
    assert!(claim.attested);
    assert_eq!(
        claim.source_repo.as_ref().unwrap().as_logic_str(),
        "pypa/sampleproject"
    );
    assert_eq!(
        claim.workflow_path.as_ref().unwrap().as_logic_str(),
        "release.yml"
    );
    assert_eq!(
        claim.issuer.as_ref().unwrap().as_logic_str(),
        "publisher-kind:GitHub"
    );
    let accept: Vec<String> = s
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path().starts_with("/integrity/"))
        .map(|r| {
            r.headers
                .get("accept")
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(accept, ["application/vnd.pypi.integrity.v1+json"]);
}

#[tokio::test]
async fn pypi_no_provenance_404_is_unattested_but_5xx_is_unavailable() {
    let s = MockServer::start().await;
    mount(
        &s,
        "/pypi/sampleproject/4.0.0/json",
        ResponseTemplate::new(200).set_body_string(fixture("pypi/sampleproject-4.0.0.json")),
    )
    .await;
    mount(
        &s,
        "/integrity/sampleproject/4.0.0/sampleproject-4.0.0.tar.gz/provenance",
        ResponseTemplate::new(404),
    )
    .await;
    let c = client(&s.uri(), Duration::from_secs(5));
    let a = c
        .lookup(&q(Ecosystem::PyPI, "sampleproject", &[], &["4.0.0"]))
        .await;
    assert_eq!(
        a.claims["4.0.0"].as_ref().unwrap(),
        &ProvenanceClaim::unattested()
    );

    let s2 = MockServer::start().await;
    mount(
        &s2,
        "/pypi/sampleproject/4.0.0/json",
        ResponseTemplate::new(200).set_body_string(fixture("pypi/sampleproject-4.0.0.json")),
    )
    .await;
    mount(
        &s2,
        "/integrity/sampleproject/4.0.0/sampleproject-4.0.0.tar.gz/provenance",
        ResponseTemplate::new(500),
    )
    .await;
    let a = client(&s2.uri(), Duration::from_secs(5))
        .lookup(&q(Ecosystem::PyPI, "sampleproject", &[], &["4.0.0"]))
        .await;
    assert!(a.claims["4.0.0"].is_err());
}

#[tokio::test]
async fn pypi_oversize_and_missing_upload_time_fail_closed() {
    let s = MockServer::start().await;
    let big = "x".repeat(pkgw_intel::registry::pypi::RELEASE_LIMIT + 1);
    mount(
        &s,
        "/pypi/big/1.0/json",
        ResponseTemplate::new(200).set_body_string(big),
    )
    .await;
    // HAND-WRITTEN: a file without upload_time_iso_8601
    mount(
        &s,
        "/pypi/notime/1.0/json",
        ResponseTemplate::new(200).set_body_json(json!({
            "info": {"requires_dist": null},
            "urls": [{"filename": "notime-1.0.tar.gz", "packagetype": "sdist"}]
        })),
    )
    .await;
    let c = client(&s.uri(), Duration::from_secs(10));
    for n in ["big", "notime"] {
        let a = c.lookup(&q(Ecosystem::PyPI, n, &["1.0"], &[])).await;
        assert!(a.times["1.0"].is_err(), "{n}");
    }
}

#[tokio::test]
async fn pypi_parent_candidates_from_simple_versions_and_requires_dist() {
    let s = pypi_server().await;
    // HAND-WRITTEN release documents for older sampleproject versions (only the fields we read).
    for (v, req, yanked) in [
        ("1.3.0", json!(["peppercorn (<0.5)"]), false),
        ("1.3.1", json!(["peppercorn>=0.6"]), true),
    ] {
        mount(
            &s,
            &format!("/pypi/sampleproject/{v}/json"),
            ResponseTemplate::new(200).set_body_json(json!({
                "info": {"requires_dist": req, "yanked": yanked},
                "urls": [{"filename": format!("sampleproject-{v}.tar.gz"), "packagetype": "sdist",
                          "upload_time_iso_8601": "2020-01-01T00:00:00Z"}]
            })),
        )
        .await;
    }
    let c = client(&s.uri(), Duration::from_secs(5));
    let mut query = PackageQuery::new(Ecosystem::PyPI, "sampleproject");
    query.children.insert(("peppercorn".into(), "1.2.0".into()));
    let a = c.lookup(&query).await;
    let p = a.children[&("peppercorn".to_string(), "1.2.0".to_string())]
        .as_ref()
        .unwrap();
    // 1.3.1 is yanked; 2.x/3.x/4.x are major jumps
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].version, "1.3.0");
    assert_eq!(p[0].child_range.as_deref(), Some("<0.5"));
}

#[tokio::test]
async fn hostile_strings_stay_untrusted_and_render_safely() {
    let s = MockServer::start().await;
    mount(
        &s,
        "/pypi/evil/1.0/json",
        ResponseTemplate::new(200).set_body_json(json!({
            "info": {},
            "urls": [{"filename": "evil-1.0.tar.gz", "packagetype": "sdist",
                      "upload_time_iso_8601": "2020-01-01T00:00:00Z"}]
        })),
    )
    .await;
    // HAND-WRITTEN hostile provenance: terminal escapes in the publisher identity.
    mount(
        &s,
        "/integrity/evil/1.0/evil-1.0.tar.gz/provenance",
        ResponseTemplate::new(200).set_body_json(json!({
            "version": 1,
            "attestation_bundles": [{"publisher": {"kind": "GitHub",
                "repository": "evil/\u{1b}]52;c;AAAA\u{7}repo\u{1b}[2J", "workflow": "x\u{9b}31m.yml"},
                "attestations": [{}]}]
        })),
    )
    .await;
    let a = client(&s.uri(), Duration::from_secs(5))
        .lookup(&q(Ecosystem::PyPI, "evil", &[], &["1.0"]))
        .await;
    let c = a.claims["1.0"].as_ref().unwrap();
    for u in [
        c.source_repo.as_ref().unwrap(),
        c.workflow_path.as_ref().unwrap(),
    ] {
        assert!(u.as_logic_str().contains(['\u{1b}', '\u{9b}']));
        assert!(!u.render().chars().any(pkgw_sanitize::is_dangerous));
    }
}

#[tokio::test]
async fn batch_budget_and_bounded_concurrency() {
    let s = MockServer::start().await;
    Mock::given(matchers::method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_delay(Duration::from_secs(5))
                .set_body_json(json!({})),
        )
        .mount(&s)
        .await;
    let c = Arc::new(
        Arc::try_unwrap(client(&s.uri(), Duration::from_secs(30)))
            .ok()
            .unwrap()
            .with_budget(Duration::from_millis(300)),
    );
    let qs: Vec<PackageQuery> = (0..20)
        .map(|i| q(Ecosystem::Npm, &format!("p{i}"), &["1.0.0"], &[]))
        .collect();
    let t0 = std::time::Instant::now();
    let out = c.lookup_all(qs).await;
    assert!(t0.elapsed() < Duration::from_secs(3));
    assert_eq!(out.len(), 20);
    assert!(out.iter().all(|a| a.times["1.0.0"].is_err()));
    assert!(
        s.received_requests().await.unwrap().len() <= pkgw_intel::registry::MAX_IN_FLIGHT,
        "at most MAX_IN_FLIGHT packages in flight"
    );
}
