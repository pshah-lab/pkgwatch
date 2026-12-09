mod common;

use pkgw_intel::{feeds, groups, osv::parse_record};
use pkgw_model::*;

#[test]
fn parses_real_records() {
    let g = parse_record(&common::fixture("GHSA-jf85-cpcp-j695")).unwrap();
    assert_eq!(g.aliases, vec!["CVE-2019-10744", "SNYK-JS-LODASH-450202"]);
    // RubyGems entry dropped, npm entries kept
    assert!(g.affected.iter().all(|a| a.ecosystem == Ecosystem::Npm));
    assert!(g.affected.iter().any(|a| a.name.as_logic_str() == "lodash"));
    let m = parse_record(&common::fixture("MAL-2026-21161")).unwrap();
    assert!(m.is_malware());
    assert_eq!(m.affected[0].versions, vec!["1.0.0"]);
    let p = parse_record(&common::fixture("PYSEC-2021-19")).unwrap();
    assert!(
        p.affected[0]
            .ranges
            .iter()
            .all(|r| r.kind != pkgw_versions::RangeType::Git),
        "GIT ranges dropped"
    );
}

#[test]
fn rejects_hostile_ids() {
    for id in [
        "../../etc/passwd",
        "GHSA-x/../y",
        "",
        "nodash",
        "A-\u{1b}[2K",
    ] {
        let raw = serde_json::json!({"id": id, "modified": "2024-01-01T00:00:00Z"}).to_string();
        assert!(parse_record(&raw).is_err(), "{id:?}");
    }
}

#[test]
fn aliases_merge_transitively() {
    let pysec = parse_record(&common::fixture("PYSEC-2021-19")).unwrap();
    let ghsa = parse_record(&common::fixture("GHSA-jq4v-f5q6-mjqq")).unwrap();
    let other = parse_record(&common::fixture("GHSA-jf85-cpcp-j695")).unwrap();
    let gs = groups::group(&[&pysec, &ghsa, &other]);
    assert_eq!(gs.len(), 2);
    let lxml = gs.iter().find(|(g, _)| g.records.len() == 2).unwrap();
    assert_eq!(lxml.0.canonical, "CVE-2021-28957");
    assert_eq!(lxml.0.cves, vec!["CVE-2021-28957"]);

    // chain: A aliases X, B aliases X and Y, C aliases Y → one group
    let mk = |id: &str, aliases: &[&str]| Advisory {
        id: id.into(),
        modified: time::OffsetDateTime::UNIX_EPOCH,
        withdrawn: false,
        aliases: aliases.iter().map(|s| s.to_string()).collect(),
        summary: "".into(),
        severity: vec![],
        affected: vec![],
    };
    let (a, b, c) = (
        mk("GHSA-a", &["X-1"]),
        mk("PYSEC-b", &["X-1", "Y-1"]),
        mk("OSV-c", &["Y-1"]),
    );
    let gs = groups::group(&[&a, &b, &c]);
    assert_eq!(gs.len(), 1);
    assert_eq!(gs[0].0.canonical, "GHSA-a");
    // `MAL-` wins canonical selection and marks the group
    let mal = mk("MAL-2026-9", &["GHSA-a"]);
    let gs = groups::group(&[&a, &mal]);
    assert!(gs[0].0.is_malware);
    assert_eq!(gs[0].0.canonical, "MAL-2026-9");
}

#[test]
fn kev_feed_parsing() {
    let doc = r#"{"catalogVersion":"2026.12.01","count":2,"vulnerabilities":[
        {"cveID":"CVE-2021-44228","dateAdded":"2021-12-10","dueDate":"2021-12-24","knownRansomwareCampaignUse":"Known"},
        {"cveID":"not-a-cve","dateAdded":"x"}]}"#;
    let (ver, entries) = feeds::parse_kev(doc.as_bytes()).unwrap();
    assert_eq!(ver, "2026.12.01");
    assert_eq!(entries.len(), 1);
    assert!(
        feeds::parse_kev(br#"{"catalogVersion":"x","vulnerabilities":[]}"#).is_err(),
        "empty catalog is an error, not 'nothing exploited'"
    );
}

#[test]
fn epss_feed_parsing_gz_and_model_version() {
    use std::io::Write;
    let csv = "#model_version:v2026.06.15,score_date:2026-12-05T00:00:00+0000\ncve,epss,percentile\nCVE-2021-44228,0.94358,0.99957\nCVE-2019-10744,0.01,0.5\nCVE-bad,2,2\n";
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(csv.as_bytes()).unwrap();
    let d = feeds::parse_epss(&gz.finish().unwrap()).unwrap();
    assert_eq!(d.model_version, "v2026.06.15");
    assert_eq!(d.score_date, "2026-12-05T00:00:00+0000");
    assert_eq!(d.rows.len(), 2);
    assert!(
        feeds::parse_epss(b"cve,epss,percentile\nCVE-2021-1,0.1,0.1\n").is_err(),
        "model_version is mandatory"
    );
}

/// Header and first rows copied from the live feed (epss.empiricalsecurity.com, fetched 2026-12-09), not hand-written.
#[test]
fn epss_real_header_format_2026_12_09() {
    let csv = "#model_version:v2026.06.15,score_date:2026-12-09T12:00:20Z\ncve,epss,percentile\nCVE-1999-0001,0.04753,0.92205\n";
    let d = feeds::parse_epss(csv.as_bytes()).unwrap();
    assert_eq!(d.model_version, "v2026.06.15");
    assert_eq!(d.score_date, "2026-12-09T12:00:20Z");
    assert_eq!(d.rows.len(), 1);
}
