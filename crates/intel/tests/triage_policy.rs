//! Exhaustive policy matrix: tier is a pure function of discrete signals, evaluated in priority
//! order, and never a product of EPSS and CVSS.

use pkgw_intel::triage::{CVSS_CRITICAL, EPSS_THRESHOLD, classify};
use pkgw_model::*;

fn sig(mal: bool, kev: bool, epss: Option<f64>, direct: bool, cvss: Option<f64>) -> Signals {
    Signals {
        malware: mal,
        kev: kev.then(|| KevEntry {
            cve: "CVE-2024-0001".into(),
            date_added: "2024-01-01".into(),
            due_date: None,
            known_ransomware: None,
        }),
        epss: epss.map(|p| EpssScore {
            cve: "CVE-2024-0001".into(),
            probability: p,
            percentile: 0.5,
            model_version: "v".into(),
            score_date: "d".into(),
        }),
        cvss: cvss.map(|s| CvssScore {
            version: "CVSS_V3".into(),
            base_score: s,
            vector: String::new(),
        }),
        direct,
        kev_data_available: true,
        epss_data_available: true,
    }
}

fn expected(mal: bool, kev: bool, epss: Option<f64>, direct: bool, cvss: Option<f64>) -> Tier {
    if mal {
        Tier::T0Malware
    } else if kev {
        Tier::T1Kev
    } else if epss.is_some_and(|p| p >= EPSS_THRESHOLD)
        || (direct && cvss.is_some_and(|c| c >= CVSS_CRITICAL))
    {
        Tier::T2Elevated
    } else {
        Tier::T3Routine
    }
}

#[test]
fn exhaustive_matrix() {
    let mut n = 0;
    for mal in [false, true] {
        for kev in [false, true] {
            for epss in [None, Some(0.0), Some(0.0999), Some(0.10), Some(0.97)] {
                for direct in [false, true] {
                    for cvss in [None, Some(4.0), Some(8.9), Some(9.0), Some(10.0)] {
                        let s = sig(mal, kev, epss, direct, cvss);
                        let (tier, reason) = classify(Some("MAL-2026-1"), &s);
                        assert_eq!(
                            tier,
                            expected(mal, kev, epss, direct, cvss),
                            "mal={mal} kev={kev} epss={epss:?} direct={direct} cvss={cvss:?}"
                        );
                        // exactly one reason, consistent with the tier
                        let ok = matches!(
                            (tier, &reason),
                            (Tier::T0Malware, TierReason::MalwareRecord { .. })
                                | (Tier::T1Kev, TierReason::KevListed { .. })
                                | (
                                    Tier::T2Elevated,
                                    TierReason::EpssAtOrAbove { .. }
                                        | TierReason::DirectCritical { .. }
                                )
                                | (Tier::T3Routine, TierReason::Routine)
                        );
                        assert!(ok, "{tier:?} with {reason:?}");
                        n += 1;
                    }
                }
            }
        }
    }
    assert_eq!(n, 200);
}

#[test]
fn no_score_laundering() {
    // High CVSS × low EPSS on a transitive dep stays routine; a "product" heuristic would differ.
    assert_eq!(
        classify(None, &sig(false, false, Some(0.09), false, Some(10.0))).0,
        Tier::T3Routine
    );
    // Low CVSS but EPSS over threshold is elevated regardless of CVSS.
    assert_eq!(
        classify(None, &sig(false, false, Some(0.5), false, Some(2.0))).0,
        Tier::T2Elevated
    );
    // KEV wins even with zero EPSS and no CVSS.
    assert_eq!(
        classify(None, &sig(false, true, Some(0.0), false, None)).0,
        Tier::T1Kev
    );
    // EPSS rule fires before the direct-critical rule (reason records the first match).
    let (_, r) = classify(None, &sig(false, false, Some(0.2), true, Some(9.8)));
    assert!(matches!(r, TierReason::EpssAtOrAbove { .. }));
}

#[test]
fn cvss_v3_and_v4_vectors_are_scored() {
    use pkgw_intel::triage::best_cvss;
    let v = vec![
        SeverityVector {
            kind: "CVSS_V3".into(),
            score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N".into(),
        },
        SeverityVector {
            kind: "CVSS_V4".into(),
            score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N".into(),
        },
        SeverityVector {
            kind: "Ubuntu".into(),
            score: "high".into(),
        },
        SeverityVector {
            kind: "CVSS_V3".into(),
            score: "garbage".into(),
        },
    ];
    let best = best_cvss(&v).unwrap();
    assert_eq!(best.version, "CVSS_V4");
    assert!(best.base_score >= 9.0, "{best:?}");
}
