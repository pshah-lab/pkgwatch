//! Deterministic 4-tier triage. Rules are evaluated in strict priority order and the first match
//! wins. Signals are never combined arithmetically (no EPSS × CVSS "risk score").
//!
//! | Tier | Rule |
//! |------|------|
//! | 0 | the advisory group contains an OpenSSF malicious-package record (`MAL-`) |
//! | 1 | any CVE in the group is in CISA KEV |
//! | 2 | any CVE has EPSS ≥ 0.10, or the package is a direct dependency with CVSS ≥ 9.0 |
//! | 3 | everything else |
//!
//! "Direct" is reported as such; v1 performs no reachability analysis (decision D8).

use pkgw_model::{CvssScore, SeverityVector, Signals, Tier, TierReason};

pub const EPSS_THRESHOLD: f64 = 0.10;
pub const CVSS_CRITICAL: f64 = 9.0;

pub fn classify(malware_id: Option<&str>, s: &Signals) -> (Tier, TierReason) {
    if s.malware {
        return (
            Tier::T0Malware,
            TierReason::MalwareRecord {
                id: malware_id.unwrap_or("MAL-?").to_owned(),
            },
        );
    }
    if let Some(k) = &s.kev {
        return (Tier::T1Kev, TierReason::KevListed { cve: k.cve.clone() });
    }
    if let Some(e) = &s.epss
        && e.probability >= EPSS_THRESHOLD
    {
        return (
            Tier::T2Elevated,
            TierReason::EpssAtOrAbove {
                cve: e.cve.clone(),
                probability: e.probability,
                threshold: EPSS_THRESHOLD,
            },
        );
    }
    if s.direct
        && let Some(c) = &s.cvss
        && c.base_score >= CVSS_CRITICAL
    {
        return (
            Tier::T2Elevated,
            TierReason::DirectCritical {
                base_score: c.base_score,
                threshold: CVSS_CRITICAL,
            },
        );
    }
    (Tier::T3Routine, TierReason::Routine)
}

/// Highest base score among CVSS v3/v4 vectors (other severity types are ignored).
pub fn best_cvss(vectors: &[SeverityVector]) -> Option<CvssScore> {
    use std::str::FromStr;
    vectors
        .iter()
        .filter(|v| v.kind.starts_with("CVSS_V3") || v.kind.starts_with("CVSS_V4"))
        .filter_map(|v| {
            let score = match cvss::Cvss::from_str(v.score.trim()) {
                Ok(c) => c.score(),
                Err(_) => return None,
            };
            Some(CvssScore {
                version: v.kind.clone(),
                base_score: score,
                vector: v.score.clone(),
            })
        })
        .max_by(|a, b| a.base_score.total_cmp(&b.base_score))
}
