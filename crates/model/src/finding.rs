use serde::{Deserialize, Serialize};

use crate::{InstalledPackage, Timestamp, Untrusted};

/// Result of asking "is (package, version) affected?". There is no `Default`, and the only way
/// to say "clean" is to name the intelligence source that said so.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VulnStatus {
    Clean { source: IntelSource },
    Affected { advisories: Vec<String> },
    Unscanned { reason: UnscannedReason },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
pub enum IntelSource {
    OsvOnline {
        #[serde(with = "time::serde::rfc3339")]
        as_of: Timestamp,
    },
    OsvOffline {
        #[serde(with = "time::serde::rfc3339")]
        db_as_of: Timestamp,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum UnscannedReason {
    PrivatePackage,
    OsvRejected { http_status: u16 },
    OsvUnavailable { detail: Untrusted<String> },
    OfflineNoData,
    UnparseableVersion,
}

/// One OSV record, reduced to what triage and remediation need. The full JSON stays in the store.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    #[serde(with = "time::serde::rfc3339")]
    pub modified: Timestamp,
    pub withdrawn: bool,
    pub aliases: Vec<String>,
    pub summary: Untrusted<String>,
    pub severity: Vec<SeverityVector>,
    pub affected: Vec<AffectedPackage>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityVector {
    #[serde(rename = "type")]
    pub kind: String,
    pub score: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AffectedPackage {
    pub ecosystem: crate::Ecosystem,
    pub name: Untrusted<String>,
    pub normalized: Untrusted<String>,
    pub ranges: Vec<pkgw_versions::OsvRange>,
    pub versions: Vec<String>,
}

impl Advisory {
    /// `MAL` is the OSV id prefix of the OpenSSF Malicious Packages repository
    /// (https://ossf.github.io/osv-schema/, id prefix list).
    pub fn is_malware(&self) -> bool {
        self.id.starts_with("MAL-") || self.aliases.iter().any(|a| a.starts_with("MAL-"))
    }
}

/// Advisories merged transitively over `aliases` (e.g. GHSA + PYSEC + CVE for one issue).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AdvisoryGroup {
    /// Preference: MAL- > CVE- > GHSA- > PYSEC- > other, then lexicographic.
    pub canonical: String,
    /// All OSV record ids in the group (records we hold).
    pub records: Vec<String>,
    /// All identifiers: records plus their aliases.
    pub ids: Vec<String>,
    pub cves: Vec<String>,
    pub is_malware: bool,
    pub summary: Untrusted<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct KevEntry {
    pub cve: String,
    pub date_added: String,
    pub due_date: Option<String>,
    pub known_ransomware: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EpssScore {
    pub cve: String,
    pub probability: f64,
    pub percentile: f64,
    pub model_version: String,
    pub score_date: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CvssScore {
    pub version: String,
    pub base_score: f64,
    pub vector: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Signals {
    pub malware: bool,
    pub kev: Option<KevEntry>,
    /// Highest EPSS probability among the group's CVEs.
    pub epss: Option<EpssScore>,
    /// Highest CVSS base score among the group's vectors.
    pub cvss: Option<CvssScore>,
    pub direct: bool,
    /// Whether KEV / EPSS data was available at all (missing ≠ "not listed").
    pub kev_data_available: bool,
    pub epss_data_available: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Tier {
    #[serde(rename = "0")]
    T0Malware = 0,
    #[serde(rename = "1")]
    T1Kev = 1,
    #[serde(rename = "2")]
    T2Elevated = 2,
    #[serde(rename = "3")]
    T3Routine = 3,
}

impl Tier {
    pub fn number(self) -> u8 {
        self as u8
    }
    pub fn from_number(n: u8) -> Option<Self> {
        Some(match n {
            0 => Tier::T0Malware,
            1 => Tier::T1Kev,
            2 => Tier::T2Elevated,
            3 => Tier::T3Routine,
            _ => return None,
        })
    }
    pub fn label(self) -> &'static str {
        match self {
            Tier::T0Malware => "MALWARE",
            Tier::T1Kev => "KEV",
            Tier::T2Elevated => "ELEVATED",
            Tier::T3Routine => "ROUTINE",
        }
    }
}

/// Exactly one reason: the first rule that fired.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "rule", rename_all = "snake_case")]
pub enum TierReason {
    MalwareRecord {
        id: String,
    },
    KevListed {
        cve: String,
    },
    EpssAtOrAbove {
        cve: String,
        probability: f64,
        threshold: f64,
    },
    DirectCritical {
        base_score: f64,
        threshold: f64,
    },
    Routine,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "fix", rename_all = "snake_case")]
pub enum FixAssessment {
    /// Minimal fixed version; `chain_checked` = it was itself re-checked against OSV and is clean.
    Fixed {
        version: String,
        chain_checked: bool,
    },
    /// The first fix is itself vulnerable; `version` is the first clean one found (if any).
    FixedAfterChain {
        first_fix: String,
        version: Option<String>,
        via: Vec<String>,
    },
    NoFix,
    Unknown,
}

/// Placeholder states until Phase 2/3 implement cooldown and provenance gates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateState {
    NotEvaluated,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub package: InstalledPackage,
    pub group: AdvisoryGroup,
    pub tier: Tier,
    pub reason: TierReason,
    pub signals: Signals,
    pub fix: FixAssessment,
    pub provenance: GateState,
    pub cooldown: GateState,
}
