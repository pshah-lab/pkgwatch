//! Release-age cooldown and the Tier 1 bypass.
//!
//! Gate order, first match wins:
//! 1. **T0 (malware)**: hard block. Malware is removed by a human, never auto-updated.
//! 2. **Provenance regression**: hard block, for every tier. No bypass.
//! 3. Release age ≥ the tier's window → allow.
//! 4. **T1 (KEV)** inside the window: a narrow bypass, granted only when *all* of
//!    (a) the target equals a reviewed OSV fixed version, (b) zero `MAL-` advisories hit the target,
//!    (c) provenance is `Continuous`. Anything unknown counts as failed. The caller logs the
//!    returned [`CooldownBypass`] to `audit_log` (exactly one row per grant).
//! 5. Otherwise wait. **T2/T3 are never bypassed.**
//!
//! An unknown publish time is treated as inside the window (fail closed).

use pkgw_model::{Ecosystem, Tier, Timestamp};
use serde::{Deserialize, Serialize};

use crate::provenance::{ProvenanceVerdict, TrustRegression};

pub const MINUTES_PER_DAY: u32 = 24 * 60;

/// Cooldown windows in minutes. T1 uses the T2 window (it can only shorten it via the bypass).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooldownPolicy {
    /// T1/T2 window. Must be within 1..=7 days.
    pub t2_minutes: u32,
    /// T3 window ("strict"). Must be ≥ the T2 window.
    pub t3_minutes: u32,
}

impl Default for CooldownPolicy {
    /// T2: 3 days. T3: 14 days. (STEP0 gives only the T2 range of 1–7 days; these defaults are ours.)
    fn default() -> Self {
        CooldownPolicy {
            t2_minutes: 3 * MINUTES_PER_DAY,
            t3_minutes: 14 * MINUTES_PER_DAY,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CooldownPolicyError {
    #[error("the Tier 2 cooldown must be between 1 and 7 days (got {0} minutes)")]
    T2OutOfRange(u32),
    #[error("the Tier 3 cooldown ({t3} minutes) must not be shorter than Tier 2 ({t2} minutes)")]
    T3ShorterThanT2 { t2: u32, t3: u32 },
}

impl CooldownPolicy {
    pub fn validate(&self) -> Result<(), CooldownPolicyError> {
        if !(MINUTES_PER_DAY..=7 * MINUTES_PER_DAY).contains(&self.t2_minutes) {
            return Err(CooldownPolicyError::T2OutOfRange(self.t2_minutes));
        }
        if self.t3_minutes < self.t2_minutes {
            return Err(CooldownPolicyError::T3ShorterThanT2 {
                t2: self.t2_minutes,
                t3: self.t3_minutes,
            });
        }
        Ok(())
    }

    /// Window for a tier; `None` for T0 (never auto-updated, so no window applies).
    pub fn window_minutes(&self, tier: Tier) -> Option<u32> {
        match tier {
            Tier::T0Malware => None,
            Tier::T1Kev | Tier::T2Elevated => Some(self.t2_minutes),
            Tier::T3Routine => Some(self.t3_minutes),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CooldownStatus {
    Aged {
        #[serde(with = "time::serde::rfc3339")]
        published: Timestamp,
        age_minutes: i64,
    },
    InWindow {
        #[serde(with = "time::serde::rfc3339")]
        published: Timestamp,
        remaining_minutes: i64,
    },
    /// Offline / registry failure: treated as in-window.
    Unknown,
}

impl CooldownStatus {
    pub fn is_aged(&self) -> bool {
        matches!(self, CooldownStatus::Aged { .. })
    }
}

/// Release age against a window. A publish time in the future (clock skew) counts as in-window.
pub fn cooldown_status(
    published: Option<Timestamp>,
    now: Timestamp,
    window_minutes: u32,
) -> CooldownStatus {
    let Some(published) = published else {
        return CooldownStatus::Unknown;
    };
    let age = (now - published).whole_minutes();
    if age >= i64::from(window_minutes) {
        CooldownStatus::Aged {
            published,
            age_minutes: age,
        }
    } else {
        CooldownStatus::InWindow {
            published,
            remaining_minutes: i64::from(window_minutes) - age,
        }
    }
}

/// Evidence for the Tier 1 bypass. Every field is "unknown" by default, and unknown fails.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassEvidence {
    /// Fixed versions from OSV advisories that a human has reviewed for this finding.
    pub reviewed_osv_fixed_versions: Vec<String>,
    /// Advisory ids that match the *target* version. `None`: the target could not be checked.
    pub target_advisory_ids: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassChecks {
    pub fixed_version_matches_osv: bool,
    pub zero_mal_hits: bool,
    pub provenance_continuous: bool,
}

impl BypassChecks {
    pub fn all_pass(&self) -> bool {
        self.fixed_version_matches_osv && self.zero_mal_hits && self.provenance_continuous
    }
}

/// A granted Tier 1 bypass. The caller must append it to `audit_log` (event `bypass`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CooldownBypass {
    pub finding: String,
    pub target_version: String,
    pub checks: BypassChecks,
}

impl CooldownBypass {
    pub const AUDIT_EVENT: &'static str = "bypass";
    /// `detail_json` for the audit row.
    pub fn audit_detail(&self) -> serde_json::Value {
        serde_json::json!({
            "finding": self.finding,
            "target_version": self.target_version,
            "checks": self.checks,
        })
    }
}

/// What the gate needs to know about one proposed update.
#[derive(Clone, Debug)]
pub struct UpdateCandidate {
    pub finding_id: String,
    pub tier: Tier,
    pub ecosystem: Ecosystem,
    pub target_version: String,
    /// Registry publish time of the target; `None` if unknown.
    pub published_at: Option<Timestamp>,
    pub provenance: ProvenanceVerdict,
    /// Only consulted for T1.
    pub bypass_evidence: Option<BypassEvidence>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BlockReason {
    Malware,
    TrustRegression { regression: TrustRegression },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum CooldownDecision {
    Allow {
        status: CooldownStatus,
    },
    /// Inside the window. For T1, `bypass_checks` says which bypass precondition failed.
    Wait {
        status: CooldownStatus,
        bypass_checks: Option<BypassChecks>,
    },
    Bypass {
        status: CooldownStatus,
        bypass: CooldownBypass,
    },
    Block {
        reason: BlockReason,
    },
}

impl CooldownDecision {
    pub fn permits_update(&self) -> bool {
        matches!(
            self,
            CooldownDecision::Allow { .. } | CooldownDecision::Bypass { .. }
        )
    }
}

/// Evaluate the bypass preconditions. Unknown evidence fails every check it touches.
pub fn bypass_checks(c: &UpdateCandidate) -> BypassChecks {
    let ev = c.bypass_evidence.as_ref();
    let fixed_version_matches_osv = ev.is_some_and(|e| {
        e.reviewed_osv_fixed_versions.iter().any(|v| {
            // Ecosystem-aware equality (`1.0 == 1.0.0` in PEP 440). Unparseable → no match.
            pkgw_versions::compare(c.ecosystem, v, &c.target_version)
                .is_ok_and(|o| o == std::cmp::Ordering::Equal)
        })
    });
    let zero_mal_hits = ev
        .and_then(|e| e.target_advisory_ids.as_ref())
        .is_some_and(|ids| !ids.iter().any(|id| id.starts_with("MAL-")));
    BypassChecks {
        fixed_version_matches_osv,
        zero_mal_hits,
        provenance_continuous: c.provenance.is_continuous(),
    }
}

pub fn evaluate_cooldown(
    c: &UpdateCandidate,
    policy: &CooldownPolicy,
    now: Timestamp,
) -> CooldownDecision {
    let Some(window) = policy.window_minutes(c.tier) else {
        return CooldownDecision::Block {
            reason: BlockReason::Malware,
        };
    };
    if let ProvenanceVerdict::Regression(r) = &c.provenance {
        return CooldownDecision::Block {
            reason: BlockReason::TrustRegression {
                regression: r.clone(),
            },
        };
    }
    let status = cooldown_status(c.published_at, now, window);
    if status.is_aged() {
        return CooldownDecision::Allow { status };
    }
    if c.tier != Tier::T1Kev {
        return CooldownDecision::Wait {
            status,
            bypass_checks: None,
        };
    }
    let checks = bypass_checks(c);
    if checks.all_pass() {
        CooldownDecision::Bypass {
            status,
            bypass: CooldownBypass {
                finding: c.finding_id.clone(),
                target_version: c.target_version.clone(),
                checks,
            },
        }
    } else {
        CooldownDecision::Wait {
            status,
            bypass_checks: Some(checks),
        }
    }
}
