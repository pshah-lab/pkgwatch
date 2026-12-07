//! Provenance continuity: compare a candidate release's publisher identity with the stored baseline.
//!
//! Any lost attestation or changed repository / workflow / issuer is a [`TrustRegression`], which
//! hard-blocks the update and every bypass. Comparison is exact (no case folding or URL
//! normalisation): a spelling change is treated as a change, which fails closed.

use pkgw_model::Ecosystem;
use pkgw_sanitize::Untrusted;
use serde::{Deserialize, Serialize};

/// Publisher identity as recorded for a release (registry / attestation data, hence untrusted).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublisherIdentity {
    pub ecosystem: Ecosystem,
    /// e.g. `github.com/org/repo`
    pub source_repo: Option<Untrusted<String>>,
    /// e.g. `.github/workflows/release.yml`
    pub workflow_path: Option<Untrusted<String>>,
    /// OIDC issuer.
    pub issuer: Option<Untrusted<String>>,
    pub attested: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TrustRegression {
    AttestationsDropped,
    RepoChanged {
        from: Option<Untrusted<String>>,
        to: Option<Untrusted<String>>,
    },
    WorkflowChanged {
        from: Option<Untrusted<String>>,
        to: Option<Untrusted<String>>,
    },
    IssuerChanged {
        from: Option<Untrusted<String>>,
        to: Option<Untrusted<String>>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum ProvenanceVerdict {
    /// Same publisher identity as the baseline (or a strict improvement, e.g. newly attested).
    Continuous,
    /// First observation: record it. Does not block L1; blocks L2 auto-apply and any bypass.
    NoBaseline,
    /// Hard block for auto-update and bypass. Never overridable.
    Regression(TrustRegression),
    /// Offline / registry error: fail closed for bypass and L2.
    Unavailable { reason: Untrusted<String> },
}

impl ProvenanceVerdict {
    pub fn is_regression(&self) -> bool {
        matches!(self, ProvenanceVerdict::Regression(_))
    }
    pub fn is_continuous(&self) -> bool {
        matches!(self, ProvenanceVerdict::Continuous)
    }
}

fn same(a: &Option<Untrusted<String>>, b: &Option<Untrusted<String>>) -> bool {
    a.as_ref().map(|s| s.as_logic_str()) == b.as_ref().map(|s| s.as_logic_str())
}

/// Compare `candidate` against `baseline`.
///
/// `candidate` is `Err(reason)` when the candidate's identity could not be fetched.
/// Rules, first match wins:
/// 1. candidate unavailable → `Unavailable`; no baseline → `NoBaseline`;
/// 2. ecosystem mismatch → `Unavailable` (caller bug; fail closed);
/// 3. baseline attested, candidate not → `AttestationsDropped`;
/// 4. baseline had a repo / workflow / issuer and the candidate's differs (including missing) →
///    the matching `*Changed` regression;
/// 5. no regression but the baseline was never attested → `NoBaseline` (no continuity evidence,
///    so no KEV bypass);
/// 6. otherwise `Continuous`.
///
/// A field the baseline never had (`None`) is not compared: gaining an identity is not a regression.
pub fn check_provenance(
    baseline: Option<&PublisherIdentity>,
    candidate: Result<&PublisherIdentity, Untrusted<String>>,
) -> ProvenanceVerdict {
    let cand = match candidate {
        Ok(c) => c,
        Err(reason) => return ProvenanceVerdict::Unavailable { reason },
    };
    let Some(base) = baseline else {
        return ProvenanceVerdict::NoBaseline;
    };
    if base.ecosystem != cand.ecosystem {
        return ProvenanceVerdict::Unavailable {
            reason: Untrusted::new("baseline and candidate ecosystems differ".to_owned()),
        };
    }
    if base.attested && !cand.attested {
        return ProvenanceVerdict::Regression(TrustRegression::AttestationsDropped);
    }
    if base.source_repo.is_some() && !same(&base.source_repo, &cand.source_repo) {
        return ProvenanceVerdict::Regression(TrustRegression::RepoChanged {
            from: base.source_repo.clone(),
            to: cand.source_repo.clone(),
        });
    }
    if base.workflow_path.is_some() && !same(&base.workflow_path, &cand.workflow_path) {
        return ProvenanceVerdict::Regression(TrustRegression::WorkflowChanged {
            from: base.workflow_path.clone(),
            to: cand.workflow_path.clone(),
        });
    }
    if base.issuer.is_some() && !same(&base.issuer, &cand.issuer) {
        return ProvenanceVerdict::Regression(TrustRegression::IssuerChanged {
            from: base.issuer.clone(),
            to: cand.issuer.clone(),
        });
    }
    // Reached only when nothing regressed. A baseline that was never attested proves no
    // continuity ("still unattested" and "newly attested" alike), so it must not unlock the KEV
    // bypass: report it as having no usable baseline.
    if !base.attested {
        return ProvenanceVerdict::NoBaseline;
    }
    ProvenanceVerdict::Continuous
}
