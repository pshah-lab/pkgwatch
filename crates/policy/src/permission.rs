//! Permission levels. Level 0 permits zero mutations; a [`MutationGrant`] can only be issued here.

use std::collections::BTreeSet;

use pkgw_model::Timestamp;
use serde::{Deserialize, Serialize};

use crate::fingerprint::{ConfirmError, Fingerprint, plan_expired, resolve_confirmation};
use crate::provenance::ProvenanceVerdict;

/// What L2 may apply without a human. Simplest useful scope: an allow-list of environments.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoScope {
    pub env_ids: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "level", rename_all = "snake_case")]
pub enum PermissionLevel {
    /// 0: monitor only. Never mutates anything.
    L0Monitor,
    /// 1: staged. Mutates only after `apply --confirm <fingerprint>`.
    L1Staged,
    /// 2: scoped auto-apply within `scope`.
    L2ScopedAuto { scope: AutoScope },
}

impl PermissionLevel {
    pub fn number(&self) -> u8 {
        match self {
            PermissionLevel::L0Monitor => 0,
            PermissionLevel::L1Staged => 1,
            PermissionLevel::L2ScopedAuto { .. } => 2,
        }
    }
    pub fn permits_mutation(&self) -> bool {
        self.number() >= 1
    }

    /// Whether L2 may apply an action in `env_id` unattended. Requires L2, the env in scope, and
    /// continuous provenance (`NoBaseline` and `Unavailable` block L2; STEP0 §2.6).
    pub fn auto_permitted(&self, env_id: &str, provenance: &ProvenanceVerdict) -> bool {
        match self {
            PermissionLevel::L2ScopedAuto { scope } => {
                scope.env_ids.contains(env_id) && provenance.is_continuous()
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantDenied {
    #[error("permission level 0 (monitor) never modifies anything")]
    Level0,
    #[error("{0}")]
    Confirmation(#[from] ConfirmError),
}

/// Proof that a specific plan was confirmed at level ≥ 1. Fields are private: only
/// [`issue_grant`] constructs one, and the future executor will require it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationGrant {
    fingerprint: Fingerprint,
    level: u8,
}

impl MutationGrant {
    pub fn fingerprint(&self) -> &Fingerprint {
        &self.fingerprint
    }
    pub fn level(&self) -> u8 {
        self.level
    }
}

/// Issue a grant for `plan` if `level` allows mutation, the plan has not expired, and
/// `confirmation` resolves uniquely to `plan` among `current_plans`.
pub fn issue_grant(
    level: &PermissionLevel,
    plan: &Fingerprint,
    plan_created_at: Timestamp,
    confirmation: &str,
    current_plans: &[Fingerprint],
    now: Timestamp,
) -> Result<MutationGrant, GrantDenied> {
    if !level.permits_mutation() {
        return Err(GrantDenied::Level0);
    }
    let resolved = resolve_confirmation(confirmation, current_plans)?;
    if resolved != plan {
        return Err(ConfirmError::NoMatch.into());
    }
    if plan_expired(plan_created_at, now) {
        return Err(ConfirmError::Expired.into());
    }
    Ok(MutationGrant {
        fingerprint: plan.clone(),
        level: level.number(),
    })
}
