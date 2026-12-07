//! Permission levels. Level 0 permits zero mutations; a [`MutationGrant`] can only be issued here.
//!
//! **Level 2 (scoped unattended auto-apply) is dropped by design: a human stays in the loop.**
//! The variant is kept only so old serialized values still decode; [`issue_grant`] refuses it
//! exactly as it refuses Level 0, and [`PermissionLevel::auto_permitted`] is always `false`.
//! Scheduled runs only *stage* proposals; applying always needs a fresh plan and a typed
//! `apply --confirm <fingerprint>` (Level 1). `scripts/check-invariants.sh` asserts that nothing
//! outside this module and the policy tests names `L2ScopedAuto`.

use std::collections::BTreeSet;

use pkgw_model::Timestamp;
use serde::{Deserialize, Serialize};

use crate::fingerprint::{ConfirmError, Fingerprint, plan_expired, resolve_confirmation};
use crate::provenance::ProvenanceVerdict;

/// Scope of the dropped Level 2. Never honoured (see the module docs).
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
    /// 2: scoped auto-apply. **Locked off**: never granted, never auto-permitted.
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
    /// Only Level 1 (staged, human-confirmed) permits mutation. Level 2 is locked off.
    pub fn permits_mutation(&self) -> bool {
        matches!(self, PermissionLevel::L1Staged)
    }

    /// Whether an action may be applied unattended. Always `false`: unattended auto-update was
    /// dropped by design (human in the loop), whatever the scope or provenance.
    pub fn auto_permitted(&self, _env_id: &str, _provenance: &ProvenanceVerdict) -> bool {
        false
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrantDenied {
    #[error("permission level 0 (monitor) never modifies anything")]
    Level0,
    #[error(
        "permission level 2 (unattended auto-apply) is disabled by design: a human must review \
         a fresh plan and confirm it with `pkgw apply --confirm <fingerprint>`"
    )]
    Level2Disabled,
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

/// Issue a grant for `plan` if `level` is Level 1 (Level 0 and the disabled Level 2 are refused), the plan has not expired, and
/// `confirmation` resolves uniquely to `plan` among `current_plans`.
pub fn issue_grant(
    level: &PermissionLevel,
    plan: &Fingerprint,
    plan_created_at: Timestamp,
    confirmation: &str,
    current_plans: &[Fingerprint],
    now: Timestamp,
) -> Result<MutationGrant, GrantDenied> {
    match level {
        PermissionLevel::L0Monitor => return Err(GrantDenied::Level0),
        PermissionLevel::L2ScopedAuto { .. } => return Err(GrantDenied::Level2Disabled),
        PermissionLevel::L1Staged => {}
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
