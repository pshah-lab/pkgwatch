//! Plane 3 policy: pure decisions, no I/O, no network, no process spawning.
//!
//! * [`cooldown`]: release-age cooldown per tier, plus the narrow, logged Tier 1 bypass.
//! * [`provenance`]: publisher-identity continuity between a stored baseline and a candidate.
//! * [`fingerprint`]: the deterministic plan fingerprint that `apply --confirm` must match.
//! * [`permission`]: permission levels 0/1/2 and the [`permission::MutationGrant`] token.
//! * [`toolflags`]: version-gated tool facts. Deliberately empty until verified (CLAUDE.md #12).

pub mod cooldown;
pub mod fingerprint;
pub mod permission;
pub mod provenance;
pub mod toolflags;

pub use cooldown::*;
pub use fingerprint::*;
pub use permission::*;
pub use provenance::*;
