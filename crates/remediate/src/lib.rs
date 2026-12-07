//! Plane 4 remediation: the escalation ladder, plan building, the apply/rollback flow, and the
//! hardened package-manager runners.
//!
//! * [`ladder`]: pure step selection (direct upgrade, parent upgrade, in-range refresh, scoped
//!   override, defer) plus chained-fix target resolution.
//! * [`edits`]: preview-able surgical manifest edits for scoped overrides and pip pins.
//! * [`plan`]: [`plan::PlanDoc`] and [`plan::build_plan`]; Tier 0 is always a hard block.
//! * [`apply`]: confirm → gates → preflight → TOCTOU → snapshot → run → rollback-on-failure → audit.
//! * [`runner`]: the only code in the workspace that starts a process.

pub mod apply;
pub mod edits;
pub mod ladder;
pub mod plan;
pub mod runner;

/// Audit actors, re-exported so read-only callers (planning, proposals) need not name `apply`.
pub use apply::{ACTOR_CLI, ACTOR_INTERACTIVE};
