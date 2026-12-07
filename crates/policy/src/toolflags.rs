//! Version-gated tool facts (STEP0 §0 V1–V5, V7; D15; CLAUDE.md invariant 12).
//!
//! Hardening flags and release-age settings for npm / pnpm / pip / uv are only added here once a
//! primary source (release notes or official docs) confirms the flag name and the first version that
//! supports it. Until then the table is empty and cooldown is computed by pkgwatch itself from
//! registry publish times (V4 fallback). Unknown flags are never sent: tools error on them.
//!
//! TODO(V2): uv `UV_MALWARE_CHECK`. TODO(V3): pip `PIP_UPLOADED_PRIOR_TO`.
//! TODO(V4): npm `min-release-age`. TODO(V7): pnpm `minimumReleaseAge` location by version.
//! TODO(V1): pnpm v13 lockfiles (parser side, not here). TODO(V5): EPSS model version is stored
//! verbatim from the feed header and never hardcoded.

/// A tool setting that exists from `min_version` on, with the primary source that confirms it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionGatedFlag {
    /// `npm`, `pnpm`, `pip` or `uv`.
    pub manager: &'static str,
    pub min_version: &'static str,
    pub name: &'static str,
    /// URL of the release note / doc page that confirms it. Required.
    pub source: &'static str,
}

/// Verified flags. Intentionally empty: nothing above has a primary source yet.
pub const VERIFIED_FLAGS: &[VersionGatedFlag] = &[];

/// Verified flags for `manager` at `version` (at or above each flag's `min_version`; versions are
/// compared with `eco`'s rules, and an unparseable version matches nothing).
pub fn flags_for(
    manager: &str,
    version: &str,
    eco: pkgw_model::Ecosystem,
) -> Vec<VersionGatedFlag> {
    VERIFIED_FLAGS
        .iter()
        .filter(|f| {
            f.manager == manager
                && pkgw_versions::compare(eco, version, f.min_version)
                    .is_ok_and(|o| o != std::cmp::Ordering::Less)
        })
        .copied()
        .collect()
}
