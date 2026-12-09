//! Version-gated tool facts (STEP0 §0 V1–V5, V7; D15; CLAUDE.md invariant 12).
//!
//! Hardening flags and release-age settings for npm / pnpm / pip / uv are listed here only once a
//! primary source (release notes or official docs) confirms the name and the first version that
//! supports it. Nothing here is sent to a tool yet: the runner does not consume this table, and
//! cooldown is still computed by pkgwatch itself from registry publish times (V4 fallback).
//! Unknown flags are never sent: tools error on them.
//!
//! Checked 2026-12-09 (STEP0 §0). Not listed, on purpose:
//! * pip's duration form `P<n>D` (26.1, <https://pip.pypa.io/en/stable/news/>): same variable, and
//!   this table has no per-value gate yet.
//! * pnpm's `minimumReleaseAge` default (1440 in current docs) and the global `config.yaml` path:
//!   not confirmed, so nothing hardcodes them.
//! * V1 pnpm v13 lockfiles (parser side, not here). V5: the EPSS model version is stored
//!   verbatim from the feed header and never hardcoded.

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

/// Verified flags, each with the primary source that names it and its first version.
pub const VERIFIED_FLAGS: &[VersionGatedFlag] = &[
    // V2. uv docs: `UV_MALWARE_CHECK` "added in 0.11.16"; `1` enables the check after `uv sync`.
    VersionGatedFlag {
        manager: "uv",
        min_version: "0.11.16",
        name: "UV_MALWARE_CHECK",
        source: "https://docs.astral.sh/uv/reference/environment/",
    },
    // V3. pip changelog 26.0 (2026-01-30): `--uploaded-prior-to` added; `PIP_UPLOADED_PRIOR_TO` is
    // its documented environment variable. Only effective on indexes with upload-time metadata.
    VersionGatedFlag {
        manager: "pip",
        min_version: "26.0",
        name: "PIP_UPLOADED_PRIOR_TO",
        source: "https://pip.pypa.io/en/stable/news/",
    },
    // V4. npm 11.10.0 release notes: "add min-release-age (#8965)". Unit: days. Cannot be combined
    // with `before`.
    VersionGatedFlag {
        manager: "npm",
        min_version: "11.10.0",
        name: "min-release-age",
        source: "https://github.com/npm/cli/releases/tag/v11.10.0",
    },
    // V7. pnpm 10.16.0 release notes introduce `minimumReleaseAge` (minutes). Set in
    // `pnpm-workspace.yaml`; `.npmrc` is only read for auth, registry, TLS, proxy and local-address.
    VersionGatedFlag {
        manager: "pnpm",
        min_version: "10.16.0",
        name: "minimumReleaseAge",
        source: "https://github.com/pnpm/pnpm/releases/tag/v10.16.0",
    },
];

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
