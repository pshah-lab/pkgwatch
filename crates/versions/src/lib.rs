//! Version semantics for the two supported ecosystems, plus evaluation of OSV `affected[].ranges`.
//!
//! * PyPI → PEP 440 (`pep440_rs`): epochs, pre/post/dev ordering, local versions.
//! * npm  → node-semver (`nodejs-semver`). The `semver` crate is deliberately NOT used: it
//!   implements Cargo's range semantics, which differ from npm's.
//!
//! Every fallible operation returns an error instead of guessing. An unparseable version must
//! become an "unknown" verdict upstream; it must never become a "not affected" verdict.

use std::cmp::Ordering;

use serde::{Deserialize, Serialize};

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Ecosystem {
    #[serde(rename = "npm")]
    Npm,
    #[serde(rename = "PyPI")]
    PyPI,
}

impl Ecosystem {
    /// The exact ecosystem string used by OSV.
    pub fn osv_name(self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::PyPI => "PyPI",
        }
    }
    pub fn from_osv(s: &str) -> Option<Self> {
        match s {
            "npm" => Some(Ecosystem::Npm),
            "PyPI" => Some(Ecosystem::PyPI),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VersionError {
    #[error("unparseable {eco:?} version")]
    Unparseable { eco: Ecosystem, version: String },
    #[error("unparseable {eco:?} range/specifier")]
    BadRange { eco: Ecosystem, range: String },
    #[error("unsupported OSV range type {0}")]
    UnsupportedRangeType(String),
}

/// A parsed version. Values of different ecosystems are never compared.
#[derive(Clone, Debug)]
pub enum Version {
    Pep440(pep440_rs::Version),
    Semver(nodejs_semver::Version),
}

impl Version {
    pub fn parse(eco: Ecosystem, s: &str) -> Result<Self, VersionError> {
        let t = s.trim();
        let err = || VersionError::Unparseable {
            eco,
            version: s.to_owned(),
        };
        match eco {
            Ecosystem::PyPI => t
                .parse::<pep440_rs::Version>()
                .map(Version::Pep440)
                .map_err(|_| err()),
            Ecosystem::Npm => {
                // npm accepts a leading "v" / "=" loosely in some places; lockfiles never use it,
                // but OSV data occasionally does.
                let t = t.trim_start_matches(['v', '=']);
                nodejs_semver::Version::parse(t)
                    .map(Version::Semver)
                    .map_err(|_| err())
            }
        }
    }

    pub fn cmp_same(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Version::Pep440(a), Version::Pep440(b)) => a.cmp(b),
            (Version::Semver(a), Version::Semver(b)) => a.cmp(b),
            _ => panic!("compared versions from different ecosystems"),
        }
    }
}

/// Compare two version strings of the same ecosystem.
pub fn compare(eco: Ecosystem, a: &str, b: &str) -> Result<Ordering, VersionError> {
    Ok(Version::parse(eco, a)?.cmp_same(&Version::parse(eco, b)?))
}

/// Canonical package name used for matching and DB keys.
/// PyPI: PEP 503 (lowercase, runs of `-_.` collapsed to `-`). npm: unchanged (names are
/// case-sensitive in the registry's history; lowercase is enforced for new names only).
pub fn normalize_name(eco: Ecosystem, name: &str) -> String {
    match eco {
        Ecosystem::Npm => name.to_owned(),
        Ecosystem::PyPI => {
            let mut out = String::with_capacity(name.len());
            let mut prev_sep = false;
            for c in name.trim().chars() {
                if matches!(c, '-' | '_' | '.') {
                    if !prev_sep {
                        out.push('-');
                    }
                    prev_sep = true;
                } else {
                    out.extend(c.to_lowercase());
                    prev_sep = false;
                }
            }
            out
        }
    }
}

/// npm range satisfaction (`^1.2.3`, `~1.2`, `1.x`, `a - b`, `||`, …) with npm's prerelease rules.
pub fn npm_satisfies(range: &str, version: &str) -> Result<bool, VersionError> {
    let r = nodejs_semver::Range::parse(range).map_err(|_| VersionError::BadRange {
        eco: Ecosystem::Npm,
        range: range.to_owned(),
    })?;
    let Version::Semver(v) = Version::parse(Ecosystem::Npm, version)? else {
        unreachable!()
    };
    Ok(r.satisfies(&v))
}

/// PEP 440 specifier-set satisfaction (`>=1.0,<2`, `~=1.4.2`, `==1.*`).
pub fn pep440_satisfies(specifiers: &str, version: &str) -> Result<bool, VersionError> {
    let specs: pep440_rs::VersionSpecifiers =
        specifiers.parse().map_err(|_| VersionError::BadRange {
            eco: Ecosystem::PyPI,
            range: specifiers.to_owned(),
        })?;
    let Version::Pep440(v) = Version::parse(Ecosystem::PyPI, version)? else {
        unreachable!()
    };
    Ok(specs.contains(&v))
}

// ───────────────────────────── OSV ranges ─────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RangeType {
    Ecosystem,
    Semver,
    Git,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
    Limit(String),
}

impl Event {
    fn version(&self) -> &str {
        match self {
            Event::Introduced(v) | Event::Fixed(v) | Event::LastAffected(v) | Event::Limit(v) => v,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsvRange {
    #[serde(rename = "type")]
    pub kind: RangeType,
    pub events: Vec<Event>,
}

/// Sort key: "0" (meaning "since the beginning") sorts before every real version.
enum Key {
    Zero,
    V(Version),
}

fn sorted_events(eco: Ecosystem, r: &OsvRange) -> Result<Vec<(Key, &Event)>, VersionError> {
    let mut out = Vec::with_capacity(r.events.len());
    for e in &r.events {
        let k = if e.version() == "0" {
            Key::Zero
        } else {
            Key::V(Version::parse(eco, e.version())?)
        };
        out.push((k, e));
    }
    out.sort_by(|(a, _), (b, _)| match (a, b) {
        (Key::Zero, Key::Zero) => Ordering::Equal,
        (Key::Zero, _) => Ordering::Less,
        (_, Key::Zero) => Ordering::Greater,
        (Key::V(x), Key::V(y)) => x.cmp_same(y),
    });
    Ok(out)
}

fn ge(v: &Version, k: &Key) -> bool {
    match k {
        Key::Zero => true,
        Key::V(x) => v.cmp_same(x) != Ordering::Less,
    }
}
fn gt(v: &Version, k: &Key) -> bool {
    match k {
        Key::Zero => true,
        Key::V(x) => v.cmp_same(x) == Ordering::Greater,
    }
}

/// Evaluate one ECOSYSTEM/SEMVER range per the OSV schema's reference algorithm.
/// GIT ranges cannot be evaluated against a registry version and yield `Ok(None)`.
pub fn range_contains(
    eco: Ecosystem,
    r: &OsvRange,
    version: &str,
) -> Result<Option<bool>, VersionError> {
    if r.kind == RangeType::Git {
        return Ok(None);
    }
    let v = Version::parse(eco, version)?;
    let mut affected = false;
    for (k, e) in sorted_events(eco, r)? {
        match e {
            Event::Introduced(_) if ge(&v, &k) => affected = true,
            Event::Fixed(_) if ge(&v, &k) => affected = false,
            Event::LastAffected(_) if gt(&v, &k) => affected = false,
            _ => {}
        }
    }
    Ok(Some(affected))
}

/// Is `version` affected by an OSV `affected[]` entry (its `ranges` plus explicit `versions`)?
///
/// Errors (unparseable versions) propagate; callers must turn them into UNKNOWN, never clean.
pub fn is_affected(
    eco: Ecosystem,
    version: &str,
    ranges: &[OsvRange],
    versions: &[String],
) -> Result<bool, VersionError> {
    let parsed = Version::parse(eco, version)?;
    for listed in versions {
        // Compare semantically when possible (PEP 440 "1.0" == "1.0.0"), else exact text.
        let hit = match Version::parse(eco, listed) {
            Ok(l) => l.cmp_same(&parsed) == Ordering::Equal,
            Err(_) => listed == version,
        };
        if hit {
            return Ok(true);
        }
    }
    for r in ranges {
        if range_contains(eco, r, version)? == Some(true) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The `fixed` version that closes the affected interval containing `version`, across all ranges.
/// Returns the lowest such fix (the minimal upgrade), or `None` when the interval is closed only
/// by `last_affected`/`limit` or not closed at all (no known fix).
pub fn fixed_version_for(
    eco: Ecosystem,
    version: &str,
    ranges: &[OsvRange],
) -> Result<Option<String>, VersionError> {
    let v = Version::parse(eco, version)?;
    let mut best: Option<(Version, String)> = None;
    for r in ranges.iter().filter(|r| r.kind != RangeType::Git) {
        let mut inside = false;
        for (k, e) in sorted_events(eco, r)? {
            match e {
                Event::Introduced(_) => {
                    if ge(&v, &k) {
                        inside = true;
                    }
                }
                Event::Fixed(f) => {
                    if inside && !ge(&v, &k) {
                        // first fix above our version, closing our interval
                        let Key::V(fv) = k else { break };
                        if best
                            .as_ref()
                            .is_none_or(|(b, _)| fv.cmp_same(b) == Ordering::Less)
                        {
                            best = Some((fv, f.clone()));
                        }
                        break;
                    }
                    if ge(&v, &k) {
                        inside = false;
                    }
                }
                Event::LastAffected(_) => {
                    if inside && !gt(&v, &k) {
                        break; // closed without a fix
                    }
                    if gt(&v, &k) {
                        inside = false;
                    }
                }
                Event::Limit(_) => {}
            }
        }
    }
    Ok(best.map(|(_, s)| s))
}
