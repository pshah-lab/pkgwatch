//! The transitive escalation ladder (STEP0 §2.7). Pure: no I/O, no processes.
//!
//! For a vulnerable package with a resolved fix version, first match wins:
//! 0. the fix needs a major-version jump (untested API change) → **defer**;
//!    a direct dependency → upgrade it directly to the fix;
//! 1. the immediate parent is a direct dependency and a newer *same-major* parent release declares
//!    a range that accepts the fix → **upgrade the parent** (lowest such release);
//! 2. the parent's declared range already accepts the fix → **in-range lockfile refresh**;
//! 3. a scoped override the manager supports → **scoped override** (npm parent-scoped
//!    `overrides`, `pnpm.overrides` `parent>child`, `[tool.uv]` `constraint-dependencies`, or
//!    `override-dependencies` when the parent's known range excludes the fix), with a
//!    `# CVE-…` comment;
//! 4. otherwise → **defer and document**.
//!
//! Chained fixes: [`resolve_target`] re-checks the candidate fix against every cached advisory
//! for the package and walks forward through their `fixed` versions until it is clean, or defers.

use std::cmp::Ordering;

use pkgw_model::{Ecosystem, FixAssessment, Manager};
use pkgw_policy::CooldownDecision;
use serde::{Deserialize, Serialize};

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideMechanism {
    NpmOverrides,
    PnpmOverrides,
    UvConstraintDependencies,
    UvOverrideDependencies,
}

/// Names in non-deferred steps have passed [`crate::runner::argv::valid_package_name`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LadderStep {
    DirectUpgrade {
        package: String,
        from: String,
        to: String,
    },
    UpgradeParent {
        parent: String,
        parent_from: String,
        parent_to: String,
        child: String,
        child_to: String,
    },
    InRangeRefresh {
        child: String,
        from: String,
        to: String,
    },
    ScopedOverride {
        mechanism: OverrideMechanism,
        parent: Option<String>,
        child: String,
        to: String,
        comment: String,
    },
    Deferred {
        #[serde(flatten)]
        why: DeferReason,
    },
}

impl LadderStep {
    pub fn number(&self) -> u8 {
        match self {
            LadderStep::DirectUpgrade { .. } => 0,
            LadderStep::UpgradeParent { .. } => 1,
            LadderStep::InRangeRefresh { .. } => 2,
            LadderStep::ScopedOverride { .. } => 3,
            LadderStep::Deferred { .. } => 4,
        }
    }
}

/// Why an item is not in the executable plan. Strings here may originate from advisories
/// (`via`) and are rendered through `pkgw_sanitize` by the CLI.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum DeferReason {
    NoFix,
    FixUnknown,
    ChainUnresolved { via: Vec<String> },
    MajorJump { from: String, to: String },
    NoSafeStep { detail: String },
    UnsupportedEnvironment { detail: String },
    ExternallyManaged,
    HashedRequirements,
    InvalidName,
    ManagerNotFound { program: String },
    EditFailed { detail: String },
    EnvironmentHasMalware,
    GatesNotMet { decision: CooldownDecision },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentRef {
    pub name: String,
    pub version: String,
    /// The parent is itself a direct dependency (so it can be upgraded in the manifest).
    pub is_direct: bool,
}

/// A published release of the parent and the range it declares for the child (`None`: it no
/// longer depends on the child). Comes from registry metadata; empty when unknown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentRelease {
    pub version: String,
    pub child_range: Option<String>,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct OverrideSupport {
    pub npm_overrides: bool,
    pub pnpm_overrides: bool,
    pub uv_dependencies: bool,
}

#[derive(Clone, Debug)]
pub struct LadderInput {
    pub ecosystem: Ecosystem,
    pub manager: Manager,
    pub child: String,
    pub current: String,
    /// Output of [`resolve_target`].
    pub target: String,
    pub direct: bool,
    pub parent: Option<ParentRef>,
    pub parent_range_for_child: Option<String>,
    pub parent_releases: Vec<ParentRelease>,
    pub overrides: OverrideSupport,
    /// e.g. `CVE-2026-1234` (sanitized for a one-line comment by the edit).
    pub comment: String,
}

fn satisfies(eco: Ecosystem, range: &str, v: &str) -> bool {
    match eco {
        Ecosystem::Npm => pkgw_versions::npm_satisfies(range, v).unwrap_or(false),
        _ => pkgw_versions::pep440_satisfies(range, v).unwrap_or(false),
    }
}

fn leading_numbers(v: &str) -> Option<(u64, Vec<u64>)> {
    let v = v.trim().trim_start_matches(['v', 'V', '=']);
    let (epoch, rest) = match v.split_once('!') {
        Some((e, r)) => (e.parse().ok()?, r),
        None => (0, v),
    };
    let nums: Vec<u64> = rest
        .split('.')
        .map_while(|p| {
            let d: String = p.chars().take_while(char::is_ascii_digit).collect();
            d.parse().ok()
        })
        .collect();
    (!nums.is_empty()).then_some((epoch, nums))
}

/// Does `from → to` cross a major version? npm `0.x` treats the minor as major (caret
/// semantics). Unparseable versions count as a major jump (fail closed).
pub fn is_major_jump(eco: Ecosystem, from: &str, to: &str) -> bool {
    let (Some((ea, a)), Some((eb, b))) = (leading_numbers(from), leading_numbers(to)) else {
        return true;
    };
    if ea != eb {
        return true;
    }
    let get = |v: &Vec<u64>, i: usize| v.get(i).copied().unwrap_or(0);
    if get(&a, 0) != get(&b, 0) {
        return true;
    }
    eco == Ecosystem::Npm && get(&a, 0) == 0 && get(&a, 1) != get(&b, 1)
}

fn cmp(eco: Ecosystem, a: &str, b: &str) -> Option<Ordering> {
    pkgw_versions::compare(eco, a, b).ok()
}

/// Affected-by result for one version: `(advisory id, fixed version closing it if any)`.
pub type VersionCheck = Vec<(String, Option<String>)>;

const MAX_CHAIN_ROUNDS: usize = 4;

/// Resolve the version to move to for one package, given every finding's fix for it.
///
/// `check(version)` evaluates `version` against all cached advisories for the package (`None`:
/// cannot be evaluated → defer, never assume clean).
pub fn resolve_target(
    eco: Ecosystem,
    current: &str,
    fixes: &[&FixAssessment],
    check: &dyn Fn(&str) -> Option<VersionCheck>,
) -> Result<String, DeferReason> {
    let mut target: Option<String> = None;
    for f in fixes {
        let v = match f {
            FixAssessment::Fixed { version, .. } => version.clone(),
            FixAssessment::FixedAfterChain {
                version: Some(v), ..
            } => v.clone(),
            FixAssessment::FixedAfterChain {
                version: None, via, ..
            } => return Err(DeferReason::ChainUnresolved { via: via.clone() }),
            FixAssessment::NoFix => return Err(DeferReason::NoFix),
            FixAssessment::Unknown => return Err(DeferReason::FixUnknown),
        };
        target = Some(match target {
            Some(t) if cmp(eco, &t, &v) != Some(Ordering::Less) => t,
            _ => v,
        });
    }
    let mut target = target.ok_or(DeferReason::FixUnknown)?;
    if cmp(eco, &target, current) != Some(Ordering::Greater) {
        return Err(DeferReason::FixUnknown);
    }
    let mut via: Vec<String> = Vec::new();
    for _ in 0..MAX_CHAIN_ROUNDS {
        let hits = check(&target).ok_or(DeferReason::FixUnknown)?;
        if hits.is_empty() {
            return Ok(target);
        }
        let mut next = target.clone();
        for (id, fix) in &hits {
            via.push(id.clone());
            let Some(f) = fix else {
                return Err(DeferReason::ChainUnresolved { via });
            };
            if cmp(eco, f, &next) == Some(Ordering::Greater) {
                next = f.clone();
            }
        }
        if next == target {
            return Err(DeferReason::ChainUnresolved { via });
        }
        target = next;
    }
    Err(DeferReason::ChainUnresolved { via })
}

/// Pick the ladder step.
pub fn decide(i: &LadderInput) -> LadderStep {
    let eco = i.ecosystem;
    if is_major_jump(eco, &i.current, &i.target) {
        return LadderStep::Deferred {
            why: DeferReason::MajorJump {
                from: i.current.clone(),
                to: i.target.clone(),
            },
        };
    }
    if i.direct {
        return LadderStep::DirectUpgrade {
            package: i.child.clone(),
            from: i.current.clone(),
            to: i.target.clone(),
        };
    }
    // 1. upgrade the direct parent to a compatible release that accepts the fixed child
    if let Some(p) = i.parent.as_ref().filter(|p| p.is_direct) {
        let mut cands: Vec<&ParentRelease> = i
            .parent_releases
            .iter()
            .filter(|r| {
                cmp(eco, &r.version, &p.version) == Some(Ordering::Greater)
                    && !is_major_jump(eco, &p.version, &r.version)
                    && r.child_range
                        .as_deref()
                        .is_some_and(|rng| satisfies(eco, rng, &i.target))
            })
            .collect();
        cands.sort_by(|a, b| cmp(eco, &a.version, &b.version).unwrap_or(Ordering::Equal));
        if let Some(r) = cands.first() {
            return LadderStep::UpgradeParent {
                parent: p.name.clone(),
                parent_from: p.version.clone(),
                parent_to: r.version.clone(),
                child: i.child.clone(),
                child_to: i.target.clone(),
            };
        }
    }
    // 2. in-range refresh
    let range_ok = i
        .parent_range_for_child
        .as_deref()
        .map(|r| satisfies(eco, r, &i.target));
    if range_ok == Some(true) {
        return LadderStep::InRangeRefresh {
            child: i.child.clone(),
            from: i.current.clone(),
            to: i.target.clone(),
        };
    }
    // 3. scoped override
    let parent = i.parent.as_ref().map(|p| p.name.clone());
    let mechanism = match i.manager {
        Manager::Npm if i.overrides.npm_overrides && parent.is_some() => {
            Some(OverrideMechanism::NpmOverrides)
        }
        Manager::Pnpm if i.overrides.pnpm_overrides && parent.is_some() => {
            Some(OverrideMechanism::PnpmOverrides)
        }
        Manager::Uv if i.overrides.uv_dependencies => Some(if range_ok == Some(false) {
            OverrideMechanism::UvOverrideDependencies
        } else {
            OverrideMechanism::UvConstraintDependencies
        }),
        _ => None,
    };
    if let Some(mechanism) = mechanism {
        return LadderStep::ScopedOverride {
            mechanism,
            parent,
            child: i.child.clone(),
            to: i.target.clone(),
            comment: i.comment.clone(),
        };
    }
    // 4. defer
    LadderStep::Deferred {
        why: DeferReason::NoSafeStep {
            detail: "no compatible parent release, the parent's range excludes the fix, and no scoped override is available for this manager".into(),
        },
    }
}
