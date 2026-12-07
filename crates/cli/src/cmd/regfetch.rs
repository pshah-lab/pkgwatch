//! Registry prefetch for `pkgw plan` (STEP0 D13). Called only from `plan.rs`'s online branch,
//! with a client built from the `NetCapability` minted there.
//!
//! Each round takes what the planner asked for (recorded by [`Ctx`]) and fetches only what is
//! not already fresh in the cache, plus the *installed* versions' provenance claims of the same
//! packages so the provenance baseline can be recorded/refreshed. Packages that are private
//! anywhere in the scan, or not in the scan at all, are never sent (invariant 5).
//! Successful answers are cached; failures are only remembered for this run (as display reasons),
//! so they can never be read back later as a fact.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use anyhow::Result;
use pkgw_intel::registry::{PackageQuery, ProvenanceClaim, RegistryClient};
use pkgw_model::Ecosystem;
use pkgw_policy::{ProvenanceVerdict, check_provenance};
use pkgw_store::{BaselineRow, IdentityRow};
use serde::Serialize;

use super::remctx::{CachedParentRelease, Ctx, Key, identity};

/// Planning rounds that may trigger new lookups (step 1 can add a parent version to gate).
pub const MAX_ROUNDS: usize = 4;

#[derive(Default, Debug, Clone, Serialize)]
pub struct FetchStats {
    pub rounds: usize,
    /// Packages sent to a registry.
    pub packages_queried: usize,
    /// Packages never sent because they are private (or not in the latest scan).
    pub packages_not_public: usize,
    /// Individual lookups that failed (cooldown unknown / provenance unavailable for them).
    pub failed_lookups: usize,
}

#[derive(Default)]
pub struct Done {
    times: BTreeSet<Key>,
    claims: BTreeSet<Key>,
    parents: BTreeSet<(Ecosystem, String, String, String)>,
    not_public: BTreeSet<(Ecosystem, String)>,
}

fn row(c: &ProvenanceClaim) -> IdentityRow {
    let s =
        |v: &Option<pkgw_model::Untrusted<String>>| v.as_ref().map(|x| x.as_logic_str().to_owned());
    IdentityRow {
        attested: c.attested,
        source_repo: s(&c.source_repo),
        workflow_path: s(&c.workflow_path),
        issuer: s(&c.issuer),
    }
}

/// Record or refresh the baseline from an installed version's claim. A baseline never weakens:
/// it advances only when the installed release is continuous with it (and then keeps every
/// identity field it already had, gaining new ones). A regressed installed release leaves the
/// baseline as it was, so the regression stays detectable.
pub fn refresh_baseline(
    ctx: &Ctx,
    eco: Ecosystem,
    name: &str,
    version: &str,
    claim: &IdentityRow,
) -> Result<()> {
    let now = ctx.now_ms();
    match ctx.store.provenance_baseline(eco, name)? {
        None => {
            ctx.store.put_provenance_baseline(
                eco,
                name,
                &BaselineRow {
                    identity: claim.clone(),
                    first_version: version.to_owned(),
                    last_version: version.to_owned(),
                    first_seen: now,
                    last_seen: now,
                },
            )?;
            ctx.baselines_recorded
                .borrow_mut()
                .insert((eco, name.to_owned()));
        }
        Some(b) => {
            let v = check_provenance(Some(&identity(eco, &b.identity)), Ok(&identity(eco, claim)));
            if v == ProvenanceVerdict::Continuous {
                let keep = |old: &Option<String>, new: &Option<String>| {
                    old.clone().or_else(|| new.clone())
                };
                ctx.store.put_provenance_baseline(
                    eco,
                    name,
                    &BaselineRow {
                        identity: IdentityRow {
                            attested: b.identity.attested || claim.attested,
                            source_repo: keep(&b.identity.source_repo, &claim.source_repo),
                            workflow_path: keep(&b.identity.workflow_path, &claim.workflow_path),
                            issuer: keep(&b.identity.issuer, &claim.issuer),
                        },
                        last_version: version.to_owned(),
                        last_seen: now,
                        ..b
                    },
                )?;
            }
        }
    }
    Ok(())
}

/// One prefetch round. Returns `false` when the planner asked for nothing new.
pub fn round(
    ctx: &Ctx,
    scan_id: i64,
    client: &Arc<RegistryClient>,
    rt: &tokio::runtime::Runtime,
    done: &mut Done,
    stats: &mut FetchStats,
) -> Result<bool> {
    let req = ctx.requests.borrow().clone();
    let mut times: Vec<Key> = req.times.difference(&done.times).cloned().collect();
    let mut claims: BTreeSet<Key> = req.claims.difference(&done.claims).cloned().collect();
    let parents: Vec<_> = req.parents.difference(&done.parents).cloned().collect();
    if times.is_empty() && claims.is_empty() && parents.is_empty() {
        return Ok(false);
    }
    stats.rounds += 1;
    // Installed versions of every package whose provenance is asked for (baseline).
    let mut installed: BTreeMap<(Ecosystem, String), Vec<String>> = BTreeMap::new();
    for (eco, name, _) in claims.clone() {
        let vs = ctx.store.installed_versions(scan_id, eco, &name)?;
        for v in &vs {
            claims.insert((eco, name.clone(), v.clone()));
        }
        installed.insert((eco, name), vs);
    }
    done.times.extend(times.iter().cloned());
    done.claims.extend(claims.iter().cloned());
    done.parents.extend(parents.iter().cloned());

    // Skip what is fresh in the cache.
    times.retain(|(e, n, v)| {
        !ctx.store
            .release_time_row(*e, n, v)
            .ok()
            .flatten()
            .is_some_and(|(_, f)| ctx.fresh(f))
    });
    let claims: Vec<Key> = claims
        .into_iter()
        .filter(|(e, n, v)| ctx.usable_claim(*e, n, v).is_none())
        .collect();
    let parents: Vec<_> = parents
        .into_iter()
        .filter(|(e, p, f, c)| {
            !ctx.store
                .parent_releases(*e, p, f, c)
                .ok()
                .flatten()
                .is_some_and(|(_, at)| ctx.fresh(at))
        })
        .collect();

    // Group per package, dropping anything that may not leave the machine.
    let mut queries: BTreeMap<(Ecosystem, String), PackageQuery> = BTreeMap::new();
    let not_public = "not sent to the registry: private or not in the latest scan";
    let mut allowed = |eco: Ecosystem, name: &str, done: &mut Done| -> Result<bool> {
        if done.not_public.contains(&(eco, name.to_owned())) {
            return Ok(false);
        }
        if ctx.store.registry_queryable(scan_id, eco, name)? {
            return Ok(true);
        }
        done.not_public.insert((eco, name.to_owned()));
        stats.packages_not_public += 1;
        Ok(false)
    };
    for (eco, name, v) in times {
        if allowed(eco, &name, done)? {
            let q = queries
                .entry((eco, name.clone()))
                .or_insert_with(|| PackageQuery::new(eco, &name));
            q.times.insert(v);
        } else {
            ctx.time_reasons
                .borrow_mut()
                .insert((eco, name, v), not_public.into());
        }
    }
    for (eco, name, v) in claims {
        if allowed(eco, &name, done)? {
            let q = queries
                .entry((eco, name.clone()))
                .or_insert_with(|| PackageQuery::new(eco, &name));
            q.claims.insert(v);
        } else {
            ctx.claim_reasons
                .borrow_mut()
                .insert((eco, name, v), not_public.into());
        }
    }
    for (eco, parent, from, child) in parents {
        if allowed(eco, &parent, done)? {
            let q = queries
                .entry((eco, parent.clone()))
                .or_insert_with(|| PackageQuery::new(eco, &parent));
            q.children.insert((child, from));
        }
    }

    let keys: Vec<(Ecosystem, String)> = queries.keys().cloned().collect();
    let qs: Vec<PackageQuery> = queries.into_values().collect();
    stats.packages_queried += qs.len();
    let answers = if qs.is_empty() {
        Vec::new()
    } else {
        rt.block_on(client.lookup_all(qs))
    };
    let now = ctx.now_ms();
    for ((eco, name), a) in keys.into_iter().zip(answers) {
        for (v, t) in a.times {
            match t {
                Ok(t) => {
                    ctx.store
                        .put_release_time(eco, &name, &v, pkgw_store::time_to_ms(t.0), now)?
                }
                Err(why) => {
                    stats.failed_lookups += 1;
                    ctx.time_reasons
                        .borrow_mut()
                        .insert((eco, name.clone(), v), why.into_inner_for_logic());
                }
            }
        }
        for (v, c) in a.claims {
            match c {
                Ok(c) => ctx
                    .store
                    .put_provenance_claim(eco, &name, &v, &row(&c), now)?,
                Err(why) => {
                    stats.failed_lookups += 1;
                    ctx.claim_reasons
                        .borrow_mut()
                        .insert((eco, name.clone(), v), why.into_inner_for_logic());
                }
            }
        }
        for ((child, from), r) in a.children {
            match r {
                Ok(list) => {
                    let cached: Vec<CachedParentRelease> = list
                        .into_iter()
                        .map(|p| CachedParentRelease {
                            version: p.version,
                            child_range: p.child_range,
                        })
                        .collect();
                    ctx.store.put_parent_releases(
                        eco,
                        &name,
                        &from,
                        &child,
                        &serde_json::to_string(&cached)?,
                        now,
                    )?;
                }
                Err(_) => stats.failed_lookups += 1,
            }
        }
    }
    // Baselines from the installed versions (fresh claims only; unavailable → nothing recorded).
    for ((eco, name), versions) in installed {
        for v in versions {
            if let Some(claim) = ctx.usable_claim(eco, &name, &v) {
                refresh_baseline(ctx, eco, &name, &v, &claim)?;
            }
        }
    }
    Ok(true)
}
