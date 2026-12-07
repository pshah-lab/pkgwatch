//! Scan assessment: packages → (status, findings).
//!
//! Online: cached-or-queried OSV matches (cache only for successful answers), full records fetched
//! only when `(id, modified)` is newer than the local copy. Offline: local evaluation against the
//! synced database, and only for ecosystems that were fully synced (otherwise UNSCANNED).
//! Every proposed fix version is itself re-checked; chained vulnerabilities are walked forward.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use pkgw_model::*;
use pkgw_store::{Store, StoreError, ms_to_time, osv_feed, time_to_ms};
use pkgw_versions::{Version, fixed_version_for, is_affected};
use time::OffsetDateTime;

use crate::osv::schema::entries_for;
use crate::osv::{OsvClient, QueryKey, QueryOutcome, parse_record};
use crate::{groups, triage};

pub enum Mode<'a> {
    Online {
        osv: &'a OsvClient,
        cache_ttl_ms: i64,
    },
    Offline,
}

#[derive(Default)]
pub struct Assessment {
    pub statuses: Vec<(i64, VulnStatus)>,
    pub findings: Vec<(i64, Finding)>,
    pub warnings: Vec<String>,
}

const MAX_CHAIN_ROUNDS: usize = 4;

struct Assessor<'s, 'm> {
    store: &'s mut Store,
    mode: Mode<'m>,
    advisories: HashMap<String, Advisory>,
    warnings: Vec<String>,
    now: OffsetDateTime,
}

impl Assessor<'_, '_> {
    /// The intelligence source that vouches for a CLEAN verdict in this ecosystem. Offline, that
    /// is the ecosystem's last successful bulk sync (`db_as_of`); a never-synced ecosystem never
    /// gets here (its packages are UNSCANNED{OfflineNoData}).
    fn source(&self, eco: Ecosystem) -> Result<IntelSource, StoreError> {
        Ok(match self.mode {
            Mode::Online { .. } => IntelSource::OsvOnline { as_of: self.now },
            Mode::Offline => IntelSource::OsvOffline {
                db_as_of: ms_to_time(
                    self.store
                        .sync_state(&osv_feed(eco))?
                        .and_then(|s| s.last_success)
                        .unwrap_or(0),
                ),
            },
        })
    }

    /// Load a record from the local store into memory.
    fn load(&mut self, id: &str) -> Result<Option<&Advisory>, StoreError> {
        if !self.advisories.contains_key(id)
            && let Some(raw) = self.store.advisory_raw(id)?
        {
            match parse_record(&raw) {
                Ok(a) => {
                    self.advisories.insert(id.to_owned(), a);
                }
                Err(e) => self
                    .warnings
                    .push(format!("cached advisory {id} unparseable: {e}")),
            }
        }
        Ok(self.advisories.get(id))
    }

    /// Ensure the store holds each record at least as new as `modified` (online only).
    async fn refresh(&mut self, refs: &BTreeMap<String, OffsetDateTime>) -> Result<(), StoreError> {
        let Mode::Online { osv, .. } = self.mode else {
            return Ok(());
        };
        for (id, modified) in refs {
            let have = self.store.advisory_modified(id)?;
            if have.is_some_and(|h| h >= time_to_ms(*modified)) {
                continue;
            }
            match osv.get_vuln(id).await {
                Ok(raw) => match parse_record(&raw) {
                    Ok(adv) => {
                        self.store.upsert_advisory(&adv, &raw, "api")?;
                        self.advisories.insert(id.clone(), adv);
                    }
                    Err(e) => self
                        .warnings
                        .push(format!("advisory {id}: unparseable record: {e}")),
                },
                Err(e) => self
                    .warnings
                    .push(format!("advisory {id}: fetch failed: {e}")),
            }
        }
        Ok(())
    }

    /// Resolve which advisory ids affect each key (index-aligned).
    async fn match_keys(&mut self, keys: &[QueryKey]) -> Result<Vec<QueryOutcome>, StoreError> {
        match self.mode {
            Mode::Online { osv, cache_ttl_ms } => {
                let mut out: Vec<Option<QueryOutcome>> = vec![None; keys.len()];
                let mut to_query = Vec::new();
                let now_ms = time_to_ms(self.now);
                for (i, k) in keys.iter().enumerate() {
                    match self.store.cached_query(k.ecosystem, &k.name, &k.version)? {
                        Some(c) if now_ms - c.queried_at < cache_ttl_ms => {
                            out[i] = Some(Ok(c
                                .vulns
                                .into_iter()
                                .map(|(id, m)| (id, ms_to_time(m)))
                                .collect()));
                        }
                        _ => to_query.push(i),
                    }
                }
                let qkeys: Vec<QueryKey> = to_query.iter().map(|&i| keys[i].clone()).collect();
                let results = osv.query_batch(&qkeys).await;
                for (&i, r) in to_query.iter().zip(results) {
                    if let Ok(v) = &r {
                        let ms: Vec<(String, i64)> = v
                            .iter()
                            .map(|(id, m)| (id.clone(), time_to_ms(*m)))
                            .collect();
                        self.store.put_cached_query(
                            keys[i].ecosystem,
                            &keys[i].name,
                            &keys[i].version,
                            &ms,
                        )?;
                    }
                    out[i] = Some(r);
                }
                Ok(out
                    .into_iter()
                    .map(|o| o.expect("every key resolved"))
                    .collect())
            }
            Mode::Offline => {
                let mut out = Vec::with_capacity(keys.len());
                for k in keys {
                    // Only a completed bulk sync writes this row (in the same transaction as
                    // the records), so its presence means the ecosystem's DB is complete.
                    if self.store.sync_state(&osv_feed(k.ecosystem))?.is_none() {
                        out.push(Err(UnscannedReason::OfflineNoData));
                        continue;
                    }
                    let mut hits = Vec::new();
                    let mut bad_version = false;
                    let mut unreadable = false;
                    for id in self.store.advisory_ids_for_package(k.ecosystem, &k.name)? {
                        let Some(adv) = self.load(&id)? else {
                            // Indexed for this package but unparseable: the DB cannot vouch
                            // for this package, so it must not read as clean.
                            unreadable = true;
                            continue;
                        };
                        if adv.withdrawn {
                            continue;
                        }
                        let modified = adv.modified;
                        let mut hit = false;
                        for e in entries_for(adv, k.ecosystem, &k.name) {
                            match is_affected(k.ecosystem, &k.version, &e.ranges, &e.versions) {
                                Ok(true) => hit = true,
                                Ok(false) => {}
                                Err(_) => bad_version = true,
                            }
                        }
                        if hit {
                            hits.push((id, modified));
                        }
                    }
                    out.push(if unreadable && hits.is_empty() {
                        Err(UnscannedReason::OfflineNoData)
                    } else if bad_version && hits.is_empty() {
                        Err(UnscannedReason::UnparseableVersion)
                    } else {
                        Ok(hits)
                    });
                }
                Ok(out)
            }
        }
    }

    /// Minimal fix closing every record of a group for this package version.
    fn group_fix(
        &mut self,
        eco: Ecosystem,
        norm: &str,
        version: &str,
        members: &[String],
        malware: bool,
    ) -> Result<FixAssessment, StoreError> {
        if malware {
            return Ok(FixAssessment::NoFix); // remediation for malware is removal, not upgrade
        }
        let mut fixes: Vec<String> = Vec::new();
        // Members we cannot evaluate (missing record, no matching entry, unparseable
        // range) contribute nothing: with no fix the group is `Unknown`, and any fix
        // proposed alongside them is re-verified against OSV by `chain_check`.
        let mut nofix = false;
        for id in members {
            let Some(adv) = self.load(id)? else { continue };
            for e in entries_for(adv, eco, norm) {
                match fixed_version_for(eco, version, &e.ranges) {
                    Ok(Some(f)) => fixes.push(f),
                    Ok(None) => {
                        let in_range = e.ranges.iter().any(|r| {
                            pkgw_versions::range_contains(eco, r, version)
                                .ok()
                                .flatten()
                                == Some(true)
                        });
                        if in_range || !e.versions.is_empty() {
                            nofix = true
                        }
                    }
                    Err(_) => {}
                }
            }
        }
        if nofix {
            return Ok(FixAssessment::NoFix);
        }
        let best = fixes
            .into_iter()
            .filter_map(|f| Version::parse(eco, &f).ok().map(|v| (v, f)))
            .max_by(|a, b| a.0.cmp_same(&b.0))
            .map(|(_, f)| f);
        Ok(match best {
            Some(v) => FixAssessment::Fixed {
                version: v,
                chain_checked: false,
            },
            None => FixAssessment::Unknown,
        })
    }

    /// Re-check proposed fixes against OSV; walk chained fixes forward.
    async fn chain_check(
        &mut self,
        candidates: BTreeSet<QueryKey>,
    ) -> Result<HashMap<QueryKey, FixAssessment>, StoreError> {
        let mut result: HashMap<QueryKey, FixAssessment> = HashMap::new();
        // current candidate for each original key, and the advisories seen along the way
        let mut current: BTreeMap<QueryKey, (QueryKey, Vec<String>)> = candidates
            .iter()
            .map(|k| (k.clone(), (k.clone(), Vec::new())))
            .collect();
        for _round in 0..MAX_CHAIN_ROUNDS {
            if current.is_empty() {
                break;
            }
            let probe: Vec<QueryKey> = current
                .values()
                .map(|(c, _)| c.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let outcomes = self.match_keys(&probe).await?;
            let refs: BTreeMap<String, OffsetDateTime> = outcomes
                .iter()
                .flatten()
                .flatten()
                .map(|(id, m)| (id.clone(), *m))
                .collect();
            self.refresh(&refs).await?;
            let by_probe: HashMap<QueryKey, QueryOutcome> =
                probe.into_iter().zip(outcomes).collect();
            let mut next = BTreeMap::new();
            for (orig, (cand, mut via)) in std::mem::take(&mut current) {
                match &by_probe[&cand] {
                    Err(_) => {
                        result.insert(
                            orig.clone(),
                            FixAssessment::Fixed {
                                version: orig.version.clone(),
                                chain_checked: false,
                            },
                        );
                    }
                    Ok(v) => {
                        let ids: Vec<String> = v
                            .iter()
                            .map(|(id, _)| id.clone())
                            .filter(|id| self.advisories.get(id).is_none_or(|a| !a.withdrawn))
                            .collect();
                        if ids.is_empty() {
                            let fa = if cand == orig {
                                FixAssessment::Fixed {
                                    version: cand.version.clone(),
                                    chain_checked: true,
                                }
                            } else {
                                FixAssessment::FixedAfterChain {
                                    first_fix: orig.version.clone(),
                                    version: Some(cand.version.clone()),
                                    via,
                                }
                            };
                            result.insert(orig, fa);
                            continue;
                        }
                        via.extend(ids.iter().cloned());
                        match self.group_fix(
                            cand.ecosystem,
                            &cand.name,
                            &cand.version,
                            &ids,
                            false,
                        )? {
                            FixAssessment::Fixed { version, .. } => {
                                let k = QueryKey { version, ..cand };
                                next.insert(orig, (k, via));
                            }
                            _ => {
                                result.insert(
                                    orig.clone(),
                                    FixAssessment::FixedAfterChain {
                                        first_fix: orig.version.clone(),
                                        version: None,
                                        via,
                                    },
                                );
                            }
                        }
                    }
                }
            }
            current = next;
        }
        for (orig, (_, via)) in current {
            let first = orig.version.clone();
            result.insert(
                orig,
                FixAssessment::FixedAfterChain {
                    first_fix: first,
                    version: None,
                    via,
                },
            );
        }
        Ok(result)
    }
}

pub async fn assess(
    store: &mut Store,
    packages: &[(i64, InstalledPackage)],
    mode: Mode<'_>,
) -> Result<Assessment, StoreError> {
    let kev_available = store.sync_state("kev")?.is_some();
    let epss_available = store.sync_state("epss")?.is_some();
    let mut a = Assessor {
        store,
        mode,
        advisories: HashMap::new(),
        warnings: Vec::new(),
        now: OffsetDateTime::now_utc(),
    };
    let mut out = Assessment::default();

    // 1. which packages can be asked about at all
    let mut keys_of: Vec<Option<QueryKey>> = Vec::with_capacity(packages.len());
    for (row, p) in packages {
        let eco = p.key.ecosystem;
        let ver = p.key.version.as_logic_str();
        if !p.origin.may_query_osv() {
            out.statuses.push((
                *row,
                VulnStatus::Unscanned {
                    reason: UnscannedReason::PrivatePackage,
                },
            ));
            keys_of.push(None);
        } else if Version::parse(eco, ver).is_err() {
            // OSV would answer `{}` for a version it can't order — that must not read as clean.
            out.statuses.push((
                *row,
                VulnStatus::Unscanned {
                    reason: UnscannedReason::UnparseableVersion,
                },
            ));
            keys_of.push(None);
        } else {
            keys_of.push(Some(QueryKey {
                ecosystem: eco,
                name: p.key.normalized.as_logic_str().to_owned(),
                version: ver.to_owned(),
            }));
        }
    }
    let unique: Vec<QueryKey> = keys_of
        .iter()
        .flatten()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // 2. match, 3. fetch records
    let outcomes = a.match_keys(&unique).await?;
    let refs: BTreeMap<String, OffsetDateTime> = outcomes
        .iter()
        .flatten()
        .flatten()
        .map(|(id, m)| (id.clone(), *m))
        .collect();
    a.refresh(&refs).await?;
    let by_key: HashMap<&QueryKey, &QueryOutcome> = unique.iter().zip(outcomes.iter()).collect();
    let mut sources: HashMap<Ecosystem, IntelSource> = HashMap::new();
    for eco in [Ecosystem::Npm, Ecosystem::PyPI] {
        sources.insert(eco, a.source(eco)?);
    }

    // 4. per package: status + grouped findings (fix candidates collected for chain check)
    struct Pending {
        row: i64,
        finding: Finding,
        candidate: Option<QueryKey>,
    }
    let mut pending: Vec<Pending> = Vec::new();
    for ((row, p), key) in packages.iter().zip(&keys_of) {
        let Some(key) = key else { continue };
        let outcome = by_key[key];
        let ids: Vec<String> = match outcome {
            Err(reason) => {
                out.statuses.push((
                    *row,
                    VulnStatus::Unscanned {
                        reason: reason.clone(),
                    },
                ));
                continue;
            }
            Ok(v) => v.iter().map(|(id, _)| id.clone()).collect(),
        };
        // Load records; keep a placeholder for ids whose details are unavailable (never drop them).
        let mut advs: Vec<Advisory> = Vec::new();
        for id in &ids {
            match a.load(id)? {
                Some(adv) if adv.withdrawn => {}
                Some(adv) => advs.push(adv.clone()),
                None => advs.push(Advisory {
                    id: id.clone(),
                    modified: a.now,
                    withdrawn: false,
                    aliases: Vec::new(),
                    summary: Untrusted::new("(advisory details unavailable)".into()),
                    severity: Vec::new(),
                    affected: Vec::new(),
                }),
            }
        }
        if advs.is_empty() {
            out.statuses.push((
                *row,
                VulnStatus::Clean {
                    source: sources[&key.ecosystem].clone(),
                },
            ));
            continue;
        }
        out.statuses.push((
            *row,
            VulnStatus::Affected {
                advisories: advs.iter().map(|x| x.id.clone()).collect(),
            },
        ));
        let refs: Vec<&Advisory> = advs.iter().collect();
        for (group, members) in groups::group(&refs) {
            let member_advs: Vec<&Advisory> = members.iter().map(|&m| refs[m]).collect();
            let severity: Vec<SeverityVector> = member_advs
                .iter()
                .flat_map(|x| x.severity.clone())
                .collect();
            let mut kev = None;
            let mut epss: Option<EpssScore> = None;
            for cve in &group.cves {
                if kev.is_none() {
                    kev = a.store.kev(cve)?;
                }
                if let Some(e) = a.store.epss(cve)?
                    && epss.as_ref().is_none_or(|b| e.probability > b.probability)
                {
                    epss = Some(e);
                }
            }
            let signals = Signals {
                malware: group.is_malware,
                kev,
                epss,
                cvss: triage::best_cvss(&severity),
                direct: p.relation.is_direct(),
                kev_data_available: kev_available,
                epss_data_available: epss_available,
            };
            let mal_id = group
                .ids
                .iter()
                .find(|i| i.starts_with("MAL-"))
                .map(String::as_str);
            let (tier, reason) = triage::classify(mal_id, &signals);
            let fix = a.group_fix(
                key.ecosystem,
                &key.name,
                &key.version,
                &group.records,
                group.is_malware,
            )?;
            let candidate = match &fix {
                FixAssessment::Fixed { version, .. } => Some(QueryKey {
                    version: version.clone(),
                    ..key.clone()
                }),
                _ => None,
            };
            let id = stable_id(&[
                p.env.0.as_bytes(),
                key.ecosystem.osv_name().as_bytes(),
                key.name.as_bytes(),
                key.version.as_bytes(),
                group.canonical.as_bytes(),
            ]);
            pending.push(Pending {
                row: *row,
                finding: Finding {
                    id,
                    package: p.clone(),
                    group,
                    tier,
                    reason,
                    signals,
                    fix,
                    provenance: GateState::NotEvaluated,
                    cooldown: GateState::NotEvaluated,
                },
                candidate,
            });
        }
    }

    // 5. chained-fix verification
    let candidates: BTreeSet<QueryKey> =
        pending.iter().filter_map(|p| p.candidate.clone()).collect();
    let checked = a.chain_check(candidates).await?;
    for p in pending {
        let mut f = p.finding;
        if let Some(c) = p.candidate
            && let Some(fa) = checked.get(&c)
        {
            f.fix = fa.clone();
        }
        out.findings.push((p.row, f));
    }
    out.findings.sort_by(|x, y| {
        x.1.tier
            .cmp(&y.1.tier)
            .then(x.1.group.canonical.cmp(&y.1.group.canonical))
            .then(x.1.id.cmp(&y.1.id))
    });
    out.warnings = a.warnings;
    Ok(out)
}
