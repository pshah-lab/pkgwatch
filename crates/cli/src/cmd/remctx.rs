//! Store- and filesystem-backed implementations of the remediation planner/apply hooks.
//!
//! Nothing here touches the network. Registry metadata (STEP0 D13) is fetched beforehand by
//! `regfetch` (only in `pkgw plan`'s online branch) into the SQLite caches, and read back here
//! according to the [`RegistryMode`]. While planning, every publish-time / provenance / parent
//! lookup is also *recorded* so the prefetch can ask the registry for exactly what the plan needs.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::PathBuf;

use pkgw_intel::osv::parse_record;
use pkgw_intel::osv::schema::entries_for;
use pkgw_model::*;
use pkgw_policy::{CooldownDecision, ProvenanceVerdict, PublisherIdentity, check_provenance};
use pkgw_remediate::apply::ApplyHooks;
use pkgw_remediate::ladder::{ParentRelease, VersionCheck};
use pkgw_remediate::plan::{ActionItem, PlanContext, gate_for};
use pkgw_store::{IdentityRow, Store};
use serde::{Deserialize, Serialize};

/// Registry caches older than this are refreshed by an online plan and ignored for provenance
/// and parent candidates. npm publish times are immutable (a version can never be republished),
/// so an older cached npm publish time is still used; PyPI releases can gain files later, so
/// their cached time is only used while fresh.
pub const REGISTRY_TTL_MS: i64 = 24 * 3600 * 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryMode {
    /// `pkgw plan`: fetch what the plan needs, then read the caches.
    Online,
    /// `pkgw plan --offline`: zero sockets; cached publish times only, provenance unavailable.
    Offline,
    /// `pkgw plan --no-registry`: zero registry sockets and no registry data at all, so every
    /// cooldown is unknown (fail closed).
    Disabled,
    /// `apply` and the TUI: zero sockets; read the caches the last online `pkgw plan` filled.
    CacheOnly,
}

pub type Key = (Ecosystem, String, String);

/// What the planner asked for (recorded while planning).
#[derive(Default, Clone)]
pub struct Requests {
    pub times: BTreeSet<Key>,
    pub claims: BTreeSet<Key>,
    /// `(ecosystem, parent, parent installed version, child)`, names normalized.
    pub parents: BTreeSet<(Ecosystem, String, String, String)>,
}

/// One cached parent candidate (`registry_parent_releases.releases_json`).
#[derive(Serialize, Deserialize)]
pub struct CachedParentRelease {
    pub version: String,
    pub child_range: Option<String>,
}

pub struct Ctx {
    pub store: Store,
    pub search_path: OsString,
    pub now: Timestamp,
    pub mode: RegistryMode,
    pub requests: RefCell<Requests>,
    /// Why a publish time / claim is unknown (filled by the prefetch; untrusted text).
    pub time_reasons: RefCell<BTreeMap<Key, String>>,
    pub claim_reasons: RefCell<BTreeMap<Key, String>>,
    /// Baselines first recorded during this run.
    pub baselines_recorded: RefCell<BTreeSet<(Ecosystem, String)>>,
}

impl Ctx {
    /// Cache-only context (apply).
    pub fn new(store: Store) -> Self {
        Self::with_mode(store, RegistryMode::CacheOnly)
    }

    pub fn with_mode(store: Store, mode: RegistryMode) -> Self {
        Ctx {
            store,
            search_path: std::env::var_os("PATH").unwrap_or_default(),
            now: Timestamp::now_utc(),
            mode,
            requests: RefCell::default(),
            time_reasons: RefCell::default(),
            claim_reasons: RefCell::default(),
            baselines_recorded: RefCell::default(),
        }
    }

    pub fn now_ms(&self) -> i64 {
        pkgw_store::time_to_ms(self.now)
    }

    pub fn fresh(&self, fetched_at: i64) -> bool {
        let age = self.now_ms() - fetched_at;
        (0..REGISTRY_TTL_MS).contains(&age)
    }

    /// A cached publish time this mode may use.
    pub fn usable_time(&self, eco: Ecosystem, normalized: &str, version: &str) -> Option<i64> {
        if self.mode == RegistryMode::Disabled {
            return None;
        }
        let (published, fetched) = self
            .store
            .release_time_row(eco, normalized, version)
            .ok()
            .flatten()?;
        (eco == Ecosystem::Npm || self.fresh(fetched)).then_some(published)
    }

    /// A fresh cached provenance claim (never used offline / with `--no-registry`).
    pub fn usable_claim(
        &self,
        eco: Ecosystem,
        normalized: &str,
        version: &str,
    ) -> Option<IdentityRow> {
        if matches!(self.mode, RegistryMode::Disabled | RegistryMode::Offline) {
            return None;
        }
        let (row, fetched) = self
            .store
            .provenance_claim(eco, normalized, version)
            .ok()
            .flatten()?;
        self.fresh(fetched).then_some(row)
    }

    /// Why the publish time of a release is unknown (for display).
    pub fn time_unknown_reason(&self, eco: Ecosystem, normalized: &str, version: &str) -> String {
        match self.mode {
            RegistryMode::Disabled => "registry lookups are disabled (--no-registry)".into(),
            RegistryMode::Offline => "offline and no cached publish time".into(),
            RegistryMode::CacheOnly => {
                "no cached publish time (run `pkgw plan` online to fetch it)".into()
            }
            RegistryMode::Online => self
                .time_reasons
                .borrow()
                .get(&(eco, normalized.to_owned(), version.to_owned()))
                .cloned()
                .unwrap_or_else(|| "no publish time known".into()),
        }
    }

    fn claim_unknown_reason(&self, eco: Ecosystem, normalized: &str, version: &str) -> String {
        match self.mode {
            RegistryMode::Disabled => "registry lookups are disabled (--no-registry)".into(),
            RegistryMode::Offline => "offline: provenance is not read".into(),
            RegistryMode::CacheOnly => {
                "no fresh cached provenance claim (run `pkgw plan` online)".into()
            }
            RegistryMode::Online => self
                .claim_reasons
                .borrow()
                .get(&(eco, normalized.to_owned(), version.to_owned()))
                .cloned()
                .unwrap_or_else(|| "no provenance claim known".into()),
        }
    }
}

pub fn identity(eco: Ecosystem, r: &IdentityRow) -> PublisherIdentity {
    let u = |s: &Option<String>| s.clone().map(Untrusted::new);
    PublisherIdentity {
        ecosystem: eco,
        source_repo: u(&r.source_repo),
        workflow_path: u(&r.workflow_path),
        issuer: u(&r.issuer),
        attested: r.attested,
    }
}

impl PlanContext for Ctx {
    fn resolve_program(&self, name: &str) -> Option<PathBuf> {
        pkgw_remediate::runner::resolve_program(name, &self.search_path)
    }

    fn check_version(
        &self,
        eco: Ecosystem,
        normalized: &str,
        version: &str,
    ) -> Option<VersionCheck> {
        let mut out = Vec::new();
        for id in self.store.advisory_ids_for_package(eco, normalized).ok()? {
            let raw = self.store.advisory_raw(&id).ok()??;
            let adv = parse_record(&raw).ok()?;
            if adv.withdrawn {
                continue;
            }
            for a in entries_for(&adv, eco, normalized) {
                // An unparseable version or range means "cannot evaluate": never assume clean.
                if pkgw_versions::is_affected(eco, version, &a.ranges, &a.versions).ok()? {
                    let fix = pkgw_versions::fixed_version_for(eco, version, &a.ranges)
                        .ok()
                        .flatten();
                    out.push((adv.id.clone(), fix));
                }
            }
        }
        Some(out)
    }

    fn parent_range_for_child(
        &self,
        env: &Environment,
        parent: &str,
        child: &str,
    ) -> Option<String> {
        // npm lockfile v2/v3 records each package's declared dependency ranges.
        let lock = env.lockfile.as_ref()?;
        if !matches!(
            lock.format,
            LockFormat::NpmPackageLock {
                lockfile_version: 2 | 3
            }
        ) {
            return None;
        }
        let text = pkgw_snapshot::read_nofollow(lock.path.as_path()).ok()??.0;
        let v: serde_json::Value = serde_json::from_slice(&text).ok()?;
        let key = format!("node_modules/{parent}");
        let entry = v.get("packages")?.get(&key)?;
        ["dependencies", "optionalDependencies", "peerDependencies"]
            .iter()
            .find_map(|k| entry.get(k)?.get(child)?.as_str().map(str::to_owned))
    }

    fn parent_releases(
        &self,
        eco: Ecosystem,
        parent: &str,
        parent_version: &str,
        child: &str,
    ) -> Vec<ParentRelease> {
        let parent = pkgw_versions::normalize_name(eco, parent);
        let child = pkgw_versions::normalize_name(eco, child);
        self.requests.borrow_mut().parents.insert((
            eco,
            parent.clone(),
            parent_version.to_owned(),
            child.clone(),
        ));
        if matches!(self.mode, RegistryMode::Disabled | RegistryMode::Offline) {
            return Vec::new();
        }
        let Some((json, fetched)) = self
            .store
            .parent_releases(eco, &parent, parent_version, &child)
            .ok()
            .flatten()
        else {
            return Vec::new();
        };
        if !self.fresh(fetched) {
            return Vec::new();
        }
        serde_json::from_str::<Vec<CachedParentRelease>>(&json)
            .unwrap_or_default()
            .into_iter()
            .map(|r| ParentRelease {
                version: r.version,
                child_range: r.child_range,
            })
            .collect()
    }

    fn published_at(&self, eco: Ecosystem, normalized: &str, version: &str) -> Option<Timestamp> {
        self.requests
            .borrow_mut()
            .times
            .insert((eco, normalized.to_owned(), version.to_owned()));
        self.usable_time(eco, normalized, version)
            .map(pkgw_store::ms_to_time)
    }

    fn provenance(&self, eco: Ecosystem, normalized: &str, version: &str) -> ProvenanceVerdict {
        self.requests
            .borrow_mut()
            .claims
            .insert((eco, normalized.to_owned(), version.to_owned()));
        let candidate = match self.usable_claim(eco, normalized, version) {
            Some(row) => Ok(identity(eco, &row)),
            None => Err(Untrusted::new(
                self.claim_unknown_reason(eco, normalized, version),
            )),
        };
        let baseline = self
            .store
            .provenance_baseline(eco, normalized)
            .ok()
            .flatten()
            .map(|b| identity(eco, &b.identity));
        let verdict = check_provenance(baseline.as_ref(), candidate.as_ref().map_err(Clone::clone));
        // A baseline first recorded during this very run is a first observation: it can reveal a
        // regression (installed attested, target not), but it must not count as established
        // continuity, so it cannot unlock a Tier 1 bypass or L2 until a later plan.
        if verdict.is_continuous()
            && self
                .baselines_recorded
                .borrow()
                .contains(&(eco, normalized.to_owned()))
        {
            return ProvenanceVerdict::NoBaseline;
        }
        verdict
    }
}

fn locked_versions(a: &ActionItem) -> Result<Vec<String>, String> {
    let pc = &a.post_check;
    let bytes = pkgw_snapshot::read_nofollow(pc.lockfile.as_path())
        .map_err(|e| e.to_string())?
        .ok_or("the lockfile is missing after the update")?
        .0;
    let text = String::from_utf8(bytes).map_err(|_| "the lockfile is not UTF-8".to_owned())?;
    use pkgw_discovery::lockfiles as lf;
    let pkgs = match pc.manager {
        Manager::Npm => lf::npm::parse(&text, None)?.packages,
        Manager::Pnpm => {
            lf::pnpm::parse(&text)
                .map_err(|_| "the pnpm lockfile could not be parsed".to_owned())?
                .packages
        }
        Manager::Uv => lf::uv::parse(&text)?.packages,
        Manager::Pip => lf::requirements::parse(&text).packages,
        Manager::Pipx => return Err("unsupported manager".into()),
    };
    let norm = pkgw_versions::normalize_name(pc.ecosystem, &pc.package);
    Ok(pkgs
        .into_iter()
        .filter(|(k, ..)| k.normalized.as_logic_str() == norm)
        .map(|(k, ..)| k.version.as_logic_str().to_owned())
        .collect())
}

impl ApplyHooks for Ctx {
    fn regate(&self, a: &ActionItem) -> CooldownDecision {
        let s = &a.gate_subject;
        gate_for(
            self,
            a.tier,
            a.finding_ids.first().map(String::as_str).unwrap_or(""),
            s.ecosystem,
            &s.name,
            &s.to_version,
            &a.osv_fixed_versions,
            self.now,
        )
    }

    fn resolve_program(&self, name: &str) -> Option<PathBuf> {
        PlanContext::resolve_program(self, name)
    }

    fn post_check(&self, a: &ActionItem) -> Result<(), String> {
        let pc = &a.post_check;
        let versions = locked_versions(a)?;
        if versions.is_empty() {
            return Err("the package is missing from the lockfile after the update".into());
        }
        let norm = pkgw_versions::normalize_name(pc.ecosystem, &pc.package);
        for v in &versions {
            let ok = pkgw_versions::compare(pc.ecosystem, v, &pc.min_version)
                .is_ok_and(|o| o != std::cmp::Ordering::Less);
            if !ok {
                return Err(format!(
                    "a locked copy is still below {} after the update",
                    pc.min_version
                ));
            }
            match self.check_version(pc.ecosystem, &norm, v) {
                Some(hits) if hits.is_empty() => {}
                _ => return Err("a locked version is affected or cannot be checked".into()),
            }
            if v != &a.gate_subject.to_version || a.gate_subject.name != pc.package {
                let d = gate_for(
                    self,
                    a.tier,
                    a.finding_ids.first().map(String::as_str).unwrap_or(""),
                    pc.ecosystem,
                    &pc.package,
                    v,
                    &a.osv_fixed_versions,
                    self.now,
                );
                if !d.permits_update() {
                    return Err("the resolved version does not pass the cooldown gate".into());
                }
            }
        }
        Ok(())
    }
}
