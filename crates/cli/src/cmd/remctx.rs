//! Store- and filesystem-backed implementations of the remediation planner/apply hooks.
//! Nothing here touches the network (no registry calls: D13 metadata fetching is not built yet, so
//! release ages come only from the `release_times` cache and provenance is "unavailable").

use std::ffi::OsString;
use std::path::PathBuf;

use pkgw_intel::osv::parse_record;
use pkgw_intel::osv::schema::entries_for;
use pkgw_model::*;
use pkgw_policy::{CooldownDecision, ProvenanceVerdict};
use pkgw_remediate::apply::ApplyHooks;
use pkgw_remediate::ladder::{ParentRelease, VersionCheck};
use pkgw_remediate::plan::{ActionItem, PlanContext, gate_for};
use pkgw_store::Store;

pub struct Ctx {
    pub store: Store,
    pub search_path: OsString,
    pub now: Timestamp,
}

impl Ctx {
    pub fn new(store: Store) -> Self {
        Ctx {
            store,
            search_path: std::env::var_os("PATH").unwrap_or_default(),
            now: Timestamp::now_utc(),
        }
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

    fn parent_releases(&self, _eco: Ecosystem, _parent: &str, _child: &str) -> Vec<ParentRelease> {
        Vec::new() // needs registry metadata (D13); step 1 is skipped until then
    }

    fn published_at(&self, eco: Ecosystem, normalized: &str, version: &str) -> Option<Timestamp> {
        self.store
            .release_time(eco, normalized, version)
            .ok()
            .flatten()
            .map(pkgw_store::ms_to_time)
    }

    fn provenance(&self, _eco: Ecosystem, _normalized: &str, _version: &str) -> ProvenanceVerdict {
        ProvenanceVerdict::Unavailable {
            reason: Untrusted::new("registry provenance is not fetched in this build".to_owned()),
        }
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
