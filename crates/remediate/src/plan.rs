//! Plan documents: what `pkgw plan` shows and stores, and what `pkgw apply` re-verifies.
//!
//! The fingerprint (via `pkgw_policy::fingerprint`) covers every executable action: env, findings,
//! targets, exact argv/env/cwd of every command, and the files. `files` lists first the guarded
//! pre-state digests of every file the action may change, then the post-edit digest of every file
//! the action rewrites itself. Guard paths are unique within an action, so the first occurrence of
//! a path is its pre-state and a second occurrence is the content that will be written: the user
//! confirms the exact bytes of every edit, not only the commands.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use pkgw_model::*;
use pkgw_policy::{
    BypassEvidence, CommandSpec, CooldownDecision, CooldownPolicy, FileDigest, Fingerprint,
    PlanSelection, ProvenanceVerdict, SelectedAction, Target, UpdateCandidate, evaluate_cooldown,
    fingerprint,
};
use pkgw_snapshot::{FileGuard, FileState};
use serde::{Deserialize, Serialize};

use crate::edits;
use crate::ladder::{
    self, DeferReason, LadderInput, LadderStep, OverrideMechanism, OverrideSupport, ParentRef,
    ParentRelease, VersionCheck,
};
use crate::runner::argv;

pub const PLAN_SCHEMA_VERSION: u16 = 1;

/// Tier 0 (malware) response. Malware is never remediated automatically; every human surface
/// (CLI text, JSON, TUI) shows this list instead.
pub const INCIDENT_CHECKLIST: &[&str] = &[
    "Do NOT start Python or Node in the affected environment (a .pth / install hook may run again).",
    "Terminate running processes that use the environment (dev servers, notebooks, language servers).",
    "Check persistence: macOS ~/Library/LaunchAgents, Linux `systemctl --user list-units` and ~/.config/autostart, Windows HKCU\\...\\Run keys and Scheduled Tasks, plus shell rc files.",
    "From a DIFFERENT, clean machine: rotate SSH keys, GitHub/GitLab tokens, npm/PyPI tokens, cloud credentials and any secrets in .env files the environment could read.",
    "Delete the environment entirely (venv / node_modules / global install) and recreate it from a reviewed lockfile; do not 'upgrade' in place.",
    "Report it to the registry (npm: \"Report malware\" on the package page; PyPI: \"Report project as malware\" on the project's Security tab) and see https://github.com/ossf/malicious-packages for OpenSSF reports.",
];

// ───────────────────────── wire types (lossless paths/argv) ─────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireCommand {
    pub program: NativePath,
    pub args: Vec<NativePath>,
    pub env_set: Vec<(NativePath, NativePath)>,
    pub env_remove: Vec<NativePath>,
    pub cwd: NativePath,
}

fn os(p: &NativePath) -> OsString {
    p.0.clone().into_os_string()
}
fn np(s: &std::ffi::OsStr) -> NativePath {
    NativePath(PathBuf::from(s))
}

impl From<&CommandSpec> for WireCommand {
    fn from(c: &CommandSpec) -> Self {
        WireCommand {
            program: NativePath(c.program.clone()),
            args: c.args.iter().map(|a| np(a)).collect(),
            env_set: c.env_set.iter().map(|(k, v)| (np(k), np(v))).collect(),
            env_remove: c.env_remove.iter().map(|a| np(a)).collect(),
            cwd: NativePath(c.cwd.clone()),
        }
    }
}

impl WireCommand {
    pub fn to_spec(&self) -> CommandSpec {
        CommandSpec {
            program: self.program.0.clone(),
            args: self.args.iter().map(os).collect(),
            env_set: self.env_set.iter().map(|(k, v)| (os(k), os(v))).collect(),
            env_remove: self.env_remove.iter().map(os).collect(),
            cwd: self.cwd.0.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileStateDoc {
    pub sha256: String,
    /// i128 nanoseconds as decimal text.
    pub mtime_ns: String,
    pub len: u64,
    pub mode: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardDoc {
    pub path: NativePath,
    /// `None`: the file must not exist.
    pub expected: Option<FileStateDoc>,
}

impl GuardDoc {
    pub fn from_guard(g: &FileGuard) -> Self {
        GuardDoc {
            path: NativePath(g.path.clone()),
            expected: g.expected.as_ref().map(|s| FileStateDoc {
                sha256: s.sha256.0.clone(),
                mtime_ns: s.mtime_ns.to_string(),
                len: s.len,
                mode: s.mode,
            }),
        }
    }
    pub fn to_guard(&self) -> Option<FileGuard> {
        Some(FileGuard {
            path: self.path.0.clone(),
            expected: match &self.expected {
                None => None,
                Some(s) => Some(FileState {
                    sha256: Digest(s.sha256.clone()),
                    mtime_ns: s.mtime_ns.parse().ok()?,
                    len: s.len,
                    mode: s.mode,
                }),
            },
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditDoc {
    pub path: NativePath,
    /// Full new contents (manifests are UTF-8 text).
    pub new_contents: String,
    pub sha256: String,
    /// Line diff for review. Contains file text: untrusted, render through `pkgw_sanitize`.
    pub preview: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetDoc {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub from_version: Option<String>,
    pub to_version: String,
}

/// What must hold after the commands ran, or the action is rolled back.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostCheck {
    pub ecosystem: Ecosystem,
    pub manager: Manager,
    pub lockfile: NativePath,
    pub package: String,
    /// Every locked copy of `package` must be at least this version, unaffected, and pass the
    /// cooldown gate (a refresh can resolve newer than planned).
    pub min_version: String,
}

/// One package fix inside an environment's action.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ActionItem {
    pub finding_ids: Vec<String>,
    pub tier: Tier,
    pub package: String,
    pub version: String,
    pub step: LadderStep,
    /// Cooldown/provenance decision at plan time (re-evaluated at apply time).
    pub gate: CooldownDecision,
    /// Candidate the gate was evaluated for (`name`, `to_version`).
    pub gate_subject: TargetDoc,
    /// OSV `fixed` versions behind this item (Tier 1 bypass evidence at apply time).
    pub osv_fixed_versions: Vec<String>,
    pub post_check: PostCheck,
}

/// Everything planned for one environment. One snapshot covers it: the edits are written first
/// (cumulatively, so several overrides on one manifest compose), then the commands run in order,
/// then every item's post-check must pass.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlannedAction {
    pub env_id: String,
    pub env_path: NativePath,
    pub manager: Manager,
    pub tier: Tier,
    pub finding_ids: Vec<String>,
    pub targets: Vec<TargetDoc>,
    pub items: Vec<ActionItem>,
    pub commands: Vec<WireCommand>,
    pub edits: Vec<EditDoc>,
    pub guards: Vec<GuardDoc>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeferredItem {
    pub env_id: String,
    pub finding_ids: Vec<String>,
    pub tier: Tier,
    pub package: Untrusted<String>,
    pub version: Untrusted<String>,
    pub step: LadderStep,
    /// For `GatesNotMet`: the release the cooldown/provenance gate was evaluated for (additive;
    /// absent otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_subject: Option<TargetDoc>,
}

/// Tier 0: never remediated automatically. The CLI attaches the incident checklist.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BlockedItem {
    pub env_id: String,
    pub finding_ids: Vec<String>,
    pub package: Untrusted<String>,
    pub version: Untrusted<String>,
    pub advisories: Vec<Untrusted<String>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PlanDoc {
    pub schema_version: u16,
    /// Exact creation time, unix nanoseconds as text (part of the fingerprint).
    pub created_at_unix_ns: String,
    pub tool_versions: BTreeMap<String, String>,
    pub actions: Vec<PlannedAction>,
    pub deferred: Vec<DeferredItem>,
    pub blocked: Vec<BlockedItem>,
    pub fingerprint: Fingerprint,
}

impl PlanDoc {
    pub fn created_at(&self) -> Timestamp {
        self.created_at_unix_ns
            .parse::<i128>()
            .ok()
            .and_then(|n| Timestamp::from_unix_timestamp_nanos(n).ok())
            .unwrap_or(Timestamp::UNIX_EPOCH)
    }

    /// Exactly what the fingerprint covers.
    pub fn selection(&self) -> PlanSelection {
        PlanSelection {
            schema_version: self.schema_version,
            created_at: self.created_at(),
            tool_versions: self.tool_versions.clone(),
            actions: self
                .actions
                .iter()
                .map(|a| SelectedAction {
                    env_id: a.env_id.clone(),
                    finding_ids: a.finding_ids.clone(),
                    targets: a
                        .targets
                        .iter()
                        .map(|t| Target {
                            ecosystem: t.ecosystem,
                            name: t.name.clone(),
                            from_version: t.from_version.clone(),
                            to_version: t.to_version.clone(),
                        })
                        .collect(),
                    commands: a.commands.iter().map(WireCommand::to_spec).collect(),
                    files: a
                        .guards
                        .iter()
                        .map(|g| FileDigest {
                            path: g.path.0.clone(),
                            sha256: g.expected.as_ref().map(|s| Digest(s.sha256.clone())),
                        })
                        .chain(a.edits.iter().map(|e| FileDigest {
                            path: e.path.0.clone(),
                            sha256: Some(Digest(e.sha256.clone())),
                        }))
                        .collect(),
                })
                .collect(),
        }
    }

    pub fn compute_fingerprint(&self) -> Fingerprint {
        fingerprint(&self.selection())
    }

    /// Also checks every edit's digest matches its contents.
    pub fn is_intact(&self) -> bool {
        self.compute_fingerprint() == self.fingerprint
            && self.actions.iter().all(|a| {
                a.edits
                    .iter()
                    .all(|e| Digest::of(e.new_contents.as_bytes()).0 == e.sha256)
            })
    }
}

// ───────────────────────── builder ─────────────────────────

/// Everything the planner needs from outside (store, filesystem lookups). No network: registry
/// metadata (D13) is fetched by the caller beforehand and served from its cache.
pub trait PlanContext {
    /// Static `PATH` lookup of a manager program.
    fn resolve_program(&self, name: &str) -> Option<PathBuf>;
    /// Evaluate `version` against every cached advisory for the package.
    fn check_version(
        &self,
        eco: Ecosystem,
        normalized: &str,
        version: &str,
    ) -> Option<VersionCheck>;
    /// The range the immediate parent declares for the child, from the lockfile.
    fn parent_range_for_child(
        &self,
        env: &Environment,
        parent: &str,
        child: &str,
    ) -> Option<String>;
    /// Newer releases of `parent` (installed at `parent_version`) with their child ranges
    /// (registry metadata; empty if unknown).
    fn parent_releases(
        &self,
        eco: Ecosystem,
        parent: &str,
        parent_version: &str,
        child: &str,
    ) -> Vec<ParentRelease>;
    /// Registry publish time (cached), if known.
    fn published_at(&self, eco: Ecosystem, normalized: &str, version: &str) -> Option<Timestamp>;
    fn provenance(&self, eco: Ecosystem, normalized: &str, version: &str) -> ProvenanceVerdict;
    fn cooldown_policy(&self) -> CooldownPolicy {
        CooldownPolicy::default()
    }
}

struct Group<'a> {
    env: &'a EnvId,
    key: &'a PackageKey,
    findings: Vec<&'a Finding>,
}

impl Group<'_> {
    fn tier(&self) -> Tier {
        self.findings
            .iter()
            .map(|f| f.tier)
            .min()
            .unwrap_or(Tier::T3Routine)
    }
    fn ids(&self) -> Vec<String> {
        self.findings.iter().map(|f| f.id.clone()).collect()
    }
}

fn read_text(p: &Path) -> Option<String> {
    pkgw_snapshot::read_nofollow(p)
        .ok()
        .flatten()
        .and_then(|(b, _)| String::from_utf8(b).ok())
}

fn comment_for(g: &Group<'_>) -> String {
    let mut ids: BTreeSet<String> = BTreeSet::new();
    for f in &g.findings {
        if f.group.cves.is_empty() {
            ids.insert(f.group.canonical.clone());
        } else {
            ids.extend(f.group.cves.iter().cloned());
        }
    }
    edits::comment_safe(&ids.into_iter().collect::<Vec<_>>().join(", "))
}

/// Gate evaluation for the version that will be installed.
#[allow(clippy::too_many_arguments)]
pub fn gate_for(
    ctx: &dyn PlanContext,
    tier: Tier,
    finding_id: &str,
    eco: Ecosystem,
    name: &str,
    version: &str,
    osv_fixed: &[String],
    now: Timestamp,
) -> CooldownDecision {
    let normalized = pkgw_versions::normalize_name(eco, name);
    let target_ids = ctx
        .check_version(eco, &normalized, version)
        .map(|v| v.into_iter().map(|(id, _)| id).collect());
    let c = UpdateCandidate {
        finding_id: finding_id.to_owned(),
        tier,
        ecosystem: eco,
        target_version: version.to_owned(),
        published_at: ctx.published_at(eco, &normalized, version),
        provenance: ctx.provenance(eco, &normalized, version),
        bypass_evidence: Some(BypassEvidence {
            reviewed_osv_fixed_versions: osv_fixed.to_vec(),
            target_advisory_ids: target_ids,
        }),
    };
    evaluate_cooldown(&c, &ctx.cooldown_policy(), now)
}

/// Build the plan for `findings` at or above `max_tier` (T0 is always reported, as blocked).
pub fn build_plan(
    findings: &[Finding],
    envs: &[Environment],
    max_tier: Tier,
    ctx: &dyn PlanContext,
    now: Timestamp,
) -> PlanDoc {
    // group by (env, package key)
    let mut groups: Vec<Group<'_>> = Vec::new();
    for f in findings {
        match groups
            .iter_mut()
            .find(|g| g.env == &f.package.env && g.key == &f.package.key)
        {
            Some(g) => g.findings.push(f),
            None => groups.push(Group {
                env: &f.package.env,
                key: &f.package.key,
                findings: vec![f],
            }),
        }
    }
    let malware_envs: BTreeSet<&EnvId> = groups
        .iter()
        .filter(|g| g.tier() == Tier::T0Malware)
        .map(|g| g.env)
        .collect();

    let mut accs: Vec<EnvAcc> = Vec::new();
    let mut deferred = Vec::new();
    let mut blocked = Vec::new();
    for g in &groups {
        if g.tier() == Tier::T0Malware {
            blocked.push(BlockedItem {
                env_id: g.env.0.clone(),
                finding_ids: g.ids(),
                package: g.key.name.clone(),
                version: g.key.version.clone(),
                advisories: g
                    .findings
                    .iter()
                    .map(|f| Untrusted::new(f.group.canonical.clone()))
                    .collect(),
            });
            continue;
        }
        if g.tier() > max_tier {
            continue;
        }
        let defer = |why: DeferReason| DeferredItem {
            env_id: g.env.0.clone(),
            finding_ids: g.ids(),
            tier: g.tier(),
            package: g.key.name.clone(),
            version: g.key.version.clone(),
            step: LadderStep::Deferred { why },
            gate_subject: None,
        };
        if malware_envs.contains(g.env) {
            deferred.push(defer(DeferReason::EnvironmentHasMalware));
            continue;
        }
        let mut gate_subject = None;
        if let Err(why) = plan_group(g, envs, ctx, now, &mut accs, &mut gate_subject) {
            let mut d = defer(why);
            d.gate_subject = gate_subject;
            deferred.push(d);
        }
    }
    let mut actions = Vec::new();
    for acc in accs.into_iter().filter(|a| !a.items.is_empty()) {
        match acc.finish() {
            Ok(a) => actions.push(a),
            Err((items, why)) => deferred.extend(items.into_iter().map(|it| DeferredItem {
                env_id: it.0,
                finding_ids: it.1.finding_ids,
                tier: it.1.tier,
                package: Untrusted::new(it.1.package),
                version: Untrusted::new(it.1.version),
                step: LadderStep::Deferred { why: why.clone() },
                gate_subject: None,
            })),
        }
    }
    let mut doc = PlanDoc {
        schema_version: PLAN_SCHEMA_VERSION,
        created_at_unix_ns: now.unix_timestamp_nanos().to_string(),
        tool_versions: BTreeMap::new(),
        actions,
        deferred,
        blocked,
        fingerprint: Fingerprint::parse(&"0".repeat(64)).expect("valid"),
    };
    doc.fingerprint = doc.compute_fingerprint();
    doc
}

/// Per-environment accumulator while planning.
struct EnvAcc {
    env_id: String,
    env_path: NativePath,
    manager: Manager,
    manifest: Option<PathBuf>,
    lock_path: PathBuf,
    /// (path, text at plan time, text after all edits so far)
    texts: Vec<(PathBuf, String, String)>,
    items: Vec<ActionItem>,
    targets: Vec<TargetDoc>,
    commands: Vec<CommandSpec>,
}

impl EnvAcc {
    fn current_text(&self, p: &Path) -> Option<String> {
        match self.texts.iter().find(|(q, _, _)| q == p) {
            Some((_, _, cur)) => Some(cur.clone()),
            None => read_text(p),
        }
    }

    fn set_text(&mut self, p: &Path, old_original: String, new: String) {
        match self.texts.iter_mut().find(|(q, _, _)| q == p) {
            Some(t) => t.2 = new,
            None => self.texts.push((p.to_path_buf(), old_original, new)),
        }
    }

    #[allow(clippy::type_complexity)]
    fn finish(self) -> Result<PlannedAction, (Vec<(String, ActionItem)>, DeferReason)> {
        let fail = |items: Vec<ActionItem>, env: String, why: DeferReason| {
            (items.into_iter().map(|i| (env.clone(), i)).collect(), why)
        };
        let mut guard_paths: Vec<PathBuf> = Vec::new();
        for p in self
            .manifest
            .iter()
            .chain([&self.lock_path])
            .chain(self.texts.iter().map(|(p, _, _)| p))
        {
            if !guard_paths.contains(p) {
                guard_paths.push(p.clone());
            }
        }
        let mut guards = Vec::new();
        for p in &guard_paths {
            let gd = match FileGuard::capture(p) {
                Ok(g) => g,
                Err(e) => return Err(fail(self.items, self.env_id, edit_failed(e))),
            };
            // A file whose edit we preview must be exactly what the guard captured.
            if let Some((_, old, _)) = self.texts.iter().find(|(q, _, _)| q == p)
                && gd.expected.as_ref().map(|s| &s.sha256) != Some(&Digest::of(old.as_bytes()))
            {
                return Err(fail(
                    self.items,
                    self.env_id,
                    edit_failed("file changed while planning"),
                ));
            }
            guards.push(GuardDoc::from_guard(&gd));
        }
        let edits = self
            .texts
            .iter()
            .filter(|(_, old, new)| old != new)
            .map(|(p, old, new)| EditDoc {
                path: NativePath(p.clone()),
                sha256: Digest::of(new.as_bytes()).0,
                preview: edits::preview_diff(&pkgw_sanitize::sanitize_path(p), old, new),
                new_contents: new.clone(),
            })
            .collect();
        let mut finding_ids: Vec<String> = Vec::new();
        for i in &self.items {
            finding_ids.extend(i.finding_ids.iter().cloned());
        }
        Ok(PlannedAction {
            env_id: self.env_id,
            env_path: self.env_path,
            manager: self.manager,
            tier: self
                .items
                .iter()
                .map(|i| i.tier)
                .min()
                .unwrap_or(Tier::T3Routine),
            finding_ids,
            targets: self.targets,
            commands: self.commands.iter().map(WireCommand::from).collect(),
            items: self.items,
            edits,
            guards,
        })
    }
}

fn edit_failed(e: impl std::fmt::Display) -> DeferReason {
    DeferReason::EditFailed {
        detail: e.to_string(),
    }
}

fn plan_group(
    g: &Group<'_>,
    envs: &[Environment],
    ctx: &dyn PlanContext,
    now: Timestamp,
    accs: &mut Vec<EnvAcc>,
    gate_subject_out: &mut Option<TargetDoc>,
) -> Result<(), DeferReason> {
    let env = envs.iter().find(|e| &e.id == g.env).ok_or_else(|| {
        DeferReason::UnsupportedEnvironment {
            detail: "environment not found in the scan".into(),
        }
    })?;
    let unsupported = |d: &str| DeferReason::UnsupportedEnvironment { detail: d.into() };
    if !matches!(
        env.kind,
        EnvKind::NpmProject | EnvKind::PnpmProject | EnvKind::UvProject | EnvKind::PipProject
    ) {
        // Global installs and lockfile-less trees need directory snapshots (D7) to be rolled back
        // byte for byte; not implemented yet.
        return Err(unsupported(&format!(
            "{} environments are not remediated yet (needs directory snapshots, D7)",
            env.kind.tag()
        )));
    }
    if env.externally_managed {
        return Err(DeferReason::ExternallyManaged);
    }
    let lock = env
        .lockfile
        .as_ref()
        .ok_or_else(|| unsupported("no lockfile"))?;
    match (&lock.format, env.manager) {
        (LockFormat::RequirementsTxt { hashed: true }, _) => {
            return Err(DeferReason::HashedRequirements);
        }
        (LockFormat::RequirementsTxt { .. }, Manager::Pip)
        | (LockFormat::NpmPackageLock { .. }, Manager::Npm)
        | (LockFormat::PnpmLock { .. }, Manager::Pnpm)
        | (LockFormat::UvLock { .. }, Manager::Uv) => {}
        _ => {
            return Err(unsupported(
                "lockfile format is not supported for remediation",
            ));
        }
    }
    let eco = g.key.ecosystem;
    let name = g.key.name.as_logic_str();
    let current = g.key.version.as_logic_str();
    if !argv::valid_package_name(eco, name) || !argv::valid_version(current) {
        return Err(DeferReason::InvalidName);
    }
    let normalized = g.key.normalized.as_logic_str();
    let fixes: Vec<&FixAssessment> = g.findings.iter().map(|f| &f.fix).collect();
    let target = ladder::resolve_target(eco, current, &fixes, &|v| {
        ctx.check_version(eco, normalized, v)
    })?;
    if !argv::valid_version(&target) {
        return Err(DeferReason::InvalidName);
    }

    let relation = &g.findings[0].package.relation;
    let (direct, parent) = match (env.manager, relation) {
        (Manager::Pip, _) | (_, Relation::Direct | Relation::GlobalTool) => (true, None),
        (_, Relation::Transitive { paths }) => {
            let p = paths
                .first()
                .and_then(|c| c.last())
                .ok_or(DeferReason::NoSafeStep {
                    detail: "dependency path unknown".into(),
                })?;
            let pname = p.name.as_logic_str().to_owned();
            let pver = p.version.as_logic_str().to_owned();
            if !argv::valid_package_name(eco, &pname) || !argv::valid_version(&pver) {
                return Err(DeferReason::InvalidName);
            }
            (
                false,
                Some(ParentRef {
                    name: pname,
                    version: pver,
                    is_direct: paths[0].len() == 1,
                }),
            )
        }
        (_, Relation::Unknown) => {
            return Err(DeferReason::NoSafeStep {
                detail: "dependency relation unknown".into(),
            });
        }
    };

    let lock_path = lock.path.0.clone();
    let cwd = lock_path
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| unsupported("lockfile has no parent directory"))?;
    let manifest = env.manifest.as_ref().map(|m| m.0.clone());
    let acc_idx = match accs.iter().position(|a| a.env_id == env.id.0) {
        Some(i) => i,
        None => {
            accs.push(EnvAcc {
                env_id: env.id.0.clone(),
                env_path: env.path.clone(),
                manager: env.manager,
                manifest: manifest.clone(),
                lock_path: lock_path.clone(),
                texts: Vec::new(),
                items: Vec::new(),
                targets: Vec::new(),
                commands: Vec::new(),
            });
            accs.len() - 1
        }
    };
    let acc = &mut accs[acc_idx];
    let manifest_text = manifest.as_deref().and_then(|m| acc.current_text(m));
    let pnpm_overrides = env.manager == Manager::Pnpm
        && manifest_text
            .as_deref()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok())
            .is_some_and(|v| {
                v.get("pnpm")
                    .and_then(|p| p.get("overrides"))
                    .is_some_and(|o| o.is_object())
            });

    let input = LadderInput {
        ecosystem: eco,
        manager: env.manager,
        child: name.to_owned(),
        current: current.to_owned(),
        target: target.clone(),
        direct,
        parent_range_for_child: parent
            .as_ref()
            .and_then(|p| ctx.parent_range_for_child(env, &p.name, name)),
        parent_releases: parent
            .as_ref()
            .filter(|p| p.is_direct)
            .map(|p| ctx.parent_releases(eco, &p.name, &p.version, name))
            .unwrap_or_default(),
        parent,
        overrides: OverrideSupport {
            npm_overrides: env.manager == Manager::Npm && manifest_text.is_some(),
            pnpm_overrides,
            uv_dependencies: env.manager == Manager::Uv && manifest_text.is_some(),
        },
        comment: comment_for(g),
    };
    let step = ladder::decide(&input);
    if let LadderStep::Deferred { why } = step {
        return Err(why);
    }

    let (gate_name, gate_version) = match &step {
        LadderStep::UpgradeParent {
            parent, parent_to, ..
        } => (parent.clone(), parent_to.clone()),
        _ => (name.to_owned(), target.clone()),
    };
    let osv_fixed: Vec<String> = fixes
        .iter()
        .filter_map(|f| match f {
            FixAssessment::Fixed { version, .. } => Some(version.clone()),
            FixAssessment::FixedAfterChain { version, .. } => version.clone(),
            _ => None,
        })
        .collect();
    let gate = gate_for(
        ctx,
        g.tier(),
        &g.findings[0].id,
        eco,
        &gate_name,
        &gate_version,
        &osv_fixed,
        now,
    );
    if !gate.permits_update() {
        *gate_subject_out = Some(TargetDoc {
            ecosystem: eco,
            name: gate_name,
            from_version: None,
            to_version: gate_version,
        });
        return Err(DeferReason::GatesNotMet { decision: gate });
    }

    // commands and edits (nothing is recorded in `acc` until every fallible step succeeded)
    let program = match argv::program_name(env.manager) {
        _ if env.manager == Manager::Pip => None, // pip projects: pin edit only
        Some(p) => Some(
            ctx.resolve_program(p)
                .ok_or_else(|| DeferReason::ManagerNotFound { program: p.into() })?,
        ),
        None => return Err(unsupported("no runner for this manager")),
    };
    let prog = || program.clone().unwrap_or_default();
    let mut commands: Vec<CommandSpec> = Vec::new();
    let mut new_text: Option<(PathBuf, String)> = None;
    match (&step, env.manager) {
        (LadderStep::DirectUpgrade { .. }, Manager::Pip) => {
            let old = acc
                .current_text(&lock_path)
                .ok_or_else(|| edit_failed("cannot read requirements"))?;
            let new = edits::requirements_pin(&old, name, current, &target).map_err(edit_failed)?;
            new_text = Some((lock_path.clone(), new));
        }
        (LadderStep::DirectUpgrade { .. }, Manager::Npm) => {
            commands.push(argv::npm_install_exact(&prog(), &cwd, name, &target))
        }
        (LadderStep::DirectUpgrade { .. }, Manager::Pnpm) => {
            commands.push(argv::pnpm_add_exact(&prog(), &cwd, name, &target))
        }
        (LadderStep::DirectUpgrade { .. } | LadderStep::InRangeRefresh { .. }, Manager::Uv) => {
            commands.push(argv::uv_lock_upgrade(&prog(), &cwd, name))
        }
        (
            LadderStep::UpgradeParent {
                parent, parent_to, ..
            },
            Manager::Npm,
        ) => commands.push(argv::npm_install_exact(&prog(), &cwd, parent, parent_to)),
        (
            LadderStep::UpgradeParent {
                parent, parent_to, ..
            },
            Manager::Pnpm,
        ) => commands.push(argv::pnpm_add_exact(&prog(), &cwd, parent, parent_to)),
        (LadderStep::UpgradeParent { parent, .. }, Manager::Uv) => {
            commands.push(argv::uv_lock_upgrade(&prog(), &cwd, parent))
        }
        (LadderStep::InRangeRefresh { .. }, Manager::Npm) => {
            commands.push(argv::npm_update(&prog(), &cwd, name))
        }
        (LadderStep::InRangeRefresh { .. }, Manager::Pnpm) => {
            commands.push(argv::pnpm_update(&prog(), &cwd, name))
        }
        (
            LadderStep::ScopedOverride {
                mechanism,
                parent,
                comment,
                ..
            },
            _,
        ) => {
            let mpath = manifest.clone().ok_or_else(|| edit_failed("no manifest"))?;
            let old = manifest_text
                .clone()
                .ok_or_else(|| edit_failed("cannot read manifest"))?;
            let parent = parent.clone().unwrap_or_default();
            let new = match mechanism {
                OverrideMechanism::NpmOverrides => {
                    edits::npm_override(&old, &parent, name, &target)
                }
                OverrideMechanism::PnpmOverrides => {
                    edits::pnpm_override(&old, &parent, name, &target)
                }
                OverrideMechanism::UvConstraintDependencies => edits::uv_dependency_entry(
                    &old,
                    "constraint-dependencies",
                    name,
                    &format!("{name}>={target}"),
                    comment,
                ),
                OverrideMechanism::UvOverrideDependencies => edits::uv_dependency_entry(
                    &old,
                    "override-dependencies",
                    name,
                    &format!("{name}>={target}"),
                    comment,
                ),
            }
            .map_err(edit_failed)?;
            new_text = Some((mpath, new));
            commands.push(match env.manager {
                Manager::Npm => argv::npm_relock(&prog(), &cwd),
                Manager::Pnpm => argv::pnpm_relock(&prog(), &cwd),
                _ => argv::uv_relock(&prog(), &cwd),
            });
        }
        _ => return Err(unsupported("no command for this step and manager")),
    }

    // record (infallible from here on)
    if let Some((p, new)) = new_text {
        let original = acc
            .texts
            .iter()
            .find(|(q, _, _)| *q == p)
            .map(|(_, o, _)| o.clone())
            .or_else(|| read_text(&p))
            .unwrap_or_default();
        acc.set_text(&p, original, new);
    }
    for c in commands {
        if !acc.commands.contains(&c) {
            acc.commands.push(c);
        }
    }
    acc.targets.push(TargetDoc {
        ecosystem: eco,
        name: name.to_owned(),
        from_version: Some(current.to_owned()),
        to_version: target.clone(),
    });
    if let LadderStep::UpgradeParent {
        parent,
        parent_from,
        parent_to,
        ..
    } = &step
    {
        acc.targets.push(TargetDoc {
            ecosystem: eco,
            name: parent.clone(),
            from_version: Some(parent_from.clone()),
            to_version: parent_to.clone(),
        });
    }
    acc.items.push(ActionItem {
        finding_ids: g.ids(),
        tier: g.tier(),
        package: name.to_owned(),
        version: current.to_owned(),
        step,
        gate,
        gate_subject: TargetDoc {
            ecosystem: eco,
            name: gate_name,
            from_version: None,
            to_version: gate_version,
        },
        osv_fixed_versions: osv_fixed,
        post_check: PostCheck {
            ecosystem: eco,
            manager: env.manager,
            lockfile: lock.path.clone(),
            package: name.to_owned(),
            min_version: target,
        },
    });
    Ok(())
}
