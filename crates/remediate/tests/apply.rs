//! Plan → apply → rollback flow against a temp project, a real (temp) state store, and `/bin/sh`
//! shim package managers. Real npm/pnpm/uv/pip and the network are never used.
#![cfg(unix)]
#![allow(clippy::disallowed_methods)]

use std::cell::RefCell;
use std::ffi::OsString;
use std::path::PathBuf;

use pkgw_model::*;
use pkgw_policy::{
    ConfirmError, CooldownDecision, Fingerprint, GrantDenied, PermissionLevel, ProvenanceVerdict,
};
use pkgw_remediate::apply::*;
use pkgw_remediate::ladder::*;
use pkgw_remediate::plan::*;
use pkgw_remediate::runner::{
    CommandRunner, HardenedRunner, RunError, RunLimits, RunOutput, RunnerContext,
};
use pkgw_store::Store;

const PKG: &str = "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"mkdirp\": \"^0.5.5\",\n    \"left-pad\": \"1.0.0\"\n  }\n}\n";
const LOCK: &str = "{\"lockfileVersion\":3,\"packages\":{\"node_modules/mkdirp\":{\"version\":\"0.5.5\",\"dependencies\":{\"minimist\":\"1.2.5\"}},\"node_modules/minimist\":{\"version\":\"1.2.5\"},\"node_modules/left-pad\":{\"version\":\"1.0.0\"}}}\n";
const LOCK_FIXED: &str =
    "{\"lockfileVersion\":3,\"packages\":{\"node_modules/left-pad\":{\"version\":\"1.0.1\"}}}\n";

fn now() -> Timestamp {
    Timestamp::now_utc()
}

struct Fx {
    _tmp: tempfile::TempDir,
    state: PathBuf,
    proj: PathBuf,
    bin: PathBuf,
    rec: PathBuf,
    env: Environment,
}

impl Fx {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        let proj = tmp.path().join("proj");
        let bin = tmp.path().join("bin");
        let rec = tmp.path().join("rec");
        for d in [&proj, &bin, &rec] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(proj.join("package.json"), PKG).unwrap();
        std::fs::write(proj.join("package-lock.json"), LOCK).unwrap();
        let mut env = Environment::new(EnvKind::NpmProject, Manager::Npm, NativePath(proj.clone()));
        env.manifest = Some(NativePath(proj.join("package.json")));
        env.lockfile = Some(LockfileRef {
            path: NativePath(proj.join("package-lock.json")),
            format: LockFormat::NpmPackageLock {
                lockfile_version: 3,
            },
            sha256: Digest::of(LOCK.as_bytes()),
        });
        Fx {
            _tmp: tmp,
            state,
            proj,
            bin,
            rec,
            env,
        }
    }
    fn lock(&self) -> PathBuf {
        self.proj.join("package-lock.json")
    }
    fn manifest(&self) -> PathBuf {
        self.proj.join("package.json")
    }
    /// npm shim: records argv; then runs `tail`.
    fn npm(&self, tail: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = self.bin.join("npm");
        std::fs::write(
            &p,
            format!(
                "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\"; done >> '{}/args'\n{tail}\n",
                self.rec.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    }
    fn ran(&self) -> bool {
        self.rec.join("args").exists()
    }
    fn files(&self) -> (Vec<u8>, Vec<u8>) {
        (
            std::fs::read(self.manifest()).unwrap(),
            std::fs::read(self.lock()).unwrap(),
        )
    }
}

fn finding(
    env: &Environment,
    name: &str,
    ver: &str,
    tier: Tier,
    fix: &str,
    relation: Relation,
) -> Finding {
    let canonical = if tier == Tier::T0Malware {
        "MAL-2026-1".to_owned()
    } else {
        format!("CVE-2026-{name}")
    };
    let direct = relation.is_direct();
    Finding {
        id: format!("f-{name}"),
        package: InstalledPackage {
            env: env.id.clone(),
            key: PackageKey::new(Ecosystem::Npm, name, ver),
            relation,
            evidence: Evidence::LockEntry {
                lockfile: env.lockfile.as_ref().unwrap().path.clone(),
                key: format!("node_modules/{name}").into(),
            },
            origin: RegistryOrigin::Public,
        },
        group: AdvisoryGroup {
            canonical: canonical.clone(),
            records: vec![canonical.clone()],
            ids: vec![canonical.clone()],
            cves: if tier == Tier::T0Malware {
                vec![]
            } else {
                vec![canonical]
            },
            is_malware: tier == Tier::T0Malware,
            summary: "test".into(),
        },
        tier,
        reason: TierReason::Routine,
        signals: Signals {
            malware: tier == Tier::T0Malware,
            kev: None,
            epss: None,
            cvss: None,
            direct,
            kev_data_available: true,
            epss_data_available: true,
        },
        fix: FixAssessment::Fixed {
            version: fix.into(),
            chain_checked: true,
        },
        provenance: GateState::NotEvaluated,
        cooldown: GateState::NotEvaluated,
    }
}

fn transitive() -> Relation {
    Relation::Transitive {
        paths: vec![vec![ChainLink {
            name: "mkdirp".into(),
            version: "0.5.5".into(),
        }]],
    }
}

/// Fake world for planning and apply hooks.
struct World {
    bin: PathBuf,
    published: Option<Timestamp>,
    provenance: ProvenanceVerdict,
    post: RefCell<Result<(), String>>,
}

impl World {
    fn new(fx: &Fx) -> Self {
        World {
            bin: fx.bin.clone(),
            published: Some(now() - time::Duration::days(30)),
            provenance: ProvenanceVerdict::NoBaseline,
            post: RefCell::new(Ok(())),
        }
    }
}

impl PlanContext for World {
    fn resolve_program(&self, name: &str) -> Option<PathBuf> {
        pkgw_remediate::runner::resolve_program(name, self.bin.as_os_str())
    }
    fn check_version(&self, _: Ecosystem, _: &str, _: &str) -> Option<VersionCheck> {
        Some(vec![])
    }
    fn parent_range_for_child(&self, _: &Environment, _: &str, _: &str) -> Option<String> {
        Some("1.2.5".into()) // excludes the fix → step 3
    }
    fn parent_releases(&self, _: Ecosystem, _: &str, _: &str, _: &str) -> Vec<ParentRelease> {
        vec![]
    }
    fn published_at(&self, _: Ecosystem, _: &str, _: &str) -> Option<Timestamp> {
        self.published
    }
    fn provenance(&self, _: Ecosystem, _: &str, _: &str) -> ProvenanceVerdict {
        self.provenance.clone()
    }
}

impl ApplyHooks for World {
    fn regate(&self, a: &ActionItem) -> CooldownDecision {
        let s = &a.gate_subject;
        gate_for(
            self,
            a.tier,
            &a.finding_ids[0],
            s.ecosystem,
            &s.name,
            &s.to_version,
            &a.osv_fixed_versions,
            now(),
        )
    }
    fn resolve_program(&self, name: &str) -> Option<PathBuf> {
        PlanContext::resolve_program(self, name)
    }
    fn post_check(&self, _: &ActionItem) -> Result<(), String> {
        self.post.borrow().clone()
    }
}

/// Wraps the real runner for tests. The shim is written and executed right away while other tests
/// in this process fork, so `exec` can fail briefly with ETXTBSY ("Text file busy") when a forked
/// child still holds the shim's write descriptor. That is a harness race, not a runner bug, so only
/// the tests retry; the production runner reports the error as is.
struct RetryRunner(HardenedRunner);

impl CommandRunner for RetryRunner {
    fn preflight(&self, spec: &pkgw_policy::CommandSpec) -> Result<(), RunError> {
        self.0.preflight(spec)
    }
    fn run(&self, spec: &pkgw_policy::CommandSpec) -> Result<RunOutput, RunError> {
        for _ in 0..50 {
            match self.0.run(spec) {
                Err(RunError::Spawn { source, .. })
                    if source.kind() == std::io::ErrorKind::ExecutableFileBusy =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                other => return other,
            }
        }
        self.0.run(spec)
    }
}

fn runner() -> RetryRunner {
    RetryRunner(HardenedRunner {
        ctx: RunnerContext::default(),
        limits: RunLimits::default(),
        inherit: Box::new(|k: &str| (k == "HOME").then(|| OsString::from("/nonexistent"))),
    })
}

fn save(store: &Store, plan: &PlanDoc) {
    store
        .save_plan(
            plan.fingerprint.as_hex(),
            pkgw_store::time_to_ms(plan.created_at()),
            &serde_json::to_string(plan).unwrap(),
            i64::MAX,
        )
        .unwrap();
}

fn opts<'a>(confirm: &'a str, dry_run: bool) -> ApplyOptions<'a> {
    ApplyOptions {
        confirmation: confirm,
        level: PermissionLevel::L1Staged,
        dry_run,
        actor: ACTOR_CLI,
        now: now(),
    }
}

/// Plan for: left-pad (direct, T2) and minimist (transitive under mkdirp, T2, npm override).
fn setup(fx: &Fx, w: &World) -> (Store, PlanDoc) {
    let store = Store::open(&fx.state).unwrap();
    let fs = vec![
        finding(
            &fx.env,
            "left-pad",
            "1.0.0",
            Tier::T2Elevated,
            "1.0.1",
            Relation::Direct,
        ),
        finding(
            &fx.env,
            "minimist",
            "1.2.5",
            Tier::T2Elevated,
            "1.2.6",
            transitive(),
        ),
    ];
    let plan = build_plan(
        &fs,
        std::slice::from_ref(&fx.env),
        Tier::T2Elevated,
        w,
        now(),
    );
    save(&store, &plan);
    (store, plan)
}

fn confirm(plan: &PlanDoc) -> String {
    plan.fingerprint.as_hex()[..16].to_owned()
}

#[test]
fn plan_contains_exact_commands_and_edit_preview() {
    let fx = Fx::new();
    let npm = fx.npm("exit 0");
    let w = World::new(&fx);
    let (_s, plan) = setup(&fx, &w);
    assert_eq!(
        plan.actions.len(),
        1,
        "one action per environment: {:#?}",
        plan.deferred
    );
    let act = &plan.actions[0];
    assert_eq!(act.items.len(), 2);
    assert!(matches!(
        act.items[0].step,
        LadderStep::DirectUpgrade { .. }
    ));
    assert!(matches!(
        act.items[1].step,
        LadderStep::ScopedOverride {
            mechanism: OverrideMechanism::NpmOverrides,
            ..
        }
    ));
    let c = act.commands[0].to_spec();
    assert_eq!(c.program, npm);
    assert_eq!(
        c.args,
        [
            "install",
            "--ignore-scripts",
            "--package-lock-only",
            "left-pad@1.0.1"
        ]
        .map(OsString::from)
    );
    assert_eq!(c.cwd, fx.proj);
    assert_eq!(
        act.commands[1].to_spec().args,
        ["install", "--ignore-scripts", "--package-lock-only"].map(OsString::from)
    );
    assert_eq!(act.edits.len(), 1);
    assert!(
        act.edits[0]
            .preview
            .contains("\"overrides\": { \"mkdirp\": { \"minimist\": \"1.2.6\" } }")
    );
    let paths: Vec<_> = act.guards.iter().map(|g| g.path.0.clone()).collect();
    assert_eq!(paths, [fx.manifest(), fx.lock()]);
    assert!(plan.is_intact());
    assert!(!fx.ran(), "planning executes nothing");
    assert_eq!(
        fx.files(),
        (PKG.into(), LOCK.into()),
        "planning writes nothing"
    );
}

#[test]
fn tier0_is_a_hard_block_for_the_whole_environment() {
    let fx = Fx::new();
    fx.npm("exit 0");
    let w = World::new(&fx);
    let fs = vec![
        finding(
            &fx.env,
            "evil-pkg",
            "1.0.0",
            Tier::T0Malware,
            "1.0.1",
            Relation::Direct,
        ),
        finding(
            &fx.env,
            "left-pad",
            "1.0.0",
            Tier::T2Elevated,
            "1.0.1",
            Relation::Direct,
        ),
    ];
    let plan = build_plan(
        &fs,
        std::slice::from_ref(&fx.env),
        Tier::T2Elevated,
        &w,
        now(),
    );
    assert!(plan.actions.is_empty());
    assert_eq!(plan.blocked.len(), 1);
    assert_eq!(plan.blocked[0].package.as_logic_str(), "evil-pkg");
    assert!(matches!(
        plan.deferred[0].step,
        LadderStep::Deferred {
            why: DeferReason::EnvironmentHasMalware
        }
    ));
}

#[test]
fn unknown_release_age_waits_fail_closed() {
    let fx = Fx::new();
    fx.npm("exit 0");
    let mut w = World::new(&fx);
    w.published = None;
    let (_s, plan) = setup(&fx, &w);
    assert!(plan.actions.is_empty());
    assert!(plan.deferred.iter().all(|d| matches!(
        &d.step,
        LadderStep::Deferred {
            why: DeferReason::GatesNotMet {
                decision: CooldownDecision::Wait { .. }
            }
        }
    )));
}

#[test]
fn dry_run_makes_zero_writes() {
    let fx = Fx::new();
    fx.npm(&format!(
        "printf '%s' '{LOCK_FIXED}' > '{}'",
        fx.proj.join("package-lock.json").display()
    ));
    let w = World::new(&fx);
    let (mut store, plan) = setup(&fx, &w);
    let mtimes = (
        std::fs::metadata(fx.manifest())
            .unwrap()
            .modified()
            .unwrap(),
        std::fs::metadata(fx.lock()).unwrap().modified().unwrap(),
    );
    let fps = vec![plan.fingerprint.clone()];
    let r = apply(
        &mut store,
        &fx.state,
        &plan,
        &fps,
        &opts(&confirm(&plan), true),
        &runner(),
        &w,
    )
    .unwrap();
    assert!(r.dry_run);
    assert!(
        r.actions
            .iter()
            .all(|a| a.status == ActionStatus::WouldApply)
    );
    assert!(!fx.ran());
    assert_eq!(fx.files(), (PKG.into(), LOCK.into()));
    assert_eq!(
        mtimes,
        (
            std::fs::metadata(fx.manifest())
                .unwrap()
                .modified()
                .unwrap(),
            std::fs::metadata(fx.lock()).unwrap().modified().unwrap(),
        )
    );
    assert_eq!(store.count("snapshots").unwrap(), 0);
    assert_eq!(store.count("audit_log").unwrap(), 0);
}

#[test]
fn commit_then_rollback_is_byte_identical_and_audited() {
    let fx = Fx::new();
    fx.npm(&format!(
        "printf '%s' '{LOCK_FIXED}' > '{}'",
        fx.lock().display()
    ));
    let w = World::new(&fx);
    let (mut store, plan) = setup(&fx, &w);
    let before = fx.files();
    let fps = vec![plan.fingerprint.clone()];
    let r = apply(
        &mut store,
        &fx.state,
        &plan,
        &fps,
        &opts(&confirm(&plan), false),
        &runner(),
        &w,
    )
    .unwrap();
    assert!(
        r.actions
            .iter()
            .all(|a| a.status == ActionStatus::Committed)
    );
    let after = fx.files();
    assert_ne!(after, before);
    assert!(String::from_utf8_lossy(&after.0).contains("\"overrides\""));
    assert_eq!(after.1, LOCK_FIXED.as_bytes());
    let args = std::fs::read_to_string(fx.rec.join("args")).unwrap();
    assert!(args.contains("left-pad@1.0.1"), "{args}");
    let events: Vec<String> = store
        .audit_entries()
        .unwrap()
        .into_iter()
        .map(|a| a.event)
        .collect();
    assert_eq!(events, ["apply"]);

    // roll back newest first → original bytes
    assert_eq!(r.actions.len(), 1);
    let snap = r.actions[0].snapshot_id.clone().unwrap();
    rollback(&mut store, &fx.state, &snap, ACTOR_CLI).unwrap();
    assert!(
        rollback(&mut store, &fx.state, &snap, ACTOR_CLI).is_err(),
        "only committed snapshots roll back"
    );
    assert_eq!(fx.files(), before, "rollback restores byte-identically");
    let events: Vec<String> = store
        .audit_entries()
        .unwrap()
        .into_iter()
        .map(|a| a.event)
        .collect();
    assert_eq!(events, ["apply", "rollback"]);
    assert_eq!(store.verify_audit_chain().unwrap(), None);
}

#[test]
fn failed_apply_rolls_back_every_file_byte_identically() {
    let fx = Fx::new();
    // the override edit is written first; the shim then scribbles on the lockfile and fails
    fx.npm(&format!(
        "printf 'GARBAGE' > '{}'; if grep -q overrides '{}'; then exit 7; fi; exit 0",
        fx.lock().display(),
        fx.manifest().display()
    ));
    let w = World::new(&fx);
    let (mut store, plan) = setup(&fx, &w);
    let before = fx.files();
    let fps = vec![plan.fingerprint.clone()];
    let e = apply(
        &mut store,
        &fx.state,
        &plan,
        &fps,
        &opts(&confirm(&plan), false),
        &runner(),
        &w,
    )
    .unwrap_err();
    let ApplyError::RolledBack { report, .. } = e else {
        panic!("{e:?}")
    };
    assert!(
        report
            .actions
            .iter()
            .all(|a| a.status == ActionStatus::RolledBack)
    );
    assert_eq!(
        fx.files(),
        before,
        "manifest edit and lockfile both restored"
    );
    let rows = store.audit_entries().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].detail_json.contains("rolled_back"));
}

#[test]
fn post_check_failure_rolls_back() {
    let fx = Fx::new();
    fx.npm(&format!("printf 'X' > '{}'", fx.lock().display()));
    let w = World::new(&fx);
    *w.post.borrow_mut() = Err("still vulnerable".into());
    let (mut store, plan) = setup(&fx, &w);
    let before = fx.files();
    let fps = vec![plan.fingerprint.clone()];
    let e = apply(
        &mut store,
        &fx.state,
        &plan,
        &fps,
        &opts(&confirm(&plan), false),
        &runner(),
        &w,
    )
    .unwrap_err();
    assert!(matches!(e, ApplyError::RolledBack { .. }));
    assert_eq!(fx.files(), before);
}

#[test]
fn confirmation_mismatch_expiry_and_level0_are_refused() {
    let fx = Fx::new();
    fx.npm("exit 0");
    let w = World::new(&fx);
    let (mut store, plan) = setup(&fx, &w);
    let fps = vec![plan.fingerprint.clone()];
    let other = if plan.fingerprint.as_hex().starts_with('0') {
        "1"
    } else {
        "0"
    }
    .repeat(16);
    let r = |o: ApplyOptions<'_>, store: &mut Store| {
        apply(store, &fx.state, &plan, &fps, &o, &runner(), &w).unwrap_err()
    };
    assert!(matches!(
        r(opts(&other, false), &mut store),
        ApplyError::Grant(GrantDenied::Confirmation(ConfirmError::NoMatch))
    ));
    assert!(matches!(
        r(opts("abc", false), &mut store),
        ApplyError::Grant(GrantDenied::Confirmation(ConfirmError::TooShort))
    ));
    let c = confirm(&plan);
    let mut late = opts(&c, false);
    late.now = now() + time::Duration::minutes(61);
    assert!(matches!(
        r(late, &mut store),
        ApplyError::Grant(GrantDenied::Confirmation(ConfirmError::Expired))
    ));
    let mut l0 = opts(&c, false);
    l0.level = PermissionLevel::L0Monitor;
    assert!(matches!(
        r(l0, &mut store),
        ApplyError::Grant(GrantDenied::Level0)
    ));
    assert!(!fx.ran());
    assert_eq!(fx.files(), (PKG.into(), LOCK.into()));
    assert_eq!(store.count("audit_log").unwrap(), 0);
    // a different plan's fingerprint cannot confirm this plan
    let other_fp = Fingerprint::parse(&"ab".repeat(32)).unwrap();
    assert!(
        apply(
            &mut store,
            &fx.state,
            &plan,
            &[other_fp],
            &opts(&c, false),
            &runner(),
            &w
        )
        .is_err()
    );
}

#[test]
fn mutated_lockfile_aborts_with_no_writes() {
    let fx = Fx::new();
    fx.npm("exit 0");
    let w = World::new(&fx);
    let (mut store, plan) = setup(&fx, &w);
    let tampered = LOCK.replace("1.2.5", "1.2.4");
    std::fs::write(fx.lock(), &tampered).unwrap();
    let fps = vec![plan.fingerprint.clone()];
    let e = apply(
        &mut store,
        &fx.state,
        &plan,
        &fps,
        &opts(&confirm(&plan), false),
        &runner(),
        &w,
    )
    .unwrap_err();
    assert!(
        matches!(
            e,
            ApplyError::Snapshot(pkgw_snapshot::SnapshotError::Changed { .. })
        ),
        "{e:?}"
    );
    assert!(!fx.ran());
    assert_eq!(fx.files(), (PKG.into(), tampered.into_bytes()));
    assert_eq!(store.count("snapshots").unwrap(), 0);
}

#[test]
fn tampered_plan_and_changed_program_are_refused() {
    let fx = Fx::new();
    fx.npm("exit 0");
    let w = World::new(&fx);
    let (mut store, plan) = setup(&fx, &w);
    let fps = vec![plan.fingerprint.clone()];
    let mut bad = plan.clone();
    bad.actions[0].edits[0]
        .new_contents
        .push_str("\n// injected");
    assert!(matches!(
        apply(
            &mut store,
            &fx.state,
            &bad,
            &fps,
            &opts(&confirm(&plan), false),
            &runner(),
            &w
        ),
        Err(ApplyError::Integrity)
    ));
    // stored plan loads intact by prefix
    let (loaded, _) = load_confirmed_plan(&store, &confirm(&plan)).unwrap();
    assert_eq!(loaded, plan);
    // npm now resolves elsewhere
    std::fs::remove_file(fx.bin.join("npm")).unwrap();
    assert!(matches!(
        apply(
            &mut store,
            &fx.state,
            &plan,
            &fps,
            &opts(&confirm(&plan), false),
            &runner(),
            &w
        ),
        Err(ApplyError::ProgramChanged)
    ));
}

#[test]
fn tier1_bypass_writes_exactly_one_audit_row_and_audit_is_append_only() {
    let fx = Fx::new();
    fx.npm(&format!(
        "printf '%s' '{LOCK_FIXED}' > '{}'",
        fx.lock().display()
    ));
    let mut w = World::new(&fx);
    w.published = Some(now() - time::Duration::hours(2)); // inside the window
    w.provenance = ProvenanceVerdict::Continuous;
    let mut store = Store::open(&fx.state).unwrap();
    let fs = vec![finding(
        &fx.env,
        "left-pad",
        "1.0.0",
        Tier::T1Kev,
        "1.0.1",
        Relation::Direct,
    )];
    let plan = build_plan(
        &fs,
        std::slice::from_ref(&fx.env),
        Tier::T2Elevated,
        &w,
        now(),
    );
    assert!(matches!(
        plan.actions[0].items[0].gate,
        CooldownDecision::Bypass { .. }
    ));
    save(&store, &plan);
    let fps = vec![plan.fingerprint.clone()];
    // dry run: no bypass row
    apply(
        &mut store,
        &fx.state,
        &plan,
        &fps,
        &opts(&confirm(&plan), true),
        &runner(),
        &w,
    )
    .unwrap();
    assert_eq!(store.count("audit_log").unwrap(), 0);
    let r = apply(
        &mut store,
        &fx.state,
        &plan,
        &fps,
        &opts(&confirm(&plan), false),
        &runner(),
        &w,
    )
    .unwrap();
    assert_eq!(r.bypasses, 1);
    let rows = store.audit_entries().unwrap();
    assert_eq!(rows.iter().filter(|r| r.event == "bypass").count(), 1);
    assert!(rows[0].detail_json.contains("fixed_version_matches_osv"));
    assert_eq!(store.verify_audit_chain().unwrap(), None);
    // append-only
    let c = store.conn();
    assert!(c.execute("UPDATE audit_log SET event = 'x'", []).is_err());
    assert!(c.execute("DELETE FROM audit_log", []).is_err());
    assert_eq!(store.count("audit_log").unwrap(), 2);

    // T2 inside the window is never bypassed
    let fs2 = vec![finding(
        &fx.env,
        "left-pad",
        "1.0.1",
        Tier::T2Elevated,
        "1.0.2",
        Relation::Direct,
    )];
    let p2 = build_plan(
        &fs2,
        std::slice::from_ref(&fx.env),
        Tier::T2Elevated,
        &w,
        now(),
    );
    assert!(p2.actions.is_empty());
}

#[test]
fn audit_chain_detects_tampering_of_raw_rows() {
    let mut store = Store::open_in_memory().unwrap();
    store
        .append_audit("cli", "plan", &serde_json::json!({"a": 1}))
        .unwrap();
    store
        .append_audit("cli", "apply", &serde_json::json!({"b": 2}))
        .unwrap();
    assert_eq!(store.verify_audit_chain().unwrap(), None);
    let rows = store.audit_entries().unwrap();
    assert_eq!(rows[1].prev_hash, rows[0].hash);
    assert_eq!(rows[0].prev_hash, vec![0u8; 32]);
    // a forged row appended with a wrong prev_hash breaks the chain
    store
        .conn()
        .execute(
            "INSERT INTO audit_log(at, actor, event, detail_json, prev_hash, hash) VALUES (1,'cli','apply','{}',x'00',x'01')",
            [],
        )
        .unwrap();
    assert_eq!(store.verify_audit_chain().unwrap(), Some(3));
}
