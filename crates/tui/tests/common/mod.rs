//! Hand-written fixtures (no real package managers, no network, no store).
#![allow(dead_code)]

use std::collections::BTreeMap;

use pkgw_model::*;
use pkgw_policy::{CooldownDecision, CooldownStatus, Fingerprint};
use pkgw_remediate::ladder::{DeferReason, LadderStep};
use pkgw_remediate::plan::*;
use pkgw_tui::*;
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// ESC [2K (erase line), CR, OSC 8 hyperlink, OSC 52 clipboard write, raw C1 CSI/NEL/OSC, BEL,
/// bidi override and a zero-width space.
pub const HOSTILE: &str = "evil\x1b[2K\rpwn\x1b]8;;https://x.test/\x07link\x1b]8;;\x07\
\x1b]52;c;ZWNobyBoaQ==\x07\u{9b}31m\u{85}\u{9d}0;t\x07\u{202e}rev\u{200b}end";

pub fn key(c: KeyCode) -> KeyEvent {
    KeyEvent::new(c, KeyModifiers::NONE)
}
pub fn ch(c: char) -> KeyEvent {
    key(KeyCode::Char(c))
}

pub fn now() -> Timestamp {
    Timestamp::now_utc()
}

pub fn env(kind: EnvKind, manager: Manager, path: &str) -> Environment {
    Environment::new(kind, manager, NativePath(path.into()))
}

pub fn finding(
    e: &Environment,
    id: &str,
    name: &str,
    ver: &str,
    tier: Tier,
    canonical: &str,
) -> Finding {
    Finding {
        id: id.into(),
        package: InstalledPackage {
            env: e.id.clone(),
            key: PackageKey::new(Ecosystem::Npm, name, ver),
            relation: if tier == Tier::T2Elevated {
                Relation::Direct
            } else {
                Relation::Transitive {
                    paths: vec![vec![ChainLink {
                        name: "mkdirp".into(),
                        version: "0.5.5".into(),
                    }]],
                }
            },
            evidence: Evidence::PackageJson {
                path: NativePath(
                    format!("{}/node_modules/{name}/package.json", e.path.render()).into(),
                ),
            },
            origin: RegistryOrigin::Public,
        },
        group: AdvisoryGroup {
            canonical: canonical.into(),
            records: vec![canonical.into()],
            ids: vec![canonical.into(), "GHSA-aaaa-bbbb-cccc".into()],
            cves: vec![],
            is_malware: tier == Tier::T0Malware,
            summary: format!("summary for {name}").into(),
        },
        tier,
        reason: TierReason::Routine,
        signals: Signals {
            malware: tier == Tier::T0Malware,
            kev: (tier == Tier::T1Kev).then(|| KevEntry {
                cve: canonical.into(),
                date_added: "2026-01-02".into(),
                due_date: None,
                known_ransomware: None,
            }),
            epss: Some(EpssScore {
                cve: canonical.into(),
                probability: 0.42,
                percentile: 0.9,
                model_version: "v-test".into(),
                score_date: "2026-01-01".into(),
            }),
            cvss: None,
            direct: tier == Tier::T2Elevated,
            kev_data_available: true,
            epss_data_available: true,
        },
        fix: FixAssessment::Fixed {
            version: "9.9.9".into(),
            chain_checked: true,
        },
        provenance: GateState::NotEvaluated,
        cooldown: GateState::NotEvaluated,
    }
}

fn aged() -> CooldownDecision {
    CooldownDecision::Allow {
        status: CooldownStatus::Aged {
            published: now() - time::Duration::days(30),
            age_minutes: 30 * 1440,
        },
    }
}

pub fn action(
    e: &Environment,
    f: &Finding,
    pkg: &str,
    extra_arg: &str,
    preview: &str,
) -> PlannedAction {
    let target = TargetDoc {
        ecosystem: Ecosystem::Npm,
        name: pkg.into(),
        from_version: Some("1.0.0".into()),
        to_version: "1.0.1".into(),
    };
    PlannedAction {
        env_id: e.id.0.clone(),
        env_path: e.path.clone(),
        manager: e.manager,
        tier: f.tier,
        finding_ids: vec![f.id.clone()],
        targets: vec![target.clone()],
        items: vec![ActionItem {
            finding_ids: vec![f.id.clone()],
            tier: f.tier,
            package: pkg.into(),
            version: "1.0.0".into(),
            step: LadderStep::DirectUpgrade {
                package: pkg.into(),
                from: "1.0.0".into(),
                to: "1.0.1".into(),
            },
            gate: aged(),
            gate_subject: target,
            osv_fixed_versions: vec!["1.0.1".into()],
            post_check: PostCheck {
                ecosystem: Ecosystem::Npm,
                manager: e.manager,
                lockfile: NativePath(format!("{}/package-lock.json", e.path.render()).into()),
                package: pkg.into(),
                min_version: "1.0.1".into(),
            },
        }],
        commands: vec![WireCommand {
            program: NativePath("/usr/bin/npm".into()),
            args: vec![
                NativePath("install".into()),
                NativePath("--ignore-scripts".into()),
                NativePath(extra_arg.into()),
            ],
            env_set: vec![],
            env_remove: vec![],
            cwd: e.path.clone(),
        }],
        edits: vec![EditDoc {
            path: NativePath(format!("{}/package.json", e.path.render()).into()),
            new_contents: String::new(),
            sha256: Digest::of(b"").0,
            preview: pkgw_remediate::edits::preview_diff(
                "package.json",
                "{\n  \"a\": 1\n}",
                preview,
            ),
        }],
        guards: vec![],
    }
}

pub fn plan(
    actions: Vec<PlannedAction>,
    deferred: Vec<DeferredItem>,
    blocked: Vec<BlockedItem>,
) -> PlanDoc {
    let mut p = PlanDoc {
        schema_version: PLAN_SCHEMA_VERSION,
        created_at_unix_ns: now().unix_timestamp_nanos().to_string(),
        tool_versions: BTreeMap::new(),
        actions,
        deferred,
        blocked,
        fingerprint: Fingerprint::parse(&"0".repeat(64)).unwrap(),
    };
    p.fingerprint = p.compute_fingerprint();
    p
}

/// A populated dashboard. With `hostile`, every untrusted field carries [`HOSTILE`].
pub fn dashboard(hostile: bool) -> Dashboard {
    let h = |s: &str| {
        if hostile {
            format!("{s}{HOSTILE}")
        } else {
            s.to_owned()
        }
    };
    let proj = env(EnvKind::NpmProject, Manager::Npm, &h("/home/u/proj"));
    let other = env(EnvKind::NpmProject, Manager::Npm, &h("/home/u/other"));
    let mut tool = env(
        EnvKind::UvTool {
            tool: h("ruff").into(),
        },
        Manager::Uv,
        &h("/home/u/.local/share/uv/tools/ruff"),
    );
    tool.startup_hooks.push(StartupHook {
        path: NativePath(h("/x/evil.pth").into()),
        kind: StartupHookKind::Pth,
        owner: None,
        executes_code: true,
    });
    let old_node = env(
        EnvKind::NpmGlobal {
            runtime: RuntimeRef {
                source: RuntimeSource::Nvm,
                version: Some(h("v18.0.0").into()),
                root: NativePath("/home/u/.nvm/versions/node/v18.0.0".into()),
            },
            active: false,
        },
        Manager::Npm,
        &h("/home/u/.nvm/versions/node/v18.0.0/lib/node_modules"),
    );
    let mut mal = finding(
        &proj,
        "f-mal",
        &h("evil-pkg"),
        &h("6.6.6"),
        Tier::T0Malware,
        &h("MAL-2026-1"),
    );
    mal.group.summary = h("malicious install script").into();
    let kev = finding(
        &other,
        "f-kev",
        &h("left-pad"),
        &h("1.0.0"),
        Tier::T1Kev,
        &h("CVE-2026-0001"),
    );
    let elev = finding(
        &other,
        "f-elev",
        &h("minimist"),
        "1.2.5",
        Tier::T2Elevated,
        "CVE-2026-0002",
    );
    let routine = finding(
        &tool,
        "f-rt",
        "lodash",
        "4.17.0",
        Tier::T3Routine,
        "CVE-2026-0003",
    );
    let a1 = action(
        &other,
        &kev,
        &h("left-pad"),
        &h("left-pad@1.0.1"),
        &h("{\n  \"a\": 2\n}"),
    );
    let deferred = DeferredItem {
        env_id: other.id.0.clone(),
        finding_ids: vec![elev.id.clone()],
        tier: Tier::T2Elevated,
        package: h("minimist").into(),
        version: "1.2.5".into(),
        step: LadderStep::Deferred {
            why: DeferReason::GatesNotMet {
                decision: CooldownDecision::Wait {
                    status: CooldownStatus::InWindow {
                        published: now(),
                        remaining_minutes: 600,
                    },
                    bypass_checks: None,
                },
            },
        },
        gate_subject: None,
    };
    let blocked = BlockedItem {
        env_id: proj.id.0.clone(),
        finding_ids: vec![mal.id.clone()],
        package: h("evil-pkg").into(),
        version: h("6.6.6").into(),
        advisories: vec![h("MAL-2026-1").into()],
    };
    let mut ok_env = env(EnvKind::NpmProject, Manager::Npm, &h("/home/u/clean"));
    ok_env.lockfile = None;
    let a2 = action(
        &ok_env,
        &routine,
        "lodash",
        "lodash@4.17.21",
        "{\n  \"b\": 1\n}",
    );
    Dashboard {
        scan: Some(ScanInfo {
            id: 7,
            started_at: 1_700_000_000_000,
            finished_at: Some(1_700_000_060_000),
            mode: "offline".into(),
            outcome: Some("complete".into()),
        }),
        findings: vec![routine, kev, mal, elev],
        environments: vec![proj, other, tool, old_node, ok_env],
        gaps: vec![CoverageGap {
            path: NativePath(h("/home/u/secret").into()),
            reason: GapReason::UnsupportedLockVersion {
                found: h("13.0").into(),
            },
            os_error: None,
            detail: h("detail").into(),
        }],
        status_counts: vec![("affected".into(), 4), ("clean".into(), 100)],
        feeds: vec![
            FeedInfo {
                name: "KEV".into(),
                last_success: Some(1_700_000_000_000),
                model_version: None,
            },
            FeedInfo {
                name: "EPSS".into(),
                last_success: None,
                model_version: Some(h("v2026")),
            },
        ],
        db_schema: Some(2),
        audit_broken_at: None,
        audit: vec![
            AuditEntry {
                seq: 1,
                at: 1_700_000_100_000,
                actor: "cli".into(),
                event: "apply".into(),
                detail_json: h("{\"snapshot_id\":\"01J\"}"),
            },
            AuditEntry {
                seq: 2,
                at: 1_700_000_200_000,
                actor: "interactive".into(),
                event: "bypass".into(),
                detail_json: h("{\"finding\":\"f-kev\"}"),
            },
        ],
        snapshots: vec![
            SnapshotInfo {
                id: h("01JSNAPCOMMITTED"),
                plan_fingerprint: "ab".repeat(32),
                env_id: h("env-x"),
                state: "committed".into(),
                created_at: 1_700_000_100_000,
            },
            SnapshotInfo {
                id: h("01JSNAPROLLEDBACK"),
                plan_fingerprint: "cd".repeat(32),
                env_id: "nope".into(),
                state: "rolled_back".into(),
                created_at: 1_700_000_000_000,
            },
        ],
        queue: Some(plan(vec![a1, a2], vec![deferred], vec![blocked])),
        warnings: vec![h("EPSS data has never been synced")],
        offline: true,
        proposals: vec![],
    }
}

pub fn render(app: &App, w: u16, h: u16) -> ratatui::buffer::Buffer {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    t.draw(|f| pkgw_tui::view::draw(f, app)).unwrap();
    t.backend().buffer().clone()
}

pub fn text(b: &ratatui::buffer::Buffer) -> String {
    let mut s = String::new();
    for y in 0..b.area.height {
        for x in 0..b.area.width {
            s.push_str(b[(x, y)].symbol());
        }
        s.push('\n');
    }
    s
}

/// Recording fake host. `fail` makes every call return an error carrying hostile text.
#[derive(Default)]
pub struct FakeHost {
    pub calls: Vec<String>,
    pub dash: Dashboard,
    pub staged: Option<PlanDoc>,
    pub fail: bool,
}

impl Host for FakeHost {
    fn load(&mut self) -> anyhow::Result<Dashboard> {
        self.calls.push("load".into());
        Ok(self.dash.clone())
    }
    fn rescan(&mut self) -> anyhow::Result<String> {
        self.calls.push("rescan".into());
        if self.fail {
            anyhow::bail!("network down {HOSTILE}");
        }
        Ok("Scan finished".into())
    }
    fn stage(&mut self, env_ids: &std::collections::BTreeSet<String>) -> anyhow::Result<PlanDoc> {
        self.calls.push(format!(
            "stage {}",
            env_ids.iter().cloned().collect::<Vec<_>>().join(",")
        ));
        if self.fail {
            anyhow::bail!("no scan {HOSTILE}");
        }
        Ok(self.staged.clone().unwrap())
    }
    fn refresh_proposal(&mut self, id: i64) -> anyhow::Result<PlanDoc> {
        self.calls.push(format!("refresh {id}"));
        if self.fail {
            anyhow::bail!("refresh failed {HOSTILE}");
        }
        Ok(self.staged.clone().unwrap())
    }
    fn apply(&mut self, confirmation: &str, dry_run: bool) -> anyhow::Result<String> {
        self.calls
            .push(format!("apply {confirmation} dry={dry_run}"));
        if self.fail {
            anyhow::bail!("gate failed {HOSTILE}");
        }
        Ok("Applied".into())
    }
    fn rollback(&mut self, snapshot_id: &str) -> anyhow::Result<String> {
        self.calls.push(format!("rollback {snapshot_id}"));
        Ok("restored".into())
    }
}
