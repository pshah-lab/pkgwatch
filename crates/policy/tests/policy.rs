use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

use pkgw_model::{Digest, Ecosystem, Tier};
use pkgw_policy::*;
use pkgw_sanitize::Untrusted;
use time::{Duration, OffsetDateTime, macros::datetime};

const NOW: OffsetDateTime = datetime!(2026-06-01 12:00 UTC);

fn u(s: &str) -> Option<Untrusted<String>> {
    Some(Untrusted::new(s.to_owned()))
}

// ───────────────────────── cooldown vs KEV ─────────────────────────

fn good_evidence() -> BypassEvidence {
    BypassEvidence {
        reviewed_osv_fixed_versions: vec!["4.17.21".into()],
        target_advisory_ids: Some(vec!["GHSA-xxxx-yyyy-zzzz".into()]),
    }
}

/// T1, published 1 hour ago (inside the default 3-day window), every bypass check passing.
fn t1_candidate() -> UpdateCandidate {
    UpdateCandidate {
        finding_id: "f-1".into(),
        tier: Tier::T1Kev,
        ecosystem: Ecosystem::Npm,
        target_version: "4.17.21".into(),
        published_at: Some(NOW - Duration::hours(1)),
        provenance: ProvenanceVerdict::Continuous,
        bypass_evidence: Some(good_evidence()),
    }
}

fn eval(c: &UpdateCandidate) -> CooldownDecision {
    evaluate_cooldown(c, &CooldownPolicy::default(), NOW)
}

fn regression() -> ProvenanceVerdict {
    ProvenanceVerdict::Regression(TrustRegression::AttestationsDropped)
}

#[test]
fn t1_bypass_granted_only_when_all_three_checks_pass() {
    let d = eval(&t1_candidate());
    let CooldownDecision::Bypass { bypass, status } = &d else {
        panic!("expected bypass, got {d:?}");
    };
    assert!(matches!(status, CooldownStatus::InWindow { .. }));
    assert!(bypass.checks.all_pass());
    assert_eq!(bypass.finding, "f-1");
    assert_eq!(bypass.target_version, "4.17.21");
    assert!(d.permits_update());
    // the audit row payload names the finding and every check
    let detail = bypass.audit_detail();
    assert_eq!(CooldownBypass::AUDIT_EVENT, "bypass");
    assert_eq!(detail["finding"], "f-1");
    assert_eq!(detail["checks"]["provenance_continuous"], true);
}

fn assert_denied(c: UpdateCandidate, expect: BypassChecks) {
    match eval(&c) {
        CooldownDecision::Wait {
            bypass_checks: Some(got),
            ..
        } => {
            assert_eq!(got, expect);
            assert!(!got.all_pass());
        }
        other => panic!("expected denied bypass (wait), got {other:?}"),
    }
}

const ALL: BypassChecks = BypassChecks {
    fixed_version_matches_osv: true,
    zero_mal_hits: true,
    provenance_continuous: true,
};

#[test]
fn t1_bypass_denied_when_target_is_not_a_reviewed_fixed_version() {
    let mut c = t1_candidate();
    c.target_version = "4.17.22".into();
    assert_denied(
        c,
        BypassChecks {
            fixed_version_matches_osv: false,
            ..ALL
        },
    );
    let mut c = t1_candidate();
    c.bypass_evidence
        .as_mut()
        .unwrap()
        .reviewed_osv_fixed_versions = vec![];
    assert_denied(
        c,
        BypassChecks {
            fixed_version_matches_osv: false,
            ..ALL
        },
    );
    // unparseable reviewed version never matches
    let mut c = t1_candidate();
    c.bypass_evidence
        .as_mut()
        .unwrap()
        .reviewed_osv_fixed_versions = vec!["not a version".into()];
    assert_denied(
        c,
        BypassChecks {
            fixed_version_matches_osv: false,
            ..ALL
        },
    );
}

#[test]
fn t1_bypass_denied_on_mal_hit_or_unchecked_target() {
    let mut c = t1_candidate();
    c.bypass_evidence.as_mut().unwrap().target_advisory_ids =
        Some(vec!["GHSA-1".into(), "MAL-2026-1234".into()]);
    assert_denied(
        c,
        BypassChecks {
            zero_mal_hits: false,
            ..ALL
        },
    );
    let mut c = t1_candidate();
    c.bypass_evidence.as_mut().unwrap().target_advisory_ids = None;
    assert_denied(
        c,
        BypassChecks {
            zero_mal_hits: false,
            ..ALL
        },
    );
}

#[test]
fn t1_bypass_denied_without_continuous_provenance() {
    let mut c = t1_candidate();
    c.provenance = ProvenanceVerdict::NoBaseline;
    assert_denied(
        c,
        BypassChecks {
            provenance_continuous: false,
            ..ALL
        },
    );
    let mut c = t1_candidate();
    c.provenance = ProvenanceVerdict::Unavailable {
        reason: "offline".into(),
    };
    assert_denied(
        c,
        BypassChecks {
            provenance_continuous: false,
            ..ALL
        },
    );
}

#[test]
fn t1_bypass_denied_without_any_evidence() {
    let mut c = t1_candidate();
    c.bypass_evidence = None;
    assert_denied(
        c,
        BypassChecks {
            fixed_version_matches_osv: false,
            zero_mal_hits: false,
            provenance_continuous: true,
        },
    );
}

#[test]
fn regression_hard_blocks_every_tier_even_when_aged() {
    for tier in [Tier::T1Kev, Tier::T2Elevated, Tier::T3Routine] {
        let mut c = t1_candidate();
        c.tier = tier;
        c.provenance = regression();
        c.published_at = Some(NOW - Duration::days(365));
        assert_eq!(
            eval(&c),
            CooldownDecision::Block {
                reason: BlockReason::TrustRegression {
                    regression: TrustRegression::AttestationsDropped
                }
            }
        );
    }
}

#[test]
fn t0_is_always_hard_blocked() {
    let mut c = t1_candidate();
    c.tier = Tier::T0Malware;
    c.published_at = Some(NOW - Duration::days(365));
    assert_eq!(
        eval(&c),
        CooldownDecision::Block {
            reason: BlockReason::Malware
        }
    );
    assert!(!eval(&c).permits_update());
}

#[test]
fn t2_t3_are_never_bypassed() {
    for tier in [Tier::T2Elevated, Tier::T3Routine] {
        let mut c = t1_candidate();
        c.tier = tier;
        assert_eq!(
            eval(&c),
            CooldownDecision::Wait {
                status: CooldownStatus::InWindow {
                    published: NOW - Duration::hours(1),
                    remaining_minutes: 3 * 24 * 60 - 60
                        + if tier == Tier::T3Routine {
                            11 * 24 * 60
                        } else {
                            0
                        },
                },
                bypass_checks: None
            }
        );
    }
}

#[test]
fn windows_per_tier_and_unknown_publish_time_fails_closed() {
    let p = CooldownPolicy::default();
    assert_eq!(p.validate(), Ok(()));
    let mut c = t1_candidate();
    c.tier = Tier::T2Elevated;
    c.published_at = Some(NOW - Duration::days(3));
    assert!(matches!(eval(&c), CooldownDecision::Allow { .. }));
    c.published_at = Some(NOW - Duration::days(3) + Duration::minutes(1));
    assert!(matches!(eval(&c), CooldownDecision::Wait { .. }));
    c.tier = Tier::T3Routine;
    c.published_at = Some(NOW - Duration::days(13));
    assert!(matches!(eval(&c), CooldownDecision::Wait { .. }));
    c.published_at = Some(NOW - Duration::days(14));
    assert!(matches!(eval(&c), CooldownDecision::Allow { .. }));
    // unknown publish time → in-window
    c.tier = Tier::T2Elevated;
    c.published_at = None;
    assert_eq!(
        eval(&c),
        CooldownDecision::Wait {
            status: CooldownStatus::Unknown,
            bypass_checks: None
        }
    );
    // clock skew: published in the future counts as in-window
    c.published_at = Some(NOW + Duration::hours(2));
    assert!(matches!(
        eval(&c),
        CooldownDecision::Wait {
            status: CooldownStatus::InWindow { .. },
            ..
        }
    ));
    // minute-level windows
    let tight = CooldownPolicy {
        t2_minutes: 24 * 60,
        t3_minutes: 24 * 60,
    };
    c.published_at = Some(NOW - Duration::minutes(24 * 60));
    assert!(matches!(
        evaluate_cooldown(&c, &tight, NOW),
        CooldownDecision::Allow { .. }
    ));
}

#[test]
fn policy_validation() {
    let bad = |t2, t3| CooldownPolicy {
        t2_minutes: t2,
        t3_minutes: t3,
    };
    assert!(bad(60, 20_000).validate().is_err());
    assert!(bad(8 * 24 * 60, 20_000).validate().is_err());
    assert!(bad(2 * 24 * 60, 24 * 60).validate().is_err());
    assert!(bad(7 * 24 * 60, 7 * 24 * 60).validate().is_ok());
}

#[test]
fn fixed_version_equality_is_ecosystem_aware() {
    let mut c = t1_candidate();
    c.ecosystem = Ecosystem::PyPI;
    c.target_version = "2.0.0".into();
    c.bypass_evidence
        .as_mut()
        .unwrap()
        .reviewed_osv_fixed_versions = vec!["2.0".into()];
    assert!(matches!(eval(&c), CooldownDecision::Bypass { .. }));
}

#[test]
fn unknown_publish_time_t1_can_still_bypass_when_all_checks_pass() {
    let mut c = t1_candidate();
    c.published_at = None;
    assert!(matches!(
        eval(&c),
        CooldownDecision::Bypass {
            status: CooldownStatus::Unknown,
            ..
        }
    ));
}

/// Exhaustive matrix against an independent oracle.
#[test]
fn cooldown_kev_matrix() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Kind {
        Allow,
        Wait,
        Bypass,
        Block,
    }
    let tiers = [
        Tier::T0Malware,
        Tier::T1Kev,
        Tier::T2Elevated,
        Tier::T3Routine,
    ];
    let ages: [Option<i64>; 3] = [Some(400), Some(1), None]; // days: aged for all tiers, in-window, unknown
    let provs = [
        ProvenanceVerdict::Continuous,
        ProvenanceVerdict::NoBaseline,
        ProvenanceVerdict::Unavailable { reason: "x".into() },
        regression(),
    ];
    let mut n = 0;
    for tier in tiers {
        for age in ages {
            for fixed in [true, false] {
                for mal in [Some(false), Some(true), None] {
                    for prov in &provs {
                        let c = UpdateCandidate {
                            finding_id: "f".into(),
                            tier,
                            ecosystem: Ecosystem::Npm,
                            target_version: "1.2.3".into(),
                            published_at: age.map(|d| NOW - Duration::days(d)),
                            provenance: prov.clone(),
                            bypass_evidence: Some(BypassEvidence {
                                reviewed_osv_fixed_versions: vec![
                                    if fixed { "1.2.3" } else { "1.2.4" }.into(),
                                ],
                                target_advisory_ids: mal
                                    .map(|hit| if hit { vec!["MAL-1".into()] } else { vec![] }),
                            }),
                        };
                        let expect = if tier == Tier::T0Malware || prov.is_regression() {
                            Kind::Block
                        } else if age == Some(400) {
                            Kind::Allow
                        } else if tier != Tier::T1Kev {
                            Kind::Wait
                        } else if fixed && mal == Some(false) && prov.is_continuous() {
                            Kind::Bypass
                        } else {
                            Kind::Wait
                        };
                        let got = match eval(&c) {
                            CooldownDecision::Allow { .. } => Kind::Allow,
                            CooldownDecision::Wait { .. } => Kind::Wait,
                            CooldownDecision::Bypass { .. } => Kind::Bypass,
                            CooldownDecision::Block { .. } => Kind::Block,
                        };
                        assert_eq!(
                            got, expect,
                            "{tier:?} age={age:?} fixed={fixed} mal={mal:?} prov={prov:?}"
                        );
                        n += 1;
                    }
                }
            }
        }
    }
    assert_eq!(n, 4 * 3 * 2 * 3 * 4);
}

// ───────────────────────── provenance ─────────────────────────

fn ident() -> PublisherIdentity {
    PublisherIdentity {
        ecosystem: Ecosystem::Npm,
        source_repo: u("github.com/org/repo"),
        workflow_path: u(".github/workflows/release.yml"),
        issuer: u("https://token.actions.githubusercontent.com"),
        attested: true,
    }
}

#[test]
fn provenance_continuous_and_missing_cases() {
    let b = ident();
    assert_eq!(
        check_provenance(Some(&b), Ok(&ident())),
        ProvenanceVerdict::Continuous
    );
    assert_eq!(
        check_provenance(None, Ok(&ident())),
        ProvenanceVerdict::NoBaseline
    );
    assert!(matches!(
        check_provenance(Some(&b), Err("registry timeout".into())),
        ProvenanceVerdict::Unavailable { .. }
    ));
    let mut other = ident();
    other.ecosystem = Ecosystem::PyPI;
    assert!(matches!(
        check_provenance(Some(&b), Ok(&other)),
        ProvenanceVerdict::Unavailable { .. }
    ));
}

#[test]
fn provenance_regressions() {
    let b = ident();
    let check = |f: &dyn Fn(&mut PublisherIdentity)| {
        let mut c = ident();
        f(&mut c);
        check_provenance(Some(&b), Ok(&c))
    };
    assert_eq!(
        check(&|c| c.attested = false),
        ProvenanceVerdict::Regression(TrustRegression::AttestationsDropped)
    );
    assert_eq!(
        check(&|c| c.source_repo = u("github.com/evil/repo")),
        ProvenanceVerdict::Regression(TrustRegression::RepoChanged {
            from: u("github.com/org/repo"),
            to: u("github.com/evil/repo"),
        })
    );
    assert_eq!(
        check(&|c| c.source_repo = None),
        ProvenanceVerdict::Regression(TrustRegression::RepoChanged {
            from: u("github.com/org/repo"),
            to: None,
        })
    );
    // exact comparison: case change is a change (fail closed)
    assert!(check(&|c| c.source_repo = u("github.com/Org/repo")).is_regression());
    assert!(matches!(
        check(&|c| c.workflow_path = u(".github/workflows/other.yml")),
        ProvenanceVerdict::Regression(TrustRegression::WorkflowChanged { .. })
    ));
    assert!(matches!(
        check(&|c| c.issuer = u("https://evil.example")),
        ProvenanceVerdict::Regression(TrustRegression::IssuerChanged { .. })
    ));
    // several changes: attestation loss is reported first
    assert_eq!(
        check(&|c| {
            c.attested = false;
            c.source_repo = u("x");
        }),
        ProvenanceVerdict::Regression(TrustRegression::AttestationsDropped)
    );
}

#[test]
fn provenance_gains_are_not_regressions_but_prove_no_continuity() {
    // Gaining attestations is not a regression, but an unattested baseline is no continuity
    // evidence either, so it must never read as `Continuous` (which can unlock a KEV bypass).
    let mut b = ident();
    b.attested = false;
    b.workflow_path = None;
    let c = ident();
    assert_eq!(
        check_provenance(Some(&b), Ok(&c)),
        ProvenanceVerdict::NoBaseline
    );
}

#[test]
fn never_attested_baseline_and_candidate_is_not_continuous() {
    let mut b = ident();
    b.attested = false;
    b.source_repo = None;
    b.workflow_path = None;
    b.issuer = None;
    let c = b.clone();
    assert_eq!(
        check_provenance(Some(&b), Ok(&c)),
        ProvenanceVerdict::NoBaseline
    );
}

#[test]
fn regression_text_is_untrusted_and_renders_sanitized() {
    let b = ident();
    let mut c = ident();
    c.source_repo = u("github.com/evil\x1b[2K/repo");
    let v = check_provenance(Some(&b), Ok(&c));
    let dbg = format!("{v:?}");
    assert!(!dbg.contains('\x1b'), "{dbg}");
}

// ───────────────────────── fingerprint ─────────────────────────

fn plan() -> PlanSelection {
    let mut env_set = BTreeMap::new();
    env_set.insert(
        OsString::from("npm_config_ignore_scripts"),
        OsString::from("true"),
    );
    PlanSelection {
        schema_version: 1,
        created_at: NOW,
        tool_versions: BTreeMap::from([("npm".to_owned(), "10.8.2".to_owned())]),
        actions: vec![SelectedAction {
            env_id: "env-1".into(),
            finding_ids: vec!["f-1".into(), "f-2".into()],
            targets: vec![Target {
                ecosystem: Ecosystem::Npm,
                name: "lodash".into(),
                from_version: Some("4.17.20".into()),
                to_version: "4.17.21".into(),
            }],
            commands: vec![CommandSpec {
                program: PathBuf::from("/usr/local/bin/npm"),
                args: vec!["install".into(), "--ignore-scripts".into()],
                env_set,
                env_remove: vec!["NODE_OPTIONS".into()],
                cwd: PathBuf::from("/home/u/proj"),
            }],
            files: vec![
                FileDigest {
                    path: PathBuf::from("/home/u/proj/package.json"),
                    sha256: Some(Digest::of(b"manifest")),
                },
                FileDigest {
                    path: PathBuf::from("/home/u/proj/package-lock.json"),
                    sha256: Some(Digest::of(b"lock")),
                },
            ],
        }],
    }
}

#[test]
fn jcs_canonical_form() {
    let v =
        serde_json::json!({"b": 1, "a": [true, null, "x\n\u{1}"], "\u{e000}": 0, "\u{1F600}": 0});
    // UTF-16 order puts the surrogate pair (U+D83D…) before U+E000; UTF-8 order would not.
    assert_eq!(
        canonical_json(&v),
        "{\"a\":[true,null,\"x\\n\\u0001\"],\"b\":1,\"\u{1F600}\":0,\"\u{e000}\":0}"
    );
}

#[test]
fn fingerprint_is_stable() {
    let a = fingerprint(&plan());
    assert_eq!(a, fingerprint(&plan()));
    assert_eq!(a, fingerprint(&plan().clone()));
    assert_eq!(a.as_hex().len(), 64);
    assert_eq!(
        Fingerprint::parse(&a.as_hex().to_uppercase()),
        Some(a.clone())
    );
    // Golden value: pins the canonical form across builds and platforms (Unix byte encoding).
    #[cfg(unix)]
    assert_eq!(a.as_hex(), GOLDEN);
}

#[cfg(unix)]
const GOLDEN: &str = "f19f6d67ef74723eb818af9d2512f37556b7d46bc28e2c25af524a71a06b7917";

#[test]
fn fingerprint_is_sensitive_to_every_field() {
    let base = fingerprint(&plan());
    type Mutation = Box<dyn Fn(&mut PlanSelection)>;
    let muts: Vec<(&str, Mutation)> = vec![
        ("schema", Box::new(|p| p.schema_version = 2)),
        (
            "created",
            Box::new(|p| p.created_at += Duration::seconds(1)),
        ),
        (
            "toolver",
            Box::new(|p| {
                p.tool_versions.insert("npm".into(), "10.8.3".into());
            }),
        ),
        ("env", Box::new(|p| p.actions[0].env_id = "env-2".into())),
        ("finding", Box::new(|p| p.actions[0].finding_ids.reverse())),
        (
            "target",
            Box::new(|p| p.actions[0].targets[0].to_version = "4.17.22".into()),
        ),
        (
            "from",
            Box::new(|p| p.actions[0].targets[0].from_version = None),
        ),
        (
            "eco",
            Box::new(|p| p.actions[0].targets[0].ecosystem = Ecosystem::PyPI),
        ),
        (
            "program",
            Box::new(|p| p.actions[0].commands[0].program = "/usr/bin/npm".into()),
        ),
        (
            "arg",
            Box::new(|p| p.actions[0].commands[0].args[1] = "--ignore-script".into()),
        ),
        (
            "argorder",
            Box::new(|p| p.actions[0].commands[0].args.reverse()),
        ),
        (
            "envset",
            Box::new(|p| {
                p.actions[0].commands[0]
                    .env_set
                    .insert("A".into(), "1".into());
            }),
        ),
        (
            "envrm",
            Box::new(|p| p.actions[0].commands[0].env_remove.clear()),
        ),
        (
            "cwd",
            Box::new(|p| p.actions[0].commands[0].cwd = "/home/u".into()),
        ),
        (
            "digest",
            Box::new(|p| p.actions[0].files[1].sha256 = Some(Digest::of(b"lock2"))),
        ),
        ("absent", Box::new(|p| p.actions[0].files[1].sha256 = None)),
        (
            "path",
            Box::new(|p| p.actions[0].files[0].path = "/home/u/proj/x.json".into()),
        ),
        ("fileorder", Box::new(|p| p.actions[0].files.reverse())),
        (
            "dupaction",
            Box::new(|p| {
                let a = p.actions[0].clone();
                p.actions.push(a);
            }),
        ),
        ("noaction", Box::new(|p| p.actions.clear())),
    ];
    let mut seen = std::collections::HashSet::new();
    seen.insert(base.clone());
    for (name, m) in muts {
        let mut p = plan();
        m(&mut p);
        let f = fingerprint(&p);
        assert_ne!(f, base, "{name} did not change the fingerprint");
        assert!(seen.insert(f), "{name} collided with another mutation");
    }
}

#[cfg(unix)]
#[test]
fn fingerprint_hashes_non_utf8_args_losslessly() {
    use std::os::unix::ffi::OsStringExt;
    let mut a = plan();
    a.actions[0].commands[0].args[0] = OsString::from_vec(vec![b'i', 0xff]);
    let mut b = plan();
    b.actions[0].commands[0].args[0] = OsString::from_vec(vec![b'i', 0xfe]);
    assert_ne!(fingerprint(&a), fingerprint(&b));
}

#[test]
fn confirmation_prefixes() {
    let a = fingerprint(&plan());
    let mut p2 = plan();
    p2.schema_version = 9;
    let b = fingerprint(&p2);
    let all = [a.clone(), b.clone()];
    let hex = a.as_hex();
    assert_eq!(resolve_confirmation(&hex[..16], &all), Ok(&a));
    assert_eq!(resolve_confirmation(&hex.to_uppercase(), &all), Ok(&a));
    assert_eq!(
        resolve_confirmation(&hex[..15], &all),
        Err(ConfirmError::TooShort)
    );
    assert_eq!(resolve_confirmation("zz", &all), Err(ConfirmError::NotHex));
    assert_eq!(
        resolve_confirmation("0000000000000000", &[]),
        Err(ConfirmError::NoMatch)
    );
    let same_prefix = Fingerprint::parse(&format!("{}{}", &hex[..16], "0".repeat(48))).unwrap();
    assert_eq!(
        resolve_confirmation(&hex[..16], &[a.clone(), same_prefix]),
        Err(ConfirmError::Ambiguous)
    );
}

// ───────────────────────── permission levels ─────────────────────────

#[test]
fn level0_never_grants_mutation() {
    let f = fingerprint(&plan());
    let plans = [f.clone()];
    let l0 = PermissionLevel::L0Monitor;
    assert!(!l0.permits_mutation());
    assert_eq!(
        issue_grant(&l0, &f, NOW, f.as_hex(), &plans, NOW),
        Err(GrantDenied::Level0)
    );
    assert!(!l0.auto_permitted("env-1", &ProvenanceVerdict::Continuous));
}

#[test]
fn grants_require_matching_unexpired_confirmation() {
    let f = fingerprint(&plan());
    let plans = [f.clone()];
    let l1 = PermissionLevel::L1Staged;
    let g = issue_grant(
        &l1,
        &f,
        NOW,
        &f.as_hex()[..16],
        &plans,
        NOW + Duration::minutes(5),
    )
    .unwrap();
    assert_eq!(g.fingerprint(), &f);
    assert_eq!(g.level(), 1);
    assert_eq!(
        issue_grant(
            &l1,
            &f,
            NOW,
            f.as_hex(),
            &plans,
            NOW + Duration::minutes(60)
        ),
        Err(GrantDenied::Confirmation(ConfirmError::Expired))
    );
    let mut other = plan();
    other.schema_version = 7;
    let o = fingerprint(&other);
    assert_eq!(
        issue_grant(&l1, &f, NOW, o.as_hex(), &[f.clone(), o.clone()], NOW),
        Err(GrantDenied::Confirmation(ConfirmError::NoMatch))
    );
}

#[test]
fn level2_is_locked_off() {
    // Unattended auto-update was dropped by design: L2 is refused like L0, whatever its scope.
    let f = fingerprint(&plan());
    let plans = [f.clone()];
    let l2 = PermissionLevel::L2ScopedAuto {
        scope: AutoScope {
            env_ids: ["env-1".to_owned()].into(),
        },
    };
    assert_eq!(l2.number(), 2);
    assert!(!l2.permits_mutation());
    let denied = issue_grant(&l2, &f, NOW, f.as_hex(), &plans, NOW).unwrap_err();
    assert_eq!(denied, GrantDenied::Level2Disabled);
    assert!(
        denied.to_string().contains("disabled by design"),
        "{denied}"
    );
    assert!(!l2.auto_permitted("env-1", &ProvenanceVerdict::Continuous));
    assert!(!l2.auto_permitted("env-2", &ProvenanceVerdict::Continuous));
    assert!(!PermissionLevel::L1Staged.auto_permitted("env-1", &ProvenanceVerdict::Continuous));
    // an old serialized L2 value still decodes, and is still refused
    let v: PermissionLevel = serde_json::from_value(serde_json::json!({
        "level": "l2_scoped_auto", "scope": {"env_ids": ["env-1"]}
    }))
    .unwrap();
    assert_eq!(
        issue_grant(&v, &f, NOW, f.as_hex(), &plans, NOW),
        Err(GrantDenied::Level2Disabled)
    );
}

#[test]
fn tool_flags_are_version_gated_and_sourced() {
    // Every row names its primary source.
    assert!(
        toolflags::VERIFIED_FLAGS
            .iter()
            .all(|f| f.source.starts_with("https://"))
    );
    let names = |m: &str, v: &str, e| -> Vec<&'static str> {
        toolflags::flags_for(m, v, e)
            .iter()
            .map(|f| f.name)
            .collect()
    };
    // Below the first supporting version: nothing. At or above: the flag. Unparseable: nothing.
    assert!(names("uv", "0.11.15", Ecosystem::PyPI).is_empty());
    assert_eq!(
        names("uv", "0.11.16", Ecosystem::PyPI),
        ["UV_MALWARE_CHECK"]
    );
    assert!(names("pip", "25.3", Ecosystem::PyPI).is_empty());
    assert_eq!(
        names("pip", "26.0", Ecosystem::PyPI),
        ["PIP_UPLOADED_PRIOR_TO"]
    );
    assert!(names("npm", "11.9.0", Ecosystem::Npm).is_empty());
    assert_eq!(names("npm", "11.10.0", Ecosystem::Npm), ["min-release-age"]);
    assert!(names("pnpm", "10.15.0", Ecosystem::Npm).is_empty());
    assert_eq!(
        names("pnpm", "10.16.0", Ecosystem::Npm),
        ["minimumReleaseAge"]
    );
    assert!(names("npm", "not-a-version", Ecosystem::Npm).is_empty());
    assert!(names("yarn", "99.0.0", Ecosystem::Npm).is_empty());
}
