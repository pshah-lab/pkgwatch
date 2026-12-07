//! Pure ladder and edit tests (no I/O).

use pkgw_model::{Ecosystem, FixAssessment, Manager};
use pkgw_remediate::edits::*;
use pkgw_remediate::ladder::*;

fn base(manager: Manager, eco: Ecosystem) -> LadderInput {
    LadderInput {
        ecosystem: eco,
        manager,
        child: "minimist".into(),
        current: "1.2.5".into(),
        target: "1.2.6".into(),
        direct: false,
        parent: Some(ParentRef {
            name: "mkdirp".into(),
            version: "0.5.5".into(),
            is_direct: true,
        }),
        parent_range_for_child: None,
        parent_releases: vec![],
        overrides: OverrideSupport::default(),
        comment: "CVE-2021-44906".into(),
    }
}

#[test]
fn step0_direct_dependency_upgrades_itself() {
    let mut i = base(Manager::Npm, Ecosystem::Npm);
    i.direct = true;
    i.parent = None;
    assert_eq!(
        decide(&i),
        LadderStep::DirectUpgrade {
            package: "minimist".into(),
            from: "1.2.5".into(),
            to: "1.2.6".into()
        }
    );
}

#[test]
fn step1_upgrades_the_direct_parent_to_the_lowest_compatible_release() {
    let mut i = base(Manager::Npm, Ecosystem::Npm);
    i.parent_releases = vec![
        ParentRelease {
            version: "1.0.0".into(), // major jump: never chosen
            child_range: Some("^1.2.6".into()),
        },
        ParentRelease {
            version: "0.5.7".into(),
            child_range: Some("^1.2.6".into()),
        },
        ParentRelease {
            version: "0.5.6".into(),
            child_range: Some("^1.2.6".into()),
        },
        ParentRelease {
            version: "0.5.5".into(), // not newer
            child_range: Some("^1.2.6".into()),
        },
    ];
    i.parent_range_for_child = Some("^1.2.5".into());
    match decide(&i) {
        LadderStep::UpgradeParent {
            parent, parent_to, ..
        } => {
            assert_eq!(parent, "mkdirp");
            assert_eq!(parent_to, "0.5.6");
        }
        s => panic!("{s:?}"),
    }
    // a release whose range rejects the fix is skipped → falls to step 2
    i.parent_releases = vec![ParentRelease {
        version: "0.5.6".into(),
        child_range: Some("~1.2.5 <1.2.6".into()),
    }];
    assert_eq!(decide(&i).number(), 2);
}

#[test]
fn step2_in_range_refresh() {
    let mut i = base(Manager::Npm, Ecosystem::Npm);
    i.parent_range_for_child = Some("^1.2.5".into());
    assert!(matches!(decide(&i), LadderStep::InRangeRefresh { .. }));
}

#[test]
fn step3_scoped_overrides_per_manager() {
    let mut i = base(Manager::Npm, Ecosystem::Npm);
    i.parent_range_for_child = Some("1.2.5".into()); // excludes the fix
    i.overrides.npm_overrides = true;
    match decide(&i) {
        LadderStep::ScopedOverride {
            mechanism, parent, ..
        } => {
            assert_eq!(mechanism, OverrideMechanism::NpmOverrides);
            assert_eq!(parent.as_deref(), Some("mkdirp"));
        }
        s => panic!("{s:?}"),
    }
    let mut p = base(Manager::Pnpm, Ecosystem::Npm);
    p.overrides.pnpm_overrides = true;
    assert!(matches!(
        decide(&p),
        LadderStep::ScopedOverride {
            mechanism: OverrideMechanism::PnpmOverrides,
            ..
        }
    ));
    let mut u = base(Manager::Uv, Ecosystem::PyPI);
    u.child = "jinja2".into();
    u.current = "3.1.2".into();
    u.target = "3.1.4".into();
    u.overrides.uv_dependencies = true;
    assert!(matches!(
        decide(&u),
        LadderStep::ScopedOverride {
            mechanism: OverrideMechanism::UvConstraintDependencies,
            ..
        }
    ));
    u.parent_range_for_child = Some("<3.1.3".into());
    assert!(matches!(
        decide(&u),
        LadderStep::ScopedOverride {
            mechanism: OverrideMechanism::UvOverrideDependencies,
            ..
        }
    ));
}

#[test]
fn step4_defers_major_jumps_and_dead_ends() {
    let mut i = base(Manager::Npm, Ecosystem::Npm);
    i.target = "2.0.0".into();
    assert!(matches!(
        decide(&i),
        LadderStep::Deferred {
            why: DeferReason::MajorJump { .. }
        }
    ));
    let mut d = base(Manager::Npm, Ecosystem::Npm);
    d.direct = true;
    d.current = "0.2.1".into();
    d.target = "0.3.0".into(); // npm 0.x minor is breaking
    assert_eq!(decide(&d).number(), 4);
    let n = base(Manager::Npm, Ecosystem::Npm); // no override support, no range
    assert!(matches!(
        decide(&n),
        LadderStep::Deferred {
            why: DeferReason::NoSafeStep { .. }
        }
    ));
    assert!(is_major_jump(Ecosystem::PyPI, "1!1.0", "1.1"));
    assert!(is_major_jump(Ecosystem::PyPI, "garbage", "1.0"));
    assert!(!is_major_jump(Ecosystem::PyPI, "3.1.2", "3.2.0"));
}

#[test]
fn chained_fixes_are_walked_forward() {
    let f1 = FixAssessment::Fixed {
        version: "1.2.6".into(),
        chain_checked: true,
    };
    let f2 = FixAssessment::Fixed {
        version: "1.2.7".into(),
        chain_checked: true,
    };
    // max across findings, then 1.2.7 is itself affected (fixed in 1.2.9), 1.2.9 clean
    let check = |v: &str| -> Option<VersionCheck> {
        Some(match v {
            "1.2.7" => vec![("GHSA-chain".into(), Some("1.2.9".into()))],
            _ => vec![],
        })
    };
    assert_eq!(
        resolve_target(Ecosystem::Npm, "1.2.5", &[&f1, &f2], &check),
        Ok("1.2.9".into())
    );
    // a chained advisory with no fix → defer
    let dead = |_: &str| -> Option<VersionCheck> { Some(vec![("GHSA-nofix".into(), None)]) };
    assert_eq!(
        resolve_target(Ecosystem::Npm, "1.2.5", &[&f1], &dead),
        Err(DeferReason::ChainUnresolved {
            via: vec!["GHSA-nofix".into()]
        })
    );
    // cannot evaluate → never assume clean
    assert_eq!(
        resolve_target(Ecosystem::Npm, "1.2.5", &[&f1], &|_| None),
        Err(DeferReason::FixUnknown)
    );
    assert_eq!(
        resolve_target(Ecosystem::Npm, "1.2.5", &[&FixAssessment::NoFix], &check),
        Err(DeferReason::NoFix)
    );
    let after = FixAssessment::FixedAfterChain {
        first_fix: "1.2.6".into(),
        version: None,
        via: vec!["X".into()],
    };
    assert!(matches!(
        resolve_target(Ecosystem::Npm, "1.2.5", &[&after], &check),
        Err(DeferReason::ChainUnresolved { .. })
    ));
}

// ───────────────────────── edits ─────────────────────────

const PKG: &str =
    "{\n  \"name\": \"app\",\n  \"dependencies\": {\n    \"mkdirp\": \"^0.5.5\"\n  }\n}\n";

#[test]
fn npm_override_is_inserted_surgically() {
    let new = npm_override(PKG, "mkdirp", "minimist", "1.2.6").unwrap();
    assert!(
        new.starts_with("{\n  \"name\": \"app\",\n  \"dependencies\""),
        "{new}"
    );
    let v: serde_json::Value = serde_json::from_str(&new).unwrap();
    assert_eq!(v["overrides"]["mkdirp"]["minimist"], "1.2.6");
    assert_eq!(v["dependencies"]["mkdirp"], "^0.5.5");
    // existing overrides object: merged; existing parent object: merged
    let with = npm_override(&new, "other", "x", "1.0.0").unwrap();
    let v: serde_json::Value = serde_json::from_str(&with).unwrap();
    assert_eq!(v["overrides"]["other"]["x"], "1.0.0");
    assert_eq!(v["overrides"]["mkdirp"]["minimist"], "1.2.6");
    let more = npm_override(&new, "mkdirp", "y", "2.0.0").unwrap();
    let v: serde_json::Value = serde_json::from_str(&more).unwrap();
    assert_eq!(v["overrides"]["mkdirp"]["y"], "2.0.0");
    // conflict
    assert!(matches!(
        npm_override(&new, "mkdirp", "minimist", "1.2.7"),
        Err(EditError::Conflict(_))
    ));
    let diff = preview_diff("package.json", PKG, &new);
    assert!(diff.contains("+  \"overrides\""), "{diff}");
    let removed: Vec<&str> = diff
        .lines()
        .filter(|l| l.starts_with('-') && !l.starts_with("---"))
        .collect();
    assert_eq!(removed, ["-  }"], "only the comma line changes: {diff}");
}

#[test]
fn pnpm_override_only_where_the_field_exists() {
    assert!(pnpm_override(PKG, "a", "b", "1.0.0").is_err());
    let pkg = "{\"pnpm\": {\"overrides\": {}}, \"name\": \"x\"}";
    let new = pnpm_override(pkg, "a", "b", "1.0.1").unwrap();
    let v: serde_json::Value = serde_json::from_str(&new).unwrap();
    assert_eq!(v["pnpm"]["overrides"]["a>b"], "1.0.1");
    assert!(matches!(
        pnpm_override(&new, "a", "b", "1.0.2"),
        Err(EditError::Conflict(_))
    ));
}

#[test]
fn uv_constraint_with_cve_comment() {
    let py = "[project]\nname = \"app\"\ndependencies = [\"flask\"]\n";
    let new = uv_dependency_entry(
        py,
        "constraint-dependencies",
        "jinja2",
        "jinja2>=3.1.4",
        "CVE-2024-34064\n[evil]",
    )
    .unwrap();
    assert!(new.starts_with(py));
    assert!(
        new.contains(
            "[tool.uv]\nconstraint-dependencies = [\n    \"jinja2>=3.1.4\", # CVE-2024-34064evil\n]"
        ),
        "{new}"
    );
    // existing table and key
    let py2 = "[tool.uv]\nconstraint-dependencies = [\"grpcio<1.65\"]\n\n[other]\nx = 1\n";
    let new2 = uv_dependency_entry(
        py2,
        "constraint-dependencies",
        "jinja2",
        "jinja2>=3.1.4",
        "CVE-1",
    )
    .unwrap();
    let t: toml::Table = new2.parse().unwrap();
    let arr = t["tool"]["uv"]["constraint-dependencies"]
        .as_array()
        .unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(t["other"]["x"].as_integer(), Some(1));
    // existing table without the key
    let py3 = "[tool.uv]\ndev-dependencies = []\n";
    let new3 = uv_dependency_entry(
        py3,
        "override-dependencies",
        "jinja2",
        "jinja2>=3.1.4",
        "CVE-1",
    )
    .unwrap();
    let t: toml::Table = new3.parse().unwrap();
    assert!(t["tool"]["uv"]["override-dependencies"].is_array());
    // conflict on an existing entry for the same (normalised) package
    assert!(matches!(
        uv_dependency_entry(
            &new2,
            "constraint-dependencies",
            "Jinja2",
            "Jinja2>=3.1.5",
            "CVE-1"
        ),
        Err(EditError::Conflict(_))
    ));
}

#[test]
fn requirements_pin_is_exact() {
    let r = "flask==3.0.0\nJinja2==3.1.2 ; python_version>'3'\n# comment\n";
    let new = requirements_pin(r, "jinja2", "3.1.2", "3.1.4").unwrap();
    assert_eq!(
        new,
        "flask==3.0.0\nJinja2==3.1.4 ; python_version>'3'\n# comment\n"
    );
    assert!(requirements_pin(r, "jinja2", "3.1.1", "3.1.4").is_err());
    assert!(requirements_pin("jinja2>=3\n", "jinja2", "3", "3.1.4").is_err());
    assert!(
        requirements_pin(
            "jinja2==3.1.2 --hash=sha256:ab\n",
            "jinja2",
            "3.1.2",
            "3.1.4"
        )
        .is_err()
    );
}
