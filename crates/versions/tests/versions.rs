use pkgw_versions::*;
use std::cmp::Ordering;

fn assert_strictly_increasing(eco: Ecosystem, seq: &[&str]) {
    for w in seq.windows(2) {
        assert_eq!(
            compare(eco, w[0], w[1]).unwrap(),
            Ordering::Less,
            "{} < {}",
            w[0],
            w[1]
        );
        assert_eq!(
            compare(eco, w[1], w[0]).unwrap(),
            Ordering::Greater,
            "{} > {}",
            w[1],
            w[0]
        );
    }
}

#[test]
fn pep440_total_ordering_vectors() {
    // From PEP 440 / pypa/packaging's ordering tests.
    assert_strictly_increasing(
        Ecosystem::PyPI,
        &[
            "1.0.dev456",
            "1.0a1",
            "1.0a2.dev456",
            "1.0a12.dev456",
            "1.0a12",
            "1.0b1.dev456",
            "1.0b2",
            "1.0b2.post345.dev456",
            "1.0b2.post345",
            "1.0b2-346",
            "1.0c1.dev456",
            "1.0c1",
            "1.0rc2",
            "1.0c3",
            "1.0",
            "1.0.post456.dev34",
            "1.0.post456",
            "1.1.dev1",
            "1.2+123abc456",
            "1.2+abc",
            "1.2+abc123",
            "1.2+abc123def",
            "1.2+1234.abc",
            "1.2+123456",
            "1.2.r32+123456",
            "1.2.rev33+123456",
            "1!1.0",
            "1!1.0.post1",
            "2!0.1",
        ],
    );
}

#[test]
fn pep440_normalization_equalities() {
    for (a, b) in [
        ("1.0-RC1", "1.0rc1"),
        ("1.0.0", "1"),
        ("v1.0", "1.0"),
        ("1.0_post1", "1.0.post1"),
        ("1.0-1", "1.0.post1"),
        ("1.0alpha1", "1.0a1"),
        ("1.0.preview2", "1.0rc2"),
        ("0!1.0", "1.0"),
    ] {
        assert_eq!(
            compare(Ecosystem::PyPI, a, b).unwrap(),
            Ordering::Equal,
            "{a} == {b}"
        );
    }
}

#[test]
fn pep440_rejects_garbage() {
    for bad in ["", "not-a-version", "1.0+", "1..0", "french toast"] {
        assert!(Version::parse(Ecosystem::PyPI, bad).is_err(), "{bad:?}");
    }
}

#[test]
fn pep440_specifiers() {
    assert!(pep440_satisfies(">=1.0,<2", "1.5").unwrap());
    assert!(!pep440_satisfies(">=1.0,<2", "2.0").unwrap());
    assert!(pep440_satisfies("~=1.4.2", "1.4.9").unwrap());
    assert!(!pep440_satisfies("~=1.4.2", "1.5.0").unwrap());
    assert!(pep440_satisfies("==1.*", "1.9").unwrap());
    assert!(pep440_satisfies("!=1.5", "1.6").unwrap());
    assert!(
        pep440_satisfies(">0.9", "1!0.1").unwrap(),
        "epochs dominate"
    );
}

#[test]
fn semver_ordering_vectors() {
    // semver.org §11
    assert_strictly_increasing(
        Ecosystem::Npm,
        &[
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.1.0",
            "2.0.0",
        ],
    );
    // build metadata does not affect precedence
    assert_eq!(
        compare(Ecosystem::Npm, "1.0.0+build.1", "1.0.0+build.2").unwrap(),
        Ordering::Equal
    );
}

#[test]
fn npm_ranges_follow_node_semver() {
    let t = |r: &str, v: &str| npm_satisfies(r, v).unwrap();
    assert!(t("^1.2.3", "1.9.0"));
    assert!(!t("^1.2.3", "2.0.0"));
    assert!(t("^0.2.3", "0.2.9"));
    assert!(!t("^0.2.3", "0.3.0"));
    assert!(!t("^0.0.3", "0.0.4"));
    assert!(t("~1.2", "1.2.9"));
    assert!(!t("~1.2", "1.3.0"));
    assert!(t("1.x", "1.99.0"));
    assert!(t("1.2.3 - 2.3.4", "2.3.4"));
    assert!(!t("1.2.3 - 2.3.4", "2.3.5"));
    assert!(t("<1.0.0 || >=2.1.0", "2.1.0"));
    assert!(!t("<1.0.0 || >=2.1.0", "1.5.0"));
    assert!(t("*", "3.0.0"));
    // npm excludes prereleases unless the comparator shares the same [major,minor,patch]
    assert!(!t("^1.2.3", "1.3.0-beta.1"));
    assert!(t("^1.2.3-beta.1", "1.2.3-beta.2"));
}

fn r(kind: RangeType, events: &[(&str, &str)]) -> OsvRange {
    OsvRange {
        kind,
        events: events
            .iter()
            .map(|(k, v)| match *k {
                "introduced" => Event::Introduced(v.to_string()),
                "fixed" => Event::Fixed(v.to_string()),
                "last_affected" => Event::LastAffected(v.to_string()),
                "limit" => Event::Limit(v.to_string()),
                _ => unreachable!(),
            })
            .collect(),
    }
}

#[test]
fn osv_introduced_zero_fixed() {
    let ranges = [r(
        RangeType::Semver,
        &[("introduced", "0"), ("fixed", "4.17.12")],
    )];
    let e = Ecosystem::Npm;
    assert!(is_affected(e, "4.17.11", &ranges, &[]).unwrap());
    assert!(is_affected(e, "0.0.1", &ranges, &[]).unwrap());
    assert!(!is_affected(e, "4.17.12", &ranges, &[]).unwrap());
    assert!(!is_affected(e, "5.0.0", &ranges, &[]).unwrap());
    assert_eq!(
        fixed_version_for(e, "4.17.11", &ranges).unwrap().as_deref(),
        Some("4.17.12")
    );
}

#[test]
fn osv_multiple_intervals_pick_the_closing_fix() {
    // affected [1.0, 1.4.2) and [2.0, 2.1.1)
    let ranges = [r(
        RangeType::Ecosystem,
        &[
            ("introduced", "2.0"),
            ("fixed", "2.1.1"),
            ("introduced", "1.0"),
            ("fixed", "1.4.2"),
        ],
    )];
    let e = Ecosystem::PyPI;
    assert!(is_affected(e, "1.4.1", &ranges, &[]).unwrap());
    assert!(!is_affected(e, "1.4.2", &ranges, &[]).unwrap());
    assert!(!is_affected(e, "1.9", &ranges, &[]).unwrap());
    assert!(is_affected(e, "2.0", &ranges, &[]).unwrap());
    assert!(!is_affected(e, "0.9", &ranges, &[]).unwrap());
    assert_eq!(
        fixed_version_for(e, "1.2", &ranges).unwrap().as_deref(),
        Some("1.4.2")
    );
    assert_eq!(
        fixed_version_for(e, "2.1.0", &ranges).unwrap().as_deref(),
        Some("2.1.1")
    );
    assert_eq!(fixed_version_for(e, "1.9", &ranges).unwrap(), None);
}

#[test]
fn osv_last_affected_has_no_fix() {
    let ranges = [r(
        RangeType::Ecosystem,
        &[("introduced", "1.0"), ("last_affected", "1.3")],
    )];
    let e = Ecosystem::PyPI;
    assert!(is_affected(e, "1.3", &ranges, &[]).unwrap());
    assert!(!is_affected(e, "1.3.post1", &ranges, &[]).unwrap());
    assert_eq!(fixed_version_for(e, "1.2", &ranges).unwrap(), None);
}

#[test]
fn osv_pep440_prerelease_and_epoch_boundaries() {
    let ranges = [r(
        RangeType::Ecosystem,
        &[("introduced", "0"), ("fixed", "2.0rc1")],
    )];
    let e = Ecosystem::PyPI;
    assert!(is_affected(e, "2.0b9", &ranges, &[]).unwrap());
    assert!(!is_affected(e, "2.0rc1", &ranges, &[]).unwrap());
    assert!(!is_affected(e, "2.0", &ranges, &[]).unwrap());
    // epoch 1 sorts after every epoch-0 version
    assert!(!is_affected(e, "1!0.1", &ranges, &[]).unwrap());
}

#[test]
fn osv_explicit_versions_list() {
    let e = Ecosystem::PyPI;
    assert!(is_affected(e, "1.0.0", &[], &["1.0".to_string()]).unwrap());
    assert!(!is_affected(e, "1.0.1", &[], &["1.0".to_string()]).unwrap());
    // MAL- records usually only list versions
    assert!(is_affected(Ecosystem::Npm, "1.0.0", &[], &["1.0.0".to_string()]).unwrap());
}

#[test]
fn osv_git_ranges_are_ignored_not_misread() {
    let ranges = [r(
        RangeType::Git,
        &[
            ("introduced", "0"),
            ("fixed", "a5f9cb52079dc57477c460dbe6ba0f775e14a999"),
        ],
    )];
    assert!(!is_affected(Ecosystem::PyPI, "4.6.2", &ranges, &[]).unwrap());
}

#[test]
fn unparseable_versions_error_instead_of_clean() {
    let ranges = [r(
        RangeType::Semver,
        &[("introduced", "0"), ("fixed", "1.0.0")],
    )];
    assert!(is_affected(Ecosystem::Npm, "github:foo/bar#abc", &ranges, &[]).is_err());
    assert!(is_affected(Ecosystem::PyPI, "garbage!!", &ranges, &[]).is_err());
}

#[test]
fn pep503_normalization() {
    assert_eq!(normalize_name(Ecosystem::PyPI, "Jinja2"), "jinja2");
    assert_eq!(
        normalize_name(Ecosystem::PyPI, "zope.interface"),
        "zope-interface"
    );
    assert_eq!(
        normalize_name(Ecosystem::PyPI, "My__Weird.-Pkg"),
        "my-weird-pkg"
    );
    assert_eq!(normalize_name(Ecosystem::Npm, "@Scope/Pkg"), "@Scope/Pkg");
}

proptest::proptest! {
    #[test]
    fn semver_ordering_is_total_and_antisymmetric(a in (0u32..5, 0u32..5, 0u32..5), b in (0u32..5, 0u32..5, 0u32..5)) {
        let va = format!("{}.{}.{}", a.0, a.1, a.2);
        let vb = format!("{}.{}.{}", b.0, b.1, b.2);
        let ab = compare(Ecosystem::Npm, &va, &vb).unwrap();
        let ba = compare(Ecosystem::Npm, &vb, &va).unwrap();
        proptest::prop_assert_eq!(ab, ba.reverse());
        proptest::prop_assert_eq!(ab, a.cmp(&b));
    }
}
