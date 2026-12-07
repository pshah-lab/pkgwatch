use std::collections::BTreeSet;

use pkgw_discovery::lockfiles::{self, pnpm::PnpmError};
use pkgw_model::*;

fn fixture(rel: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/lockfiles")
        .join(rel);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

type Row = (PackageKey, Relation, RegistryOrigin, String);

fn find<'a>(rows: &'a [Row], name: &str, version: &str) -> &'a Row {
    rows.iter()
        .find(|r| r.0.name.as_logic_str() == name && r.0.version.as_logic_str() == version)
        .unwrap_or_else(|| {
            panic!(
                "{name}@{version} not found in {:?}",
                rows.iter()
                    .map(|r| (&r.0.name, &r.0.version))
                    .collect::<Vec<_>>()
            )
        })
}

fn chain_names(rel: &Relation) -> Vec<Vec<String>> {
    match rel {
        Relation::Transitive { paths } => paths
            .iter()
            .map(|p| p.iter().map(|l| l.name.as_logic_str().to_owned()).collect())
            .collect(),
        other => panic!("expected transitive, got {other:?}"),
    }
}

#[test]
fn npm_v3_real_lockfile() {
    let p = lockfiles::npm::parse(&fixture("npm/v3-basic.package-lock.json"), None).unwrap();
    assert_eq!(
        p.format,
        LockFormat::NpmPackageLock {
            lockfile_version: 3
        }
    );
    assert_eq!(p.packages.len(), 5);
    let lodash = find(&p.packages, "lodash", "4.17.11");
    assert_eq!(lodash.1, Relation::Direct);
    assert_eq!(lodash.2, RegistryOrigin::Public);
    // mkdirp (dev, direct) → minimist; minimist is also direct, so it stays Direct
    assert_eq!(find(&p.packages, "minimist", "1.2.5").1, Relation::Direct);
    // undici-types only via @types/node
    assert_eq!(
        chain_names(&find(&p.packages, "undici-types", "5.26.5").1),
        vec![vec!["@types/node".to_string()]]
    );
}

#[test]
fn npm_v3_workspace_links_are_followed_not_reported() {
    let p = lockfiles::npm::parse(&fixture("npm/v3-workspace.package-lock.json"), None).unwrap();
    let names: BTreeSet<_> = p
        .packages
        .iter()
        .map(|r| r.0.name.as_logic_str().to_owned())
        .collect();
    assert!(
        !names.contains("@ws/a"),
        "workspace link must not be reported as a registry package: {names:?}"
    );
    // mkdirp is a direct dependency of workspace member packages/a
    assert_eq!(find(&p.packages, "mkdirp", "0.5.5").1, Relation::Direct);
    assert_eq!(find(&p.packages, "minimist", "1.2.5").1, Relation::Direct);
}

#[test]
fn npm_v1_nested_aliases_and_git() {
    let direct: BTreeSet<String> = ["lodash", "minimist", "mkdirp", "my-alias", "gitdep"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let p =
        lockfiles::npm::parse(&fixture("npm/v1-basic.package-lock.json"), Some(&direct)).unwrap();
    assert_eq!(
        p.format,
        LockFormat::NpmPackageLock {
            lockfile_version: 1
        }
    );
    assert_eq!(find(&p.packages, "lodash", "4.17.11").1, Relation::Direct);
    // nested copy under mkdirp is transitive and a distinct version
    assert!(matches!(
        find(&p.packages, "minimist", "1.2.0").1,
        Relation::Transitive { .. }
    ));
    // alias resolves to the real registry package
    assert_eq!(
        find(&p.packages, "left-pad", "1.3.0").2,
        RegistryOrigin::Public
    );
    // git dependency is never sent to OSV
    let git = p
        .packages
        .iter()
        .find(|r| r.0.name.as_logic_str() == "gitdep")
        .unwrap();
    assert!(!git.2.may_query_osv());
}

#[test]
fn pnpm_v9_real_lockfile() {
    let p = lockfiles::pnpm::parse(&fixture("pnpm/v9-basic.pnpm-lock.yaml"))
        .ok()
        .unwrap();
    assert_eq!(
        p.format,
        LockFormat::PnpmLock {
            lockfile_version: "9.0".into()
        }
    );
    assert_eq!(p.packages.len(), 5);
    assert_eq!(find(&p.packages, "lodash", "4.17.11").1, Relation::Direct);
    assert_eq!(
        find(&p.packages, "@types/node", "20.11.0").1,
        Relation::Direct
    );
    assert_eq!(
        chain_names(&find(&p.packages, "undici-types", "5.26.5").1),
        vec![vec!["@types/node".to_string()]]
    );
}

#[test]
fn pnpm_v6_single_project_private_and_links() {
    let p = lockfiles::pnpm::parse(&fixture("pnpm/v6-basic.pnpm-lock.yaml"))
        .ok()
        .unwrap();
    assert_eq!(p.packages.len(), 4, "link: deps are not packages");
    let secret = find(&p.packages, "@internal/secret-lib", "2.0.1");
    assert_eq!(secret.1, Relation::Direct);
    assert!(
        !secret.2.may_query_osv(),
        "private tarball host must never reach OSV"
    );
    assert_eq!(find(&p.packages, "mkdirp", "0.5.5").1, Relation::Direct);
}

#[test]
fn pnpm_unknown_versions_are_gaps_not_guesses() {
    for v in ["5.4", "13.0", "'13.0'"] {
        let text = format!("lockfileVersion: {v}\n");
        assert!(
            matches!(
                lockfiles::pnpm::parse(&text),
                Err(PnpmError::Unsupported(_))
            ),
            "{v}"
        );
    }
    assert!(matches!(
        lockfiles::pnpm::parse("lockfileVersion: [\n"),
        Err(PnpmError::Parse(_))
    ));
}

#[test]
fn pnpm_key_splitting() {
    use lockfiles::pnpm::split_key;
    assert_eq!(split_key("/lodash@4.17.11"), Some(("lodash", "4.17.11")));
    assert_eq!(
        split_key("@types/node@20.11.0"),
        Some(("@types/node", "20.11.0"))
    );
    assert_eq!(
        split_key("/react-dom@18.2.0(react@18.2.0)"),
        Some(("react-dom", "18.2.0"))
    );
    assert_eq!(
        split_key("@scope/x@1.0.0(@types/react@18.0.0)(react@18.2.0)"),
        Some(("@scope/x", "1.0.0"))
    );
    assert_eq!(split_key("nover"), None);
}

#[test]
fn uv_lock_real_file() {
    let p = lockfiles::uv::parse(&fixture("uv/basic.uv.lock")).unwrap();
    assert!(matches!(p.format, LockFormat::UvLock { version: 1 }));
    let names: BTreeSet<_> = p
        .packages
        .iter()
        .map(|r| r.0.normalized.as_logic_str().to_owned())
        .collect();
    assert!(
        !names.contains("fixture-uv"),
        "the project itself is not a dependency"
    );
    assert_eq!(find(&p.packages, "jinja2", "2.11.2").1, Relation::Direct);
    assert_eq!(find(&p.packages, "requests", "2.25.0").1, Relation::Direct);
    assert_eq!(
        find(&p.packages, "jinja2", "2.11.2").2,
        RegistryOrigin::Public
    );
    let urllib3 = p
        .packages
        .iter()
        .find(|r| r.0.normalized.as_logic_str() == "urllib3")
        .unwrap();
    assert_eq!(chain_names(&urllib3.1), vec![vec!["requests".to_string()]]);
}

#[test]
fn uv_lock_private_index_and_git() {
    let text = r#"
version = 1
revision = 3
[[package]]
name = "app"
version = "0.1.0"
source = { virtual = "." }
dependencies = [{ name = "corp-internal" }, { name = "gitpkg" }]
[[package]]
name = "corp-internal"
version = "3.1.0"
source = { registry = "https://pypi.corp.example/simple" }
[[package]]
name = "gitpkg"
version = "0.0.1"
source = { git = "https://github.com/example/gitpkg?rev=abc#abc" }
"#;
    let p = lockfiles::uv::parse(text).unwrap();
    assert_eq!(p.packages.len(), 2);
    assert!(p.packages.iter().all(|r| !r.2.may_query_osv()));
    let corp = find(&p.packages, "corp-internal", "3.1.0");
    match &corp.2 {
        RegistryOrigin::Private { rule } => {
            assert_eq!(rule.as_logic_str(), "index host pypi.corp.example")
        }
        o => panic!("{o:?}"),
    }
}

#[test]
fn pylock_origins() {
    let rows = lockfiles::pylock::parse(&fixture("pylock/basic.pylock.toml")).unwrap();
    assert_eq!(find(&rows, "urllib3", "1.26.4").2, RegistryOrigin::Public);
    assert!(!find(&rows, "corp-internal", "3.1.0").2.may_query_osv());
    assert!(!find(&rows, "localpkg", "0.1.0").2.may_query_osv());
}

#[test]
fn requirements_compiled_with_via_annotations() {
    let p = lockfiles::requirements::parse(&fixture("requirements/compiled.requirements.txt"));
    assert!(p.hashed);
    assert_eq!(
        p.packages.len(),
        3,
        "unpinned `flask>=2.0` describes nothing installed"
    );
    assert_eq!(find(&p.packages, "jinja2", "2.11.2").1, Relation::Direct);
    assert_eq!(find(&p.packages, "requests", "2.25.0").1, Relation::Direct);
    assert_eq!(
        chain_names(&find(&p.packages, "certifi", "2020.12.5").1),
        vec![vec!["requests".to_string()]]
    );
}

#[test]
fn requirements_private_index_never_leaks_credentials() {
    let p = lockfiles::requirements::parse(&fixture("requirements/private-index.requirements.txt"));
    let row = find(&p.packages, "corp-internal", "3.1.0");
    match &row.2 {
        RegistryOrigin::Private { rule } => {
            assert!(
                !rule.as_logic_str().contains("token"),
                "credentials leaked into rule: {rule:?}"
            );
        }
        o => panic!("{o:?}"),
    }
}
