//! Flattened enums share one JSON object with their parent. A field name in a
//! flattened variant that matches a parent field silently overwrites it, so
//! every combination must round-trip losslessly.

use pkgw_model::*;
use std::path::Path;

fn variants() -> Vec<Evidence> {
    let p = |s: &str| NativePath::from(Path::new(s));
    vec![
        Evidence::DistInfo {
            metadata: p("/a/METADATA"),
        },
        Evidence::EggInfo {
            pkg_info: p("/a/PKG-INFO"),
        },
        Evidence::PackageJson {
            path: p("/a/package.json"),
        },
        Evidence::LockEntry {
            lockfile: p("/a/package-lock.json"),
            key: "node_modules/x".into(),
        },
    ]
}

fn relations() -> Vec<Relation> {
    vec![
        Relation::Direct,
        Relation::Transitive {
            paths: vec![vec![ChainLink {
                name: "a".into(),
                version: "1".into(),
            }]],
        },
        Relation::GlobalTool,
        Relation::Unknown,
    ]
}

fn origins() -> Vec<RegistryOrigin> {
    vec![
        RegistryOrigin::Public,
        RegistryOrigin::Private {
            rule: "scope".into(),
        },
        RegistryOrigin::Unknown,
    ]
}

#[test]
fn installed_package_round_trips_for_every_flattened_combination() {
    for evidence in variants() {
        for relation in relations() {
            for origin in origins() {
                let pkg = InstalledPackage {
                    env: EnvId("e".into()),
                    key: PackageKey::new(Ecosystem::Npm, "left-pad", "1.3.0"),
                    relation: relation.clone(),
                    evidence: evidence.clone(),
                    origin: origin.clone(),
                };
                let v = serde_json::to_value(&pkg).unwrap();
                assert_eq!(v["key"]["name"], "left-pad", "{v:#}");
                let back: InstalledPackage = serde_json::from_value(v).unwrap();
                assert_eq!(back, pkg);
            }
        }
    }
}
