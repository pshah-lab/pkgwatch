//! `pnpm-lock.yaml` for lockfileVersion 6.x (pnpm 8) and 9.x (pnpm 9/10).
//!
//! Other versions are reported as an `UnsupportedLockVersion` gap rather than guessed at.
//! (The spec mentions a "v13 tab-indented" format; we add it only once we have a real sample.)

use std::collections::HashMap;

use pkgw_model::*;
use yaml_rust2::{Yaml, YamlLoader};

use super::graph::DepGraph;
use super::npm_origin_from_url;

pub struct Parsed {
    pub format: LockFormat,
    pub packages: Vec<(PackageKey, Relation, RegistryOrigin, String)>,
}

pub enum PnpmError {
    Parse(String),
    Unsupported(String),
}

fn yaml_scalar(y: &Yaml) -> Option<String> {
    match y {
        Yaml::String(s) | Yaml::Real(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        _ => None,
    }
}

/// `/name@1.2.3(peer@1)` or `name@1.2.3` → (`name`, `1.2.3`). Scoped names keep their `@`.
pub fn split_key(key: &str) -> Option<(&str, &str)> {
    let k = key.strip_prefix('/').unwrap_or(key);
    let k = match k.find('(') {
        Some(i) => &k[..i],
        None => k,
    };
    let at = k[1..].rfind('@')? + 1;
    let (n, v) = (&k[..at], &k[at + 1..]);
    (!n.is_empty() && !v.is_empty()).then_some((n, v))
}

/// Version field of an importer/snapshot dependency → target node id, or None for local links.
fn dep_target(name: &str, version: &str, v6: bool) -> Option<String> {
    if version.starts_with("link:")
        || version.starts_with("file:")
        || version.starts_with("workspace:")
    {
        return None;
    }
    // aliases are written as `real@1.2.3`
    let (n, v) = if !version.starts_with('@') && version.contains('@') || version.starts_with('@') {
        match split_key(version) {
            Some((n, v)) => (n.to_owned(), v.to_owned()),
            None => (name.to_owned(), version.to_owned()),
        }
    } else {
        (name.to_owned(), version.to_owned())
    };
    Some(if v6 {
        format!("/{n}@{v}")
    } else {
        format!("{n}@{v}")
    })
}

fn strip_peers(id: &str) -> &str {
    id.find('(').map_or(id, |i| &id[..i])
}

pub fn parse(text: &str) -> Result<Parsed, PnpmError> {
    let docs = YamlLoader::load_from_str(text).map_err(|e| PnpmError::Parse(e.to_string()))?;
    let doc = docs
        .into_iter()
        .next()
        .ok_or_else(|| PnpmError::Parse("empty document".into()))?;
    let lv = yaml_scalar(&doc["lockfileVersion"])
        .ok_or_else(|| PnpmError::Parse("missing lockfileVersion".into()))?;
    let major: u32 = lv
        .split('.')
        .next()
        .and_then(|m| m.trim().parse().ok())
        .unwrap_or(0);
    let v6 = match major {
        6 => true,
        9 => false,
        _ => return Err(PnpmError::Unsupported(lv)),
    };

    // Importers: workspace map, or (v6 single project) top-level dependency sections.
    let mut importer_deps: Vec<(String, String)> = Vec::new();
    let collect_sections = |node: &Yaml, out: &mut Vec<(String, String)>| {
        for sec in ["dependencies", "devDependencies", "optionalDependencies"] {
            if let Some(h) = node[sec].as_hash() {
                for (k, v) in h {
                    let (Some(name), Some(ver)) =
                        (k.as_str(), v["version"].as_str().or_else(|| v.as_str()))
                    else {
                        continue;
                    };
                    out.push((name.to_owned(), ver.to_owned()));
                }
            }
        }
    };
    match doc["importers"].as_hash() {
        Some(imps) => {
            for (_, imp) in imps {
                collect_sections(imp, &mut importer_deps);
            }
        }
        None => collect_sections(&doc, &mut importer_deps),
    }

    // Graph nodes: v9 → `snapshots` (peer-qualified ids); v6 → `packages`.
    let graph_section = if v6 {
        &doc["packages"]
    } else {
        &doc["snapshots"]
    };
    let mut node_ids: Vec<String> = Vec::new();
    let mut edges_owned: HashMap<String, Vec<String>> = HashMap::new();
    if let Some(h) = graph_section.as_hash() {
        for (k, v) in h {
            let Some(id) = k.as_str() else { continue };
            node_ids.push(id.to_owned());
            let mut targets = Vec::new();
            for sec in ["dependencies", "optionalDependencies"] {
                if let Some(deps) = v[sec].as_hash() {
                    for (dn, dv) in deps {
                        if let (Some(dn), Some(dv)) = (dn.as_str(), yaml_scalar(dv))
                            && let Some(t) = dep_target(dn, &dv, v6)
                        {
                            targets.push(t);
                        }
                    }
                }
            }
            edges_owned.insert(id.to_owned(), targets);
        }
    }
    let direct_ids: Vec<String> = importer_deps
        .iter()
        .filter_map(|(n, v)| dep_target(n, v, v6))
        .collect();

    let labels_owned: HashMap<String, (String, String)> = node_ids
        .iter()
        .filter_map(|id| split_key(id).map(|(n, v)| (id.clone(), (n.to_owned(), v.to_owned()))))
        .collect();
    let mut graph = DepGraph::new();
    for (k, v) in &edges_owned {
        graph
            .edges
            .insert(k.as_str(), v.iter().map(String::as_str).collect());
    }
    for (k, (n, v)) in &labels_owned {
        graph.labels.insert(k.as_str(), (n.as_str(), v.as_str()));
    }
    let direct_refs: Vec<&str> = direct_ids.iter().map(String::as_str).collect();
    let relations = graph.relations(&direct_refs);

    // Collapse peer-qualified snapshot ids to package ids, keeping the "most direct" relation.
    let mut best: HashMap<String, Relation> = HashMap::new();
    for (id, rel) in relations {
        let pkg_id = strip_peers(id).to_owned();
        let replace = match (best.get(&pkg_id), &rel) {
            (None, _) => true,
            (Some(Relation::Direct), _) => false,
            (Some(_), Relation::Direct) => true,
            (Some(Relation::Transitive { paths: a }), Relation::Transitive { paths: b }) => {
                b.first().map(Vec::len).unwrap_or(usize::MAX)
                    < a.first().map(Vec::len).unwrap_or(usize::MAX)
            }
            _ => false,
        };
        if replace {
            best.insert(pkg_id, rel);
        }
    }

    let mut packages = Vec::new();
    if let Some(h) = doc["packages"].as_hash() {
        for (k, v) in h {
            let Some(id) = k.as_str() else { continue };
            let Some((name, version)) = split_key(id) else {
                continue;
            };
            // v6 keys may carry peer suffixes; v6 entries may also hold `name`/`version` fields.
            let name = v["name"].as_str().unwrap_or(name);
            let version = v["version"].as_str().unwrap_or(version);
            let res = &v["resolution"];
            let origin = if let Some(t) = res["tarball"].as_str() {
                npm_origin_from_url(t)
            } else if res["type"].as_str().is_some()
                || res["directory"].as_str().is_some()
                || res["repo"].as_str().is_some()
            {
                RegistryOrigin::Private {
                    rule: Untrusted::new("non-registry source".into()),
                }
            } else {
                RegistryOrigin::Unknown
            };
            let relation = best
                .get(strip_peers(id))
                .cloned()
                .unwrap_or(Relation::Unknown);
            packages.push((
                PackageKey::new(Ecosystem::Npm, name, version),
                relation,
                origin,
                id.to_owned(),
            ));
        }
    }
    packages.sort_by(|a, b| a.3.cmp(&b.3));
    packages.dedup_by(|a, b| a.0 == b.0);
    Ok(Parsed {
        format: LockFormat::PnpmLock {
            lockfile_version: Untrusted::new(lv),
        },
        packages,
    })
}
