//! `uv.lock` (TOML, `version = 1`).

use std::collections::HashMap;

use pkgw_model::*;

use super::graph::DepGraph;
use super::pypi_origin_from_index;

pub struct Parsed {
    pub format: LockFormat,
    pub packages: Vec<(PackageKey, Relation, RegistryOrigin, String)>,
}

fn s<'a>(t: &'a toml::Value, k: &str) -> Option<&'a str> {
    t.get(k).and_then(toml::Value::as_str)
}

pub fn parse(text: &str) -> Result<Parsed, String> {
    let doc: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let version = doc
        .get("version")
        .and_then(toml::Value::as_integer)
        .unwrap_or(0) as u32;
    let empty = Vec::new();
    let pkgs = doc
        .get("package")
        .and_then(toml::Value::as_array)
        .unwrap_or(&empty);

    // node id = "name==version"
    let mut by_name: HashMap<String, Vec<String>> = HashMap::new();
    let mut ids: Vec<(String, &toml::Value)> = Vec::new();
    for p in pkgs {
        let (Some(name), version) = (s(p, "name"), s(p, "version").unwrap_or("")) else {
            continue;
        };
        let norm = pkgw_versions::normalize_name(Ecosystem::PyPI, name);
        let id = format!("{norm}=={version}");
        by_name.entry(norm).or_default().push(id.clone());
        ids.push((id, p));
    }
    let resolve = |dep: &toml::Value| -> Option<String> {
        let n = pkgw_versions::normalize_name(Ecosystem::PyPI, s(dep, "name")?);
        let cands = by_name.get(&n)?;
        match s(dep, "version") {
            Some(v) => cands
                .iter()
                .find(|c| c.ends_with(&format!("=={v}")))
                .cloned(),
            None => cands.first().cloned(),
        }
    };

    let is_root = |p: &toml::Value| {
        p.get("source")
            .map(|src| src.get("virtual").is_some() || src.get("editable").is_some())
            .unwrap_or(false)
    };

    let mut edges: HashMap<String, Vec<String>> = HashMap::new();
    let mut roots: Vec<String> = Vec::new();
    for (id, p) in &ids {
        let mut targets = Vec::new();
        let mut push_list = |arr: Option<&toml::Value>| {
            for d in arr
                .and_then(toml::Value::as_array)
                .map(Vec::as_slice)
                .unwrap_or(&[])
            {
                if let Some(t) = resolve(d) {
                    targets.push(t);
                }
            }
        };
        push_list(p.get("dependencies"));
        for grp in ["optional-dependencies", "dev-dependencies"] {
            if let Some(t) = p.get(grp).and_then(toml::Value::as_table) {
                for (_, list) in t {
                    push_list(Some(list));
                }
            }
        }
        edges.insert(id.clone(), targets);
        if is_root(p) {
            roots.push(id.clone());
        }
    }
    let direct: Vec<String> = roots
        .iter()
        .flat_map(|r| edges.get(r).cloned().unwrap_or_default())
        .collect();

    let labels: HashMap<String, (String, String)> = ids
        .iter()
        .map(|(id, p)| {
            (
                id.clone(),
                (
                    s(p, "name").unwrap_or("").to_owned(),
                    s(p, "version").unwrap_or("").to_owned(),
                ),
            )
        })
        .collect();
    let mut g = DepGraph::new();
    for (k, v) in &edges {
        g.edges
            .insert(k.as_str(), v.iter().map(String::as_str).collect());
    }
    for (k, (n, v)) in &labels {
        g.labels.insert(k.as_str(), (n.as_str(), v.as_str()));
    }
    let direct_refs: Vec<&str> = direct
        .iter()
        .map(String::as_str)
        .filter(|d| !roots.iter().any(|r| r == d))
        .collect();
    let rel = g.relations(&direct_refs);

    let mut packages = Vec::new();
    for (id, p) in &ids {
        if is_root(p) {
            continue; // the project / workspace members themselves
        }
        let (Some(name), Some(version)) = (s(p, "name"), s(p, "version")) else {
            continue;
        };
        let origin = match p.get("source") {
            Some(src) => match s(src, "registry") {
                Some(url) => pypi_origin_from_index(url),
                None => RegistryOrigin::Private {
                    rule: Untrusted::new("non-registry source (git/path/url)".into()),
                },
            },
            None => RegistryOrigin::Unknown,
        };
        let relation = rel.get(id.as_str()).cloned().unwrap_or(Relation::Unknown);
        packages.push((
            PackageKey::new(Ecosystem::PyPI, name, version),
            relation,
            origin,
            id.clone(),
        ));
    }
    Ok(Parsed {
        format: LockFormat::UvLock { version },
        packages,
    })
}
