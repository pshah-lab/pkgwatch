//! Pinned `requirements*.txt`. Only exact `name==version` pins describe what gets installed;
//! unpinned lines are ignored. `# via` annotations (pip-compile/uv) distinguish direct from
//! transitive pins.

use pkgw_model::*;

use super::pypi_origin_from_index;

pub struct Parsed {
    pub hashed: bool,
    pub packages: Vec<(PackageKey, Relation, RegistryOrigin, String)>,
}

pub fn parse(text: &str) -> Parsed {
    let mut index_origin = RegistryOrigin::Unknown;
    let mut hashed = false;
    let mut pins: Vec<(String, String, Vec<String>)> = Vec::new(); // name, version, via
    let mut joined = String::new();
    let mut lines: Vec<String> = Vec::new();
    for raw in text.lines() {
        if let Some(stripped) = raw.strip_suffix('\\') {
            joined.push_str(stripped);
            joined.push(' ');
            continue;
        }
        joined.push_str(raw);
        lines.push(std::mem::take(&mut joined));
    }
    let mut in_via = false;
    for line in &lines {
        let t = line.trim();
        if let Some(c) = t.strip_prefix('#').map(str::trim) {
            if let Some(last) = pins.last_mut() {
                if let Some(rest) = c.strip_prefix("via") {
                    in_via = true;
                    let rest = rest.trim();
                    if !rest.is_empty() {
                        last.2.push(rest.to_owned());
                    }
                } else if in_via && !c.is_empty() {
                    last.2.push(c.to_owned());
                }
            }
            continue;
        }
        in_via = false;
        if t.is_empty() {
            continue;
        }
        if let Some(url) = t
            .strip_prefix("--index-url")
            .or_else(|| t.strip_prefix("-i"))
        {
            index_origin = pypi_origin_from_index(url.trim_start_matches(['=', ' ']).trim());
            continue;
        }
        if t.starts_with('-') {
            continue;
        }
        if t.contains("--hash") {
            hashed = true;
        }
        let spec = t.split([';', ' ', '\t']).next().unwrap_or("");
        if let Some((name, version)) = spec.split_once("==") {
            let name = name.split('[').next().unwrap_or(name).trim();
            let version = version.trim();
            if !name.is_empty() && !version.is_empty() && !version.contains('*') {
                pins.push((name.to_owned(), version.to_owned(), Vec::new()));
            }
        }
    }
    let annotated = pins.iter().any(|p| !p.2.is_empty());
    let packages = pins
        .into_iter()
        .map(|(n, v, via)| {
            let relation = if !annotated
                || via
                    .iter()
                    .any(|x| x.starts_with("-r") || x.starts_with("-c"))
            {
                Relation::Direct
            } else {
                let paths = via
                    .iter()
                    .filter(|x| !x.starts_with('-'))
                    .map(|x| {
                        vec![ChainLink {
                            name: x.as_str().into(),
                            version: "".into(),
                        }]
                    })
                    .collect();
                Relation::Transitive { paths }
            };
            let id = format!("{n}=={v}");
            (
                PackageKey::new(Ecosystem::PyPI, &n, &v),
                relation,
                index_origin.clone(),
                id,
            )
        })
        .collect();
    Parsed { hashed, packages }
}
