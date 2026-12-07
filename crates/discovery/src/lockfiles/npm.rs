//! `package-lock.json` / `npm-shrinkwrap.json` (lockfileVersion 1, 2, 3).

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use pkgw_model::*;
use serde_json::{Map, Value};

use super::graph::DepGraph;
use super::npm_origin_from_url;

pub struct Parsed {
    pub format: LockFormat,
    pub packages: Vec<(PackageKey, Relation, RegistryOrigin, String)>, // last = lock key
}

pub fn parse(text: &str, manifest_direct: Option<&BTreeSet<String>>) -> Result<Parsed, String> {
    let doc: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let lv = doc
        .get("lockfileVersion")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    match doc.get("packages").and_then(Value::as_object) {
        Some(pkgs) if lv >= 2 => Ok(parse_v2(pkgs, lv as u8)),
        _ => {
            let deps = doc
                .get("dependencies")
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            Ok(parse_v1(&deps, manifest_direct))
        }
    }
}

fn origin(entry: &Value, version: &str) -> RegistryOrigin {
    match entry.get("resolved").and_then(Value::as_str) {
        Some(url) => npm_origin_from_url(url),
        None if pkgw_versions::Version::parse(Ecosystem::Npm, version).is_ok() => {
            RegistryOrigin::Unknown
        }
        None => RegistryOrigin::Private {
            rule: Untrusted::new("non-registry source".into()),
        },
    }
}

fn dep_names(entry: &Value, include_dev: bool) -> Vec<&str> {
    let mut out = Vec::new();
    let mut fields = vec!["dependencies", "optionalDependencies", "peerDependencies"];
    if include_dev {
        fields.push("devDependencies");
    }
    for f in fields {
        if let Some(m) = entry.get(f).and_then(Value::as_object) {
            out.extend(m.keys().map(String::as_str));
        }
    }
    out
}

/// Node's resolution algorithm over lockfile keys: look in `<from>/node_modules/<name>`, then
/// walk up to each ancestor's node_modules.
fn resolve<'a>(pkgs: &'a Map<String, Value>, from: &str, name: &str) -> Option<&'a str> {
    let mut base = from.to_owned();
    loop {
        let cand = if base.is_empty() {
            format!("node_modules/{name}")
        } else {
            format!("{base}/node_modules/{name}")
        };
        if let Some((k, _)) = pkgs.get_key_value(&cand) {
            return Some(k.as_str());
        }
        if base.is_empty() {
            return None;
        }
        match base.rfind("node_modules/") {
            Some(0) | None => base.clear(),
            Some(i) => base.truncate(i - 1),
        }
    }
}

fn parse_v2(pkgs: &Map<String, Value>, lv: u8) -> Parsed {
    let mut graph = DepGraph::new();
    let mut importers: Vec<&str> = Vec::new();
    // link entries: node_modules/x → workspace folder key
    let mut links: HashMap<&str, &str> = HashMap::new();
    for (k, e) in pkgs {
        if e.get("link").and_then(Value::as_bool) == Some(true) {
            if let Some(target) = e.get("resolved").and_then(Value::as_str)
                && let Some((tk, _)) = pkgs.get_key_value(target)
            {
                links.insert(k.as_str(), tk.as_str());
            }
            continue;
        }
        if !k.contains("node_modules/") {
            importers.push(k.as_str()); // "" root or a workspace folder
        }
    }
    for (k, e) in pkgs {
        if links.contains_key(k.as_str()) {
            continue;
        }
        let is_importer = !k.contains("node_modules/");
        let mut targets = Vec::new();
        for d in dep_names(e, is_importer) {
            if let Some(t) = resolve(pkgs, k, d) {
                targets.push(*links.get(t).unwrap_or(&t));
            }
        }
        graph.edges.insert(k.as_str(), targets);
        if let (Some(v), Some(name)) = (e.get("version").and_then(Value::as_str), key_name(k, e)) {
            graph.labels.insert(k.as_str(), (name, v));
        }
    }
    // Direct = dependencies of importers; BFS from those.
    let mut direct: Vec<&str> = Vec::new();
    for imp in &importers {
        for t in graph.edges.get(imp).cloned().unwrap_or_default() {
            if t.contains("node_modules/") {
                direct.push(t);
            }
        }
    }
    let relations = graph.relations(&direct);

    let mut packages = Vec::new();
    for (k, e) in pkgs {
        if !k.contains("node_modules/") || links.contains_key(k.as_str()) {
            continue;
        }
        let (Some(name), Some(version)) =
            (key_name(k, e), e.get("version").and_then(Value::as_str))
        else {
            continue;
        };
        if e.get("extraneous").and_then(Value::as_bool) == Some(true) && version.is_empty() {
            continue;
        }
        let relation = relations
            .get(k.as_str())
            .cloned()
            .unwrap_or(Relation::Unknown);
        packages.push((
            PackageKey::new(Ecosystem::Npm, name, version),
            relation,
            origin(e, version),
            k.clone(),
        ));
    }
    Parsed {
        format: LockFormat::NpmPackageLock {
            lockfile_version: lv,
        },
        packages,
    }
}

/// Real package name: an explicit `name` (aliases: `"x": "npm:real@1"`) or the last path segment.
fn key_name<'a>(key: &'a str, e: &'a Value) -> Option<&'a str> {
    if let Some(n) = e.get("name").and_then(Value::as_str) {
        return Some(n);
    }
    let i = key.rfind("node_modules/")?;
    Some(&key[i + "node_modules/".len()..])
}

fn parse_v1(deps: &Map<String, Value>, manifest_direct: Option<&BTreeSet<String>>) -> Parsed {
    let mut packages = Vec::new();
    fn rec(
        deps: &Map<String, Value>,
        prefix: &str,
        top: bool,
        manifest_direct: Option<&BTreeSet<String>>,
        out: &mut Vec<(PackageKey, Relation, RegistryOrigin, String)>,
    ) {
        for (name, e) in deps {
            let Some(version) = e.get("version").and_then(Value::as_str) else {
                continue;
            };
            // v1 aliases: "version": "npm:real@1.2.3"
            let (real, ver) = match version
                .strip_prefix("npm:")
                .and_then(|s| s.rsplit_once('@'))
            {
                Some((r, v)) if !r.is_empty() => (r, v),
                _ => (name.as_str(), version),
            };
            let relation = match (top, manifest_direct) {
                (true, Some(set)) if set.contains(name) => Relation::Direct,
                (true, Some(_)) => Relation::Transitive { paths: Vec::new() },
                (false, _) => Relation::Transitive { paths: Vec::new() },
                (true, None) => Relation::Unknown,
            };
            let key = format!("{prefix}node_modules/{name}");
            out.push((
                PackageKey::new(Ecosystem::Npm, real, ver),
                relation,
                origin(e, ver),
                key.clone(),
            ));
            if let Some(nested) = e.get("dependencies").and_then(Value::as_object) {
                rec(nested, &format!("{key}/"), false, manifest_direct, out);
            }
        }
    }
    rec(deps, "", true, manifest_direct, &mut packages);
    Parsed {
        format: LockFormat::NpmPackageLock {
            lockfile_version: 1,
        },
        packages,
    }
}

/// Direct dependency names from a package.json (for v1 lockfiles and pnpm global groups).
pub fn manifest_direct_deps(text: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Ok(v) = serde_json::from_str::<Value>(text) {
        for f in [
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ] {
            if let Some(m) = v.get(f).and_then(Value::as_object) {
                set.extend(m.keys().cloned());
            }
        }
    }
    set
}

pub fn lock_path_is_npm(p: &Path) -> bool {
    matches!(
        p.file_name().and_then(|f| f.to_str()),
        Some("package-lock.json" | "npm-shrinkwrap.json")
    )
}
