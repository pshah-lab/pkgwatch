//! User-configured private registries (invariant 5: private names never leave the machine).
//!
//! Installed trees (`node_modules`, `*.dist-info`) carry no source information, so their packages
//! start as [`RegistryOrigin::Unknown`], which `may_query_osv` treats as public. This pass reads the
//! package-manager configs that apply to each environment and upgrades `Unknown` to `Private`:
//!
//! * npm: `.npmrc` `@scope:registry=<non-public url>` (that scope is private) and
//!   `registry=<non-public url>` (every npm package is private).
//! * PyPI: pip `index-url` (pip.conf / pip.ini / `PIP_INDEX_URL`) and uv `index-url`,
//!   `[[index]] default = true` (uv.toml and `[tool.uv]` in pyproject.toml, `UV_DEFAULT_INDEX`,
//!   `UV_INDEX_URL`) pointing at a non-public host make every PyPI package in scope private.
//!
//! Evidence from a lockfile (`Public` or `Private`) is more precise than config and is never
//! overridden. Configs are merged as a union, so any config naming a private source wins.
//!
//! PyPI `extra-index-url` / non-default uv indexes cannot say which package comes from the private
//! index, so those names are still queried; `apply_private_rules` returns a count-only notice that
//! the scan surfaces as a warning.
//!
//! Not covered (needs a real source before we hardcode it, CLAUDE.md invariant 12): pnpm settings
//! in `pnpm-workspace.yaml`.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use pkgw_model::*;

use crate::Collector;
use crate::fsutil::{MAX_SMALL_FILE_BYTES, read_string_capped};
use crate::host::HostContext;
use crate::lockfiles::{host_of, npm_origin_from_url, pypi_origin_from_index};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrivateRules {
    /// `@scope` -> registry host.
    pub npm_scopes: BTreeMap<String, String>,
    /// Host of a non-public default npm registry.
    pub npm_default: Option<String>,
    /// Host of a non-public default PyPI index.
    pub py_default: Option<String>,
    /// An extra (non-default) private PyPI index is configured. We cannot tell which package
    /// comes from it, so affected names are still queried; the scan warns about them.
    pub py_extra: bool,
}

impl PrivateRules {
    fn union(&mut self, other: PrivateRules) {
        self.npm_scopes.extend(other.npm_scopes);
        self.npm_default = self.npm_default.take().or(other.npm_default);
        self.py_default = self.py_default.take().or(other.py_default);
        self.py_extra |= other.py_extra;
    }

    /// The rule that makes `key` private, if any.
    pub fn match_rule(&self, key: &PackageKey) -> Option<String> {
        let name = key.name.as_logic_str();
        match key.ecosystem {
            Ecosystem::Npm => {
                if let Some(scope) = name.strip_prefix('@').and_then(|r| r.split('/').next()) {
                    let scope = format!("@{scope}");
                    if let Some(host) = self.npm_scopes.get(&scope) {
                        return Some(format!("npmrc scope {scope} registry {host}"));
                    }
                }
                self.npm_default
                    .as_ref()
                    .map(|h| format!("npmrc default registry {h}"))
            }
            Ecosystem::PyPI => self
                .py_default
                .as_ref()
                .map(|h| format!("default index {h}")),
        }
    }
}

fn read_cfg(ctx: &HostContext, path: &Path, gaps: &mut Vec<CoverageGap>) -> Option<String> {
    if !path.is_file() {
        return None;
    }
    match read_string_capped(ctx, path, MAX_SMALL_FILE_BYTES) {
        Ok(t) => Some(t),
        // An unreadable config means we cannot prove a package is public-only: surface it.
        Err(g) => {
            gaps.push(g);
            None
        }
    }
}

fn unquote(v: &str) -> &str {
    v.trim().trim_matches(|c| c == '"' || c == '\'')
}

/// `registry` URLs often omit the trailing slash; the public list requires it.
fn npm_private_host(url: &str) -> Option<String> {
    let url = unquote(url);
    if url.is_empty() {
        return None;
    }
    let with_slash = if url.ends_with('/') {
        url.to_owned()
    } else {
        format!("{url}/")
    };
    match npm_origin_from_url(&with_slash) {
        RegistryOrigin::Private { .. } => Some(non_empty_host(url)),
        _ => None,
    }
}

fn py_private_host(url: &str) -> Option<String> {
    let url = unquote(url);
    if url.is_empty() {
        return None;
    }
    match pypi_origin_from_index(url) {
        RegistryOrigin::Private { .. } => Some(non_empty_host(url)),
        _ => None,
    }
}

/// Host only; credentials are stripped and values like `${REG}` are labelled, never echoed.
fn non_empty_host(url: &str) -> String {
    let h = host_of(url);
    if h.is_empty() || url.contains("${") {
        "unresolved".to_owned()
    } else {
        h
    }
}

pub fn parse_npmrc(text: &str) -> PrivateRules {
    let mut r = PrivateRules::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        if k == "registry" {
            if let Some(h) = npm_private_host(v) {
                r.npm_default = Some(h);
            }
        } else if k.starts_with('@')
            && let Some(scope) = k.strip_suffix(":registry")
            && let Some(h) = npm_private_host(v)
        {
            r.npm_scopes.insert(scope.to_owned(), h);
        }
    }
    r
}

/// pip.conf / pip.ini (`key = value` or `key: value`, any section).
pub fn parse_pip_conf(text: &str) -> PrivateRules {
    let mut r = PrivateRules::default();
    let mut in_extra = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        // INI continuation lines are indented and extend the previous key's value.
        if in_extra && raw.starts_with([' ', '\t']) && !line.is_empty() {
            r.py_extra |= py_private_host(line).is_some();
            continue;
        }
        in_extra = false;
        let Some((k, v)) = line.split_once(['=', ':']) else {
            continue;
        };
        match k.trim() {
            "index-url" => {
                if let Some(h) = py_private_host(v) {
                    r.py_default = Some(h);
                }
            }
            "extra-index-url" => {
                in_extra = true;
                r.py_extra |= py_private_host(v).is_some();
            }
            _ => {}
        }
    }
    r
}

/// `uv.toml` (top level) or `pyproject.toml` (`[tool.uv]`).
pub fn parse_uv_toml(text: &str, pyproject: bool) -> PrivateRules {
    let mut r = PrivateRules::default();
    let Ok(doc) = text.parse::<toml::Table>() else {
        return r;
    };
    let table = if pyproject {
        match doc
            .get("tool")
            .and_then(|t| t.get("uv"))
            .and_then(|t| t.as_table())
        {
            Some(t) => t,
            None => return r,
        }
    } else {
        &doc
    };
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(u) = table.get("index-url").and_then(|v| v.as_str()) {
        candidates.push(u);
    }
    if let Some(idx) = table.get("index").and_then(|v| v.as_array()) {
        for e in idx {
            let Some(u) = e.get("url").and_then(|u| u.as_str()) else {
                continue;
            };
            if e.get("default").and_then(|d| d.as_bool()) == Some(true) {
                candidates.push(u);
            } else {
                r.py_extra |= py_private_host(u).is_some();
            }
        }
    }
    if let Some(arr) = table.get("extra-index-url").and_then(|v| v.as_array()) {
        r.py_extra |= arr
            .iter()
            .filter_map(|x| x.as_str())
            .any(|u| py_private_host(u).is_some());
    }
    r.py_default = candidates.into_iter().find_map(py_private_host);
    r
}

fn env_rules(ctx: &HostContext) -> PrivateRules {
    let mut r = PrivateRules::default();
    for k in ["PIP_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX_URL"] {
        if let Some(h) = ctx.var_str(k).as_deref().and_then(py_private_host) {
            r.py_default = Some(h);
        }
    }
    for k in ["PIP_EXTRA_INDEX_URL", "UV_EXTRA_INDEX_URL"] {
        if let Some(v) = ctx.var_str(k) {
            r.py_extra |= v.split_whitespace().any(|u| py_private_host(u).is_some());
        }
    }
    for k in ["npm_config_registry", "NPM_CONFIG_REGISTRY"] {
        if let Some(h) = ctx.var_str(k).as_deref().and_then(npm_private_host) {
            r.npm_default = Some(h);
        }
    }
    r
}

fn dir_rules(ctx: &HostContext, dir: &Path, gaps: &mut Vec<CoverageGap>) -> PrivateRules {
    let mut r = PrivateRules::default();
    if let Some(t) = read_cfg(ctx, &dir.join(".npmrc"), gaps) {
        r.union(parse_npmrc(&t));
    }
    for f in ["pip.conf", "pip.ini"] {
        if let Some(t) = read_cfg(ctx, &dir.join(f), gaps) {
            r.union(parse_pip_conf(&t));
        }
    }
    if let Some(t) = read_cfg(ctx, &dir.join("uv.toml"), gaps) {
        r.union(parse_uv_toml(&t, false));
    }
    if let Some(t) = read_cfg(ctx, &dir.join("pyproject.toml"), gaps) {
        r.union(parse_uv_toml(&t, true));
    }
    r
}

/// User/system level configs that apply to every environment.
fn global_rules(ctx: &HostContext, gaps: &mut Vec<CoverageGap>) -> PrivateRules {
    let mut r = env_rules(ctx);
    if let Some(t) = read_cfg(ctx, &ctx.home.join(".npmrc"), gaps) {
        r.union(parse_npmrc(&t));
    }
    let mut pip: Vec<PathBuf> = vec![
        ctx.home_join(".config/pip/pip.conf"),
        ctx.home_join(".pip/pip.conf"),
        ctx.sys("/etc/pip.conf"),
        ctx.appdata().join("pip").join("pip.ini"),
    ];
    if let Some(x) = ctx.var_path("XDG_CONFIG_HOME") {
        pip.push(x.join("pip").join("pip.conf"));
    }
    for p in pip {
        if let Some(t) = read_cfg(ctx, &p, gaps) {
            r.union(parse_pip_conf(&t));
        }
    }
    let mut uv: Vec<PathBuf> = vec![
        ctx.home_join(".config/uv/uv.toml"),
        ctx.sys("/etc/uv/uv.toml"),
        ctx.appdata().join("uv").join("uv.toml"),
    ];
    if let Some(x) = ctx.var_path("XDG_CONFIG_HOME") {
        uv.push(x.join("uv").join("uv.toml"));
    }
    for p in uv {
        if let Some(t) = read_cfg(ctx, &p, gaps) {
            r.union(parse_uv_toml(&t, false));
        }
    }
    r
}

/// Config directories whose files apply to an environment.
fn config_dirs(env: &Environment) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    let path = env.path.as_path();
    if path.is_dir() {
        v.push(path.to_path_buf());
    }
    if matches!(env.kind, EnvKind::Venv)
        && let Some(p) = path.parent()
    {
        v.push(p.to_path_buf());
    }
    if let Some(m) = env.manifest.as_ref().and_then(|m| m.as_path().parent()) {
        v.push(m.to_path_buf());
    }
    v.sort();
    v.dedup();
    v
}

/// Upgrade `Unknown` origins to `Private` where a configured private source applies.
///
/// Returns a notice when PyPI package names remain queryable although an extra private index is
/// configured for their environment (counts only; config text is never echoed).
pub fn apply_private_rules(ctx: &HostContext, out: &mut Collector) -> Option<String> {
    let mut exposed = 0usize;
    let mut gaps = Vec::new();
    let global = global_rules(ctx, &mut gaps);
    let mut by_dir: HashMap<PathBuf, PrivateRules> = HashMap::new();
    let mut by_env: HashMap<EnvId, PrivateRules> = HashMap::new();
    for env in &out.environments {
        let mut rules = global.clone();
        for d in config_dirs(env) {
            let dr = by_dir
                .entry(d.clone())
                .or_insert_with(|| dir_rules(ctx, &d, &mut gaps));
            rules.union(dr.clone());
        }
        by_env.insert(env.id.clone(), rules);
    }
    for p in &mut out.packages {
        if !matches!(p.origin, RegistryOrigin::Unknown) {
            continue;
        }
        if let Some(rule) = by_env.get(&p.env).and_then(|r| r.match_rule(&p.key)) {
            p.origin = RegistryOrigin::Private {
                rule: Untrusted::new(rule),
            };
        } else if p.key.ecosystem == Ecosystem::PyPI
            && by_env.get(&p.env).is_some_and(|r| r.py_extra)
        {
            exposed += 1;
        }
    }
    out.gaps.extend(gaps);
    (exposed > 0).then(|| {
        format!(
            "{exposed} PyPI package name(s) will be sent to OSV although an extra private index \
             (extra-index-url / non-default uv index) is configured; if any of them is an internal \
             package, scan with --offline or remove it from the environment."
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npmrc_scope_and_default() {
        let r = parse_npmrc(
            "# c\n@acme:registry=https://user:tok@npm.acme.internal/\n\
             @pub:registry=https://registry.npmjs.org\n\
             //npm.acme.internal/:_authToken=SECRET\nregistry=https://registry.npmjs.org/\n",
        );
        assert_eq!(r.npm_scopes.get("@acme").unwrap(), "npm.acme.internal");
        assert!(!r.npm_scopes.contains_key("@pub"), "no-slash public url");
        assert_eq!(r.npm_default, None);
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("SECRET") && !dbg.contains("tok@"), "{dbg}");
    }

    #[test]
    fn npmrc_private_default_registry() {
        let r = parse_npmrc("registry=https://nexus.corp/repository/npm/\n");
        assert_eq!(r.npm_default.as_deref(), Some("nexus.corp"));
    }

    #[test]
    fn unresolved_env_value_is_private_and_not_echoed() {
        let r = parse_npmrc("registry=${NPM_REG}\n");
        assert_eq!(r.npm_default.as_deref(), Some("unresolved"));
    }

    #[test]
    fn pip_conf_index_url() {
        let r = parse_pip_conf(
            "[global]\nindex-url = https://pypi.corp/simple\nextra-index-url = https://x/y\n",
        );
        assert_eq!(r.py_default.as_deref(), Some("pypi.corp"));
        assert_eq!(
            parse_pip_conf("[global]\nindex-url = https://pypi.org/simple/\n").py_default,
            None
        );
    }

    #[test]
    fn uv_toml_and_pyproject() {
        let t = "[[index]]\nname=\"corp\"\nurl=\"https://pypi.corp/simple\"\ndefault=true\n";
        assert_eq!(
            parse_uv_toml(t, false).py_default.as_deref(),
            Some("pypi.corp")
        );
        let extra = "[[index]]\nurl=\"https://pypi.corp/simple\"\n";
        assert_eq!(
            parse_uv_toml(extra, false).py_default,
            None,
            "non-default index"
        );
        let py = "[tool.uv]\nindex-url = \"https://pypi.corp/simple\"\n";
        assert_eq!(
            parse_uv_toml(py, true).py_default.as_deref(),
            Some("pypi.corp")
        );
        assert_eq!(
            parse_uv_toml("[project]\nname='x'\n", true),
            PrivateRules::default()
        );
    }

    #[test]
    fn extra_private_index_is_flagged_not_defaulted() {
        let r = parse_pip_conf(
            "[global]\nextra-index-url =\n    https://pypi.org/simple\n    https://pypi.corp/simple\n",
        );
        assert!(r.py_extra, "continuation line");
        assert_eq!(r.py_default, None);
        assert!(!parse_pip_conf("[global]\nextra-index-url = https://pypi.org/simple\n").py_extra);
        assert!(
            parse_uv_toml("extra-index-url = [\"https://pypi.corp/simple\"]\n", false).py_extra
        );
        assert!(parse_uv_toml("[[index]]\nurl=\"https://pypi.corp/simple\"\n", false).py_extra);
    }

    #[test]
    fn empty_values_are_not_private() {
        assert_eq!(parse_npmrc("registry=\n").npm_default, None);
        assert_eq!(parse_pip_conf("index-url =\n").py_default, None);
    }

    #[test]
    fn match_rule_by_ecosystem() {
        let mut r = PrivateRules::default();
        r.npm_scopes.insert("@acme".into(), "h".into());
        let scoped = PackageKey::new(Ecosystem::Npm, "@acme/core", "1.0.0");
        let other = PackageKey::new(Ecosystem::Npm, "@other/core", "1.0.0");
        let py = PackageKey::new(Ecosystem::PyPI, "requests", "2.0");
        assert!(r.match_rule(&scoped).is_some());
        assert!(r.match_rule(&other).is_none());
        assert!(r.match_rule(&py).is_none());
    }
}
