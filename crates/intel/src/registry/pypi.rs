//! PyPI (pypi.org).
//!
//! Endpoints and fields (checked against primary sources on 2026-12-07):
//! * `GET /pypi/<project>/<version>/json`: the release's files in `urls`, each with
//!   `upload_time_iso_8601`, plus `info.requires_dist` and `info.yanked`. The release endpoint is
//!   the small one (it omits the deprecated `releases` map).
//!   Source: <https://docs.pypi.org/api/json/>
//! * `GET /simple/<project>/` with `Accept: application/vnd.pypi.simple.v1+json`: PEP 700 adds a
//!   top-level `versions` list (api-version ≥ 1.1) and per-file `upload-time`; PEP 740 adds a
//!   per-file `provenance` URL (api-version ≥ 1.3). We use it only for the `versions` list.
//!   Sources: <https://peps.python.org/pep-0700/>, <https://peps.python.org/pep-0740/>
//! * `GET /integrity/<project>/<version>/<filename>/provenance` with
//!   `Accept: application/vnd.pypi.integrity.v1+json` returns `{version: 1,
//!   attestation_bundles: [{publisher, attestations}]}`; `404` means "file has no provenance".
//!   The GitHub publisher carries `kind`, `repository`, `workflow`, `environment`.
//!   Source: <https://docs.pypi.org/api/integrity/> (and a live response for
//!   `sampleproject 4.0.0`). PEP 740 only requires `kind` and `claims`; other publisher kinds'
//!   fields are not assumed.
//!
//! Release time = the **latest** file upload time of the release (files can be added to a release
//! later; the youngest file is what a resolver might pick, so this fails toward "too new").
//! Provenance is read for one deterministic file of the release (the sdist, else the
//! lexicographically first file): a sample, not every file. The bundles' signatures are **not**
//! verified.

use std::collections::BTreeSet;

use pkgw_model::{Ecosystem, Untrusted};
use serde::Deserialize;
use serde_json::Value;

use super::{
    Lookup, PackageAnswer, PackageQuery, ParentCandidate, ProvenanceClaim, PublishTime,
    RegistryClient, json, net_reason, newer, parse_rfc3339, same_major, sort_versions, unknown,
    url_safe_version,
};

pub const RELEASE_LIMIT: usize = 8 * 1024 * 1024;
pub const SIMPLE_LIMIT: usize = 16 * 1024 * 1024;
pub const PROVENANCE_LIMIT: usize = 4 * 1024 * 1024;
/// Each PyPI candidate costs one request, so fewer are checked than for npm.
pub const MAX_PARENT_CANDIDATES: usize = 10;
const SIMPLE_JSON: &str = "application/vnd.pypi.simple.v1+json";
const INTEGRITY_JSON: &str = "application/vnd.pypi.integrity.v1+json";

/// A PEP 503-normalized name (`[a-z0-9-]`).
pub fn url_name(name: &str) -> Option<&str> {
    (!name.is_empty()
        && name.len() <= 200
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'))
    .then_some(name)
}

fn url_safe_filename(f: &str) -> Option<String> {
    (!f.is_empty()
        && f.len() <= 255
        && !f.contains("..")
        && f.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '!')))
    .then(|| f.replace('+', "%2B").replace('!', "%21"))
}

#[derive(Deserialize)]
struct Release {
    info: Info,
    urls: Vec<FileEntry>,
}
#[derive(Deserialize)]
struct Info {
    #[serde(default)]
    requires_dist: Option<Vec<String>>,
    #[serde(default)]
    yanked: Option<bool>,
}
#[derive(Deserialize)]
struct FileEntry {
    filename: String,
    #[serde(default)]
    packagetype: Option<String>,
    #[serde(default)]
    upload_time_iso_8601: Option<String>,
}

#[derive(Deserialize)]
struct Simple {
    meta: SimpleMeta,
    #[serde(default)]
    versions: Option<Vec<String>>,
}
#[derive(Deserialize)]
struct SimpleMeta {
    #[serde(rename = "api-version")]
    api_version: String,
}

#[derive(Deserialize)]
struct ProvenanceDoc {
    attestation_bundles: Vec<Bundle>,
}
#[derive(Deserialize)]
struct Bundle {
    publisher: Value,
    #[serde(default)]
    attestations: Vec<Value>,
}

async fn release(c: &RegistryClient, name: &str, v: &str) -> Result<Release, String> {
    let ver = url_safe_version(v).ok_or("the version cannot be looked up safely")?;
    let url = format!("{}/pypi/{name}/{ver}/json", c.pypi_base);
    match c.get(&url, "application/json", RELEASE_LIMIT).await {
        Ok(Some(b)) => json(&b),
        Ok(None) => Err("the release is not on PyPI".into()),
        Err(e) => Err(net_reason(&e)),
    }
}

pub(crate) async fn lookup(c: &RegistryClient, q: &PackageQuery) -> PackageAnswer {
    let Some(name) = url_name(&q.name) else {
        return PackageAnswer::all_failed(q, "the package name cannot be looked up safely");
    };
    let mut a = PackageAnswer::default();
    let wanted: BTreeSet<&String> = q.times.iter().chain(&q.claims).collect();
    for v in wanted {
        let rel = release(c, name, v).await;
        if q.times.contains(v) {
            a.times.insert(
                v.clone(),
                match &rel {
                    Ok(r) => publish_time(r),
                    Err(e) => unknown(e.clone()),
                },
            );
        }
        if q.claims.contains(v) {
            let claim = match &rel {
                Ok(r) => claim_for(c, name, v, r).await,
                Err(e) => unknown(e.clone()),
            };
            a.claims.insert(v.clone(), claim);
        }
    }
    for (child, from) in &q.children {
        a.children.insert(
            (child.clone(), from.clone()),
            parent_candidates(c, name, child, from).await,
        );
    }
    a
}

fn publish_time(r: &Release) -> Lookup<PublishTime> {
    if r.urls.is_empty() {
        return unknown("the release has no files");
    }
    let mut latest = None;
    for f in &r.urls {
        let t = f
            .upload_time_iso_8601
            .as_deref()
            .and_then(parse_rfc3339)
            .ok_or_else(|| Untrusted::new("a file has no parseable upload time".to_owned()))?;
        latest = Some(latest.map_or(t, |l: pkgw_model::Timestamp| l.max(t)));
    }
    latest
        .map(PublishTime)
        .ok_or_else(|| Untrusted::new("no upload time".to_owned()))
}

async fn claim_for(
    c: &RegistryClient,
    name: &str,
    v: &str,
    r: &Release,
) -> Lookup<ProvenanceClaim> {
    let file = r
        .urls
        .iter()
        .find(|f| f.packagetype.as_deref() == Some("sdist"))
        .or_else(|| r.urls.iter().min_by(|a, b| a.filename.cmp(&b.filename)))
        .ok_or_else(|| Untrusted::new("the release has no files".to_owned()))?;
    let fname = url_safe_filename(&file.filename)
        .ok_or_else(|| Untrusted::new("a file name cannot be looked up safely".to_owned()))?;
    let ver = url_safe_version(v)
        .ok_or_else(|| Untrusted::new("the version cannot be looked up safely".to_owned()))?;
    let url = format!("{}/integrity/{name}/{ver}/{fname}/provenance", c.pypi_base);
    match c.get(&url, INTEGRITY_JSON, PROVENANCE_LIMIT).await {
        // Documented: "404 Not Found - file has no provenance".
        Ok(None) => Ok(ProvenanceClaim::unattested()),
        Ok(Some(b)) => parse_provenance(&json::<ProvenanceDoc>(&b).map_err(Untrusted::new)?),
        Err(e) => unknown(net_reason(&e)),
    }
}

fn parse_provenance(doc: &ProvenanceDoc) -> Lookup<ProvenanceClaim> {
    let first = doc
        .attestation_bundles
        .first()
        .ok_or_else(|| Untrusted::new("provenance has no attestation bundles".to_owned()))?;
    if doc
        .attestation_bundles
        .iter()
        .any(|b| b.publisher != first.publisher || b.attestations.is_empty())
    {
        return unknown("provenance bundles disagree on the publisher or carry no attestations");
    }
    let p = &first.publisher;
    let s = |k: &str| {
        p.get(k)
            .and_then(Value::as_str)
            .filter(|x| !x.is_empty())
            .map(|x| Untrusted::new(x.to_owned()))
    };
    let Some(kind) = p.get("kind").and_then(Value::as_str) else {
        return unknown("provenance publisher has no kind");
    };
    let (repo, workflow) = (s("repository"), s("workflow"));
    if kind == "GitHub" && (repo.is_none() || workflow.is_none()) {
        return unknown("GitHub publisher is missing the repository or workflow");
    }
    Ok(ProvenanceClaim {
        attested: true,
        source_repo: repo,
        workflow_path: workflow,
        issuer: Some(Untrusted::new(format!("publisher-kind:{kind}"))),
    })
}

/// `requires_dist` entries for `child` that are not behind an `extra` marker. One distinct
/// specifier → `Some(range)`; none → `None` (does not depend on it); several distinct ones or a
/// URL requirement → `Err` (ambiguous: the release is not offered as a candidate).
pub(crate) fn child_range(requires: &[String], child: &str) -> Result<Option<String>, ()> {
    let mut found: BTreeSet<String> = BTreeSet::new();
    for r in requires {
        let (req, marker) = r.split_once(';').unwrap_or((r.as_str(), ""));
        if marker.contains("extra") {
            continue;
        }
        let req = req.trim();
        let end = req
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            .unwrap_or(req.len());
        if pkgw_versions::normalize_name(Ecosystem::PyPI, &req[..end]) != child {
            continue;
        }
        let mut rest = req[end..].trim();
        if let Some(after) = rest.strip_prefix('[') {
            rest = after.split_once(']').ok_or(())?.1.trim();
        }
        if rest.starts_with('@') {
            return Err(());
        }
        let rest = rest
            .strip_prefix('(')
            .and_then(|x| x.strip_suffix(')'))
            .unwrap_or(rest)
            .trim();
        found.insert(rest.to_owned());
    }
    match found.len() {
        0 => Ok(None),
        1 => Ok(found.into_iter().next()),
        _ => Err(()),
    }
}

async fn parent_candidates(
    c: &RegistryClient,
    name: &str,
    child: &str,
    from: &str,
) -> Lookup<Vec<ParentCandidate>> {
    let url = format!("{}/simple/{name}/", c.pypi_base);
    let simple: Simple = match c.get(&url, SIMPLE_JSON, SIMPLE_LIMIT).await {
        Ok(Some(b)) => json(&b).map_err(Untrusted::new)?,
        Ok(None) => return unknown("the project is not on PyPI"),
        Err(e) => return unknown(net_reason(&e)),
    };
    // PEP 700: `versions` requires api-version 1.1 or later.
    let api_ok = simple
        .meta
        .api_version
        .split_once('.')
        .and_then(|(a, b)| Some((a.parse::<u32>().ok()?, b.parse::<u32>().ok()?)))
        .is_some_and(|v| v >= (1, 1));
    let Some(all) = simple.versions.filter(|_| api_ok) else {
        return unknown("the Simple API response has no `versions` list (PEP 700)");
    };
    let mut cands: Vec<ParentCandidate> = all
        .into_iter()
        .filter(|v| {
            v.parse::<pep440_rs::Version>()
                .is_ok_and(|p| !p.any_prerelease())
                && newer(Ecosystem::PyPI, v, from)
                && same_major(Ecosystem::PyPI, from, v)
        })
        .map(|v| ParentCandidate {
            version: v,
            child_range: None,
        })
        .collect();
    sort_versions(Ecosystem::PyPI, &mut cands);
    cands.truncate(MAX_PARENT_CANDIDATES);
    let mut out = Vec::new();
    for cand in cands {
        // A candidate we cannot read is skipped (it is never offered), not guessed.
        let Ok(r) = release(c, name, &cand.version).await else {
            continue;
        };
        if r.info.yanked == Some(true) {
            continue;
        }
        if let Ok(range) = child_range(r.info.requires_dist.as_deref().unwrap_or(&[]), child) {
            out.push(ParentCandidate {
                version: cand.version,
                child_range: range,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn requires_dist_ranges() {
        let r = s(&[
            "peppercorn",
            "check-manifest; extra == \"dev\"",
            "Urllib3[socks] (>=1.21.1,<3) ; python_version >= \"3.8\"",
        ]);
        assert_eq!(child_range(&r, "peppercorn"), Ok(Some(String::new())));
        assert_eq!(child_range(&r, "check-manifest"), Ok(None));
        assert_eq!(
            child_range(&r, "urllib3"),
            Ok(Some(">=1.21.1,<3".to_owned()))
        );
        assert_eq!(child_range(&r, "absent"), Ok(None));
        let amb = s(&["x>=1; python_version<'3'", "x>=2; python_version>='3'"]);
        assert_eq!(child_range(&amb, "x"), Err(()));
        assert_eq!(child_range(&s(&["x @ https://e/x.whl"]), "x"), Err(()));
    }

    #[test]
    fn names_are_validated() {
        assert!(url_name("sampleproject").is_some());
        assert!(url_name("Sample").is_none());
        assert!(url_name("a/b").is_none());
        assert!(url_safe_filename("x-1.0.tar.gz").is_some());
        assert!(url_safe_filename("../x").is_none());
    }
}
