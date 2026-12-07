//! npm registry (registry.npmjs.org).
//!
//! Endpoints and fields (checked against primary sources on 2026-12-07):
//! * `GET /<name>` with `Accept: application/json` returns the **full** packument. Its top-level
//!   `time` object maps each version to its publish time. The abbreviated "install" document
//!   (`application/vnd.npm.install-v1+json`) has **no** `time` field, so the full document is
//!   required for cooldown. Per-version `dependencies` / `optionalDependencies` map names to semver
//!   ranges. Source: <https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md>
//! * Scoped names are requested as `@scope%2fname` (the form the registry itself uses in
//!   `dist.attestations.url`, observed in a live response for `@sigstore/core`).
//! * `versions[v].dist.attestations = {url, provenance: {predicateType}}` advertises
//!   attestations; `GET /-/npm/v1/attestations/<name>@<version>` returns
//!   `{attestations: [{predicateType, bundle}]}` where `bundle` is a Sigstore bundle whose
//!   `dsseEnvelope.payload` is a base64 in-toto statement. For `https://slsa.dev/provenance/v1`
//!   the statement's `predicate.buildDefinition.externalParameters.workflow` carries `repository`
//!   and `path`, and `runDetails.builder.id` the builder. Observed in live responses
//!   (`sigstore@5.0.1`, fixture `fixtures/registry/npm/sigstore@5.0.1.attestations.json`); npm's
//!   docs only describe this as "provenance attestations … verified with `npm audit signatures`":
//!   <https://docs.npmjs.com/generating-provenance-statements>. No other predicate type is parsed
//!   (an unknown one is `Unavailable`, never "continuous").
//!
//! The bundle's signature is **not** verified (see the module docs of `registry`).

use std::collections::BTreeMap;

use base64::Engine as _;
use pkgw_model::{Ecosystem, Untrusted};
use serde::Deserialize;
use serde_json::Value;

use super::{
    Lookup, PackageAnswer, PackageQuery, ParentCandidate, ProvenanceClaim, PublishTime,
    RegistryClient, json, net_reason, newer, parse_rfc3339, same_major, sort_versions, unknown,
    url_safe_version,
};

/// Full packuments can be large; above this the lookup fails closed (cooldown unknown).
pub const PACKUMENT_LIMIT: usize = 32 * 1024 * 1024;
pub const ATTESTATIONS_LIMIT: usize = 4 * 1024 * 1024;
/// Upper bound on parent candidates kept per (parent, child).
pub const MAX_PARENT_CANDIDATES: usize = 200;
pub const SLSA_PROVENANCE_V1: &str = "https://slsa.dev/provenance/v1";

/// npm names (including legacy mixed-case ones): optional `@scope/`, then `[A-Za-z0-9._~-]`.
/// Returns the URL path segment (`@scope%2fname`).
pub fn url_name(name: &str) -> Option<String> {
    let ok = |s: &str| {
        !s.is_empty()
            && !s.starts_with('.')
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '-'))
    };
    if name.len() > 214 {
        return None;
    }
    match name.strip_prefix('@') {
        Some(rest) => {
            let (scope, pkg) = rest.split_once('/')?;
            (ok(scope) && ok(pkg)).then(|| format!("@{scope}%2f{pkg}"))
        }
        None => ok(name).then(|| name.to_owned()),
    }
}

#[derive(Deserialize)]
struct Packument {
    #[serde(default)]
    time: Option<BTreeMap<String, Value>>,
    #[serde(default)]
    versions: Option<BTreeMap<String, Value>>,
}

#[derive(Deserialize)]
struct AttestationsDoc {
    attestations: Vec<AttestationEntry>,
}
#[derive(Deserialize)]
struct AttestationEntry {
    #[serde(rename = "predicateType")]
    predicate_type: String,
    bundle: Value,
}

pub(crate) async fn lookup(c: &RegistryClient, q: &PackageQuery) -> PackageAnswer {
    let Some(seg) = url_name(&q.name) else {
        return PackageAnswer::all_failed(q, "the package name cannot be looked up safely");
    };
    let url = format!("{}/{seg}", c.npm_base);
    let doc = match c.get(&url, "application/json", PACKUMENT_LIMIT).await {
        Ok(Some(b)) => match json::<Packument>(&b) {
            Ok(p) => p,
            Err(e) => return PackageAnswer::all_failed(q, &e),
        },
        Ok(None) => return PackageAnswer::all_failed(q, "the package is not on the npm registry"),
        Err(e) => return PackageAnswer::all_failed(q, &net_reason(&e)),
    };
    let versions = doc.versions.unwrap_or_default();
    let time = doc.time.unwrap_or_default();
    let mut a = PackageAnswer::default();
    for v in &q.times {
        a.times.insert(v.clone(), publish_time(&time, &versions, v));
    }
    for v in &q.claims {
        let claim = match versions.get(v) {
            None => unknown("the version is not in the registry metadata"),
            Some(meta) => claim_for(c, &q.name, &seg, v, meta).await,
        };
        a.claims.insert(v.clone(), claim);
    }
    for (child, from) in &q.children {
        a.children.insert(
            (child.clone(), from.clone()),
            Ok(parent_candidates(&versions, child, from)),
        );
    }
    a
}

fn publish_time(
    time: &BTreeMap<String, Value>,
    versions: &BTreeMap<String, Value>,
    v: &str,
) -> Lookup<PublishTime> {
    if !versions.contains_key(v) {
        return unknown("the version is not in the registry metadata");
    }
    match time.get(v).and_then(Value::as_str) {
        None => unknown("the registry metadata has no publish time for this version"),
        Some(s) => parse_rfc3339(s)
            .map(PublishTime)
            .ok_or_else(|| Untrusted::new("unparseable publish time".to_owned())),
    }
}

fn parent_candidates(
    versions: &BTreeMap<String, Value>,
    child: &str,
    from: &str,
) -> Vec<ParentCandidate> {
    let mut out: Vec<ParentCandidate> = versions
        .iter()
        .filter(|(v, meta)| {
            !v.contains('-') // prereleases are never chosen
                && newer(Ecosystem::Npm, v, from)
                && same_major(Ecosystem::Npm, from, v)
                && meta.get("deprecated").is_none_or(Value::is_null)
        })
        .filter_map(|(v, meta)| {
            let mut range = None;
            for key in ["dependencies", "optionalDependencies"] {
                match meta.get(key).and_then(|d| d.get(child)) {
                    None => {}
                    Some(Value::String(r)) => {
                        range = Some(r.clone());
                        break;
                    }
                    Some(_) => return None, // malformed: not a candidate
                }
            }
            Some(ParentCandidate {
                version: v.clone(),
                child_range: range,
            })
        })
        .collect();
    sort_versions(Ecosystem::Npm, &mut out);
    out.truncate(MAX_PARENT_CANDIDATES);
    out
}

async fn claim_for(
    c: &RegistryClient,
    name: &str,
    seg: &str,
    v: &str,
    meta: &Value,
) -> Lookup<ProvenanceClaim> {
    let dist = meta.get("dist");
    match dist.and_then(|d| d.get("attestations")) {
        None | Some(Value::Null) => return Ok(ProvenanceClaim::unattested()),
        Some(Value::Object(_)) => {}
        Some(_) => return unknown("malformed dist.attestations"),
    }
    let integrity = dist
        .and_then(|d| d.get("integrity"))
        .and_then(Value::as_str)
        .map(str::to_owned);
    let Some(ver) = url_safe_version(v) else {
        return unknown("the version cannot be looked up safely");
    };
    // Our own URL, never the one in the metadata.
    let url = format!("{}/-/npm/v1/attestations/{seg}@{ver}", c.npm_base);
    let bytes = match c.get(&url, "application/json", ATTESTATIONS_LIMIT).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            return unknown("attestations are advertised but the registry did not serve them");
        }
        Err(e) => return unknown(net_reason(&e)),
    };
    let doc: AttestationsDoc = json(&bytes).map_err(Untrusted::new)?;
    parse_provenance(&doc, name, v, integrity.as_deref())
}

/// Extract the claimed publisher identity from the SLSA v1 attestation (signature NOT verified).
fn parse_provenance(
    doc: &AttestationsDoc,
    name: &str,
    v: &str,
    integrity: Option<&str>,
) -> Lookup<ProvenanceClaim> {
    let Some(entry) = doc
        .attestations
        .iter()
        .find(|e| e.predicate_type == SLSA_PROVENANCE_V1)
    else {
        return unknown("no SLSA v1 provenance attestation (other predicate types are not parsed)");
    };
    let env = entry.bundle.get("dsseEnvelope");
    if env
        .and_then(|e| e.get("payloadType"))
        .and_then(Value::as_str)
        != Some("application/vnd.in-toto+json")
    {
        return unknown("unexpected attestation payload type");
    }
    let payload = env
        .and_then(|e| e.get("payload"))
        .and_then(Value::as_str)
        .and_then(|p| base64::engine::general_purpose::STANDARD.decode(p).ok())
        .ok_or_else(|| Untrusted::new("attestation payload is not base64".to_owned()))?;
    let st: Value = json(&payload).map_err(Untrusted::new)?;
    if st.get("predicateType").and_then(Value::as_str) != Some(SLSA_PROVENANCE_V1) {
        return unknown("attestation statement predicate type mismatch");
    }
    // Consistency (not cryptographic) checks: the statement names this exact package version and
    // the tarball digest the registry lists.
    let purl = format!("pkg:npm/{}@{v}", name.replacen('@', "%40", 1));
    let subjects = st.get("subject").and_then(Value::as_array);
    let Some(subject) = subjects.and_then(|s| {
        s.iter()
            .find(|x| x.get("name").and_then(Value::as_str) == Some(&purl))
    }) else {
        return unknown("attestation subject does not name this package version");
    };
    let want = integrity
        .and_then(|i| i.strip_prefix("sha512-"))
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .map(hex::encode);
    let got = subject
        .get("digest")
        .and_then(|d| d.get("sha512"))
        .and_then(Value::as_str);
    if want.is_none() || want.as_deref() != got {
        return unknown("attestation subject digest does not match the registry tarball integrity");
    }
    let wf = st
        .pointer("/predicate/buildDefinition/externalParameters/workflow")
        .ok_or_else(|| Untrusted::new("provenance has no workflow identity".to_owned()))?;
    let s = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .map(|x| Untrusted::new(x.to_owned()))
    };
    let repo = s(wf.get("repository"));
    let path = s(wf.get("path"));
    if repo.is_none() || path.is_none() {
        return unknown("provenance is missing the workflow repository or path");
    }
    Ok(ProvenanceClaim {
        attested: true,
        source_repo: repo,
        workflow_path: path,
        issuer: st
            .pointer("/predicate/runDetails/builder/id")
            .and_then(Value::as_str)
            .map(|b| Untrusted::new(format!("builder:{b}"))),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_validated_and_scopes_encoded() {
        assert_eq!(url_name("left-pad").unwrap(), "left-pad");
        assert_eq!(url_name("@sigstore/core").unwrap(), "@sigstore%2fcore");
        assert!(url_name("../x").is_none());
        assert!(url_name("a/b").is_none());
        assert!(url_name("@a/b/c").is_none());
        assert!(url_name("x?y").is_none());
        assert!(url_name("").is_none());
    }
}
