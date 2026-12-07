//! Registry metadata client (STEP0 D13): the second egress, separate from OSV.
//!
//! What it fetches, and only for the packages and versions a remediation plan needs:
//! * the publish time of a release (cooldown),
//! * the publisher identity a release *claims* (provenance continuity),
//! * the dependency range newer releases of a direct parent declare for a child (ladder step 1).
//!
//! Rules:
//! * **Fail closed.** Every lookup is `Result<T, reason>`. Network errors, non-200 statuses,
//!   timeouts, oversize bodies, malformed JSON and missing fields are all `Err`: the caller maps
//!   them to cooldown `Unknown` / provenance `Unavailable`. Nothing is inferred from a failure.
//!   The only "negative" fact we accept is a documented one (PyPI: provenance 404 = "file has no
//!   provenance"; npm: no `dist.attestations` in the packument).
//! * **Claims, not verification.** Attestation contents are read from registry JSON (and, for npm,
//!   the in-toto statement inside the DSSE envelope is decoded). **No Sigstore signature,
//!   certificate chain or transparency-log inclusion is verified.** Every claim is therefore
//!   labelled [`SIGNATURE_STATUS_LABEL`] and [`ProvenanceClaim::SIGNATURE_VERIFIED`] is `false`.
//! * **Privacy.** The caller decides what may be queried (only public/unknown-origin packages, see
//!   `RegistryOrigin::may_query_osv`); this client only ever sends the package name and version in
//!   the URL path. No query strings, credentials or cookies; a generic User-Agent
//!   ([`crate::net::HttpConfig`]). URLs are built from our own base URL: URLs found in registry
//!   metadata are never followed.
//! * **Bounded.** Per-request timeouts (via [`crate::net::Http`]), body size caps, at most
//!   [`MAX_ATTEMPTS`] attempts with backoff for transient failures, at most [`MAX_IN_FLIGHT`]
//!   packages in flight and an overall time budget for a whole batch.
//! * Every string from registry JSON that can reach a user (repository, workflow, issuer, reasons)
//!   is `Untrusted<String>`.

pub mod npm;
pub mod pypi;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use pkgw_model::{Ecosystem, Timestamp, Untrusted};

use crate::net::{Http, NetError, backoff};

pub const DEFAULT_NPM_BASE: &str = "https://registry.npmjs.org";
pub const DEFAULT_PYPI_BASE: &str = "https://pypi.org";

/// Shown wherever a provenance claim is displayed: we read it, we did not verify it.
pub const SIGNATURE_STATUS_LABEL: &str = "claimed (unverified signature)";

pub const MAX_ATTEMPTS: u32 = 3;
/// Packages looked up concurrently.
pub const MAX_IN_FLIGHT: usize = 6;
/// Wall-clock budget for one [`RegistryClient::lookup_all`] call; unfinished lookups fail closed.
pub const DEFAULT_BUDGET: Duration = Duration::from_secs(120);
/// Per-request timeouts for registry calls (smaller than OSV's: these are small documents).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Registry publish time of one release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishTime(pub Timestamp);

/// The publisher identity a release claims in registry metadata. **Not signature-verified.**
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProvenanceClaim {
    /// The registry advertises a build-provenance attestation for this release.
    pub attested: bool,
    /// npm: SLSA `externalParameters.workflow.repository`; PyPI: publisher `repository`.
    pub source_repo: Option<Untrusted<String>>,
    /// npm: SLSA `externalParameters.workflow.path`; PyPI: publisher `workflow`.
    pub workflow_path: Option<Untrusted<String>>,
    /// Not the OIDC issuer itself (that lives in the unverified certificate): npm `builder:<id>`
    /// from SLSA `runDetails.builder.id`; PyPI `publisher-kind:<kind>`. A change still signals a
    /// changed build platform.
    pub issuer: Option<Untrusted<String>>,
}

impl ProvenanceClaim {
    /// This build never verifies Sigstore signatures.
    pub const SIGNATURE_VERIFIED: bool = false;

    pub fn unattested() -> Self {
        ProvenanceClaim {
            attested: false,
            source_repo: None,
            workflow_path: None,
            issuer: None,
        }
    }
}

/// A newer release of a parent and the range it declares for one child (`None`: it does not
/// depend on the child).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentCandidate {
    pub version: String,
    pub child_range: Option<String>,
}

/// `Err` carries why the value is unknown (shown to the user, so untrusted).
pub type Lookup<T> = Result<T, Untrusted<String>>;

fn unknown<T>(why: impl Into<String>) -> Lookup<T> {
    Err(Untrusted::new(why.into()))
}

/// What to look up for one package. `name` is the normalized name (PEP 503 for PyPI).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageQuery {
    pub ecosystem: Option<Ecosystem>,
    pub name: String,
    pub times: BTreeSet<String>,
    pub claims: BTreeSet<String>,
    /// `(child normalized name, current parent version)`.
    pub children: BTreeSet<(String, String)>,
}

impl PackageQuery {
    pub fn new(ecosystem: Ecosystem, name: &str) -> Self {
        PackageQuery {
            ecosystem: Some(ecosystem),
            name: name.to_owned(),
            ..Default::default()
        }
    }
    pub fn is_empty(&self) -> bool {
        self.times.is_empty() && self.claims.is_empty() && self.children.is_empty()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageAnswer {
    pub times: BTreeMap<String, Lookup<PublishTime>>,
    pub claims: BTreeMap<String, Lookup<ProvenanceClaim>>,
    pub children: BTreeMap<(String, String), Lookup<Vec<ParentCandidate>>>,
}

impl PackageAnswer {
    /// Every requested item failed with `why`.
    pub fn all_failed(q: &PackageQuery, why: &str) -> Self {
        PackageAnswer {
            times: q.times.iter().map(|v| (v.clone(), unknown(why))).collect(),
            claims: q.claims.iter().map(|v| (v.clone(), unknown(why))).collect(),
            children: q
                .children
                .iter()
                .map(|c| (c.clone(), unknown(why)))
                .collect(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("not found on the registry")]
    NotFound,
    #[error("{0}")]
    Net(#[from] NetError),
    #[error("the name or version cannot be looked up safely")]
    InvalidInput,
}

pub struct RegistryClient {
    http: Http,
    npm_base: String,
    pypi_base: String,
    budget: Duration,
}

/// Base URL override: must be plain `scheme://host[:port][/path]` without credentials, query or
/// fragment (an override pointing at a private mirror must not carry tokens in the URL).
pub fn valid_base(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    !rest.is_empty() && !rest.contains(['@', '?', '#', ' ', '\\']) && rest.is_ascii()
}

impl RegistryClient {
    /// `npm_base` / `pypi_base`: overrides (tests, mirrors); rejected if not [`valid_base`].
    pub fn new(
        http: Http,
        npm_base: Option<String>,
        pypi_base: Option<String>,
    ) -> Result<Self, RegistryError> {
        let pick = |o: Option<String>, d: &str| -> Result<String, RegistryError> {
            let s = o.unwrap_or_else(|| d.to_owned());
            if !valid_base(&s) {
                return Err(RegistryError::InvalidInput);
            }
            Ok(s.trim_end_matches('/').to_owned())
        };
        Ok(RegistryClient {
            http,
            npm_base: pick(npm_base, DEFAULT_NPM_BASE)?,
            pypi_base: pick(pypi_base, DEFAULT_PYPI_BASE)?,
            budget: DEFAULT_BUDGET,
        })
    }

    pub fn with_budget(mut self, budget: Duration) -> Self {
        self.budget = budget;
        self
    }

    /// GET with retries. `Ok(None)` = HTTP 404 (the only non-200 status with a meaning).
    pub(crate) async fn get(
        &self,
        url: &str,
        accept: &str,
        limit: usize,
    ) -> Result<Option<Vec<u8>>, NetError> {
        let mut last = NetError::Transport("not attempted".into());
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                backoff(attempt - 1).await;
            }
            let resp = match self
                .http
                .client
                .get(url)
                .header(reqwest::header::ACCEPT, accept)
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    last = NetError::Transport(e.to_string());
                    continue;
                }
            };
            self.http.check_version(&resp)?;
            match resp.status().as_u16() {
                200 => {}
                404 => return Ok(None),
                s => {
                    last = NetError::Status { status: s };
                    if last.is_transient() {
                        continue;
                    }
                    return Err(last);
                }
            }
            match Http::read_capped(resp, limit).await {
                Ok(b) => return Ok(Some(b)),
                Err(e) if e.is_transient() => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    /// Look up one package. Never panics; every requested item gets an answer.
    pub async fn lookup(&self, q: &PackageQuery) -> PackageAnswer {
        match q.ecosystem {
            Some(Ecosystem::Npm) => npm::lookup(self, q).await,
            Some(Ecosystem::PyPI) => pypi::lookup(self, q).await,
            None => PackageAnswer::all_failed(q, "no ecosystem"),
        }
    }

    /// Look up many packages, at most [`MAX_IN_FLIGHT`] at a time, within the client's budget.
    /// The result is index-aligned with `queries`.
    pub async fn lookup_all(self: &Arc<Self>, queries: Vec<PackageQuery>) -> Vec<PackageAnswer> {
        let deadline = tokio::time::Instant::now() + self.budget;
        let mut out: Vec<Option<PackageAnswer>> = vec![None; queries.len()];
        let mut set = tokio::task::JoinSet::new();
        let mut next = 0usize;
        loop {
            while set.len() < MAX_IN_FLIGHT && next < queries.len() {
                let me = Arc::clone(self);
                let q = queries[next].clone();
                let i = next;
                set.spawn(async move { (i, me.lookup(&q).await) });
                next += 1;
            }
            if set.is_empty() {
                break;
            }
            match tokio::time::timeout_at(deadline, set.join_next()).await {
                Ok(Some(Ok((i, a)))) => out[i] = Some(a),
                Ok(Some(Err(_))) => {} // task panicked/cancelled: stays None → failed below
                Ok(None) => break,
                Err(_) => {
                    set.abort_all();
                    break;
                }
            }
        }
        out.into_iter()
            .zip(&queries)
            .map(|(a, q)| {
                a.unwrap_or_else(|| {
                    PackageAnswer::all_failed(q, "registry lookup did not finish in time")
                })
            })
            .collect()
    }
}

// ───────────────────────── shared validation / parsing helpers ─────────────────────────

/// Versions we put in a URL path: conservative charset, bounded length.
pub(crate) fn url_safe_version(v: &str) -> Option<String> {
    if v.is_empty()
        || v.len() > 128
        || v.contains("..")
        || !v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '!'))
    {
        return None;
    }
    Some(v.replace('+', "%2B").replace('!', "%21"))
}

pub(crate) fn parse_rfc3339(s: &str) -> Option<Timestamp> {
    Timestamp::parse(s, &time::format_description::well_known::Rfc3339).ok()
}

/// Leading numeric components and epoch, used for the same-major filter of parent candidates.
fn leading(v: &str) -> Option<(u64, Vec<u64>)> {
    let v = v.trim().trim_start_matches(['v', 'V', '=']);
    let (epoch, rest) = match v.split_once('!') {
        Some((e, r)) => (e.parse().ok()?, r),
        None => (0, v),
    };
    let nums: Vec<u64> = rest
        .split('.')
        .map_while(|p| {
            let d: String = p.chars().take_while(char::is_ascii_digit).collect();
            d.parse().ok()
        })
        .collect();
    (!nums.is_empty()).then_some((epoch, nums))
}

/// Same rule as the ladder's `is_major_jump` (npm `0.x`: the minor is the major). The ladder
/// re-applies its own filter; this only bounds what we fetch.
pub(crate) fn same_major(eco: Ecosystem, from: &str, to: &str) -> bool {
    let (Some((ea, a)), Some((eb, b))) = (leading(from), leading(to)) else {
        return false;
    };
    let get = |v: &Vec<u64>, i: usize| v.get(i).copied().unwrap_or(0);
    ea == eb
        && get(&a, 0) == get(&b, 0)
        && !(eco == Ecosystem::Npm && get(&a, 0) == 0 && get(&a, 1) != get(&b, 1))
}

pub(crate) fn newer(eco: Ecosystem, candidate: &str, than: &str) -> bool {
    pkgw_versions::compare(eco, candidate, than).is_ok_and(|o| o == std::cmp::Ordering::Greater)
}

pub(crate) fn sort_versions(eco: Ecosystem, v: &mut [ParentCandidate]) {
    v.sort_by(|a, b| {
        pkgw_versions::compare(eco, &a.version, &b.version).unwrap_or(std::cmp::Ordering::Equal)
    });
}

pub(crate) fn net_reason(e: &NetError) -> String {
    format!("registry unreachable: {e}")
}

pub(crate) fn json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    serde_json::from_slice(bytes).map_err(|e| format!("malformed registry response: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_urls_without_credentials_only() {
        assert!(valid_base("https://registry.npmjs.org"));
        assert!(valid_base("http://127.0.0.1:9/x"));
        assert!(!valid_base("https://user:tok@registry.example"));
        assert!(!valid_base("https://registry.example/?token=x"));
        assert!(!valid_base("ftp://x"));
    }

    #[test]
    fn versions_are_url_safe() {
        assert_eq!(url_safe_version("1.0.0+local").unwrap(), "1.0.0%2Blocal");
        assert!(url_safe_version("../../etc").is_none());
        assert!(url_safe_version("1.0/2").is_none());
        assert!(url_safe_version("1.0?x").is_none());
    }

    #[test]
    fn same_major_rules() {
        assert!(same_major(Ecosystem::Npm, "1.2.0", "1.9.0"));
        assert!(!same_major(Ecosystem::Npm, "1.2.0", "2.0.0"));
        assert!(!same_major(Ecosystem::Npm, "0.2.0", "0.3.0"));
        assert!(same_major(Ecosystem::PyPI, "2.0", "2.31.0"));
        assert!(!same_major(Ecosystem::PyPI, "x", "2.31.0"));
    }
}
