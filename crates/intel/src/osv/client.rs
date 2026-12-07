//! OSV.dev API client.
//!
//! `POST /v1/querybatch` returns, per query and in input order, only `{id, modified}` pairs, and
//! an optional per-query `next_page_token`. We keep the input index of every query, paginate each
//! index independently, bisect batches rejected with HTTP 400 to isolate malformed items, and turn
//! transport/5xx failures into UNSCANNED for exactly the affected items.

use std::collections::HashMap;

use pkgw_model::{Ecosystem, UnscannedReason, Untrusted};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::schema::{parse_time, valid_id};
use crate::net::{Http, NetError, backoff};

pub const DEFAULT_BASE: &str = "https://api.osv.dev";
const MAX_BATCH: usize = 1000;
const MAX_PAGES: usize = 50;
const MAX_ATTEMPTS: u32 = 4;
const BATCH_RESPONSE_LIMIT: usize = 256 * 1024 * 1024;
const VULN_RESPONSE_LIMIT: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct QueryKey {
    pub ecosystem: Ecosystem,
    /// Name as sent to OSV (normalized for PyPI).
    pub name: String,
    pub version: String,
}

/// Outcome per query: the vulns that matched (possibly none), or why it is unscanned.
pub type QueryOutcome = Result<Vec<(String, OffsetDateTime)>, UnscannedReason>;

pub struct OsvClient {
    http: Http,
    base: String,
}

#[derive(Serialize)]
struct BatchReq<'a> {
    queries: Vec<Q<'a>>,
}
#[derive(Serialize)]
struct Q<'a> {
    package: P<'a>,
    version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_token: Option<&'a str>,
}
#[derive(Serialize)]
struct P<'a> {
    name: &'a str,
    ecosystem: &'a str,
}
#[derive(Deserialize)]
struct BatchResp {
    #[serde(default)]
    results: Vec<BatchItem>,
}
#[derive(Deserialize, Default)]
struct BatchItem {
    #[serde(default)]
    vulns: Vec<VulnRef>,
    #[serde(default)]
    next_page_token: Option<String>,
}
#[derive(Deserialize)]
struct VulnRef {
    id: String,
    modified: Option<String>,
}

enum BatchErr {
    BadRequest,
    Failed(NetError),
}

impl OsvClient {
    pub fn new(http: Http, base: Option<String>) -> Self {
        OsvClient {
            http,
            base: base
                .unwrap_or_else(|| DEFAULT_BASE.to_owned())
                .trim_end_matches('/')
                .to_owned(),
        }
    }

    async fn post_batch(
        &self,
        items: &[(&QueryKey, Option<&str>)],
    ) -> Result<Vec<BatchItem>, BatchErr> {
        let body = BatchReq {
            queries: items
                .iter()
                .map(|(k, tok)| Q {
                    package: P {
                        name: &k.name,
                        ecosystem: k.ecosystem.osv_name(),
                    },
                    version: &k.version,
                    page_token: *tok,
                })
                .collect(),
        };
        let mut last = NetError::Transport("not attempted".into());
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                backoff(attempt - 1).await;
            }
            let resp = match self
                .http
                .client
                .post(format!("{}/v1/querybatch", self.base))
                .json(&body)
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    last = NetError::Transport(e.to_string());
                    continue;
                }
            };
            if let Err(e) = self.http.check_version(&resp) {
                return Err(BatchErr::Failed(e));
            }
            let status = resp.status().as_u16();
            match status {
                200 => {}
                400 => return Err(BatchErr::BadRequest),
                s => {
                    last = NetError::Status { status: s };
                    if last.is_transient() {
                        continue;
                    }
                    return Err(BatchErr::Failed(last));
                }
            }
            let bytes = match Http::read_capped(resp, BATCH_RESPONSE_LIMIT).await {
                Ok(b) => b,
                Err(e) if e.is_transient() => {
                    last = e;
                    continue;
                }
                Err(e) => return Err(BatchErr::Failed(e)),
            };
            let parsed: BatchResp = serde_json::from_slice(&bytes)
                .map_err(|e| BatchErr::Failed(NetError::Malformed(e.to_string())))?;
            if parsed.results.len() != items.len() {
                return Err(BatchErr::Failed(NetError::Malformed(format!(
                    "expected {} results, got {}",
                    items.len(),
                    parsed.results.len()
                ))));
            }
            return Ok(parsed.results);
        }
        Err(BatchErr::Failed(last))
    }

    /// Run one batch; on HTTP 400 bisect to isolate the malformed queries.
    fn run_batch<'a>(
        &'a self,
        idx: Vec<usize>,
        keys: &'a [QueryKey],
        tokens: &'a HashMap<usize, String>,
        out: &'a mut HashMap<usize, Result<BatchItem, UnscannedReason>>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + 'a>> {
        Box::pin(async move {
            let items: Vec<(&QueryKey, Option<&str>)> = idx
                .iter()
                .map(|&i| (&keys[i], tokens.get(&i).map(String::as_str)))
                .collect();
            match self.post_batch(&items).await {
                Ok(results) => {
                    for (i, r) in idx.into_iter().zip(results) {
                        out.insert(i, Ok(r));
                    }
                }
                Err(BatchErr::BadRequest) if idx.len() > 1 => {
                    let (a, b) = idx.split_at(idx.len() / 2);
                    let (a, b) = (a.to_vec(), b.to_vec());
                    self.run_batch(a, keys, tokens, out).await;
                    self.run_batch(b, keys, tokens, out).await;
                }
                Err(BatchErr::BadRequest) => {
                    out.insert(
                        idx[0],
                        Err(UnscannedReason::OsvRejected { http_status: 400 }),
                    );
                }
                Err(BatchErr::Failed(e)) => {
                    for i in idx {
                        out.insert(
                            i,
                            Err(UnscannedReason::OsvUnavailable {
                                detail: Untrusted::new(e.to_string()),
                            }),
                        );
                    }
                }
            }
        })
    }

    /// Query all keys. The returned vector is index-aligned with `keys`.
    pub async fn query_batch(&self, keys: &[QueryKey]) -> Vec<QueryOutcome> {
        let mut acc: Vec<QueryOutcome> = vec![Ok(Vec::new()); keys.len()];
        let mut pending: Vec<usize> = (0..keys.len()).collect();
        let mut tokens: HashMap<usize, String> = HashMap::new();
        let mut pages = 0;
        while !pending.is_empty() {
            pages += 1;
            let mut round: HashMap<usize, Result<BatchItem, UnscannedReason>> = HashMap::new();
            for chunk in pending.chunks(MAX_BATCH) {
                self.run_batch(chunk.to_vec(), keys, &tokens, &mut round)
                    .await;
            }
            let mut next = Vec::new();
            for i in pending {
                match round.remove(&i) {
                    Some(Ok(item)) => {
                        if let Ok(v) = &mut acc[i] {
                            for r in item.vulns {
                                if !valid_id(&r.id) {
                                    continue;
                                }
                                let m = r
                                    .modified
                                    .as_deref()
                                    .and_then(parse_time)
                                    .unwrap_or(OffsetDateTime::now_utc());
                                v.push((r.id, m));
                            }
                        }
                        match item.next_page_token {
                            Some(t) if !t.is_empty() && pages < MAX_PAGES => {
                                tokens.insert(i, t);
                                next.push(i);
                            }
                            Some(t) if !t.is_empty() => {
                                acc[i] = Err(UnscannedReason::OsvUnavailable {
                                    detail: Untrusted::new(format!(
                                        "pagination exceeded {MAX_PAGES} pages"
                                    )),
                                });
                            }
                            _ => {}
                        }
                    }
                    Some(Err(reason)) => acc[i] = Err(reason),
                    None => {
                        acc[i] = Err(UnscannedReason::OsvUnavailable {
                            detail: Untrusted::new("no result for query".into()),
                        })
                    }
                }
            }
            pending = next;
        }
        for v in acc.iter_mut().flatten() {
            v.sort_by(|a, b| a.0.cmp(&b.0));
            v.dedup_by(|a, b| a.0 == b.0);
        }
        acc
    }

    /// Fetch one full record. Returns the raw JSON text.
    pub async fn get_vuln(&self, id: &str) -> Result<String, NetError> {
        if !valid_id(id) {
            return Err(NetError::Malformed("invalid advisory id".into()));
        }
        let url = format!("{}/v1/vulns/{id}", self.base);
        let mut last = NetError::Transport("not attempted".into());
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                backoff(attempt - 1).await;
            }
            match self.http.get_bytes(&url, VULN_RESPONSE_LIMIT).await {
                Ok(b) => {
                    return String::from_utf8(b)
                        .map_err(|_| NetError::Malformed("not UTF-8".into()));
                }
                Err(e) if e.is_transient() => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }
}
