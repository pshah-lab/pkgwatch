//! A fake OSV.dev served by wiremock. It answers `querybatch` by evaluating the fixture records
//! with our own range evaluator, supports forced pagination, 400s and 5xx for chosen packages,
//! and serves `/v1/vulns/{id}`.

#![allow(dead_code)]

use std::sync::{Arc, Mutex};

use pkgw_intel::osv::parse_record;
use pkgw_model::Ecosystem;
use serde_json::{Value, json};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers};

pub fn fixture(id: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/osv")
        .join(format!("{id}.json"));
    std::fs::read_to_string(p).unwrap()
}

pub const ALL: &[&str] = &[
    "GHSA-jf85-cpcp-j695",
    "GHSA-35jh-r3h4-6jhm",
    "GHSA-p6mc-m468-83gw",
    "MAL-2026-21161",
    "PYSEC-2021-19",
    "GHSA-jq4v-f5q6-mjqq",
];

#[derive(Clone, Default)]
pub struct Behaviour {
    /// package names whose query makes the whole batch return 400
    pub reject: Vec<String>,
    /// package names whose query makes the batch return 503
    pub fail: Vec<String>,
    /// return one vuln per page (forces next_page_token handling)
    pub paginate: bool,
    pub batch_calls: Arc<Mutex<Vec<usize>>>,
}

struct Batch {
    records: Vec<(String, pkgw_model::Advisory)>,
    b: Behaviour,
}

impl Respond for Batch {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&req.body).unwrap();
        let queries = body["queries"].as_array().unwrap();
        self.b.batch_calls.lock().unwrap().push(queries.len());
        for q in queries {
            let name = q["package"]["name"].as_str().unwrap();
            if self.b.reject.iter().any(|r| r == name) {
                return ResponseTemplate::new(400).set_body_string("{\"code\":3}");
            }
            if self.b.fail.iter().any(|r| r == name) {
                return ResponseTemplate::new(503);
            }
        }
        let results: Vec<Value> = queries
            .iter()
            .map(|q| {
                let eco = Ecosystem::from_osv(q["package"]["ecosystem"].as_str().unwrap()).unwrap();
                let name = q["package"]["name"].as_str().unwrap();
                let version = q["version"].as_str().unwrap();
                let mut hits: Vec<Value> = self
                    .records
                    .iter()
                    .filter(|(_, a)| {
                        a.affected.iter().any(|af| {
                            af.ecosystem == eco
                                && af.normalized.as_logic_str() == name
                                && pkgw_versions::is_affected(
                                    eco,
                                    version,
                                    &af.ranges,
                                    &af.versions,
                                )
                                .unwrap_or(false)
                        })
                    })
                    .map(|(_, a)| {
                        let modified = a
                            .modified
                            .format(&time::format_description::well_known::Rfc3339)
                            .unwrap();
                        json!({"id": a.id, "modified": modified})
                    })
                    .collect();
                hits.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
                if hits.is_empty() {
                    return json!({});
                }
                if self.b.paginate {
                    let page: usize = q
                        .get("page_token")
                        .and_then(|t| t.as_str())
                        .map(|t| t.parse().unwrap())
                        .unwrap_or(0);
                    let mut item = json!({"vulns": [hits[page].clone()]});
                    if page + 1 < hits.len() {
                        item["next_page_token"] = json!((page + 1).to_string());
                    }
                    return item;
                }
                json!({"vulns": hits})
            })
            .collect();
        ResponseTemplate::new(200).set_body_json(json!({"results": results}))
    }
}

pub async fn fake_osv(b: Behaviour) -> MockServer {
    let server = MockServer::start().await;
    let records: Vec<(String, pkgw_model::Advisory)> = ALL
        .iter()
        .map(|id| {
            let raw = fixture(id);
            let a = parse_record(&raw).unwrap();
            (raw, a)
        })
        .collect();
    for (raw, a) in &records {
        Mock::given(matchers::method("GET"))
            .and(matchers::path(format!("/v1/vulns/{}", a.id)))
            .respond_with(ResponseTemplate::new(200).set_body_string(raw.clone()))
            .mount(&server)
            .await;
    }
    Mock::given(matchers::method("POST"))
        .and(matchers::path("/v1/querybatch"))
        .respond_with(Batch { records, b })
        .mount(&server)
        .await;
    server
}

pub fn client(server: &MockServer) -> pkgw_intel::osv::OsvClient {
    let cap = pkgw_intel::net::NetCapability::grant_for_online_run();
    let cfg = pkgw_intel::net::HttpConfig {
        require_http2: false,
        ..Default::default()
    };
    let http = pkgw_intel::net::Http::new(&cap, cfg).unwrap();
    pkgw_intel::osv::OsvClient::new(http, Some(server.uri()))
}
