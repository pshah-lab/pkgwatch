//! CISA KEV (JSON) and FIRST EPSS (gzipped CSV) ingestion.
//!
//! Feed URLs are configurable: hosting moves occasionally (EPSS data downloads have moved
//! between domains before), and air-gapped users may mirror them.

use std::io::Read;

use pkgw_model::KevEntry;
use serde::Deserialize;

use crate::net::{Http, NetError};

pub const DEFAULT_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const DEFAULT_EPSS_URL: &str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz";
const KEV_LIMIT: usize = 64 * 1024 * 1024;
const EPSS_LIMIT: usize = 64 * 1024 * 1024;
const EPSS_UNCOMPRESSED_LIMIT: u64 = 512 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum FeedError {
    #[error(transparent)]
    Net(#[from] NetError),
    #[error("malformed feed: {0}")]
    Malformed(String),
}

#[derive(Deserialize)]
struct KevDoc {
    #[serde(rename = "catalogVersion")]
    catalog_version: String,
    vulnerabilities: Vec<KevRaw>,
}
#[derive(Deserialize)]
struct KevRaw {
    #[serde(rename = "cveID")]
    cve: String,
    #[serde(rename = "dateAdded")]
    date_added: String,
    #[serde(rename = "dueDate", default)]
    due_date: Option<String>,
    #[serde(rename = "knownRansomwareCampaignUse", default)]
    known_ransomware: Option<String>,
}

fn valid_cve(s: &str) -> bool {
    s.len() <= 32
        && s.strip_prefix("CVE-").is_some_and(|r| {
            let mut parts = r.split('-');
            matches!((parts.next(), parts.next(), parts.next()), (Some(y), Some(n), None)
                if y.len() == 4 && y.chars().all(|c| c.is_ascii_digit()) && !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        })
}

pub fn parse_kev(bytes: &[u8]) -> Result<(String, Vec<KevEntry>), FeedError> {
    let doc: KevDoc =
        serde_json::from_slice(bytes).map_err(|e| FeedError::Malformed(e.to_string()))?;
    let entries: Vec<KevEntry> = doc
        .vulnerabilities
        .into_iter()
        .filter(|v| valid_cve(&v.cve))
        .map(|v| KevEntry {
            cve: v.cve,
            date_added: v.date_added,
            due_date: v.due_date,
            known_ransomware: v.known_ransomware,
        })
        .collect();
    if entries.is_empty() {
        return Err(FeedError::Malformed("KEV catalog has no entries".into()));
    }
    Ok((doc.catalog_version, entries))
}

pub struct EpssData {
    pub model_version: String,
    pub score_date: String,
    pub rows: Vec<(String, f64, f64)>,
}

/// Parse EPSS CSV (gzipped or plain). The first line is a comment such as
/// `#model_version:v2025.03.14,score_date:2025-03-16T00:00:00+0000`; its model_version is stored
/// verbatim so bulk score shifts caused by a model change are visible to users.
pub fn parse_epss(bytes: &[u8]) -> Result<EpssData, FeedError> {
    let text = if bytes.starts_with(&[0x1f, 0x8b]) {
        let mut s = String::new();
        flate2::read::GzDecoder::new(bytes)
            .take(EPSS_UNCOMPRESSED_LIMIT)
            .read_to_string(&mut s)
            .map_err(|e| FeedError::Malformed(format!("gzip: {e}")))?;
        s
    } else {
        String::from_utf8(bytes.to_vec()).map_err(|_| FeedError::Malformed("not UTF-8".into()))?
    };
    let mut lines = text.lines();
    let mut model_version = String::new();
    let mut score_date = String::new();
    let mut header = None;
    for line in lines.by_ref() {
        if let Some(meta) = line.strip_prefix('#') {
            for kv in meta.split(',') {
                if let Some((k, v)) = kv.split_once(':') {
                    match k.trim() {
                        "model_version" => model_version = v.trim().to_owned(),
                        "score_date" => score_date = v.trim().to_owned(),
                        _ => {}
                    }
                }
            }
            continue;
        }
        header = Some(line);
        break;
    }
    let header = header.ok_or_else(|| FeedError::Malformed("missing header".into()))?;
    let cols: Vec<&str> = header.split(',').map(str::trim).collect();
    let pos = |n: &str| {
        cols.iter()
            .position(|c| *c == n)
            .ok_or_else(|| FeedError::Malformed(format!("missing column {n}")))
    };
    let (ci, ei, pi) = (pos("cve")?, pos("epss")?, pos("percentile")?);
    if model_version.is_empty() {
        return Err(FeedError::Malformed("missing #model_version header".into()));
    }
    let mut rows = Vec::new();
    for line in lines {
        let f: Vec<&str> = line.split(',').collect();
        let (Some(cve), Some(e), Some(p)) = (f.get(ci), f.get(ei), f.get(pi)) else {
            continue;
        };
        let (Ok(e), Ok(p)) = (e.trim().parse::<f64>(), p.trim().parse::<f64>()) else {
            continue;
        };
        if valid_cve(cve.trim()) && (0.0..=1.0).contains(&e) && (0.0..=1.0).contains(&p) {
            rows.push((cve.trim().to_owned(), e, p));
        }
    }
    if rows.is_empty() {
        return Err(FeedError::Malformed("EPSS file has no rows".into()));
    }
    Ok(EpssData {
        model_version,
        score_date,
        rows,
    })
}

pub async fn fetch_kev(http: &Http, url: &str) -> Result<(String, Vec<KevEntry>), FeedError> {
    parse_kev(&http.get_bytes(url, KEV_LIMIT).await?)
}

pub async fn fetch_epss(http: &Http, url: &str) -> Result<EpssData, FeedError> {
    parse_epss(&http.get_bytes(url, EPSS_LIMIT).await?)
}
