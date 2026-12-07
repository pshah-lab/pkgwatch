//! Offline OSV database: bulk download of the per-ecosystem exports into the local store.
//!
//! Data layout (verified 2026-12-07 against https://google.github.io/osv.dev/data/ and by
//! listing the bucket itself):
//! * `gs://osv-vulnerabilities/<ECOSYSTEM>/all.zip` holds every record of one ecosystem, served
//!   over HTTPS at `https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/all.zip`.
//!   The export includes withdrawn records.
//! * `<ECOSYSTEM>/<ID>.json` is one record.
//! * `<ECOSYSTEM>/modified_id.csv` lists `<iso modified date>,<id>` (per-ecosystem files omit the
//!   `<ecosystem_dir>/` prefix), no header, "sorted in reverse chronological order"; the docs
//!   suggest stopping at the first timestamp already seen.
//! * Directory names are the OSV ecosystem strings; `npm` and `PyPI` are listed in
//!   https://storage.googleapis.com/osv-vulnerabilities/ecosystems.txt.
//!
//! Safety:
//! * The archive is read in memory only; no entry is ever written to disk, so entry paths are
//!   never interpreted. Entries must be flat `*.json` names.
//! * Hard caps on download size, entry count, each decompressed entry and the decompressed total
//!   (zip-bomb guard). Decompressed sizes are enforced on the bytes actually produced, not on the
//!   sizes the archive claims.
//! * A malformed record (bad JSON, bad id, bad `modified`) is skipped and counted. Anything wrong
//!   with the archive itself (unreadable entry, CRC failure, cap exceeded) aborts the import.
//! * Each ecosystem is imported in one SQLite transaction and `sync_state` is written inside it,
//!   so a failure leaves the previous database (and its "as of" time) exactly as it was.

use std::io::{Cursor, Read};
use std::time::Duration;

use pkgw_model::Ecosystem;
use pkgw_store::{ImportCounts, Store, StoreError, osv_feed, time_to_ms};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::schema::{parse_record, parse_time, valid_id};
use crate::net::{Http, NetError};

/// https://google.github.io/osv.dev/data/ ("download over HTTP via
/// https://storage.googleapis.com/osv-vulnerabilities/PyPI/all.zip").
pub const DEFAULT_OSV_DATA_URL: &str = "https://storage.googleapis.com/osv-vulnerabilities";

/// Re-check records modified up to this long before the cursor, in case an export lagged behind
/// the `modified` timestamp it carries. Records already stored at that `modified` are not fetched.
const CURSOR_OVERLAP: Duration = Duration::from_secs(2 * 3600);

#[derive(Clone, Debug)]
pub struct BulkLimits {
    /// `all.zip` download (npm was 223 MB and PyPI 39 MB on 2026-12-07).
    pub max_zip_bytes: usize,
    pub max_entries: usize,
    /// One decompressed record.
    pub max_entry_bytes: usize,
    /// All decompressed records of one archive.
    pub max_total_bytes: u64,
    /// `modified_id.csv` (npm's was 8.9 MB on 2026-12-07).
    pub max_csv_bytes: usize,
    /// More changed records than this and an incremental sync becomes a full one.
    pub max_incremental: usize,
    pub concurrency: usize,
    pub zip_timeout: Duration,
}

impl Default for BulkLimits {
    fn default() -> Self {
        BulkLimits {
            max_zip_bytes: 1024 * 1024 * 1024,
            max_entries: 2_000_000,
            max_entry_bytes: pkgw_store::MAX_ADVISORY_BYTES,
            max_total_bytes: 6 * 1024 * 1024 * 1024,
            max_csv_bytes: 128 * 1024 * 1024,
            max_incremental: 5_000,
            concurrency: 8,
            zip_timeout: Duration::from_secs(30 * 60),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum BulkError {
    #[error(transparent)]
    Net(#[from] NetError),
    #[error("archive rejected: {0}")]
    Archive(String),
    #[error("limit exceeded: {0}")]
    Limit(String),
    #[error("export contained no valid records")]
    Empty,
    #[error("modified_id.csv: {0}")]
    Index(String),
    #[error(transparent)]
    Store(#[from] StoreError),
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncKind {
    Full,
    Incremental,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct EcosystemSync {
    pub kind: SyncKind,
    /// Valid records read from the export (full) or fetched (incremental).
    pub records: usize,
    /// Malformed records skipped.
    pub skipped: usize,
    pub upserted: usize,
    pub kept_newer: usize,
    pub removed: usize,
    /// Newest `modified` seen (the next incremental cursor).
    pub cursor: Option<String>,
    /// Why an incremental sync fell back to a full download.
    pub fallback: Option<String>,
}

fn eco_url(base: &str, eco: Ecosystem, file: &str) -> String {
    format!("{}/{}/{file}", base.trim_end_matches('/'), eco.osv_name())
}

fn fmt_time(t: OffsetDateTime) -> String {
    t.format(&Rfc3339).unwrap_or_default()
}

/// Bring one ecosystem's offline database up to date: incremental when a cursor exists (and
/// `force_full` is false), falling back to a full download if the incremental path fails.
pub async fn sync_ecosystem(
    http: &Http,
    store: &mut Store,
    base: &str,
    eco: Ecosystem,
    force_full: bool,
    limits: &BulkLimits,
) -> Result<EcosystemSync, BulkError> {
    let cursor = store
        .sync_state(&osv_feed(eco))?
        .and_then(|s| s.cursor)
        .and_then(|c| parse_time(&c));
    let mut fallback = None;
    if let (false, Some(c)) = (force_full, cursor) {
        match incremental(http, store, base, eco, c, limits).await {
            Ok(r) => return Ok(r),
            // A store error is not something a full download fixes.
            Err(BulkError::Store(e)) => return Err(BulkError::Store(e)),
            Err(e) => fallback = Some(e.to_string()),
        }
    }
    let bytes = http
        .get_bytes_within(
            &eco_url(base, eco, "all.zip"),
            limits.max_zip_bytes,
            Some(limits.zip_timeout),
        )
        .await?;
    let mut r = import_zip(store, eco, &bytes, limits)?;
    r.fallback = fallback;
    Ok(r)
}

/// Import a full `all.zip` export (already downloaded) in one transaction.
pub fn import_zip(
    store: &mut Store,
    eco: Ecosystem,
    bytes: &[u8],
    limits: &BulkLimits,
) -> Result<EcosystemSync, BulkError> {
    let mut archive =
        zip::ZipArchive::new(Cursor::new(bytes)).map_err(|e| BulkError::Archive(e.to_string()))?;
    if archive.len() > limits.max_entries {
        return Err(BulkError::Limit(format!(
            "{} entries (max {})",
            archive.len(),
            limits.max_entries
        )));
    }
    let mut imp = store.begin_osv_import(eco)?;
    let (mut records, mut skipped, mut total) = (0usize, 0usize, 0u64);
    let mut newest: Option<OffsetDateTime> = None;
    let mut buf = Vec::new();
    for i in 0..archive.len() {
        let mut f = archive
            .by_index(i)
            .map_err(|e| BulkError::Archive(format!("entry {i}: {e}")))?;
        if f.is_dir() {
            continue;
        }
        let Ok(name) = f.name().map(|n| n.into_owned()) else {
            skipped += 1;
            continue;
        };
        // Flat `<ID>.json` names only. Entries are never extracted, but anything else is not part
        // of the documented layout.
        let flat = name.ends_with(".json")
            && !name.contains(['/', '\\'])
            && valid_id(name.trim_end_matches(".json"));
        if !flat {
            skipped += 1;
            continue;
        }
        if f.size() > limits.max_entry_bytes as u64 {
            return Err(BulkError::Limit(format!(
                "entry {i} declares {} bytes (max {})",
                f.size(),
                limits.max_entry_bytes
            )));
        }
        buf.clear();
        (&mut f)
            .take(limits.max_entry_bytes as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|e| BulkError::Archive(format!("entry {i}: {e}")))?;
        if buf.len() > limits.max_entry_bytes {
            return Err(BulkError::Limit(format!(
                "entry {i} decompresses past {} bytes",
                limits.max_entry_bytes
            )));
        }
        total += buf.len() as u64;
        if total > limits.max_total_bytes {
            return Err(BulkError::Limit(format!(
                "archive decompresses past {} bytes",
                limits.max_total_bytes
            )));
        }
        let Ok(text) = std::str::from_utf8(&buf) else {
            skipped += 1;
            continue;
        };
        match parse_record(text) {
            Ok(adv) => {
                newest = newest.max(Some(adv.modified));
                imp.put(&adv, &buf)?;
                records += 1;
            }
            Err(_) => skipped += 1,
        }
    }
    if records == 0 {
        return Err(BulkError::Empty); // `imp` drops: rollback, previous DB untouched
    }
    imp.retain_only_seen()?;
    let cursor = newest.map(fmt_time);
    let detail = serde_json::json!({"kind": "full", "records": records, "skipped": skipped});
    let counts = imp.commit(cursor.as_deref(), &detail.to_string())?;
    Ok(report(SyncKind::Full, records, skipped, counts, cursor))
}

fn report(
    kind: SyncKind,
    records: usize,
    skipped: usize,
    c: ImportCounts,
    cursor: Option<String>,
) -> EcosystemSync {
    EcosystemSync {
        kind,
        records,
        skipped,
        upserted: c.upserted,
        kept_newer: c.kept_newer,
        removed: c.removed,
        cursor,
        fallback: None,
    }
}

/// Parse `modified_id.csv` up to (and excluding) the first line older than `since`.
/// Returns `(modified, id)` pairs, newest first. Any malformed line is an error: if the file
/// cannot be read reliably its ordering cannot be trusted either.
pub fn changed_since(
    csv: &str,
    since: OffsetDateTime,
) -> Result<Vec<(OffsetDateTime, String)>, BulkError> {
    let mut out = Vec::new();
    for (n, line) in csv.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let bad = || BulkError::Index(format!("malformed line {}", n + 1));
        let (ts, id) = line.split_once(',').ok_or_else(bad)?;
        let ts = parse_time(ts).ok_or_else(bad)?;
        if !valid_id(id) {
            return Err(bad());
        }
        if ts < since {
            break; // reverse chronological: everything below is older
        }
        out.push((ts, id.to_owned()));
    }
    Ok(out)
}

async fn incremental(
    http: &Http,
    store: &mut Store,
    base: &str,
    eco: Ecosystem,
    cursor: OffsetDateTime,
    limits: &BulkLimits,
) -> Result<EcosystemSync, BulkError> {
    let csv = http
        .get_bytes(&eco_url(base, eco, "modified_id.csv"), limits.max_csv_bytes)
        .await?;
    let csv = std::str::from_utf8(&csv).map_err(|_| BulkError::Index("not UTF-8".into()))?;
    let changed = changed_since(csv, cursor - CURSOR_OVERLAP)?;
    let mut newest = cursor;
    let mut ids = Vec::new();
    for (ts, id) in &changed {
        newest = newest.max(*ts);
        let have = store.advisory_modified(id)?;
        if have.is_none_or(|h| h < time_to_ms(*ts)) && !ids.contains(id) {
            ids.push(id.clone());
        }
    }
    if ids.len() > limits.max_incremental {
        return Err(BulkError::Limit(format!(
            "{} changed records (incremental max {})",
            ids.len(),
            limits.max_incremental
        )));
    }
    let urls: Vec<String> = ids
        .iter()
        .map(|id| eco_url(base, eco, &format!("{id}.json")))
        .collect();
    let bodies = http
        .get_many(&urls, limits.max_entry_bytes, limits.concurrency)
        .await;
    let mut parsed = Vec::with_capacity(bodies.len());
    let mut skipped = 0;
    for (id, body) in ids.iter().zip(bodies) {
        let body = body?; // any fetch failure: no partial incremental state
        match std::str::from_utf8(&body)
            .map_err(|e| e.to_string())
            .and_then(parse_record)
        {
            Ok(adv) if &adv.id == id => parsed.push((adv, body)),
            _ => skipped += 1,
        }
    }
    let mut imp = store.begin_osv_import(eco)?;
    for (adv, raw) in &parsed {
        newest = newest.max(adv.modified);
        imp.put(adv, raw)?;
    }
    let cursor = Some(fmt_time(newest));
    let detail =
        serde_json::json!({"kind": "incremental", "records": parsed.len(), "skipped": skipped});
    let counts = imp.commit(cursor.as_deref(), &detail.to_string())?;
    Ok(report(
        SyncKind::Incremental,
        parsed.len(),
        skipped,
        counts,
        cursor,
    ))
}
