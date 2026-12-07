//! Local state in one SQLite database.
//!
//! * The state directory is created `0700` and the database `0600` (Unix); opening refuses a
//!   group/world-writable directory or database.
//! * Schema migrations are forward-only, tracked in `PRAGMA user_version`.
//! * A failed OSV query cannot be cached (`osv_query_cache.result` CHECK constraint).

use std::path::{Path, PathBuf};

use pkgw_model::*;
use rusqlite::{Connection, OptionalExtension, params};
use time::OffsetDateTime;

pub use rusqlite;

const MIGRATIONS: &[&str] = &[
    include_str!("../migrations/0001_init.sql"),
    include_str!("../migrations/0002_snapshots.sql"),
    include_str!("../migrations/0003_registry.sql"),
    include_str!("../migrations/0004_proposals.sql"),
];
/// Schema version this build migrates to.
pub const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;
pub const DB_FILE: &str = "pkgwatch.db";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("refusing to use {path}: it is writable by other users (mode {mode:o})")]
    InsecurePermissions { path: PathBuf, mode: u32 },
    #[error("database schema version {found} is newer than this build supports ({supported})")]
    TooNew { found: i64, supported: i64 },
    /// A stored advisory could not be decoded. Never mapped to "not found": a record that
    /// cannot be read must not let a package read as clean.
    #[error("stored advisory {id} is corrupt: {detail}")]
    CorruptAdvisory { id: String, detail: String },
}

pub type Result<T> = std::result::Result<T, StoreError>;

pub fn now_ms() -> i64 {
    (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}
pub fn ms_to_time(ms: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp_nanos(ms as i128 * 1_000_000)
        .unwrap_or(OffsetDateTime::UNIX_EPOCH)
}
pub fn time_to_ms(t: OffsetDateTime) -> i64 {
    (t.unix_timestamp_nanos() / 1_000_000) as i64
}

pub struct Store {
    conn: Connection,
}

#[derive(Debug, Clone)]
pub struct ScanRow {
    pub id: i64,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub mode: String,
    pub outcome: Option<String>,
    pub summary_json: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CachedQuery {
    pub queried_at: i64,
    pub affected: bool,
    pub vulns: Vec<(String, i64)>,
}

#[derive(Debug, Clone)]
pub struct SyncState {
    pub last_success: Option<i64>,
    /// OSV feeds: RFC 3339 `modified` of the newest record imported (incremental-sync cursor).
    pub cursor: Option<String>,
    pub model_version: Option<String>,
    pub detail: Option<String>,
}

/// Upper bound for one decompressed advisory (OSV records are a few KiB; this is a bomb guard).
pub const MAX_ADVISORY_BYTES: usize = 8 * 1024 * 1024;
/// zstd level for stored records: a good ratio on JSON at modest CPU cost.
const ZSTD_LEVEL: i32 = 9;

/// Sync-state feed name for an ecosystem's offline OSV database (`osv:npm`, `osv:PyPI`).
pub fn osv_feed(eco: Ecosystem) -> String {
    format!("osv:{}", eco.osv_name())
}

/// Counts written by an offline-DB import.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportCounts {
    pub upserted: usize,
    /// Records already present with a newer `modified` (for example fetched from the API).
    pub kept_newer: usize,
    /// Bulk records dropped because the full export no longer contains them.
    pub removed: usize,
}

/// One ecosystem's offline-DB import, inside a single SQLite transaction. Nothing is visible
/// until [`OsvImport::commit`]; dropping it (an error, a failed download) rolls everything back,
/// so the previous database and its `sync_state` stay intact.
pub struct OsvImport<'a> {
    tx: rusqlite::Transaction<'a>,
    eco: Ecosystem,
    seen: std::collections::HashSet<String>,
    counts: ImportCounts,
}

impl OsvImport<'_> {
    /// Insert or replace one validated record. `raw_json` is stored zstd-compressed (D4).
    /// A stored copy with a newer `modified` wins.
    pub fn put(&mut self, adv: &Advisory, raw_json: &[u8]) -> Result<()> {
        self.seen.insert(adv.id.clone());
        let new_ms = time_to_ms(adv.modified);
        let have: Option<i64> = self
            .tx
            .query_row(
                "SELECT modified FROM advisories WHERE id = ?1",
                [&adv.id],
                |r| r.get(0),
            )
            .optional()?;
        if have.is_some_and(|h| h > new_ms) {
            self.counts.kept_newer += 1;
            return Ok(());
        }
        let packed = zstd::bulk::compress(raw_json, ZSTD_LEVEL)?;
        write_advisory(&self.tx, adv, "zstd", &packed, "gcs")?;
        self.counts.upserted += 1;
        Ok(())
    }

    /// Full sync only: drop bulk (`gcs`) records of this ecosystem that the export no longer has.
    pub fn retain_only_seen(&mut self) -> Result<()> {
        let ids: Vec<String> = {
            let mut st = self.tx.prepare(
                "SELECT DISTINCT a.id FROM advisories a JOIN advisory_affected f ON f.advisory_id = a.id
                 WHERE a.source = 'gcs' AND f.ecosystem = ?1",
            )?;
            st.query_map([self.eco.osv_name()], |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?
        };
        for id in ids.iter().filter(|i| !self.seen.contains(*i)) {
            self.tx
                .execute("DELETE FROM advisories WHERE id = ?1", [id])?;
            self.counts.removed += 1;
        }
        Ok(())
    }

    /// Record success and make the import visible atomically.
    pub fn commit(self, cursor: Option<&str>, detail: &str) -> Result<ImportCounts> {
        self.tx.execute(
            "INSERT INTO sync_state(feed, last_success, cursor, detail) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(feed) DO UPDATE SET last_success = excluded.last_success,
               cursor = excluded.cursor, detail = excluded.detail",
            params![osv_feed(self.eco), now_ms(), cursor, detail],
        )?;
        self.tx.commit()?;
        Ok(self.counts)
    }
}

fn write_advisory(
    tx: &rusqlite::Transaction<'_>,
    adv: &Advisory,
    codec: &str,
    raw: &[u8],
    source: &str,
) -> rusqlite::Result<()> {
    // ON DELETE CASCADE removes the old alias/affected rows.
    tx.execute("DELETE FROM advisories WHERE id = ?1", [&adv.id])?;
    tx.execute(
        "INSERT INTO advisories(id, modified, withdrawn, is_malware, codec, raw, fetched_at, source)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            adv.id,
            time_to_ms(adv.modified),
            adv.withdrawn as i64,
            adv.is_malware() as i64,
            codec,
            raw,
            now_ms(),
            source
        ],
    )?;
    for a in &adv.aliases {
        tx.execute(
            "INSERT OR IGNORE INTO advisory_aliases(advisory_id, alias) VALUES (?1, ?2)",
            params![adv.id, a],
        )?;
    }
    for af in &adv.affected {
        tx.execute(
            "INSERT INTO advisory_affected(advisory_id, ecosystem, normalized) VALUES (?1, ?2, ?3)",
            params![
                adv.id,
                af.ecosystem.osv_name(),
                af.normalized.expose_for_logic()
            ],
        )?;
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if !dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let mode = std::fs::metadata(dir)?.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(StoreError::InsecurePermissions {
            path: dir.to_path_buf(),
            mode,
        });
    }
    Ok(())
}
#[cfg(not(unix))]
fn ensure_private_dir(dir: &Path) -> Result<()> {
    // %LOCALAPPDATA% is per-user ACL'd by default.
    std::fs::create_dir_all(dir)?;
    Ok(())
}

#[cfg(unix)]
fn ensure_private_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if !path.exists() {
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(path)?;
    }
    let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
    if mode & 0o022 != 0 {
        return Err(StoreError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}
#[cfg(not(unix))]
fn ensure_private_file(_path: &Path) -> Result<()> {
    Ok(())
}

impl Store {
    /// Open (creating if needed) `<state_dir>/pkgwatch.db`.
    pub fn open(state_dir: &Path) -> Result<Self> {
        ensure_private_dir(state_dir)?;
        let path = state_dir.join(DB_FILE);
        ensure_private_file(&path)?;
        let conn = Connection::open(&path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        let _: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        let mut s = Store { conn };
        s.migrate()?;
        Ok(s)
    }

    fn migrate(&mut self) -> Result<()> {
        let v: i64 = self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let supported = MIGRATIONS.len() as i64;
        if v > supported {
            return Err(StoreError::TooNew {
                found: v,
                supported,
            });
        }
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(v as usize) {
            let tx = self.conn.transaction()?;
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", (i + 1) as i64)?;
            tx.commit()?;
        }
        Ok(())
    }

    pub fn schema_version(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?)
    }

    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    // ───────── scans & discovery ─────────

    pub fn begin_scan(&self, mode: &str, roots: &[String]) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO scans(started_at, mode, roots_json) VALUES (?1, ?2, ?3)",
            params![now_ms(), mode, serde_json::to_string(roots)?],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn finish_scan(&self, scan: i64, outcome: &str, summary: &serde_json::Value) -> Result<()> {
        self.conn.execute(
            "UPDATE scans SET finished_at = ?1, outcome = ?2, summary_json = ?3 WHERE id = ?4",
            params![now_ms(), outcome, serde_json::to_string(summary)?, scan],
        )?;
        Ok(())
    }

    pub fn latest_finished_scan(&self) -> Result<Option<ScanRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, started_at, finished_at, mode, outcome, summary_json FROM scans
                 WHERE finished_at IS NOT NULL ORDER BY id DESC LIMIT 1",
                [],
                |r| {
                    Ok(ScanRow {
                        id: r.get(0)?,
                        started_at: r.get(1)?,
                        finished_at: r.get(2)?,
                        mode: r.get(3)?,
                        outcome: r.get(4)?,
                        summary_json: r.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    /// Persist discovery output; returns the row id of each package, in input order.
    pub fn save_discovery(
        &mut self,
        scan: i64,
        envs: &[Environment],
        packages: &[InstalledPackage],
        gaps: &[CoverageGap],
    ) -> Result<Vec<i64>> {
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare(
                "INSERT OR REPLACE INTO environments(id, scan_id, kind, manager, path, env_json) VALUES (?1,?2,?3,?4,?5,?6)",
            )?;
            for e in envs {
                st.execute(params![
                    e.id.0,
                    scan,
                    e.kind.tag(),
                    serde_json::to_value(e.manager)?
                        .as_str()
                        .unwrap_or_default(),
                    e.path.to_native_bytes(),
                    serde_json::to_string(e)?
                ])?;
            }
            let mut st =
                tx.prepare("INSERT INTO coverage_gaps(scan_id, path, gap_json) VALUES (?1,?2,?3)")?;
            for g in gaps {
                st.execute(params![
                    scan,
                    g.path.to_native_bytes(),
                    serde_json::to_string(g)?
                ])?;
            }
        }
        let mut ids = Vec::with_capacity(packages.len());
        {
            let mut st = tx.prepare(
                "INSERT INTO packages(scan_id, env_id, ecosystem, name, normalized, version, origin, package_json)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            )?;
            for p in packages {
                let origin = match p.origin {
                    RegistryOrigin::Public => "public",
                    RegistryOrigin::Private { .. } => "private",
                    RegistryOrigin::Unknown => "unknown",
                };
                st.execute(params![
                    scan,
                    p.env.0,
                    p.key.ecosystem.osv_name(),
                    p.key.name.expose_for_logic(),
                    p.key.normalized.expose_for_logic(),
                    p.key.version.expose_for_logic(),
                    origin,
                    serde_json::to_string(p)?
                ])?;
                ids.push(tx.last_insert_rowid());
            }
        }
        tx.commit()?;
        Ok(ids)
    }

    pub fn set_package_statuses(&mut self, rows: &[(i64, &VulnStatus)]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut st =
                tx.prepare("UPDATE packages SET status = ?1, status_json = ?2 WHERE id = ?3")?;
            for (id, s) in rows {
                let tag = match s {
                    VulnStatus::Clean { .. } => "clean",
                    VulnStatus::Affected { .. } => "affected",
                    VulnStatus::Unscanned { .. } => "unscanned",
                };
                st.execute(params![tag, serde_json::to_string(s)?, id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_environments(&self, scan: i64) -> Result<Vec<Environment>> {
        let mut st = self
            .conn
            .prepare("SELECT env_json FROM environments WHERE scan_id = ?1 ORDER BY path")?;
        let rows = st.query_map([scan], |r| r.get::<_, String>(0))?;
        rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }

    pub fn load_gaps(&self, scan: i64) -> Result<Vec<CoverageGap>> {
        let mut st = self
            .conn
            .prepare("SELECT gap_json FROM coverage_gaps WHERE scan_id = ?1 ORDER BY path")?;
        let rows = st.query_map([scan], |r| r.get::<_, String>(0))?;
        rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }

    pub fn package_status_counts(&self, scan: i64) -> Result<Vec<(String, i64)>> {
        let mut st = self.conn.prepare(
            "SELECT COALESCE(status, 'unscanned'), COUNT(*) FROM packages WHERE scan_id = ?1 GROUP BY 1 ORDER BY 1",
        )?;
        let rows = st.query_map([scan], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ───────── advisories ─────────

    pub fn advisory_modified(&self, id: &str) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row("SELECT modified FROM advisories WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?)
    }

    /// Insert or replace one OSV record (raw JSON as fetched).
    pub fn upsert_advisory(&mut self, adv: &Advisory, raw_json: &str, source: &str) -> Result<()> {
        let tx = self.conn.transaction()?;
        write_advisory(&tx, adv, "json", raw_json.as_bytes(), source)?;
        tx.commit()?;
        Ok(())
    }

    /// The stored OSV JSON of one record, whatever its codec. A record that cannot be decoded is
    /// an error, never `None`.
    pub fn advisory_raw(&self, id: &str) -> Result<Option<String>> {
        let row: Option<(String, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT codec, raw FROM advisories WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let corrupt = |detail: String| StoreError::CorruptAdvisory {
            id: id.to_owned(),
            detail,
        };
        Ok(match row {
            None => None,
            Some((codec, b)) => {
                let bytes = match codec.as_str() {
                    "json" => b,
                    "zstd" => zstd::bulk::decompress(&b, MAX_ADVISORY_BYTES)
                        .map_err(|e| corrupt(e.to_string()))?,
                    other => return Err(corrupt(format!("unknown codec {other}"))),
                };
                Some(String::from_utf8(bytes).map_err(|_| corrupt("not UTF-8".into()))?)
            }
        })
    }

    /// Start importing bulk OSV records for one ecosystem (see [`OsvImport`]).
    pub fn begin_osv_import(&mut self, eco: Ecosystem) -> Result<OsvImport<'_>> {
        Ok(OsvImport {
            tx: self.conn.transaction()?,
            eco,
            seen: Default::default(),
            counts: ImportCounts::default(),
        })
    }

    /// Ids of every cached advisory that names this package.
    pub fn advisory_ids_for_package(
        &self,
        eco: Ecosystem,
        normalized: &str,
    ) -> Result<Vec<String>> {
        let mut st = self.conn.prepare(
            "SELECT DISTINCT advisory_id FROM advisory_affected WHERE ecosystem = ?1 AND normalized = ?2 ORDER BY 1",
        )?;
        let rows = st.query_map(params![eco.osv_name(), normalized], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn cached_query(
        &self,
        eco: Ecosystem,
        normalized: &str,
        version: &str,
    ) -> Result<Option<CachedQuery>> {
        let row: Option<(i64, String, String)> = self
            .conn
            .query_row(
                "SELECT queried_at, result, vulns_json FROM osv_query_cache WHERE ecosystem=?1 AND normalized=?2 AND version=?3",
                params![eco.osv_name(), normalized, version],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(match row {
            Some((q, res, v)) => Some(CachedQuery {
                queried_at: q,
                affected: res == "affected",
                vulns: serde_json::from_str(&v)?,
            }),
            None => None,
        })
    }

    /// Only successful answers may be cached; this signature makes "unscanned" unrepresentable.
    pub fn put_cached_query(
        &self,
        eco: Ecosystem,
        normalized: &str,
        version: &str,
        vulns: &[(String, i64)],
    ) -> Result<()> {
        let result = if vulns.is_empty() {
            "clean"
        } else {
            "affected"
        };
        self.conn.execute(
            "INSERT OR REPLACE INTO osv_query_cache(ecosystem, normalized, version, queried_at, result, vulns_json)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![eco.osv_name(), normalized, version, now_ms(), result, serde_json::to_string(vulns)?],
        )?;
        Ok(())
    }

    // ───────── KEV / EPSS / sync state ─────────

    pub fn replace_kev(&mut self, entries: &[KevEntry], catalog_version: &str) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM kev", [])?;
        {
            let mut st = tx.prepare("INSERT OR REPLACE INTO kev(cve, date_added, due_date, known_ransomware) VALUES (?1,?2,?3,?4)")?;
            for e in entries {
                st.execute(params![e.cve, e.date_added, e.due_date, e.known_ransomware])?;
            }
        }
        set_sync(&tx, "kev", None, Some(catalog_version))?;
        tx.commit()?;
        Ok(())
    }

    pub fn kev(&self, cve: &str) -> Result<Option<KevEntry>> {
        Ok(self
            .conn
            .query_row(
                "SELECT cve, date_added, due_date, known_ransomware FROM kev WHERE cve = ?1",
                [cve],
                |r| {
                    Ok(KevEntry {
                        cve: r.get(0)?,
                        date_added: r.get(1)?,
                        due_date: r.get(2)?,
                        known_ransomware: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn replace_epss(
        &mut self,
        rows: &[(String, f64, f64)],
        model_version: &str,
        score_date: &str,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM epss", [])?;
        {
            let mut st = tx.prepare(
                "INSERT OR REPLACE INTO epss(cve, probability, percentile) VALUES (?1,?2,?3)",
            )?;
            for (cve, p, pct) in rows {
                st.execute(params![cve, p, pct])?;
            }
        }
        set_sync(&tx, "epss", Some(model_version), Some(score_date))?;
        tx.commit()?;
        Ok(())
    }

    pub fn epss(&self, cve: &str) -> Result<Option<EpssScore>> {
        let meta = self.sync_state("epss")?;
        let (model_version, score_date) = match meta {
            Some(m) => (
                m.model_version.unwrap_or_default(),
                m.detail.unwrap_or_default(),
            ),
            None => return Ok(None),
        };
        Ok(self
            .conn
            .query_row(
                "SELECT cve, probability, percentile FROM epss WHERE cve = ?1",
                [cve],
                |r| {
                    Ok(EpssScore {
                        cve: r.get(0)?,
                        probability: r.get(1)?,
                        percentile: r.get(2)?,
                        model_version: model_version.clone(),
                        score_date: score_date.clone(),
                    })
                },
            )
            .optional()?)
    }

    pub fn sync_state(&self, feed: &str) -> Result<Option<SyncState>> {
        Ok(self
            .conn
            .query_row(
                "SELECT last_success, cursor, model_version, detail FROM sync_state WHERE feed = ?1",
                [feed],
                |r| {
                    Ok(SyncState {
                        last_success: r.get(0)?,
                        cursor: r.get(1)?,
                        model_version: r.get(2)?,
                        detail: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn count(&self, table: &str) -> Result<i64> {
        // table names are compile-time constants from callers in this workspace
        assert!(table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
        Ok(self
            .conn
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?)
    }

    // ───────── findings ─────────

    pub fn save_findings(&mut self, scan: i64, findings: &[(i64, Finding)]) -> Result<()> {
        let tx = self.conn.transaction()?;
        {
            let mut st = tx.prepare(
                "INSERT OR REPLACE INTO findings(scan_id, id, package_id, tier, group_canonical, finding_json) VALUES (?1,?2,?3,?4,?5,?6)",
            )?;
            for (pkg_row, f) in findings {
                st.execute(params![
                    scan,
                    f.id,
                    pkg_row,
                    f.tier.number(),
                    f.group.canonical,
                    serde_json::to_string(f)?
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn load_findings(&self, scan: i64, max_tier: Option<u8>) -> Result<Vec<Finding>> {
        let mut st = self.conn.prepare(
            "SELECT finding_json FROM findings WHERE scan_id = ?1 AND tier <= ?2 ORDER BY tier, group_canonical, id",
        )?;
        let rows = st.query_map(params![scan, max_tier.unwrap_or(3)], |r| {
            r.get::<_, String>(0)
        })?;
        rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
    }

    // ───────── plans, snapshots, apply journal (Phase 2) ─────────

    /// `synchronous=FULL` while apply/rollback state is being written (STEP0 §3).
    pub fn set_synchronous_full(&self, full: bool) -> Result<()> {
        self.conn
            .pragma_update(None, "synchronous", if full { "FULL" } else { "NORMAL" })?;
        Ok(())
    }

    pub fn save_plan(
        &self,
        fingerprint: &str,
        created_at: i64,
        plan_json: &str,
        expires_at: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO plans(fingerprint, created_at, plan_json, expires_at) VALUES (?1,?2,?3,?4)",
            params![fingerprint, created_at, plan_json, expires_at],
        )?;
        Ok(())
    }

    /// Insert a snapshot (state `prepared`) and its files in one transaction.
    pub fn insert_snapshot(
        &mut self,
        id: &str,
        plan_fingerprint: &str,
        env_id: &str,
        files: &[SnapshotFileRow],
    ) -> Result<()> {
        let now = now_ms();
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO snapshots(id, plan_fingerprint, env_id, state, created_at, updated_at)
             VALUES (?1, ?2, ?3, 'prepared', ?4, ?4)",
            params![id, plan_fingerprint, env_id, now],
        )?;
        {
            let mut st = tx.prepare(
                "INSERT INTO snapshot_files(snapshot_id, ord, path, existed, sha256, mtime_ns, len, mode, blob_ref)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            )?;
            for (i, f) in files.iter().enumerate() {
                st.execute(params![
                    id,
                    i as i64,
                    f.path,
                    f.existed,
                    f.sha256,
                    f.mtime_ns.map(|m| m.to_string()),
                    f.len.map(|l| l as i64),
                    f.mode.map(|m| m as i64),
                    f.blob_ref,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Every snapshot, newest first.
    pub fn list_snapshots(&self) -> Result<Vec<SnapshotRow>> {
        let mut st = self.conn.prepare(
            "SELECT id, plan_fingerprint, env_id, state, created_at FROM snapshots
             ORDER BY created_at DESC, id DESC",
        )?;
        let rows = st.query_map([], |r| {
            Ok(SnapshotRow {
                id: r.get(0)?,
                plan_fingerprint: r.get(1)?,
                env_id: r.get(2)?,
                state: r.get(3)?,
                created_at: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn snapshot_state(&self, id: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT state FROM snapshots WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn snapshot_plan(&self, id: &str) -> Result<Option<(String, String)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT plan_fingerprint, env_id FROM snapshots WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    pub fn snapshot_files(&self, id: &str) -> Result<Vec<SnapshotFileRow>> {
        let mut st = self.conn.prepare(
            "SELECT path, existed, sha256, mtime_ns, len, mode, blob_ref FROM snapshot_files
             WHERE snapshot_id = ?1 ORDER BY ord",
        )?;
        let rows = st.query_map([id], |r| {
            let mtime: Option<String> = r.get(3)?;
            Ok(SnapshotFileRow {
                path: r.get(0)?,
                existed: r.get(1)?,
                sha256: r.get(2)?,
                mtime_ns: mtime.and_then(|m| m.parse().ok()),
                len: r.get::<_, Option<i64>>(4)?.map(|l| l as u64),
                mode: r.get::<_, Option<i64>>(5)?.map(|m| m as u32),
                blob_ref: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn set_snapshot_state(&self, id: &str, state: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE snapshots SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![state, now_ms(), id],
        )?;
        Ok(())
    }

    /// Append a journal entry (not done) and optionally move the snapshot to `new_state`, atomically.
    pub fn journal_begin(
        &mut self,
        snapshot_id: &str,
        op: &str,
        detail_json: &str,
        new_state: Option<&str>,
    ) -> Result<i64> {
        let tx = self.conn.transaction()?;
        let seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM apply_journal WHERE snapshot_id = ?1",
            [snapshot_id],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO apply_journal(snapshot_id, seq, op, detail_json, done) VALUES (?1,?2,?3,?4,0)",
            params![snapshot_id, seq, op, detail_json],
        )?;
        if let Some(s) = new_state {
            tx.execute(
                "UPDATE snapshots SET state = ?1, updated_at = ?2 WHERE id = ?3",
                params![s, now_ms(), snapshot_id],
            )?;
        }
        tx.commit()?;
        Ok(seq)
    }

    /// Mark every open journal entry of a snapshot done and set its final state, atomically.
    pub fn journal_finish(&mut self, snapshot_id: &str, final_state: &str) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE apply_journal SET done = 1 WHERE snapshot_id = ?1 AND done = 0",
            [snapshot_id],
        )?;
        tx.execute(
            "UPDATE snapshots SET state = ?1, updated_at = ?2 WHERE id = ?3",
            params![final_state, now_ms(), snapshot_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Open journal entries `(snapshot_id, seq, op)`, oldest first: work a crashed process left behind.
    pub fn open_journal_entries(&self) -> Result<Vec<(String, i64, String)>> {
        let mut st = self.conn.prepare(
            "SELECT snapshot_id, seq, op FROM apply_journal WHERE done = 0 ORDER BY snapshot_id, seq",
        )?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Ids of snapshots currently in `state`.
    pub fn snapshots_in_state(&self, state: &str) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT id FROM snapshots WHERE state = ?1 ORDER BY id")?;
        let rows = st.query_map([state], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// A stored plan: `(created_at_ms, plan_json, expires_at_ms)`.
    pub fn load_plan(&self, fingerprint: &str) -> Result<Option<(i64, String, i64)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT created_at, plan_json, expires_at FROM plans WHERE fingerprint = ?1",
                [fingerprint],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?)
    }

    /// Fingerprints of every stored plan (expired ones included: expiry is checked by policy so
    /// the user gets "expired" rather than "no match").
    pub fn plan_fingerprints(&self) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT fingerprint FROM plans ORDER BY created_at, fingerprint")?;
        let rows = st.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Cached registry publish time (ms) of one release, if known. Never fetched here (D13).
    pub fn release_time(
        &self,
        eco: Ecosystem,
        normalized: &str,
        version: &str,
    ) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT published_at FROM release_times WHERE ecosystem = ?1 AND normalized = ?2 AND version = ?3",
                params![eco.osv_name(), normalized, version],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Cached publish time with its fetch time: `(published_at, fetched_at)` in ms.
    pub fn release_time_row(
        &self,
        eco: Ecosystem,
        normalized: &str,
        version: &str,
    ) -> Result<Option<(i64, i64)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT published_at, fetched_at FROM release_times WHERE ecosystem = ?1 AND normalized = ?2 AND version = ?3",
                params![eco.osv_name(), normalized, version],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    /// Record a publish time the registry returned (successful lookups only).
    pub fn put_release_time(
        &self,
        eco: Ecosystem,
        normalized: &str,
        version: &str,
        published_at: i64,
        fetched_at: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO release_times(ecosystem, normalized, version, published_at, fetched_at) VALUES (?1,?2,?3,?4,?5)",
            params![eco.osv_name(), normalized, version, published_at, fetched_at],
        )?;
        Ok(())
    }

    /// Cached provenance claim of one release and its fetch time (ms).
    pub fn provenance_claim(
        &self,
        eco: Ecosystem,
        normalized: &str,
        version: &str,
    ) -> Result<Option<(IdentityRow, i64)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT attested, source_repo, workflow_path, issuer, fetched_at FROM registry_provenance
                 WHERE ecosystem = ?1 AND normalized = ?2 AND version = ?3",
                params![eco.osv_name(), normalized, version],
                |r| {
                    Ok((
                        IdentityRow {
                            attested: r.get::<_, i64>(0)? == 1,
                            source_repo: r.get(1)?,
                            workflow_path: r.get(2)?,
                            issuer: r.get(3)?,
                        },
                        r.get(4)?,
                    ))
                },
            )
            .optional()?)
    }

    pub fn put_provenance_claim(
        &self,
        eco: Ecosystem,
        normalized: &str,
        version: &str,
        id: &IdentityRow,
        fetched_at: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO registry_provenance(ecosystem, normalized, version, attested, source_repo, workflow_path, issuer, fetched_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                eco.osv_name(),
                normalized,
                version,
                id.attested as i64,
                id.source_repo,
                id.workflow_path,
                id.issuer,
                fetched_at
            ],
        )?;
        Ok(())
    }

    /// Stored publisher baseline for a package (STEP0 §2.6).
    pub fn provenance_baseline(
        &self,
        eco: Ecosystem,
        normalized: &str,
    ) -> Result<Option<BaselineRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT attested, source_repo, workflow_path, issuer, first_version, last_version, first_seen, last_seen
                 FROM provenance_baselines WHERE ecosystem = ?1 AND normalized = ?2",
                params![eco.osv_name(), normalized],
                |r| {
                    Ok(BaselineRow {
                        identity: IdentityRow {
                            attested: r.get::<_, i64>(0)? == 1,
                            source_repo: r.get(1)?,
                            workflow_path: r.get(2)?,
                            issuer: r.get(3)?,
                        },
                        first_version: r.get(4)?,
                        last_version: r.get(5)?,
                        first_seen: r.get(6)?,
                        last_seen: r.get(7)?,
                    })
                },
            )
            .optional()?)
    }

    /// Insert or replace the baseline. The caller decides when a baseline may change (never to
    /// a weaker identity).
    pub fn put_provenance_baseline(
        &self,
        eco: Ecosystem,
        normalized: &str,
        b: &BaselineRow,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO provenance_baselines(ecosystem, normalized, source_repo, workflow_path, issuer, attested,
                 first_version, last_version, first_seen, last_seen) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                eco.osv_name(),
                normalized,
                b.identity.source_repo,
                b.identity.workflow_path,
                b.identity.issuer,
                b.identity.attested as i64,
                b.first_version,
                b.last_version,
                b.first_seen,
                b.last_seen
            ],
        )?;
        Ok(())
    }

    /// Cached parent candidates: `(releases_json, fetched_at)`.
    pub fn parent_releases(
        &self,
        eco: Ecosystem,
        parent: &str,
        parent_from: &str,
        child: &str,
    ) -> Result<Option<(String, i64)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT releases_json, fetched_at FROM registry_parent_releases
                 WHERE ecosystem = ?1 AND parent = ?2 AND parent_from = ?3 AND child = ?4",
                params![eco.osv_name(), parent, parent_from, child],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?)
    }

    pub fn put_parent_releases(
        &self,
        eco: Ecosystem,
        parent: &str,
        parent_from: &str,
        child: &str,
        releases_json: &str,
        fetched_at: i64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO registry_parent_releases(ecosystem, parent, parent_from, child, releases_json, fetched_at)
             VALUES (?1,?2,?3,?4,?5,?6)",
            params![eco.osv_name(), parent, parent_from, child, releases_json, fetched_at],
        )?;
        Ok(())
    }

    /// May the registry be asked about this package? Only if the scan saw it and **no** copy of
    /// it (in any environment) has a private origin (CLAUDE.md invariant 5). Unknown names: no.
    pub fn registry_queryable(&self, scan: i64, eco: Ecosystem, normalized: &str) -> Result<bool> {
        let (total, private): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(origin = 'private'), 0) FROM packages
             WHERE scan_id = ?1 AND ecosystem = ?2 AND normalized = ?3",
            params![scan, eco.osv_name(), normalized],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(total > 0 && private == 0)
    }

    /// Installed versions of a package in a scan (for the provenance baseline).
    pub fn installed_versions(
        &self,
        scan: i64,
        eco: Ecosystem,
        normalized: &str,
    ) -> Result<Vec<String>> {
        let mut st = self.conn.prepare(
            "SELECT DISTINCT version FROM packages WHERE scan_id = ?1 AND ecosystem = ?2 AND normalized = ?3 ORDER BY version",
        )?;
        let rows = st.query_map(params![scan, eco.osv_name(), normalized], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ───────── proposals staged by the scheduled run (Phase 3c) ─────────

    /// Store a new `pending` proposal. In one transaction: every older `pending` proposal for the
    /// same `env_set` becomes `superseded` (kept, not deleted), then only the newest `keep_max`
    /// proposals of any status are kept (the audit log keeps its own record of each one).
    /// Returns `(id, superseded)`. Proposals are never read by `apply` (see 0004_proposals.sql).
    pub fn insert_proposal(
        &mut self,
        p: &NewProposal<'_>,
        keep_max: usize,
    ) -> Result<(i64, usize)> {
        let tx = self.conn.transaction()?;
        let superseded = tx.execute(
            "UPDATE proposals SET status = 'superseded', status_at = ?1
             WHERE status = 'pending' AND env_set = ?2",
            params![p.created_at, p.env_set],
        )?;
        tx.execute(
            "INSERT INTO proposals(created_at, actor, scan_id, env_set, tier_filter, fingerprint,
                                   plan_json, status)
             VALUES (?1,?2,?3,?4,?5,?6,?7,'pending')",
            params![
                p.created_at,
                p.actor,
                p.scan_id,
                p.env_set,
                p.tier_filter,
                p.fingerprint,
                p.plan_json
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "DELETE FROM proposals WHERE id NOT IN
               (SELECT id FROM proposals ORDER BY created_at DESC, id DESC LIMIT ?1)",
            [keep_max as i64],
        )?;
        tx.commit()?;
        Ok((id, superseded))
    }

    /// Proposals, newest first; `status = None` lists every status.
    pub fn proposals(&self, status: Option<&str>) -> Result<Vec<ProposalRow>> {
        let mut st = self.conn.prepare(
            "SELECT id, created_at, actor, scan_id, env_set, tier_filter, fingerprint, plan_json,
                    status, status_at, refreshed_fingerprint
             FROM proposals WHERE ?1 IS NULL OR status = ?1 ORDER BY created_at DESC, id DESC",
        )?;
        let rows = st.query_map([status], proposal_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn proposal(&self, id: i64) -> Result<Option<ProposalRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, created_at, actor, scan_id, env_set, tier_filter, fingerprint, plan_json,
                        status, status_at, refreshed_fingerprint
                 FROM proposals WHERE id = ?1",
                [id],
                proposal_row,
            )
            .optional()?)
    }

    /// Mark a `pending` proposal `refreshed` (a human re-planned it). `fingerprint`: the fresh
    /// plan's, `None` if nothing is applicable any more. Returns false if it was not pending.
    pub fn mark_proposal_refreshed(&self, id: i64, fingerprint: Option<&str>) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE proposals SET status = 'refreshed', status_at = ?1, refreshed_fingerprint = ?2
             WHERE id = ?3 AND status = 'pending'",
            params![now_ms(), fingerprint, id],
        )?;
        Ok(n == 1)
    }

    // ───────── audit log (append-only, hash-chained) ─────────

    /// Append one audit row and return its `seq`.
    ///
    /// `hash = SHA-256(prev_hash || canonical)`, where `canonical` is the compact JSON of
    /// `{"actor","at","detail","event"}` with sorted keys (serde_json's default map is ordered), so
    /// the timestamp, actor and event are chained too, not only `detail`. The first row's
    /// `prev_hash` is 32 zero bytes. Rows can never be updated or deleted (triggers, 0001).
    pub fn append_audit(
        &mut self,
        actor: &str,
        event: &str,
        detail: &serde_json::Value,
    ) -> Result<i64> {
        use sha2::Digest as _;
        let tx = self.conn.transaction()?;
        let prev: Vec<u8> = tx
            .query_row(
                "SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| vec![0u8; 32]);
        let at = now_ms();
        let detail_json = serde_json::to_string(detail)?;
        let canonical = serde_json::to_string(&serde_json::json!({
            "actor": actor, "at": at, "detail": detail, "event": event,
        }))?;
        let mut h = sha2::Sha256::new();
        h.update(&prev);
        h.update(canonical.as_bytes());
        let hash = h.finalize().to_vec();
        tx.execute(
            "INSERT INTO audit_log(at, actor, event, detail_json, prev_hash, hash) VALUES (?1,?2,?3,?4,?5,?6)",
            params![at, actor, event, detail_json, prev, hash],
        )?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;
        Ok(seq)
    }

    /// Every audit row, oldest first.
    pub fn audit_entries(&self) -> Result<Vec<AuditRow>> {
        let mut st = self.conn.prepare(
            "SELECT seq, at, actor, event, detail_json, prev_hash, hash FROM audit_log ORDER BY seq",
        )?;
        let rows = st.query_map([], |r| {
            Ok(AuditRow {
                seq: r.get(0)?,
                at: r.get(1)?,
                actor: r.get(2)?,
                event: r.get(3)?,
                detail_json: r.get(4)?,
                prev_hash: r.get(5)?,
                hash: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The newest audit row written by `actor` for `event` (e.g. the last scheduled run).
    pub fn last_audit(&self, actor: &str, event: &str) -> Result<Option<AuditRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT seq, at, actor, event, detail_json, prev_hash, hash FROM audit_log
                 WHERE actor = ?1 AND event = ?2 ORDER BY seq DESC LIMIT 1",
                params![actor, event],
                |r| {
                    Ok(AuditRow {
                        seq: r.get(0)?,
                        at: r.get(1)?,
                        actor: r.get(2)?,
                        event: r.get(3)?,
                        detail_json: r.get(4)?,
                        prev_hash: r.get(5)?,
                        hash: r.get(6)?,
                    })
                },
            )
            .optional()?)
    }

    /// Recompute the hash chain. `Ok(None)` if intact, else the first broken `seq`.
    pub fn verify_audit_chain(&self) -> Result<Option<i64>> {
        use sha2::Digest as _;
        let mut prev = vec![0u8; 32];
        for row in self.audit_entries()? {
            let detail: serde_json::Value = serde_json::from_str(&row.detail_json)?;
            let canonical = serde_json::to_string(&serde_json::json!({
                "actor": row.actor, "at": row.at, "detail": detail, "event": row.event,
            }))?;
            let mut h = sha2::Sha256::new();
            h.update(&prev);
            h.update(canonical.as_bytes());
            if row.prev_hash != prev || h.finalize().as_slice() != row.hash.as_slice() {
                return Ok(Some(row.seq));
            }
            prev = row.hash;
        }
        Ok(None)
    }
}

/// A publisher identity as stored (registry claims; not signature-verified).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRow {
    pub attested: bool,
    pub source_repo: Option<String>,
    pub workflow_path: Option<String>,
    pub issuer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineRow {
    pub identity: IdentityRow,
    pub first_version: String,
    pub last_version: String,
    pub first_seen: i64,
    pub last_seen: i64,
}

/// A proposal to store with [`Store::insert_proposal`].
#[derive(Debug, Clone)]
pub struct NewProposal<'a> {
    pub created_at: i64,
    pub actor: &'a str,
    pub scan_id: i64,
    /// Canonical JSON array of the sorted env ids.
    pub env_set: &'a str,
    pub tier_filter: u8,
    pub fingerprint: &'a str,
    pub plan_json: &'a str,
}

/// One row of `proposals`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalRow {
    pub id: i64,
    pub created_at: i64,
    pub actor: String,
    pub scan_id: i64,
    pub env_set: String,
    pub tier_filter: u8,
    pub fingerprint: String,
    pub plan_json: String,
    /// `pending` | `superseded` | `refreshed`.
    pub status: String,
    pub status_at: Option<i64>,
    pub refreshed_fingerprint: Option<String>,
}

fn proposal_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ProposalRow> {
    Ok(ProposalRow {
        id: r.get(0)?,
        created_at: r.get(1)?,
        actor: r.get(2)?,
        scan_id: r.get(3)?,
        env_set: r.get(4)?,
        tier_filter: r.get(5)?,
        fingerprint: r.get(6)?,
        plan_json: r.get(7)?,
        status: r.get(8)?,
        status_at: r.get(9)?,
        refreshed_fingerprint: r.get(10)?,
    })
}

/// One row of `audit_log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRow {
    pub seq: i64,
    pub at: i64,
    pub actor: String,
    pub event: String,
    pub detail_json: String,
    pub prev_hash: Vec<u8>,
    pub hash: Vec<u8>,
}

/// One row of `snapshots`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRow {
    pub id: String,
    pub plan_fingerprint: String,
    pub env_id: String,
    /// `prepared` | `applying` | `committed` | `rolled_back` | `failed`.
    pub state: String,
    /// Unix milliseconds.
    pub created_at: i64,
}

/// One row of `snapshot_files`. `path` is native bytes (see `pkgw_model::path::path_to_bytes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotFileRow {
    pub path: Vec<u8>,
    pub existed: bool,
    pub sha256: Option<String>,
    pub mtime_ns: Option<i128>,
    pub len: Option<u64>,
    pub mode: Option<u32>,
    pub blob_ref: Option<String>,
}

fn set_sync(
    tx: &rusqlite::Transaction<'_>,
    feed: &str,
    model_version: Option<&str>,
    detail: Option<&str>,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO sync_state(feed, last_success, model_version, detail) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(feed) DO UPDATE SET last_success = excluded.last_success,
           model_version = excluded.model_version, detail = excluded.detail",
        params![feed, now_ms(), model_version, detail],
    )?;
    Ok(())
}
