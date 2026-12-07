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

const MIGRATIONS: &[&str] = &[include_str!("../migrations/0001_init.sql")];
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
    pub model_version: Option<String>,
    pub detail: Option<String>,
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
        tx.execute("DELETE FROM advisories WHERE id = ?1", [&adv.id])?;
        tx.execute(
            "INSERT INTO advisories(id, modified, withdrawn, is_malware, codec, raw, fetched_at, source)
             VALUES (?1, ?2, ?3, ?4, 'json', ?5, ?6, ?7)",
            params![
                adv.id,
                time_to_ms(adv.modified),
                adv.withdrawn as i64,
                adv.is_malware() as i64,
                raw_json.as_bytes(),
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
                params![adv.id, af.ecosystem.osv_name(), af.normalized.expose_for_logic()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn advisory_raw(&self, id: &str) -> Result<Option<String>> {
        let raw: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT raw FROM advisories WHERE id = ?1 AND codec = 'json'",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw.map(|b| String::from_utf8_lossy(&b).into_owned()))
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
                "SELECT last_success, model_version, detail FROM sync_state WHERE feed = ?1",
                [feed],
                |r| {
                    Ok(SyncState {
                        last_success: r.get(0)?,
                        model_version: r.get(1)?,
                        detail: r.get(2)?,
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
