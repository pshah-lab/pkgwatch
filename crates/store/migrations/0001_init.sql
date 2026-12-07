-- pkgwatch schema v1. Forward-only; each migration runs in one transaction.

CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;

-- ── discovery ──────────────────────────────────────────
CREATE TABLE scans (
  id            INTEGER PRIMARY KEY,
  started_at    INTEGER NOT NULL,            -- unix ms
  finished_at   INTEGER,
  mode          TEXT NOT NULL CHECK (mode IN ('online','offline')),
  roots_json    TEXT NOT NULL,
  outcome       TEXT CHECK (outcome IN ('complete','incomplete','unscanned','error')),
  summary_json  TEXT
) STRICT;

CREATE TABLE environments (
  id            TEXT NOT NULL,
  scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  kind          TEXT NOT NULL,
  manager       TEXT NOT NULL,
  path          BLOB NOT NULL,               -- native bytes (Unix) / UTF-16LE (Windows)
  env_json      TEXT NOT NULL,
  PRIMARY KEY (scan_id, id)
) STRICT;

CREATE TABLE packages (
  id            INTEGER PRIMARY KEY,
  scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  env_id        TEXT NOT NULL,
  ecosystem     TEXT NOT NULL CHECK (ecosystem IN ('npm','PyPI')),
  name          TEXT NOT NULL,
  normalized    TEXT NOT NULL,
  version       TEXT NOT NULL,
  origin        TEXT NOT NULL CHECK (origin IN ('public','private','unknown')),
  package_json  TEXT NOT NULL,
  status        TEXT CHECK (status IN ('clean','affected','unscanned')),
  status_json   TEXT
) STRICT;
CREATE INDEX packages_lookup ON packages(ecosystem, normalized, version);
CREATE INDEX packages_scan ON packages(scan_id, env_id);

CREATE TABLE coverage_gaps (
  scan_id   INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  path      BLOB NOT NULL,
  gap_json  TEXT NOT NULL
) STRICT;

-- ── intelligence cache ────────────────────────────────
CREATE TABLE advisories (
  id         TEXT PRIMARY KEY,
  modified   INTEGER NOT NULL,
  withdrawn  INTEGER,
  is_malware INTEGER NOT NULL CHECK (is_malware IN (0,1)),
  codec      TEXT NOT NULL DEFAULT 'json' CHECK (codec IN ('json','zstd')),
  raw        BLOB NOT NULL,
  fetched_at INTEGER NOT NULL,
  source     TEXT NOT NULL CHECK (source IN ('api','gcs'))
) STRICT;

CREATE TABLE advisory_aliases (
  advisory_id TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
  alias       TEXT NOT NULL,
  PRIMARY KEY (advisory_id, alias)
) STRICT, WITHOUT ROWID;
CREATE INDEX advisory_aliases_alias ON advisory_aliases(alias);

CREATE TABLE advisory_affected (
  advisory_id TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
  ecosystem   TEXT NOT NULL,
  normalized  TEXT NOT NULL
) STRICT;
CREATE INDEX advisory_affected_pkg ON advisory_affected(ecosystem, normalized);

-- Online query memo. An UNSCANNED result can never be stored here (CHECK): a failure must
-- never be replayed later as "clean".
CREATE TABLE osv_query_cache (
  ecosystem  TEXT NOT NULL,
  normalized TEXT NOT NULL,
  version    TEXT NOT NULL,
  queried_at INTEGER NOT NULL,
  result     TEXT NOT NULL CHECK (result IN ('clean','affected')),
  vulns_json TEXT NOT NULL,                  -- [[id, modified_ms], ...]
  PRIMARY KEY (ecosystem, normalized, version)
) STRICT, WITHOUT ROWID;

CREATE TABLE sync_state (
  feed          TEXT PRIMARY KEY,            -- 'kev', 'epss', 'osv:npm', 'osv:PyPI'
  last_success  INTEGER,
  cursor        TEXT,
  etag          TEXT,
  model_version TEXT,
  detail        TEXT
) STRICT;

CREATE TABLE kev (
  cve              TEXT PRIMARY KEY,
  date_added       TEXT NOT NULL,
  due_date         TEXT,
  known_ransomware TEXT
) STRICT, WITHOUT ROWID;

CREATE TABLE epss (
  cve         TEXT PRIMARY KEY,
  probability REAL NOT NULL CHECK (probability BETWEEN 0 AND 1),
  percentile  REAL NOT NULL CHECK (percentile BETWEEN 0 AND 1)
) STRICT, WITHOUT ROWID;

-- ── triage output ─────────────────────────────────────
CREATE TABLE findings (
  scan_id         INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  id              TEXT NOT NULL,
  package_id      INTEGER NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
  tier            INTEGER NOT NULL CHECK (tier BETWEEN 0 AND 3),
  group_canonical TEXT NOT NULL,
  finding_json    TEXT NOT NULL,
  PRIMARY KEY (scan_id, id)
) STRICT;
CREATE INDEX findings_tier ON findings(scan_id, tier);

-- ── Phase 2/3 tables (created now so the schema is stable) ─────
CREATE TABLE provenance_baselines (
  ecosystem TEXT NOT NULL, normalized TEXT NOT NULL,
  source_repo TEXT, workflow_path TEXT, issuer TEXT,
  attested INTEGER NOT NULL,
  first_version TEXT NOT NULL, last_version TEXT NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  PRIMARY KEY (ecosystem, normalized)
) STRICT, WITHOUT ROWID;

CREATE TABLE release_times (
  ecosystem TEXT NOT NULL, normalized TEXT NOT NULL, version TEXT NOT NULL,
  published_at INTEGER NOT NULL, fetched_at INTEGER NOT NULL,
  PRIMARY KEY (ecosystem, normalized, version)
) STRICT, WITHOUT ROWID;

CREATE TABLE audit_log (
  seq         INTEGER PRIMARY KEY,
  at          INTEGER NOT NULL,
  actor       TEXT NOT NULL CHECK (actor IN ('interactive','cli','schedule','auto_l2')),
  event       TEXT NOT NULL,
  detail_json TEXT NOT NULL,
  prev_hash   BLOB NOT NULL,
  hash        BLOB NOT NULL
) STRICT;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
