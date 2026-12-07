-- Phase 2: remediation plans, snapshots and the apply/rollback journal (STEP0 §3, D6).
-- Forward-only. Never edit this file once released; add 0003_*.sql instead.

CREATE TABLE plans (
  fingerprint TEXT PRIMARY KEY CHECK (length(fingerprint) = 64),
  created_at  INTEGER NOT NULL,
  plan_json   TEXT NOT NULL,
  expires_at  INTEGER NOT NULL                -- stale plans cannot be applied
) STRICT, WITHOUT ROWID;

-- env_id is not a foreign key: environments is keyed by (scan_id, id) in 0001, so an EnvId alone
-- does not identify one row.
CREATE TABLE snapshots (
  id               TEXT PRIMARY KEY,          -- time-sortable id
  plan_fingerprint TEXT NOT NULL REFERENCES plans(fingerprint),
  env_id           TEXT NOT NULL,
  state            TEXT NOT NULL CHECK (state IN ('prepared','applying','committed','rolled_back','failed')),
  created_at       INTEGER NOT NULL,
  updated_at       INTEGER NOT NULL
) STRICT;
CREATE INDEX snapshots_state ON snapshots(state);

CREATE TABLE snapshot_files (
  snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
  ord         INTEGER NOT NULL,               -- restore order
  path        BLOB NOT NULL,                  -- native bytes (Unix) / UTF-16LE (Windows)
  existed     INTEGER NOT NULL CHECK (existed IN (0,1)),  -- restore deletes files that didn't exist
  sha256      TEXT,
  mtime_ns    TEXT,                           -- i128 as decimal text
  len         INTEGER,
  mode        INTEGER,
  blob_ref    TEXT,                           -- content-addressed file under <state>/blobs/
  CHECK ((existed = 1) = (sha256 IS NOT NULL AND blob_ref IS NOT NULL)),
  PRIMARY KEY (snapshot_id, path)
) STRICT, WITHOUT ROWID;

CREATE TABLE apply_journal (                  -- crash recovery (D6)
  snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
  seq         INTEGER NOT NULL,
  op          TEXT NOT NULL CHECK (op IN ('apply_begin','rollback_begin')),
  detail_json TEXT NOT NULL,
  done        INTEGER NOT NULL DEFAULT 0 CHECK (done IN (0,1)),
  PRIMARY KEY (snapshot_id, seq)
) STRICT, WITHOUT ROWID;
