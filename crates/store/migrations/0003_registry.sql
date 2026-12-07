-- Registry metadata caches for remediation planning (STEP0 D13). Forward-only: never edit this
-- file once released; add 0004_*.sql instead. Publish times reuse `release_times` (0001).
--
-- Only successful lookups are cached. A failed lookup is never stored, so it can never be
-- mistaken later for "no attestation" or "old enough".

-- The publisher identity a release *claims* in registry metadata. pkgwatch does not verify
-- Sigstore signatures; `signature_verified` exists so that can never be recorded by accident.
CREATE TABLE registry_provenance (
  ecosystem          TEXT NOT NULL CHECK (ecosystem IN ('npm','PyPI')),
  normalized         TEXT NOT NULL,
  version            TEXT NOT NULL,
  attested           INTEGER NOT NULL CHECK (attested IN (0,1)),
  source_repo        TEXT,
  workflow_path      TEXT,
  issuer             TEXT,
  signature_verified INTEGER NOT NULL DEFAULT 0 CHECK (signature_verified = 0),
  fetched_at         INTEGER NOT NULL,
  PRIMARY KEY (ecosystem, normalized, version)
) STRICT, WITHOUT ROWID;

-- Newer same-major releases of a direct parent and the range each declares for one child
-- (ladder step 1). `releases_json` = [{"version": "...", "child_range": "..." | null}].
CREATE TABLE registry_parent_releases (
  ecosystem     TEXT NOT NULL CHECK (ecosystem IN ('npm','PyPI')),
  parent        TEXT NOT NULL,
  parent_from   TEXT NOT NULL,
  child         TEXT NOT NULL,
  releases_json TEXT NOT NULL,
  fetched_at    INTEGER NOT NULL,
  PRIMARY KEY (ecosystem, parent, parent_from, child)
) STRICT, WITHOUT ROWID;
