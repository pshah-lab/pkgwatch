-- Phase 3c: remediation proposals staged by the scheduled run (human in the loop).
-- Forward-only. Never edit this file once released; add 0005_*.sql instead.
--
-- A proposal is a plan built by `pkgw schedule run` exactly as `pkgw plan` builds one, but it is
-- deliberately NOT stored in `plans`: `apply --confirm` resolves only against `plans`, so a
-- proposal's fingerprint can never be applied. A human re-plans it (`pkgw plan --refresh <id>` or
-- `R` in the TUI), which stores a fresh plan with a new fingerprint and marks the proposal
-- `refreshed`. A newer proposal for the same environment set marks the older one `superseded`.

CREATE TABLE proposals (
  id                    INTEGER PRIMARY KEY,
  created_at            INTEGER NOT NULL,
  actor                 TEXT NOT NULL,
  scan_id               INTEGER NOT NULL REFERENCES scans(id),
  env_set               TEXT NOT NULL,          -- canonical JSON array of the sorted env ids
  tier_filter           INTEGER NOT NULL CHECK (tier_filter BETWEEN 0 AND 2),
  fingerprint           TEXT NOT NULL CHECK (length(fingerprint) = 64),  -- informational only
  plan_json             TEXT NOT NULL,
  status                TEXT NOT NULL CHECK (status IN ('pending','superseded','refreshed')),
  status_at             INTEGER,
  refreshed_fingerprint TEXT CHECK (refreshed_fingerprint IS NULL OR length(refreshed_fingerprint) = 64)
) STRICT;
CREATE INDEX proposals_status ON proposals(status, created_at);
