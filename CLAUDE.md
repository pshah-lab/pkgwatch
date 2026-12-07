# pkgwatch (`pkgw`): working rules

pkgwatch is a local-first, cross-platform, zero-telemetry scanner, and later a permissioned updater, for
npm, pnpm, uv and pip installs. It is a Rust workspace (pinned toolchain, edition 2024).
The design record is `STEP0.md` in the design repository. The rules below are the parts that must not regress.

## Security invariants: never break these

1. **Discovery never executes anything.** Python is scanned statically: dist-info `METADATA`/`RECORD`,
   `.pth` files, `pyvenv.cfg`, and receipts. Never run `python`, `pip`, `node`, `npm`, `pnpm` or `uv`, not even
   to find a path. Global roots are resolved statically from env, config files and OS defaults (D12).
   - Enforced by `clippy.toml` `disallowed-methods`, which bans `std::process::Command::new` and
     `tokio::process::Command::new`. Only the Phase 2 `crates/remediate/src/runner/` may
     `#[allow]` it. Test files may `#![allow]` it, for canary shims only.
   - Tested by `crates/discovery/tests/no_exec.rs` (PATH canary shims) and the strace test in `crates/cli/tests/cli.rs`.
   - This includes the OS schedulers: `pkgw schedule` writes launchd/systemd/Task Scheduler files and *prints*
     the `launchctl`/`systemctl`/`schtasks` commands. It never runs them and never queries the scheduler.
     `schedule run` is Level 0 only (sync-db then scan, audit actor `schedule`). It mints no `NetCapability` and
     never plans, applies or snapshots (`scripts/check-invariants.sh` §8).
2. **The pnpm content store is never scanned.** Its paths are pruned in `discovery::walk`.
3. **Never follow symlinks or reparse points while walking** (`follow_links(false)`). A link is recorded as an
   informational `CoverageGap`, not traversed.
4. **A failure is never "clean".** If the network fails, OSV rejects a query, a version can't be parsed or the DB is missing in
   offline mode, the result is `VulnStatus::Unscanned{reason}`. `Clean` is constructed only on an OSV success path.
   The store's CHECK constraints refuse to cache anything except `clean` or `affected`. Offline, an ecosystem
   counts as synced only if its `sync_state` row (`osv:npm`, `osv:PyPI`) exists; that row is written in the same
   transaction as the bulk import (`intel::osv::bulk`), so a failed sync leaves the previous DB untouched.
5. **Private packages never leave the machine.** Only `RegistryOrigin::Public`/`Unknown` are sent to OSV
   (`may_query_osv`). git, path, file:, link: and non-default registries count as private. URL credentials are stripped
   before a host is ever recorded.
6. **`--offline` opens zero sockets.** An HTTP client can only be built from
   `NetCapability::grant_for_online_run()`, which is called only in the CLI's online branches. Don't add other callers.
7. **OSV goes over HTTP/2 via `querybatch`.** `require_http2` rejects HTTP/1.1 responses.
   `PKGW_TEST_ALLOW_HTTP1` is honoured in debug builds only. Results are index-aligned, with per-index
   `next_page_token` pagination, 400 bisection and bounded retries.
8. **Triage uses discrete tiers, first match wins, and never multiplies signals** (no EPSS×CVSS):
   T0 malware (`MAL-`) → T1 CVE in KEV → T2 EPSS ≥ 0.10 or (direct ∧ CVSS ≥ 9.0) → T3 everything else.
   Missing signals never raise a tier. Call it "direct", never "reachable" (D8).
9. **CWE-150: untrusted text never reaches a terminal raw.** `Untrusted<T>` has no `Display`. Human
   output goes through `pkgw_sanitize` (`render`, `sanitize_path`). JSON output is passed through `json_safe`.
   JSON carries the raw value plus a sanitized `display` object.
10. **Local state is private.** The state directory is 0700 and the DB 0600. The tool refuses group- or world-writable state,
    refuses a schema newer than it supports, and `audit_log` is append-only (enforced by triggers).
11. **Never call `uv cache`** (D14). Registry metadata calls (Phase 2) fail closed (D13).
12. **Human in the loop: no unattended auto-update, ever.** Level 2 (`PermissionLevel::L2ScopedAuto`) is
    locked off: `issue_grant` refuses it like Level 0 and nothing outside `crates/policy` (source and tests)
    names it. Scheduled runs (`crates/cli/src/cmd/schedule`) only *stage* proposals through
    `proposals::stage`, which builds an unstored plan; they never reach apply, the runner, snapshots or grants.
    A proposal is never in `plans`, so only a fresh human-run plan (`plan`, `plan --refresh <id>`, TUI `R`)
    plus a typed `apply --confirm <fingerprint>` can apply. Checked by `scripts/check-invariants.sh` §8–9.
13. **Unverified tool facts** (pnpm v13 lockfiles, `UV_MALWARE_CHECK`, `PIP_UPLOADED_PRIOR_TO`, npm
    `min-release-age`, the EPSS model version) are **not** hardcoded. They go behind version-gated tables once a primary
    source confirms them (STEP0 §0).

## Exit codes (contract)

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Findings at or above `--fail-tier` |
| 2 | Error |
| 3 | Incomplete: blocking coverage gaps and no `--accept-gaps` |
| 4 | Unscanned: some public packages could not be assessed (intel failure) |

Precedence: 1 > 4 > 3. Private or unparseable packages don't trigger 4.

## Layout

`model` (pure types) · `sanitize` · `versions` (PEP 440, node-semver, OSV ranges) · `discovery` (plane 1, sync,
no exec) · `store` (rusqlite, migrations in `crates/store/migrations`) · `intel` (OSV/KEV/EPSS, triage, assess)
· `cli` (bin `pkgw`; `cmd/schedule` = OS scheduler files + the scheduled run; `cmd/proposals.rs` = staging, `plan --pending/--refresh`). Phase 2 adds `policy`, `snapshot`, `remediate` and `tui`.

## Working conventions

- Before you finish: `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace`.
- Fixtures under `fixtures/` should be real tool output wherever possible. Mark hand-written ones in the test that uses them.
  Never run remote package runners (`npx -y`, `uvx`, `pipx run`) to produce fixtures.
- The JSON envelope (`schema_version: 1`) is a public contract. A field change is a schema bump.
- Flattened serde enums share one JSON object with their parent, so field names must not collide
  (see `crates/model/tests/serde_shape.rs`).
- Environment overrides for tests: `PKGW_STATE_DIR`, `PKGW_OSV_URL`, `PKGW_OSV_DATA_URL` (OSV bulk export),
  `PKGW_KEV_URL`, `PKGW_EPSS_URL`.
