# pkgwatch (`pkgw`)

Local-first vulnerability and malware scanner for **npm, pnpm, uv and pip** installs. Zero telemetry.

`pkgw` finds the packages that are actually installed on your machine: projects, virtualenvs, global npm/pnpm
roots, uv tools, pipx, pyenv, conda and user site-packages. It checks them against OSV, CISA KEV and EPSS, then
sorts findings into four tiers, so a malicious package never gets lost in a list of moderate CVEs.

> **Status: Phase 1 (read-only).** `pkgw` scans and reports. It does not change anything yet.
> Remediation (cooldown-aware upgrades with journaled rollback) and the TUI come in Phase 2.

## What it guarantees

- **Never executes your environments.** Discovery is purely static: it reads `METADATA`, `RECORD`, `.pth`,
  `package.json` and lockfiles. It never runs `python`, `pip`, `node`, `npm`, `pnpm` or `uv`. A
  malicious `.pth` file is reported, not triggered.
- **Never sends private package names anywhere.** Only packages from public registries are queried. git, path,
  `file:`, `link:` and private-index sources stay local.
- **`--offline` means no sockets at all.** The HTTP client can't be constructed in offline mode.
- **A failure is never reported as clean.** If a package couldn't be checked it is `UNSCANNED`, with the reason,
  and the exit code says so.
- **Terminal-safe output.** Package names, summaries and paths are untrusted. Escape sequences, bidi overrides
  and other control characters are made visible, never interpreted (CWE-150).

## Triage

| Tier | Rule (first match wins) |
|---|---|
| **T0** | Known malware (an OSV `MAL-` advisory). Follow the incident checklist and rotate credentials. |
| **T1** | A CVE in CISA's Known Exploited Vulnerabilities catalogue |
| **T2** | EPSS ≥ 0.10, or a *direct* dependency with CVSS ≥ 9.0 |
| **T3** | Everything else |

Signals are never multiplied together, and a missing signal never raises a tier.

## Usage

```sh
pkgw scan                       # your home directory + global installs
pkgw scan --root ~/code/app     # only one project tree (plus globals; add --no-globals to skip them)
pkgw scan --json                # versioned JSON envelope on stdout
pkgw sync-db                    # refresh KEV + EPSS and the offline OSV database (npm, PyPI)
pkgw sync-db --osv-only         # only the OSV database (incremental after the first run; --osv-full re-downloads)
pkgw scan --offline             # no network; matches against the synced OSV database
pkgw findings --tier 1          # re-show the last scan's findings at T0–T1
pkgw doctor                     # read-only health check
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings, everything scanned |
| 1 | Findings at or above `--fail-tier` (default 3, i.e. any) |
| 2 | Error |
| 3 | Incomplete: some paths could not be read (pass `--accept-gaps` to allow) |
| 4 | Some public packages could not be checked (e.g. network down) |

### Data and privacy

State lives in your platform state directory (`$XDG_STATE_HOME/pkgwatch`, `~/Library/Application Support/pkgwatch`,
`%LOCALAPPDATA%\pkgwatch`), or `PKGW_STATE_DIR`. The directory is mode 0700 and the database 0600. The only
network endpoints are `api.osv.dev`, the OSV bulk export (`storage.googleapis.com/osv-vulnerabilities`, used by
`sync-db`), the CISA KEV feed and the EPSS feed. Each can be overridden with `PKGW_OSV_URL`, `PKGW_OSV_DATA_URL`,
`PKGW_KEV_URL` and `PKGW_EPSS_URL`.

The offline OSV database is the full npm and PyPI export (roughly 220 MB and 40 MB of zip downloads on the
first sync; later syncs fetch only changed records). An ecosystem that was never synced stays `UNSCANNED` in
`scan --offline`; scan output shows each database's age (`offline_db` in JSON) and warns when it is older
than 7 days.

## Install

- **From source:** `cargo install --locked --path crates/cli` (crates are not yet published to crates.io)
- **npm:** `npm i -g pkgwatch`. A thin launcher with per-platform binary packages. No install scripts.
- **PyPI:** `uv tool install pkgwatch` / `pipx install pkgwatch`. A binary-only wheel.

## Building

```sh
cargo build --release -p pkgwatch      # → target/release/pkgw
cargo test --workspace
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
