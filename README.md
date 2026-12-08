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
pkgw schedule install           # periodic monitor job (daily; --every <hours>, 1..168)
pkgw schedule status            # scheduler files + last scheduled run (static; never asks the OS)
pkgw schedule print             # show the generated launchd/systemd/Task Scheduler file, write nothing
pkgw schedule uninstall         # remove only files pkgw wrote
pkgw plan --pending             # proposals staged by scheduled runs, with "refresh needed" flags
pkgw plan --refresh <id>        # re-plan a proposal now: a fresh plan and fingerprint to review
```

### Scheduled monitoring

`pkgw schedule install` sets up a Level 0 (monitor-only) job: `pkgw schedule run` refreshes the feeds
(`sync-db`), runs a read-only online `scan`, and, when there is something to fix, **stages a proposal** for
you to review. Each run appends an `audit_log` row (actor `schedule`) with its outcome, exit code and staging
result, which `pkgw schedule status` shows. A lock file in the state directory makes an overlapping run skip
itself.

**Human in the loop, by design.** pkgw never updates anything unattended: the old "Level 2" scoped auto-apply
was dropped and is refused by the policy code. A proposal is built exactly like `pkgw plan` (same planner,
same registry cooldown/provenance gates), but it is not a plan: it is never stored where `apply` looks, so its
fingerprint can never be confirmed. It spawns nothing, writes no project files and takes no snapshots. A
newer proposal for the same environments supersedes the older one, and at most 20 are kept. Staging is skipped
(with the reason recorded) when the sync or the scan failed.

To act on one, review `pkgw plan --pending` (or Queue (4) in `pkgw tui`). A proposal older than the 1-hour
plan expiry, older than the latest scan, or whose lockfile/manifest changed is marked *refresh needed*.
`pkgw plan --refresh <id>` re-plans it now (online registry metadata) and prints a fresh fingerprint; in the TUI,
`R` does the same from the registry caches (the TUI never opens sockets). Then apply it as always, with
`pkgw apply --confirm <fingerprint>` or the TUI's typed-fingerprint confirmation.

pkgw never runs `launchctl`, `systemctl` or `schtasks`. It writes the definition file and prints the
command(s) for you to run:

| Platform | File(s) written | Activate (printed) |
|---|---|---|
| macOS launchd | `~/Library/LaunchAgents/pkgwatch.monitor.plist` | `launchctl bootstrap gui/<uid> <plist>` |
| Linux systemd (user) | `~/.config/systemd/user/pkgwatch-monitor.{service,timer}` | `systemctl --user daemon-reload` then `systemctl --user enable --now pkgwatch-monitor.timer` |
| Windows Task Scheduler | `<state dir>\schedule\pkgwatch-monitor.xml` | `schtasks /Create /TN pkgwatch-monitor /XML <file>` |

The Windows XML is generated but has **not been tested on real Windows**; review it before registering.
The start time gets a random offset so installs don't all query OSV at once. `--dir` or `PKGW_SCHEDULE_DIR`
writes the files somewhere else. An existing file that pkgw didn't write is never overwritten without
`--force`, and a symlink is never written through.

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

Every channel installs the same `pkgw` binary. Prebuilt binaries cover Linux (x64, arm64; glibc and musl),
macOS (x64, Apple silicon) and Windows (x64, arm64).

### npm

```sh
npm install -g @pshah-lab/pkgwatch
pkgw --version
```

Needs Node 18 or newer. The launcher pulls in only the binary package for your platform (via
`optionalDependencies` with `os`/`cpu`), and neither package has install scripts. Releases are published from
GitHub Actions with npm provenance.

### pip / PyPI

```sh
uv tool install pkgwatch     # or: pipx install pkgwatch
pkgw --version
```

`pip install pkgwatch` works too, ideally inside a virtualenv. The wheel contains only the binary (no Python code)
and supports Python 3.8+. No source distribution is published, so platforms outside the list above aren't supported.

### Cargo

```sh
cargo install --locked pkgw   # the crate is `pkgw`, since `pkgwatch` is taken on crates.io
```

From a checkout: `cargo install --locked --path crates/cli`.

## Building

```sh
cargo build --release -p pkgw      # → target/release/pkgw
cargo test --workspace
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
