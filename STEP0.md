# Step 0 — Architecture, Data Model, Schema & Test Strategy

> Working name: **pkgwatch**, binary **`pkgw`**. This is a placeholder until you confirm a name
> (decision D1). Everything below renames mechanically.

---

## 0. Read this first: spec claims I could not verify

Some claims in the spec are things I can't confirm from what I know. They decide what the code does, so
each one needs a primary source (release notes, a doc page, or a real sample file)
**before** we encode it. Until it has one, I'll build these as config-driven behavior, not hardcoded behavior.

| # | Claim in spec | Status | What I propose |
|---|---|---|---|
| V1 | pnpm "v13 lockfile, tab-indented JSON-in-YAML" | **Verified 2026-12-09, with a correction.** v13 is real but experimental: pnpm 12.19.0 added opt-in `lockfile.format: v13` (release notes: JSON-like, tab-indented, trailing commas, still valid YAML; one `packages` entry per version instead of `packages` + `snapshots`). Default stays `9.0` (pnpm.io/lockfile-format); pnpm reads both. | Parser dispatches on `lockfileVersion`. v13 parser waits for a real lockfile sample from pnpm ≥ 12.19. |
| V2 | `UV_MALWARE_CHECK=1` env var | **Verified 2026-12-09.** uv env reference: added in 0.11.16; `1` enables the automatic malware check after `uv sync`, `0` opts out. Whether it is still preview was not confirmed. | Gate on detected uv ≥ 0.11.16. Listed in `toolflags::VERIFIED_FLAGS`. Only applies to `uv sync`, not `uv pip`/`uv tool` (third-party report, unconfirmed). |
| V3 | pip ≥ 26.1 `PIP_UPLOADED_PRIOR_TO` | **Verified 2026-12-09, with a correction.** `--uploaded-prior-to` added in pip **26.0** (2026-01-30); duration form `P<n>D` added in **26.1**. Env var `PIP_UPLOADED_PRIOR_TO` is documented. Only effective on indexes that serve upload-time metadata. | Gate datetime form on pip ≥ 26.0 and `P<n>D` on pip ≥ 26.1. The 26.0 row is in `toolflags::VERIFIED_FLAGS`; the `P<n>D` gate is not. |
| V4 | npm `min-release-age` in `.npmrc` and `--min-release-age=0` | **Verified 2026-12-09.** npm config docs (11.13.0): type null/Number, default null, unit **days**; cannot be combined with `before`. Introduced in **npm 11.10.0** (release notes: "add min-release-age (#8965)"). | Gate on npm ≥ 11.10.0. Listed in `toolflags::VERIFIED_FLAGS`. Fallback unchanged. |
| V5 | EPSS "v5" with `#model_version:v2026.06.15` header | **Verified 2026-12-09 against the live feed.** Header was `#model_version:v2026.06.15,score_date:2026-12-09T12:00:20Z`. ("v5" naming not checked.) | Unchanged: parse and store verbatim. Real-header test added. |
| V6 | OSC 5113 | Unverified as a specific threat | Irrelevant to the design: the sanitizer strips **all** OSC/CSI/DCS/APC/PM/SOS sequences, not a denylist. |
| V7 | "npm v12", "pnpm v11 reads minimumReleaseAge from config.yaml, not .npmrc" | **Partly verified 2026-12-09.** pnpm docs: `minimumReleaseAge` (introduced in **pnpm 10.16.0** per its release notes) is in **minutes**, documented default **1440**, set in `pnpm-workspace.yaml`; `.npmrc` is read only for auth/registry/TLS/proxy/local-address. Also `minimumReleaseAgeExclude`, `...Strict`, `...IgnoreMissingTime`. Not confirmed: the global `config.yaml` location, the version that changed the default from 0 to 1440, and "npm v12". | Read `pnpm-workspace.yaml`; read the global config.yaml only after confirming its path. Don't hardcode the default. |
| V8 | 2026 LiteLLM `.pth` attack | Doesn't matter: the invariant (never execute the interpreter) is correct regardless | — |

Verified and load-bearing: OSV `querybatch` semantics (per-query `next_page_token`, only `id`+`modified`
returned), the 32 MiB HTTP/1.1 response cap (Cloud Run), the `gs://osv-vulnerabilities/<eco>/all.zip`
and `modified_id.csv` layout, PEP 440 ordering, `--ignore-scripts`, and PEP 668's `EXTERNALLY-MANAGED`.

---

## 1. Workspace layout

```
pkgwatch/
├── Cargo.toml                 # [workspace], shared deps, release profile, lints
├── rust-toolchain.toml        # pinned stable; MSRV = pinned version
├── deny.toml                  # cargo-deny: licenses (MIT/Apache/BSD/ISC/Unicode/Zlib), advisories, bans
├── clippy.toml                # workspace-wide disallowed-methods (see §1.2)
├── CLAUDE.md                  # spec §1–5 (security invariants) for multi-session work
├── LICENSE-MIT, LICENSE-APACHE
├── crates/
│   ├── model/        # PLANE-NEUTRAL: pure data types + serde. No I/O, no tokio, no network.
│   ├── sanitize/     # CWE-150 byte-level sanitizer + `Untrusted<T>` newtype. Zero deps.
│   ├── versions/     # PEP 440 + node-semver ordering AND range satisfaction; OSV range evaluator.
│   ├── discovery/    # Plane 1: static FS walkers + lockfile/dist-info parsers. NO process spawning.
│   ├── store/        # Plane 2: rusqlite, migrations, typed repositories, 0600 perms.
│   ├── intel/        # Plane 2: OSV client (HTTP/2), offline sync, KEV, EPSS, alias merge, triage.
│   ├── policy/       # Plane 3: cooldown, provenance continuity, tier gates, permission levels.
│   ├── snapshot/     # Plane 3: digests, TOCTOU guard, journaled snapshot/rollback.
│   ├── remediate/    # Plane 4: escalation ladder, plan builder, hardened runners (only crate that spawns).
│   ├── tui/          # Plane 4: ratatui 5-view app (Phase 2).
│   └── cli/          # Plane 4: clap binary `pkgw`, JSON envelope, wiring.
├── fixtures/                  # see §5
├── packaging/
│   ├── npm/                   # thin launcher pkg + per-platform pkg templates
│   └── python/                # pyproject.toml (maturin, bindings="bin")
└── .github/workflows/
    ├── ci.yml                 # fmt, clippy -D warnings, test matrix (3 OSes), cargo-deny, offline-egress test
    └── release.yml            # tag-triggered; filename pinned for PyPI Trusted Publishing
```

### 1.1 Why three crates beyond the spec's list

- **`model`**: `policy`, `remediate`, `store`, `tui` and `cli` all need `Finding`, `Plan` and so on. Without a leaf
  crate we get cycles (`store` ↔ `intel`), or one plane re-exporting another plane's internals.
- **`sanitize`**: A separate crate makes "every terminal write goes through it" checkable: `tui` and `cli` depend
  on it, and `Untrusted<T>` has no `Display` impl (§2.1). Neither `discovery` nor `intel` can render anything.
- **`versions`**: Both `intel` (does OSV range X contain version Y?) and `remediate` (does parent's `^1.2` accept fixed
  child 1.4.1?) need it. **Do not use the `semver` crate for npm**: it implements Cargo semantics, which differ
  from node-semver on prereleases and `||`/hyphen ranges. Candidates: `pep440_rs` (Astral, used by uv) and
  `nodejs-semver`. I'll audit both before adopting them, and vendor if needed.

### 1.2 Enforcing plane boundaries mechanically (not by convention)

| Invariant | Mechanism |
|---|---|
| Discovery never executes anything | `discovery` doesn't depend on tokio. Clippy `disallowed-methods` bans `std::process::Command::new` workspace-wide, with `#[allow]` only inside `remediate::runner`. A CI check greps for `Command::` outside `crates/remediate/src/runner/`. |
| `--offline` opens zero sockets | The HTTP client is constructible **only** from a `NetCapability` token. `cli` mints it only when `!offline`. On Linux, a CI test runs `strace -f -e trace=connect,socket pkgw scan --offline` and asserts there are no `AF_INET`/`AF_INET6` sockets. |
| Untrusted strings never reach the terminal raw | `Untrusted<String>` has no `Display`/`Deref<str>`. Rendering requires `sanitize::render(&u)`. `serde` serialization of `Untrusted` emits the **sanitized** form for human output and the raw form only inside JSON string escaping (JSON escaping already neutralizes C0 controls; see D9). |
| Network failure ≠ clean | `VulnStatus` has no `Default` impl and no `Clean` constructor outside `intel::osv` success paths (§2.4). |
| No mutation at Level 0 | `remediate::Executor::new` requires a `MutationGrant` that only `policy` can issue, from `PermissionLevel >= L1` plus a verified fingerprint. |

### 1.3 Async boundaries

- `discovery`: **sync**, parallelized with `ignore::WalkParallel`. Lockfile parsing runs on the walker threads. No async coloring.
- `intel`: async (tokio + reqwest/rustls, HTTP/2 via ALPN). We'll assert `response.version() == HTTP_2` and fail loudly otherwise.
- `cli`: a `#[tokio::main(flavor = "current_thread")]` runtime plus `spawn_blocking` for discovery. Keeps the binary small.

---

## 2. Core data model (`crates/model`, `crates/sanitize`)

### 2.1 Untrusted text

```rust
// crates/sanitize/src/lib.rs
/// Any string that originated outside this binary: package names, versions, advisory text,
/// file paths, registry URLs. Deliberately NOT Display / AsRef<str> / Deref.
#[derive(Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct Untrusted<T>(T);

impl<T> Untrusted<T> {
    pub fn new(v: T) -> Self { Self(v) }
    /// Escape hatch for logic (comparison, hashing, DB keys). Name makes misuse grep-able.
    pub fn expose_for_logic(&self) -> &T { &self.0 }
}

/// Byte-level sanitizer. Strips/escapes: all C0 (0x00–0x1F, including \t \r \n — callers that
/// need line breaks render line-by-line), DEL (0x7F), C1 (U+0080–U+009F), ESC-introduced sequences (CSI, OSC, DCS, SOS, PM, APC — parsed
/// to terminator so payloads are removed, not just the ESC), bidi overrides/isolates
/// (U+202A–U+202E, U+2066–U+2069: "Trojan Source"), and invalid UTF-8 (→ U+FFFD).
/// Removed bytes are rendered visibly as `\x1b`, `\r`, `\u{202e}` etc. so tampering is noticeable.
pub fn render(s: &Untrusted<impl AsRef<[u8]>>) -> std::borrow::Cow<'_, str>;
pub fn render_path(p: &Untrusted<std::path::PathBuf>) -> String; // lossless-ish, OsStr-aware
```

### 2.2 Ecosystems, environments, packages

```rust
// crates/model/src/env.rs
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Ecosystem { Npm, PyPI }                 // OSV ecosystem strings: "npm", "PyPI"

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Manager { Npm, Pnpm, Uv, Pip, Pipx }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum EnvKind {
    NpmGlobal      { runtime: RuntimeRef, active: bool },   // nvm/fnm/mise/asdf/nvm-windows versions
    PnpmGlobalGroup{ group_dir: PathBuf },                  // $PNPM_HOME/global/<n>/
    UvTool         { tool: Untrusted<String> },             // <uv tool dir>/<tool>/
    UvManagedPython{ version: Untrusted<String> },
    PipxVenv       { app: Untrusted<String> },
    UserSite       { python_xy: (u8, u8) },
    Venv           { pyvenv_cfg: PathBuf, owner_project: Option<EnvId> },
    NpmProject, PnpmProject, UvProject, PipProject,         // root = Environment.path
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuntimeRef {
    pub source: RuntimeSource,          // Nvm, NvmWindows, Fnm, Mise, Asdf, System, Pyenv, Conda, UvManaged
    pub version: Untrusted<String>,     // parsed from dir name / pyvenv.cfg — never by running it
    pub root: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Environment {
    pub id: EnvId,                       // stable: blake3(kind tag + canonical path), hex
    pub kind: EnvKind,
    pub manager: Manager,
    pub path: PathBuf,                   // native OsStr preserved; serialized via §D10
    pub manifest: Option<PathBuf>,       // package.json / pyproject.toml
    pub lockfile: Option<LockfileRef>,
    pub externally_managed: bool,        // PEP 668 marker found
    pub registry_config: Vec<RegistryScope>, // from .npmrc / pnpm-workspace.yaml / uv.toml / pip.conf
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LockfileRef { pub path: PathBuf, pub format: LockFormat, pub sha256: Digest }

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum LockFormat {
    NpmPackageLock { lockfile_version: u8 },   // v1/v2/v3
    PnpmLock { lockfile_version: Untrusted<String> },
    UvLock { version: u32 },
    Pylock,                                     // PEP 751 pylock.toml
    RequirementsTxt { hashed: bool },
}

// crates/model/src/package.rs
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PackageKey {
    pub ecosystem: Ecosystem,
    pub name: Untrusted<String>,         // as written
    pub normalized: Untrusted<String>,   // PEP 503 for PyPI; as-is for npm (scoped names keep '@')
    pub version: Untrusted<String>,      // raw; parsed lazily by `versions`
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstalledPackage {
    pub env: EnvId,
    pub key: PackageKey,
    pub relation: Relation,
    pub evidence: Evidence,
    pub origin: RegistryOrigin,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Relation {
    Direct,
    Transitive { paths: Vec<Vec<PackageKey>> },  // capped (e.g. 8 shortest) to bound size
    GlobalTool,                                  // top-level global install
    Unknown,                                     // e.g. bare site-packages with no lock
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Evidence {
    DistInfo { metadata: PathBuf, has_record: bool, pth_files: Vec<PathBuf> }, // .pth listed, never executed
    NodeModulesPackageJson { path: PathBuf },
    LockEntry { lockfile: PathBuf, key: Untrusted<String> },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum RegistryOrigin {
    Public,                                 // safe to query OSV
    Private { matched_rule: Untrusted<String> }, // NEVER sent to OSV
    Unknown,                                // default for global tools: treated as Public unless a scope rule matches
}
```

### 2.3 Coverage gaps (first-class, never swallowed)

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CoverageGap {
    pub path: PathBuf,
    pub reason: GapReason,
    pub os_error: Option<i32>,          // raw errno / Win32 code
    pub detail: Untrusted<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum GapReason {
    PermissionDenied { macos_tcc_suspected: bool },  // EPERM/EACCES under ~/Desktop|Documents|Downloads
    ReparsePointSkipped,                             // NTFS junction/symlink (follow_links=false)
    SymlinkSkipped,
    ParseFailed { format: &'static str },            // lockfile/METADATA malformed → packages UNKNOWN
    UnsupportedLockVersion { found: Untrusted<String> },
    PrivateFiltered { count: u32 },                  // not an error, but visible
    NotUtf8Lossy,                                    // path rendered lossily (never fatal)
}
```

Scan exit status: if gaps exist and `--accept-gaps` is absent, the headless scan exits with code **3**
("incomplete") even when there are no findings. Exit codes: 0 clean+complete, 1 findings, 2 error, 3 incomplete, 4 unscanned (network/API failure).

### 2.4 Advisories & scan status

```rust
// Result of asking "is (pkg, version) affected?" — no Default, no silent clean.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "status")]
pub enum VulnStatus {
    Clean    { source: IntelSource, as_of: Timestamp },
    Affected { groups: Vec<AdvisoryGroupId> },
    Unscanned{ reason: UnscannedReason },
}

pub enum IntelSource { OsvOnline, OsvOffline { db_as_of: Timestamp } }

pub enum UnscannedReason {
    PrivatePackage,
    OsvRejected { http: u16, body: Untrusted<String> },   // 400 — malformed eco/name
    OsvUnavailable { attempts: u8, last: Untrusted<String> }, // 5xx / transport / timeout
    OfflineNoData,                                        // ecosystem not synced
    UnparseableVersion,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Advisory {                    // one OSV record
    pub id: String,                      // validated against ^[A-Z0-9]+-[A-Za-z0-9._:-]+$ before storage
    pub modified: Timestamp,
    pub published: Option<Timestamp>,
    pub withdrawn: Option<Timestamp>,    // withdrawn → excluded from triage
    pub aliases: Vec<String>,
    pub related: Vec<String>,            // NOT merged (OSV semantics: related ≠ alias)
    pub summary: Untrusted<String>,
    pub details: Untrusted<String>,
    pub severity: Vec<SeverityVector>,   // CVSS_V3 / CVSS_V4 vector strings
    pub affected: Vec<Affected>,
}

pub struct Affected {
    pub ecosystem: Ecosystem,
    pub name: Untrusted<String>,
    pub ranges: Vec<OsvRange>,           // type: ECOSYSTEM | SEMVER (GIT ignored)
    pub versions: Vec<Untrusted<String>>,
}

/// Union-find merge over `aliases` (transitive). Canonical id preference: MAL- > CVE- > GHSA- > PYSEC- > other.
pub struct AdvisoryGroup {
    pub id: AdvisoryGroupId,
    pub canonical: String,
    pub members: Vec<String>,
    pub cves: Vec<String>,               // feeds KEV/EPSS joins
    pub is_malware: bool,                // any member id starts with "MAL-"
}
```

### 2.5 Signals, tiers, findings

```rust
pub struct Signals {
    pub malware: bool,
    pub kev: Option<KevEntry>,                      // cve, date_added, due_date, known_ransomware
    pub epss: Option<EpssScore>,                    // max over group's CVEs
    pub cvss: Option<CvssScore>,                    // computed from vector; version recorded
    pub direct: bool,
}
pub struct EpssScore { pub cve: String, pub probability: f32, pub percentile: f32,
                       pub model_version: String, pub score_date: Date }

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Tier { T0Malware = 0, T1Kev = 1, T2Elevated = 2, T3Routine = 3 }

pub enum TierReason {
    MalwareId(String),
    KevListed { cve: String },
    EpssAtOrAbove { cve: String, p: f32, threshold: f32 },
    DirectCritical { base: f32 },
    Routine,
}

pub struct Finding {
    pub id: FindingId,                    // blake3(env, pkg key, group canonical)
    pub package: InstalledPackage,
    pub group: AdvisoryGroupId,
    pub tier: Tier,
    pub reason: TierReason,               // exactly one — the first rule that fired
    pub signals: Signals,
    pub fix: FixAssessment,
    pub provenance: ProvenanceVerdict,
    pub cooldown: CooldownStatus,
}

pub enum FixAssessment {
    Fixed { version: String, chain_clean: bool, re_checked_against: IntelSource },
    FixedButChained { version: String, next_vulns: Vec<AdvisoryGroupId> }, // fix itself vulnerable
    NoFix,
    Unknown,
}
```

### 2.6 Policy, provenance, cooldown

```rust
pub enum PermissionLevel { L0Monitor, L1Staged, L2ScopedAuto { scope: AutoScope } }

pub struct PublisherIdentity {          // stored baseline
    pub ecosystem: Ecosystem,
    pub source_repo: Option<String>,    // e.g. github.com/org/repo
    pub workflow_path: Option<String>,  // .github/workflows/release.yml
    pub issuer: Option<String>,         // OIDC issuer
    pub attested: bool,
}

pub enum ProvenanceVerdict {
    Continuous,
    NoBaseline,                         // first observation → record, don't block L1, block L2/bypass
    Regression(TrustRegression),        // hard-blocks auto-update + bypass
    Unavailable { reason: Untrusted<String> }, // offline / registry error → fail closed for bypass
}
pub enum TrustRegression { AttestationsDropped, RepoChanged { from: String, to: String },
                           WorkflowChanged { from: String, to: String }, IssuerChanged }

pub enum CooldownStatus {
    Aged { published: Timestamp, age_days: u32 },
    InWindow { published: Timestamp, remaining_hours: u32 },
    Unknown,                            // offline/registry failure → treated as InWindow (fail closed)
}

pub struct CooldownBypass {             // Tier 1 only; logged to audit_log
    pub finding: FindingId,
    pub target_version: String,
    pub checks: BypassChecks,           // fixed_version_matches_osv, zero_mal_hits, provenance_continuous — all must be true
}
```

### 2.7 Remediation plans, fingerprints, snapshots

```rust
pub enum LadderStep {
    UpgradeParent { parent: PackageKey, to: String },
    InRangeRefresh { child: PackageKey },
    ScopedOverride { mechanism: OverrideMechanism, comment: String }, // "# CVE-2026-xxxx"
    Deferred { why: DeferReason },        // major jump / no fix / gates failed
}
pub enum OverrideMechanism { NpmOverrides, PnpmOverrides, UvConstraintDependencies, UvOverrideDependencies }

/// argv form only — never a shell string. Program is an absolute path resolved at plan time and
/// re-resolved (and compared) at apply time.
pub struct CommandSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env_set: BTreeMap<OsString, OsString>,
    pub env_remove: Vec<OsString>,       // e.g. strip NODE_OPTIONS, PYTHONSTARTUP, PYTHONPATH
    pub cwd: PathBuf,
}

pub struct FileGuard { pub path: PathBuf, pub sha256: Digest, pub mtime_ns: i128, pub len: u64 }

pub struct PlannedAction {
    pub finding_ids: Vec<FindingId>,
    pub env: EnvId,
    pub step: LadderStep,
    pub commands: Vec<CommandSpec>,
    pub guards: Vec<FileGuard>,          // TOCTOU: re-verified immediately before first write
    pub gates: Vec<GateResult>,          // cooldown/provenance/malware/PEP668 — any Fail ⇒ not applicable
    pub bypass: Option<CooldownBypass>,
    pub predicted_diff: Option<Untrusted<String>>,
}

pub struct Plan {
    pub schema_version: u16,
    pub created_at: Timestamp,
    pub tool_versions: BTreeMap<Manager, String>,
    pub actions: Vec<PlannedAction>,
    pub fingerprint: Fingerprint,        // SHA-256 over RFC 8785 (JCS) canonical JSON of everything above
}

pub struct Snapshot {
    pub id: SnapshotId,                  // ULID (sortable)
    pub plan_fingerprint: Fingerprint,
    pub state: SnapshotState,            // Prepared → Applying → Committed | RolledBack | Failed
    pub files: Vec<SnapshotFile>,        // path, sha256, mode, blob_ref (content-addressed under state dir)
    pub dirs: Vec<SnapshotDir>,          // for global tool dirs (see D7)
}
```

---

## 3. SQLite schema (`crates/store`, migration 0001)

State location: `$XDG_STATE_HOME/pkgwatch` (Linux), `~/Library/Application Support/pkgwatch` (macOS),
`%LOCALAPPDATA%\pkgwatch` (Windows). The directory is 0700 and the DB 0600, and the code checks this on open (it refuses to
run if the directory is group- or world-writable). Pragmas: `journal_mode=WAL`, `foreign_keys=ON`, `busy_timeout=5000`,
`synchronous=NORMAL` (FULL during apply/rollback). Migrations are tracked by `PRAGMA user_version`, are forward-only, and each runs in one transaction.

```sql
-- ── meta ───────────────────────────────────────────────
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;

-- ── discovery ──────────────────────────────────────────
CREATE TABLE scans (
  id            INTEGER PRIMARY KEY,
  started_at    INTEGER NOT NULL,            -- unix ms
  finished_at   INTEGER,
  mode          TEXT NOT NULL CHECK (mode IN ('online','offline')),
  roots_json    TEXT NOT NULL,
  outcome       TEXT CHECK (outcome IN ('complete','incomplete','unscanned','error'))
) STRICT;

CREATE TABLE environments (
  id            TEXT PRIMARY KEY,            -- EnvId
  kind_json     TEXT NOT NULL,
  manager       TEXT NOT NULL,
  path          BLOB NOT NULL,               -- native bytes (Unix) / UTF-16LE (Windows), see D10
  path_display  TEXT NOT NULL,               -- sanitized, for UI only
  lockfile_path BLOB, lockfile_sha256 BLOB, lockfile_format TEXT,
  externally_managed INTEGER NOT NULL DEFAULT 0,
  first_seen_scan INTEGER NOT NULL REFERENCES scans(id),
  last_seen_scan  INTEGER NOT NULL REFERENCES scans(id)
) STRICT;

CREATE TABLE packages (
  id            INTEGER PRIMARY KEY,
  scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  env_id        TEXT NOT NULL REFERENCES environments(id),
  ecosystem     TEXT NOT NULL CHECK (ecosystem IN ('npm','PyPI')),
  name          TEXT NOT NULL,
  normalized    TEXT NOT NULL,
  version       TEXT NOT NULL,
  relation      TEXT NOT NULL,               -- direct|transitive|global_tool|unknown
  paths_json    TEXT,                        -- dependency chains (capped)
  evidence_json TEXT NOT NULL,
  origin        TEXT NOT NULL CHECK (origin IN ('public','private','unknown'))
) STRICT;
CREATE INDEX packages_lookup ON packages(ecosystem, normalized, version);
CREATE INDEX packages_scan_env ON packages(scan_id, env_id);

CREATE TABLE coverage_gaps (
  scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  path BLOB NOT NULL, path_display TEXT NOT NULL,
  reason_json TEXT NOT NULL, os_error INTEGER
) STRICT;

-- ── intelligence cache ────────────────────────────────
CREATE TABLE advisories (
  id         TEXT PRIMARY KEY,
  modified   INTEGER NOT NULL,
  withdrawn  INTEGER,
  is_malware INTEGER NOT NULL,
  raw_json   BLOB NOT NULL,                  -- zstd-compressed OSV JSON (D4)
  fetched_at INTEGER NOT NULL,
  source     TEXT NOT NULL CHECK (source IN ('api','gcs'))
) STRICT;

CREATE TABLE advisory_aliases (
  advisory_id TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
  alias       TEXT NOT NULL,
  PRIMARY KEY (advisory_id, alias)
) STRICT, WITHOUT ROWID;
CREATE INDEX advisory_aliases_alias ON advisory_aliases(alias);

-- denormalized index for offline matching: one row per (advisory, affected package)
CREATE TABLE advisory_affected (
  advisory_id TEXT NOT NULL REFERENCES advisories(id) ON DELETE CASCADE,
  ecosystem   TEXT NOT NULL,
  normalized  TEXT NOT NULL,
  ranges_json TEXT NOT NULL,
  versions_json TEXT NOT NULL
) STRICT;
CREATE INDEX advisory_affected_pkg ON advisory_affected(ecosystem, normalized);

-- online query memo: avoid re-querying unchanged (pkg,version) within TTL
CREATE TABLE osv_query_cache (
  ecosystem TEXT NOT NULL, normalized TEXT NOT NULL, version TEXT NOT NULL,
  queried_at INTEGER NOT NULL,
  result TEXT NOT NULL CHECK (result IN ('clean','affected')),  -- 'unscanned' is NEVER cached
  vuln_ids_json TEXT NOT NULL,                                   -- [(id, modified)]
  PRIMARY KEY (ecosystem, normalized, version)
) STRICT, WITHOUT ROWID;

CREATE TABLE sync_state (
  feed TEXT PRIMARY KEY,                      -- 'osv:npm', 'osv:PyPI', 'kev', 'epss'
  last_success INTEGER, cursor TEXT,          -- last modified_id.csv timestamp / ETag
  etag TEXT, model_version TEXT
) STRICT;

CREATE TABLE kev (
  cve TEXT PRIMARY KEY, date_added TEXT NOT NULL, due_date TEXT,
  known_ransomware INTEGER, catalog_version TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE epss (
  cve TEXT PRIMARY KEY, probability REAL NOT NULL, percentile REAL NOT NULL,
  model_version TEXT NOT NULL, score_date TEXT NOT NULL
) STRICT, WITHOUT ROWID;

-- ── triage output ─────────────────────────────────────
CREATE TABLE findings (
  id TEXT NOT NULL, scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  package_id INTEGER NOT NULL REFERENCES packages(id) ON DELETE CASCADE,
  group_canonical TEXT NOT NULL, group_members_json TEXT NOT NULL,
  tier INTEGER NOT NULL CHECK (tier BETWEEN 0 AND 3),
  reason_json TEXT NOT NULL, signals_json TEXT NOT NULL,
  fix_json TEXT NOT NULL, provenance TEXT NOT NULL, cooldown_json TEXT NOT NULL,
  PRIMARY KEY (scan_id, id)
) STRICT;
CREATE INDEX findings_tier ON findings(scan_id, tier);

-- ── supply-chain baselines ────────────────────────────
CREATE TABLE provenance_baselines (
  ecosystem TEXT NOT NULL, normalized TEXT NOT NULL,
  source_repo TEXT, workflow_path TEXT, issuer TEXT,
  attested INTEGER NOT NULL,
  first_version TEXT NOT NULL, last_version TEXT NOT NULL,
  first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL,
  PRIMARY KEY (ecosystem, normalized)
) STRICT, WITHOUT ROWID;

CREATE TABLE release_times (                  -- registry publish times for cooldown
  ecosystem TEXT NOT NULL, normalized TEXT NOT NULL, version TEXT NOT NULL,
  published_at INTEGER NOT NULL, fetched_at INTEGER NOT NULL,
  PRIMARY KEY (ecosystem, normalized, version)
) STRICT, WITHOUT ROWID;

-- ── remediation, snapshots, audit ─────────────────────
CREATE TABLE plans (
  fingerprint TEXT PRIMARY KEY, created_at INTEGER NOT NULL,
  plan_json TEXT NOT NULL, expires_at INTEGER NOT NULL      -- stale plans cannot be applied
) STRICT, WITHOUT ROWID;

CREATE TABLE snapshots (
  id TEXT PRIMARY KEY,                                       -- ULID
  plan_fingerprint TEXT NOT NULL REFERENCES plans(fingerprint),
  env_id TEXT NOT NULL REFERENCES environments(id),
  state TEXT NOT NULL CHECK (state IN ('prepared','applying','committed','rolled_back','failed')),
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
) STRICT;

CREATE TABLE snapshot_files (
  snapshot_id TEXT NOT NULL REFERENCES snapshots(id) ON DELETE CASCADE,
  path BLOB NOT NULL, existed INTEGER NOT NULL,              -- restore deletes files that didn't exist
  sha256 BLOB, mode INTEGER, blob_ref TEXT,                  -- content-addressed file under state/blobs/
  PRIMARY KEY (snapshot_id, path)
) STRICT, WITHOUT ROWID;

CREATE TABLE apply_journal (                                 -- crash recovery (D6)
  snapshot_id TEXT NOT NULL REFERENCES snapshots(id),
  seq INTEGER NOT NULL, op TEXT NOT NULL, detail_json TEXT NOT NULL, done INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (snapshot_id, seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE audit_log (                                     -- append-only, hash-chained
  seq INTEGER PRIMARY KEY, at INTEGER NOT NULL,
  actor TEXT NOT NULL CHECK (actor IN ('interactive','cli','schedule','auto_l2')),
  event TEXT NOT NULL,             -- apply|rollback|bypass|plan|policy_change|gap_accepted
  detail_json TEXT NOT NULL,
  prev_hash BLOB NOT NULL, hash BLOB NOT NULL               -- sha256(prev_hash || canonical(detail))
) STRICT;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log BEGIN SELECT RAISE(ABORT,'append-only'); END;
```

Note the `osv_query_cache.result` CHECK: an `unscanned` result is **structurally impossible to cache**. That is the
"failure never becomes clean" invariant enforced at the storage layer.

---

## 4. Key algorithms (specified now, implemented in Phase 1/2)

**Triage, first match wins. No arithmetic between signals:**
```
if group.is_malware                              → T0
elif any CVE ∈ KEV                               → T1
elif max EPSS ≥ 0.10  OR (direct AND CVSS ≥ 9.0) → T2   (see D8 on "reachable")
else                                             → T3
```
Unknown inputs never raise a tier on their own, but they are shown. If EPSS is missing, the finding says "EPSS: n/a".

**OSV online flow:** dedupe `(eco, name, version)`, filter `Private`, chunk at 1000/batch, keep a `Vec<QueryIndex>`
→ result mapping, follow each `next_page_token` with a single-item follow-up query for *that index only*, then
`GET /v1/vulns/{id}` only when the cache misses or `modified` is newer. Retries: exponential backoff with jitter, max 4, then
`Unscanned`. A 400 marks only the offending items `Unscanned{OsvRejected}`: we bisect the batch to find them.

**Chained-fix check:** For a candidate fix `v`, evaluate every cached advisory for that package at `v`. If anything matches,
walk forward through each advisory's `fixed` events until we reach a clean version or `NoFix`. In online mode, a `querybatch` for the
candidate version confirms the result.

---

## 5. Test & fixture strategy

```
fixtures/
├── homes/                     # synthetic home dirs, one per OS layout, built as dirs in-repo
│   ├── linux-nvm-pnpm-uv/     # ~/.nvm/versions/node/v{18,22}/lib/node_modules/..., ~/.local/share/pnpm/global/5/...
│   ├── macos-fnm-pipx/        # ~/Library/pnpm, ~/Library/Python/3.12/...
│   └── windows-nvmw-appdata/  # AppData\Roaming\npm\node_modules, AppData\Local\pnpm ...
├── python/
│   ├── evil-pth/              # site-packages with evil.pth + sitecustomize.py that write a CANARY file
│   ├── dist-info-edge/        # METADATA with folded headers, non-UTF-8 bytes, missing Version, duplicate dists
│   └── pep668/                # EXTERNALLY-MANAGED marker
├── lockfiles/
│   ├── npm/ v1, v2, v3 package-lock.json (+ aliases "npm:", workspaces, bundled deps)
│   ├── pnpm/ v6.0, v9.0 (+ v13 once V1 is resolved with a real sample)
│   ├── uv/   uv.lock (registry, git, path, editable sources)
│   └── pylock/ pylock.toml (PEP 751)
├── osv/                       # recorded API responses (200 {}, 200 w/ next_page_token, 400, 503, truncated body)
├── feeds/                     # kev.json, epss.csv.gz with #model_version header
└── escapes/                   # hostile strings corpus: CSI 2K, \r overwrite, OSC 8 links, OSC 52 clipboard,
                               #   bidi overrides, C1 0x9b, split/unterminated sequences, invalid UTF-8
```

| Area | Technique |
|---|---|
| **.pth non-execution** | The test puts a shim dir first on `PATH` containing fake `python`, `python3`, `pip`, `node`, `npm`, `uv` that write a canary when run. It scans `evil-pth`, then asserts (a) the package is discovered, (b) `.pth` is listed in `Evidence`, (c) **no canary exists**. Also runs as a Linux `strace -e trace=execve` test: zero execve beyond the binary itself. |
| **PEP 440** | Port the ordering/specifier test vectors from `pypa/packaging` (epochs `1!1.0`, `1.0.dev1 < 1.0a1 < 1.0b1 < 1.0rc1 < 1.0 < 1.0.post1`, `1.0+local` handling, normalization `1.0-RC1 == 1.0rc1`). Plus a proptest that ordering is total and consistent with `==`. |
| **node-semver** | Vectors from `npm/node-semver` tests (prerelease exclusion in ranges, `||`, hyphen ranges, `x` ranges, `^0.0.x`). |
| **OSV range evaluation** | Table tests for `introduced`/`fixed`/`last_affected`/`limit`, multiple ranges, `introduced: "0"`, ECOSYSTEM vs SEMVER. |
| **pnpm lockfiles** | Golden tests (`insta`) that parse to a normalized package list. A separate test asserts that a directory shaped like the content store (`storeDir`) yields **zero** packages. |
| **CWE-150 sanitizer** | Corpus tests (each hostile string → exact expected visible output). Proptest: for any input bytes, the output contains no byte in 0x00–0x1F, 0x7F, no U+0080–U+009F, and no bidi controls, and sanitization is idempotent. `cargo-fuzz` target for the escape-sequence parser. |
| **Triage policy** | Exhaustive matrix: {mal, ¬mal} × {kev, ¬kev} × {epss <, =, > 0.10, none} × {direct, transitive} × {cvss none, 8.9, 9.0, 10} gives the expected tier and reason. The assertion that no tier depends on a product of signals is structural (the code doesn't multiply). |
| **Cooldown vs KEV bypass** | Table: a T1 bypass is granted **only** when all three checks pass. Every single-check failure → denied. Offline/unknown provenance → denied. T0 → never. T2/T3 → never. Each grant writes exactly one audit row. |
| **OSV client** | `wiremock` server: index preservation under shuffled pagination, a 400 bisection, 5xx→Unscanned (asserting it's never `Clean`), the cache-skip path for an unchanged `modified`. |
| **Offline egress** | Linux CI: `strace -f -e trace=socket,connect` on `scan --offline` → no `AF_INET*`. On all OSes: `HTTPS_PROXY` points to a listener that fails the test if contacted. |
| **Snapshots / TOCTOU** | (1) Mutate the lockfile between `plan` and `apply` → abort with no writes. (2) Inject failure after the first of two file writes → rollback restores both byte-identically. (3) Kill the process mid-apply (a test hook) → the next start replays the journal. |
| **Filesystem traversal** | Symlink loops, NTFS junctions (Windows CI), `chmod 000` dirs → gaps recorded with errno, non-UTF-8 filenames (Linux) discovered intact. |
| **JSON contract** | `insta` snapshots of every `--json` command, plus a published JSON Schema validated in CI. |

---

## 6. Decisions I need from you

| # | Decision | My recommendation |
|---|---|---|
| **D1** | Project name / binary / npm scope | `pkgwatch` / `pkgw` are placeholders. Check availability on crates.io, npm and PyPI before we commit the name into crate names. |
| **D2** | Add the `model`, `sanitize`, `versions` crates (§1.1) | Yes |
| **D3** | Versions libraries: `pep440_rs` + `nodejs-semver`, or write our own | Adopt after an audit. Own the OSV range evaluator. |
| **D4** | Offline DB size: store full OSV JSON for npm+PyPI (several hundred MB raw) | zstd-compress `raw_json` (adds the `zstd` crate, C code) **or** keep only the indexed fields + summary and fetch full details lazily online. I lean to zstd. |
| **D5** | Fingerprint display | Full 64-hex in JSON. `--confirm` accepts any ≥16-hex unique prefix, plus a plan expiry of 1h. |
| **D6** | "Atomic" rollback across manifest+lockfile | No filesystem gives multi-file atomicity. I propose a **journaled all-or-nothing** design: write temp files, then rename each one, with an SQLite journal so crash recovery completes or reverts. I'd document it as such rather than claim true atomicity. |
| **D7** | Rollback for **global** installs (no lockfile) | Snapshot the installed package directory tree (copy, no link following) and restore by rename-swap. Re-installing the old version would need the network and could hit an unpublished version. This costs disk, so we set retention (keep the last N=5). |
| **D8** | Tier 2 "reachable" | v1 has no reachability analysis. Define it as `direct AND CVSS ≥ 9.0`, and label it "direct" (not "reachable") in the UI so we don't overclaim. |
| **D9** | Raw vs sanitized strings in `--json` | JSON gets the raw value (JSON-escaped, so it's lossless for machines) **plus** a `_display` sibling field with the sanitized string. Human/table output uses the sanitized string only. |
| **D10** | Non-UTF-8 paths in JSON | `{"path": "<lossy utf8>", "path_b64": "<raw bytes>"}`, with `path_b64` present only when lossy. |
| **D11** | CVSS v4 scoring | The RustSec `cvss` crate handles v3. I'm unsure about v4 support. If it's missing, fall back to v3 vectors, then to `database_specific.severity` labels, recorded as `CvssScore{ source }`. |
| **D12** | Static global-root resolution | Discovery resolves `npm root -g` **statically** (`npm_config_prefix`, `.npmrc prefix=`, OS defaults) instead of running npm, which would break the zero-exec rule. `doctor` reports which rule produced the path. |
| **D13** | Registry metadata calls for cooldown/provenance | These are a second egress (npmjs / PyPI JSON) beyond OSV. Private-origin packages are never queried. I'd add a `--no-registry` flag, and in that mode cooldown = Unknown = fail closed. |
| **D14** | uv deadlock rule | Never invoke `uv cache` at all (we don't need it). Avoiding it entirely is simpler than detecting `uvx`. |
| **D15** | Unverified facts V1–V7 | Build these as a version-gated flags table. I'll verify each against primary docs at the start of the phase that uses it. |

Once you've confirmed (or overridden) these, Phase 1 starts with `model` + `sanitize` + `versions`, test-first,
because everything else depends on them.

---

## 7. Phase 3 (as built, recorded after the fact)

Phase 3 was planned outside this document. This section records what shipped so the design record matches the
code. The source of truth is the code plus `scripts/check-invariants.sh`. Where they differ from this text, they win.

### 7.1 Phase 3a: offline OSV database (`a34b560`)

- **`pkgw sync-db`** downloads the OSV bulk exports for npm and PyPI from
  `https://storage.googleapis.com/osv-vulnerabilities/<ECOSYSTEM>/`. The first sync takes `all.zip`.
  Later syncs read `modified_id.csv` and fetch only the changed records, with a 2-hour cursor overlap
  (`intel::osv::bulk`). Raw JSON is zstd-compressed (resolves **D4**). Downloads have size caps and zip-bomb checks.
- **One transaction per ecosystem.** The `sync_state` row (`osv:npm`, `osv:PyPI`) is written inside the import
  transaction. A failed sync leaves the previous DB untouched (invariant 4).
- **`scan --offline`** matches against the local DB with the existing OSV range evaluator. An ecosystem with no
  `sync_state` row stays `Unscanned`, never `Clean`. The DB's age is reported as additive JSON fields
  (`schema_version` stays 1). A DB older than 7 days (`STALE_FEED_MS`) triggers a warning, and `doctor` reports it.
- No new network call sites. `NetCapability` is still minted only in the CLI's online branches.

### 7.2 Phase 3b: OS scheduler integration, monitor-only (`876e720`)

- **`pkgw schedule install | uninstall | status | print`** writes (or, for `print`, shows) a launchd plist, a
  systemd user service and timer, or a Task Scheduler XML. `--every N` hours is clamped to 1..=168, and a random
  start offset is added so that nothing identifies the machine. Paths are validated against hostile input and
  escaped per format.
- The tool **prints** the `launchctl`/`systemctl`/`schtasks` commands and never runs them or queries the
  scheduler (invariant 1). Activation is always a human step.
- **`pkgw schedule run`** (hidden; it's what the unit invokes) is Level 0 only: `sync-db` then `scan`, under an OS
  advisory lock (`File::try_lock`, which raised the MSRV to 1.89), audited as actor `schedule`.
- Enforced by `check-invariants.sh` §8.

### 7.3 Phase 3c: scheduled staging with a human in the loop (`955b5fb`)

- **Proposals.** After its scan, `schedule run` builds a plan exactly as `pkgw plan` does and stores it in the
  `proposals` table (migration `0004`), **not** in `plans`. Because `apply --confirm` resolves only against `plans`,
  a proposal's fingerprint can never be applied. A newer proposal for the same environment set marks the older one
  `superseded`.
- **Staleness.** A proposal needs a refresh if it is older than the plan expiry (`PLAN_TTL_MINUTES`), if a newer
  scan has finished, or if a guarded lockfile or manifest changed (by existence or SHA-256, never following links).
- **Refresh is a human act.** `plan --pending` lists proposals. `plan --refresh <id>` (or `R` in the TUI) builds a
  fresh plan from the cache, stores it in `plans` with a new fingerprint and marks the proposal `refreshed`.
  Applying it still needs a typed `apply --confirm <fingerprint>`.
- **Level 2 is locked off.** `issue_grant` refuses `L2ScopedAuto` (`Level2Disabled`) the same way it refuses
  Level 0. Nothing outside `crates/policy` names it. Enforced by `check-invariants.sh` §9, which has an
  injected-violation test. This supersedes the original Level 2 "scoped auto-update" idea: there is no
  unattended auto-update, ever (CLAUDE.md invariant 12).

### 7.4 CI additions (`4950eb0`)

- An **MSRV job** builds with the `rust-version` declared in `Cargo.toml`.
- A **scheduler job** runs on macOS, Linux and Windows. It writes the generated units into a temp dir and validates
  them with the OS's own tool: `plutil -lint`, `systemd-analyze --user verify`, and
  `schtasks /Create` + `/Query` + `/Delete`. Nothing stays registered. Before this job, the Windows output was
  generated but had never been tested on real Windows.
- **Status:** the repository has no git remote yet, so these jobs have never run.

### 7.5 Still open

- **D1 (name).** `pkgwatch` is taken on crates.io by an unrelated project (an AUR PKGBUILD scanner, first published
  2026-06-13). Resolved on 2026-12-08: the CLI crate is `pkgw` (the libraries were already `pkgw-*`). The project,
  binary, state directory and JSON `tool` field stay `pkgwatch`/`pkgw`. `cargo publish --workspace --dry-run`
  passes. All 11 crates were published as 0.1.0 on 2026-12-08. The PyPI wrapper stays `pkgwatch` (free on 2026-12-08). On npm, `pkgw` is
  taken and `pkgwatch` was unpublished by a previous owner, and the `pkgwatch` npm org could not be created, so the
  packages live in the `pshah-lab` org: launcher `@pshah-lab/pkgwatch`, binaries `@pshah-lab/pkgwatch-<os>-<cpu>`.
- **D15 (unverified facts V1–V7)** stays behind version-gated tables until each one is checked against a primary source.
