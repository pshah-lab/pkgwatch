//! Plane 3: snapshots, TOCTOU guards and journaled, all-or-nothing restore (STEP0 §2.7, D6).
//!
//! Flow: [`FileGuard::capture`] at plan time → [`Snapshotter::prepare`] (re-verify, copy each file
//! into the content-addressed blob store, record rows) → [`Snapshotter::apply`] (re-verify
//! immediately before the first write, journal, mutate, commit or restore) →
//! [`Snapshotter::rollback`] later if asked. [`Snapshotter::recover`] runs at start-up and replays
//! any journal entry a killed process left open by restoring that snapshot.
//!
//! No filesystem offers multi-file atomicity, so "atomic" here means journaled all-or-nothing:
//! every replacement file is staged and fsynced first, then renamed into place; if a later rename
//! fails, the files already renamed are put back. A crash in between is finished by `recover`.
//!
//! Symlinks and reparse points are never followed: a guarded path that is a link is refused.
//! Paths are stored as native bytes. Nothing here spawns a process. Paths in errors are
//! [`Untrusted`] and rendered through `pkgw_sanitize`.

pub mod fsops;

use std::path::{Path, PathBuf};

use pkgw_model::Digest;
use pkgw_model::path::{path_from_bytes, path_to_bytes};
use pkgw_sanitize::{Untrusted, sanitize_str};
use pkgw_store::{SnapshotFileRow, Store, StoreError};

pub use fsops::{FileState, read_nofollow, write_atomic};

pub(crate) fn up(p: &Path) -> Untrusted<PathBuf> {
    Untrusted::new(p.to_path_buf())
}

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    #[error("{}: {source}", .path.render())]
    Io {
        path: Untrusted<PathBuf>,
        #[source]
        source: std::io::Error,
    },
    #[error("refusing to follow a symbolic link or reparse point: {}", .path.render())]
    Symlink { path: Untrusted<PathBuf> },
    #[error("not a regular file: {}", .path.render())]
    NotRegularFile { path: Untrusted<PathBuf> },
    #[error("{} has changed since the plan was made ({what}); nothing was written", .path.render())]
    Changed {
        path: Untrusted<PathBuf>,
        what: &'static str,
    },
    #[error("refusing to use {}: it is writable by other users (mode {mode:o})", .path.render())]
    InsecurePermissions { path: Untrusted<PathBuf>, mode: u32 },
    #[error("the same path appears twice in a snapshot: {}", .path.render())]
    DuplicatePath { path: Untrusted<PathBuf> },
    #[error("snapshot blob {0} is missing or corrupt")]
    BlobCorrupt(String),
    #[error("unknown snapshot {0}")]
    UnknownSnapshot(String),
    #[error("snapshot {id} is {state}, expected {expected}")]
    InvalidState {
        id: String,
        state: String,
        expected: &'static str,
    },
    #[error("the change failed and every file was restored: {}", sanitize_str(&.cause.to_string()))]
    MutationFailed {
        #[source]
        cause: BoxError,
    },
    #[error("restoring snapshot {id} failed ({cause}); {}", if *.put_back { "the files are unchanged" } else { "recovery will retry on next start" })]
    RestoreFailed {
        id: String,
        cause: Box<SnapshotError>,
        put_back: bool,
    },
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    /// Test hook only: the process "died" here.
    #[error("simulated crash")]
    SimulatedCrash,
}

pub type Result<T> = std::result::Result<T, SnapshotError>;

/// The state of one path at plan time. `expected: None` means the file must not exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileGuard {
    pub path: PathBuf,
    pub expected: Option<FileState>,
}

impl FileGuard {
    pub fn capture(path: &Path) -> Result<FileGuard> {
        Ok(FileGuard {
            path: path.to_path_buf(),
            expected: read_nofollow(path)?.map(|(_, s)| s),
        })
    }

    /// Compare the file now with the guard (existence, length, mtime and SHA-256).
    pub fn verify(&self) -> Result<()> {
        self.verify_read().map(|_| ())
    }

    fn verify_read(&self) -> Result<Option<Vec<u8>>> {
        let now = read_nofollow(&self.path)?;
        let changed = |what| SnapshotError::Changed {
            path: up(&self.path),
            what,
        };
        match (&self.expected, now) {
            (None, None) => Ok(None),
            (None, Some(_)) => Err(changed("it now exists")),
            (Some(_), None) => Err(changed("it was removed")),
            (Some(exp), Some((bytes, st))) => {
                if st.len != exp.len {
                    Err(changed("size"))
                } else if st.mtime_ns != exp.mtime_ns {
                    Err(changed("modification time"))
                } else if st.sha256 != exp.sha256 {
                    Err(changed("SHA-256"))
                } else {
                    Ok(Some(bytes))
                }
            }
        }
    }
}

/// Verify every guard before touching anything. The first mismatch aborts.
pub fn verify_all(guards: &[FileGuard]) -> Result<()> {
    guards.iter().try_for_each(FileGuard::verify)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub id: String,
    pub plan_fingerprint: String,
    pub env_id: String,
    pub files: Vec<FileGuard>,
}

/// What [`Snapshotter::recover`] did for one snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recovered {
    pub snapshot_id: String,
    /// Journal ops that were open (`apply_begin` / `rollback_begin`).
    pub ops: Vec<String>,
}

/// Test-only fault injection. Not part of the supported API.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Return [`SnapshotError::SimulatedCrash`] right after the mutation, leaving the journal open.
    CrashAfterMutate,
    /// Fail the restore rename of file `n` (0-based).
    FailRestoreAt(usize),
    /// "Die" after `n` restore renames, leaving the journal open.
    CrashAfterRestoreRenames(usize),
}

pub struct Snapshotter<'s> {
    store: &'s mut Store,
    blobs: PathBuf,
    fault: Option<Fault>,
}

const BLOBS_DIR: &str = "blobs";
const RESTORE_TAG: &str = "pkgw-restore";

fn journal_detail(files: &[FileGuard]) -> serde_json::Value {
    serde_json::json!({
        "files_native_hex": files.iter().map(|f| hex::encode(path_to_bytes(&f.path))).collect::<Vec<_>>(),
    })
}

impl<'s> Snapshotter<'s> {
    /// `state_dir` is the pkgwatch state directory (blobs go in `<state_dir>/blobs`, 0700).
    pub fn new(store: &'s mut Store, state_dir: &Path) -> Result<Self> {
        fsops::ensure_private_dir(state_dir)?;
        let blobs = state_dir.join(BLOBS_DIR);
        fsops::ensure_private_dir(&blobs)?;
        store.set_synchronous_full(true)?;
        Ok(Snapshotter {
            store,
            blobs,
            fault: None,
        })
    }

    #[doc(hidden)]
    pub fn inject_fault(&mut self, fault: Option<Fault>) {
        self.fault = fault;
    }

    fn blob_path(&self, sha: &str) -> PathBuf {
        self.blobs.join(sha)
    }

    fn put_blob(&self, bytes: &[u8], sha: &Digest) -> Result<()> {
        let p = self.blob_path(&sha.0);
        if let Some((_, st)) = read_nofollow(&p)?
            && st.sha256 == *sha
        {
            return Ok(());
        }
        write_atomic(&p, bytes, Some(0o600))
    }

    fn get_blob(&self, sha: &str) -> Result<Vec<u8>> {
        match read_nofollow(&self.blob_path(sha)) {
            Ok(Some((bytes, st))) if st.sha256.0 == sha => Ok(bytes),
            _ => Err(SnapshotError::BlobCorrupt(sha.to_owned())),
        }
    }

    /// Re-verify every guard, copy existing files into the blob store and record the snapshot
    /// (state `prepared`). Target files are never written here.
    pub fn prepare(
        &mut self,
        plan_fingerprint: &str,
        env_id: &str,
        guards: &[FileGuard],
    ) -> Result<Snapshot> {
        let mut rows = Vec::with_capacity(guards.len());
        let mut seen = std::collections::HashSet::new();
        for g in guards {
            if !seen.insert(path_to_bytes(&g.path)) {
                return Err(SnapshotError::DuplicatePath { path: up(&g.path) });
            }
            let bytes = g.verify_read()?;
            let row = match (&g.expected, bytes) {
                (Some(st), Some(bytes)) => {
                    self.put_blob(&bytes, &st.sha256)?;
                    SnapshotFileRow {
                        path: path_to_bytes(&g.path),
                        existed: true,
                        sha256: Some(st.sha256.0.clone()),
                        mtime_ns: Some(st.mtime_ns),
                        len: Some(st.len),
                        mode: st.mode,
                        blob_ref: Some(st.sha256.0.clone()),
                    }
                }
                _ => SnapshotFileRow {
                    path: path_to_bytes(&g.path),
                    existed: false,
                    sha256: None,
                    mtime_ns: None,
                    len: None,
                    mode: None,
                    blob_ref: None,
                },
            };
            rows.push(row);
        }
        let id = new_snapshot_id(plan_fingerprint, env_id);
        self.store
            .insert_snapshot(&id, plan_fingerprint, env_id, &rows)?;
        Ok(Snapshot {
            id,
            plan_fingerprint: plan_fingerprint.to_owned(),
            env_id: env_id.to_owned(),
            files: guards.to_vec(),
        })
    }

    fn require_state(&self, id: &str, expected: &'static str) -> Result<()> {
        match self.store.snapshot_state(id)? {
            None => Err(SnapshotError::UnknownSnapshot(id.to_owned())),
            Some(s) if s == expected => Ok(()),
            Some(state) => Err(SnapshotError::InvalidState {
                id: id.to_owned(),
                state,
                expected,
            }),
        }
    }

    /// Re-verify (TOCTOU), journal, run `mutate`, then commit, or restore every file on failure.
    ///
    /// If any guarded file changed since the plan, returns [`SnapshotError::Changed`] without
    /// calling `mutate` and without writing anything; the snapshot is marked `failed`.
    pub fn apply<F>(&mut self, snap: &Snapshot, mutate: F) -> Result<()>
    where
        F: FnOnce() -> std::result::Result<(), BoxError>,
    {
        self.require_state(&snap.id, "prepared")?;
        if let Err(e) = verify_all(&snap.files) {
            self.store.set_snapshot_state(&snap.id, "failed")?;
            return Err(e);
        }
        let detail = journal_detail(&snap.files).to_string();
        self.store
            .journal_begin(&snap.id, "apply_begin", &detail, Some("applying"))?;
        let outcome = mutate();
        if self.fault == Some(Fault::CrashAfterMutate) {
            return Err(SnapshotError::SimulatedCrash);
        }
        match outcome {
            Ok(()) => {
                self.store.journal_finish(&snap.id, "committed")?;
                Ok(())
            }
            Err(cause) => match self.restore_files(&snap.id) {
                Ok(()) => {
                    self.store.journal_finish(&snap.id, "rolled_back")?;
                    Err(SnapshotError::MutationFailed { cause })
                }
                // Journal stays open: `recover` retries on next start.
                Err(e) => Err(e),
            },
        }
    }

    /// Restore a committed snapshot. All-or-nothing: on failure the files are left as they were.
    pub fn rollback(&mut self, id: &str) -> Result<()> {
        self.require_state(id, "committed")?;
        let files = self.load_guards(id)?;
        let detail = journal_detail(&files).to_string();
        self.store
            .journal_begin(id, "rollback_begin", &detail, None)?;
        match self.restore_files(id) {
            Ok(()) => {
                self.store.journal_finish(id, "rolled_back")?;
                Ok(())
            }
            Err(SnapshotError::RestoreFailed {
                id,
                cause,
                put_back: true,
            }) => {
                // Nothing changed on disk; close the journal and stay committed.
                self.store.journal_finish(&id, "committed")?;
                Err(SnapshotError::RestoreFailed {
                    id,
                    cause,
                    put_back: true,
                })
            }
            Err(e) => Err(e),
        }
    }

    /// Start-up recovery: every snapshot with an open journal entry is restored to its snapshot
    /// contents (apply is reverted; an interrupted rollback is completed), then marked `rolled_back`.
    pub fn recover(&mut self) -> Result<Vec<Recovered>> {
        let mut out: Vec<Recovered> = Vec::new();
        for (id, _seq, op) in self.store.open_journal_entries()? {
            match out.last_mut() {
                Some(r) if r.snapshot_id == id => r.ops.push(op),
                _ => out.push(Recovered {
                    snapshot_id: id,
                    ops: vec![op],
                }),
            }
        }
        for r in &out {
            self.restore_files(&r.snapshot_id)?;
            self.store.journal_finish(&r.snapshot_id, "rolled_back")?;
        }
        Ok(out)
    }

    fn load_rows(&self, id: &str) -> Result<Vec<SnapshotFileRow>> {
        if self.store.snapshot_state(id)?.is_none() {
            return Err(SnapshotError::UnknownSnapshot(id.to_owned()));
        }
        Ok(self.store.snapshot_files(id)?)
    }

    fn load_guards(&self, id: &str) -> Result<Vec<FileGuard>> {
        Ok(self
            .load_rows(id)?
            .into_iter()
            .map(|r| FileGuard {
                path: path_from_bytes(&r.path),
                expected: None,
            })
            .collect())
    }

    /// Restore every file of snapshot `id`, all-or-nothing (see module docs).
    fn restore_files(&mut self, id: &str) -> Result<()> {
        let rows = self.load_rows(id)?;
        let paths: Vec<PathBuf> = rows.iter().map(|r| path_from_bytes(&r.path)).collect();
        let temps: Vec<PathBuf> = paths
            .iter()
            .map(|p| fsops::sibling(p, RESTORE_TAG))
            .collect();
        let fail = |cause: SnapshotError, put_back: bool| SnapshotError::RestoreFailed {
            id: id.to_owned(),
            cause: Box::new(cause),
            put_back,
        };
        let cleanup = |from: usize| {
            for t in &temps[from..] {
                let _ = fsops::remove_if_present(t);
            }
        };

        // 1. Stage + back up. Nothing at a target path changes in this phase.
        let mut backups: Vec<Option<(Vec<u8>, Option<u32>)>> = Vec::with_capacity(rows.len());
        for (i, row) in rows.iter().enumerate() {
            let staged = (|| -> Result<()> {
                backups.push(read_nofollow(&paths[i])?.map(|(b, st)| (b, st.mode)));
                fsops::remove_if_present(&temps[i])?;
                if row.existed {
                    let sha = row.sha256.as_deref().unwrap_or_default();
                    let bytes = self.get_blob(sha)?;
                    fsops::write_new_synced(&temps[i], &bytes, row.mode)?;
                }
                Ok(())
            })();
            if let Err(e) = staged {
                cleanup(0);
                return Err(fail(e, true));
            }
        }

        // 2. Commit: rename each staged file into place (or delete files that did not exist).
        for (i, row) in rows.iter().enumerate() {
            if self.fault == Some(Fault::CrashAfterRestoreRenames(i)) {
                return Err(SnapshotError::SimulatedCrash);
            }
            let step = if self.fault == Some(Fault::FailRestoreAt(i)) {
                Err(fsops::io_err(
                    &paths[i],
                    std::io::Error::other("injected restore failure"),
                ))
            } else if row.existed {
                fsops::rename_durable(&temps[i], &paths[i])
            } else {
                fsops::remove_durable(&paths[i])
            };
            if let Err(e) = step {
                // Put back files 0..i to their pre-restore contents.
                let mut put_back = true;
                for j in 0..i {
                    let r = match &backups[j] {
                        Some((bytes, mode)) => write_atomic(&paths[j], bytes, *mode),
                        None => fsops::remove_durable(&paths[j]),
                    };
                    put_back &= r.is_ok();
                }
                cleanup(i);
                return Err(fail(e, put_back));
            }
        }
        Ok(())
    }
}

impl Drop for Snapshotter<'_> {
    fn drop(&mut self) {
        let _ = self.store.set_synchronous_full(false);
    }
}

/// Time-sortable id: 13 hex digits of unix ms, then 16 hex of a hash over the plan, env, clock and pid.
/// (Not a ULID: no extra dependency for randomness. Uniqueness is also enforced by the primary key.)
fn new_snapshot_id(plan_fingerprint: &str, env_id: &str) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let nanos = now.as_nanos().to_le_bytes();
    let pid = std::process::id().to_le_bytes();
    let salt =
        pkgw_model::stable_id(&[plan_fingerprint.as_bytes(), env_id.as_bytes(), &nanos, &pid]);
    format!("{:013x}-{salt}", now.as_millis())
}
