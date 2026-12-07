//! Filesystem primitives: read without following links, atomic same-directory replace, fsync.
//! Nothing here spawns a process or follows a symlink.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::UNIX_EPOCH;

use pkgw_model::Digest;

use crate::SnapshotError;

/// Observed state of a regular file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileState {
    pub sha256: Digest,
    pub mtime_ns: i128,
    pub len: u64,
    /// Unix permission bits; `None` on other platforms.
    pub mode: Option<u32>,
}

pub(crate) fn io_err(path: &Path, source: io::Error) -> SnapshotError {
    SnapshotError::Io {
        path: crate::up(path),
        source,
    }
}

fn mtime_ns(meta: &fs::Metadata) -> i128 {
    match meta.modified().map(|t| t.duration_since(UNIX_EPOCH)) {
        Ok(Ok(d)) => d.as_nanos() as i128,
        Ok(Err(e)) => -(e.duration().as_nanos() as i128),
        Err(_) => 0,
    }
}

#[cfg(unix)]
fn mode_of(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o7777)
}
#[cfg(not(unix))]
fn mode_of(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// `lstat` the path: `Ok(None)` if absent, error if it is a symlink / reparse point or not a file.
pub fn lstat_regular(path: &Path) -> Result<Option<fs::Metadata>, SnapshotError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(path, e)),
    };
    if meta.file_type().is_symlink() {
        return Err(SnapshotError::Symlink {
            path: crate::up(path),
        });
    }
    if !meta.is_file() {
        return Err(SnapshotError::NotRegularFile {
            path: crate::up(path),
        });
    }
    Ok(Some(meta))
}

/// Read a regular file without following links. `Ok(None)` if it does not exist.
///
/// After opening, the open handle's identity is compared with the `lstat` result (Unix dev/inode),
/// so a swap to a symlink between the check and the open is detected.
pub fn read_nofollow(path: &Path) -> Result<Option<(Vec<u8>, FileState)>, SnapshotError> {
    let Some(lmeta) = lstat_regular(path)? else {
        return Ok(None);
    };
    let mut f = File::open(path).map_err(|e| io_err(path, e))?;
    let fmeta = f.metadata().map_err(|e| io_err(path, e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() || !fmeta.is_file() {
            return Err(SnapshotError::Changed {
                path: crate::up(path),
                what: "replaced while being read",
            });
        }
    }
    #[cfg(not(unix))]
    let _ = lmeta;
    let mut bytes = Vec::with_capacity(fmeta.len() as usize);
    f.read_to_end(&mut bytes).map_err(|e| io_err(path, e))?;
    let state = FileState {
        sha256: Digest::of(&bytes),
        mtime_ns: mtime_ns(&fmeta),
        len: bytes.len() as u64,
        mode: mode_of(&fmeta),
    };
    Ok(Some((bytes, state)))
}

fn parent_of(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// `<dir>/.<name>.<tag>`: a sibling, so the final rename never crosses a filesystem.
pub(crate) fn sibling(path: &Path, tag: &str) -> PathBuf {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(".");
    name.push(tag);
    parent_of(path).join(name)
}

/// fsync a directory so a rename in it is durable (no-op where unsupported).
pub fn fsync_dir(dir: &Path) -> Result<(), SnapshotError> {
    #[cfg(unix)]
    {
        File::open(dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| io_err(dir, e))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Create `tmp` exclusively (fails if anything, including a symlink, is there), write, chmod, fsync.
pub(crate) fn write_new_synced(
    tmp: &Path,
    bytes: &[u8],
    mode: Option<u32>,
) -> Result<(), SnapshotError> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(tmp).map_err(|e| io_err(tmp, e))?;
    f.write_all(bytes).map_err(|e| io_err(tmp, e))?;
    #[cfg(unix)]
    if let Some(m) = mode {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(m))
            .map_err(|e| io_err(tmp, e))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    f.sync_all().map_err(|e| io_err(tmp, e))?;
    Ok(())
}

/// Remove a stale temp path if present. Removing a symlink removes the link, never its target.
pub(crate) fn remove_if_present(p: &Path) -> Result<(), SnapshotError> {
    match fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(p, e)),
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Atomically replace `path` with `bytes`: write a sibling temp, fsync, rename, fsync the directory.
/// Refuses if `path` is a symlink or not a regular file. `mode` defaults to the existing file's.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<(), SnapshotError> {
    let existing = lstat_regular(path)?;
    let mode = mode.or_else(|| existing.as_ref().and_then(mode_of));
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = sibling(path, &format!("pkgw-tmp-{}-{n}", std::process::id()));
    remove_if_present(&tmp)?;
    write_new_synced(&tmp, bytes, mode)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(io_err(path, e));
    }
    fsync_dir(&parent_of(path))
}

/// Remove `path` (not following links) and fsync its directory. Absent is fine.
pub(crate) fn remove_durable(path: &Path) -> Result<(), SnapshotError> {
    if lstat_regular(path)?.is_some() {
        fs::remove_file(path).map_err(|e| io_err(path, e))?;
        fsync_dir(&parent_of(path))?;
    }
    Ok(())
}

pub(crate) fn rename_durable(from: &Path, to: &Path) -> Result<(), SnapshotError> {
    fs::rename(from, to).map_err(|e| io_err(to, e))?;
    fsync_dir(&parent_of(to))
}

/// Create a private directory (0700) or refuse one that is group/world-writable.
pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), SnapshotError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if fs::symlink_metadata(dir).is_err() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| io_err(dir, e))?;
        }
        let meta = fs::symlink_metadata(dir).map_err(|e| io_err(dir, e))?;
        if meta.file_type().is_symlink() {
            return Err(SnapshotError::Symlink {
                path: crate::up(dir),
            });
        }
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o022 != 0 {
            return Err(SnapshotError::InsecurePermissions {
                path: crate::up(dir),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir).map_err(|e| io_err(dir, e))?;
    Ok(())
}
