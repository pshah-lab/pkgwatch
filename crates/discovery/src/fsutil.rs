//! Small read-only filesystem helpers that turn every failure into a [`CoverageGap`].

use std::io;
use std::path::Path;

use pkgw_model::{CoverageGap, GapReason, NativePath, Untrusted};

use crate::host::{HostContext, Os};

/// Upper bound for any single file we read (lockfiles can be large, but not this large).
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_SMALL_FILE_BYTES: u64 = 1024 * 1024;

pub fn gap_from_io(ctx: &HostContext, path: &Path, err: &io::Error) -> CoverageGap {
    let code = err.raw_os_error();
    let reason = if err.kind() == io::ErrorKind::PermissionDenied {
        GapReason::PermissionDenied {
            macos_tcc_suspected: tcc_suspected(ctx, path),
        }
    } else {
        GapReason::Unreadable
    };
    CoverageGap {
        path: path.into(),
        reason,
        os_error: code,
        detail: Untrusted::new(err.to_string()),
    }
}

/// macOS Transparency, Consent & Control blocks these folders for apps without Full Disk Access.
pub fn tcc_suspected(ctx: &HostContext, path: &Path) -> bool {
    ctx.os == Os::MacOs
        && [
            "Desktop",
            "Documents",
            "Downloads",
            "Pictures",
            "Movies",
            "Music",
            "Library/Mobile Documents",
        ]
        .iter()
        .any(|d| path.starts_with(ctx.home_join(d)))
}

pub fn parse_gap(path: &Path, format: &str, detail: impl Into<String>) -> CoverageGap {
    CoverageGap {
        path: NativePath::from(path),
        reason: GapReason::ParseFailed {
            format: format.to_owned(),
        },
        os_error: None,
        detail: Untrusted::new(detail.into()),
    }
}

/// Read a file with a size cap. Never follows the caller into executing anything.
pub fn read_capped(ctx: &HostContext, path: &Path, cap: u64) -> Result<Vec<u8>, CoverageGap> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| gap_from_io(ctx, path, &e))?;
    let mut buf = Vec::new();
    f.take(cap + 1)
        .read_to_end(&mut buf)
        .map_err(|e| gap_from_io(ctx, path, &e))?;
    if buf.len() as u64 > cap {
        return Err(CoverageGap {
            path: path.into(),
            reason: GapReason::Unreadable,
            os_error: None,
            detail: Untrusted::new(format!("file exceeds {cap} byte limit")),
        });
    }
    Ok(buf)
}

pub fn read_string_capped(ctx: &HostContext, path: &Path, cap: u64) -> Result<String, CoverageGap> {
    let b = read_capped(ctx, path, cap)?;
    String::from_utf8(b).map_err(|_| parse_gap(path, "utf-8", "file is not valid UTF-8"))
}

/// List a directory's entries without following symlinks. Missing dir → `Ok(vec![])`.
pub fn list_dir(ctx: &HostContext, dir: &Path) -> Result<Vec<std::fs::DirEntry>, CoverageGap> {
    match std::fs::read_dir(dir) {
        Ok(rd) => {
            let mut v: Vec<_> = rd.filter_map(Result::ok).collect();
            v.sort_by_key(|e| e.file_name());
            Ok(v)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(gap_from_io(ctx, dir, &e)),
    }
}

/// `true` only for a real directory (not a symlink to one).
pub fn is_real_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| m.is_dir())
        .unwrap_or(false)
}

pub fn is_symlink(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// NTFS reparse point (junction, symlink, cloud placeholder…). Always false off Windows.
pub fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}
