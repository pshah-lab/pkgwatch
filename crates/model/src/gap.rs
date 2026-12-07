use serde::{Deserialize, Serialize};

use crate::{NativePath, Untrusted};

/// A part of the filesystem (or a file) we could not fully inspect. Gaps are never swallowed:
/// they are reported, stored, and make a headless scan "incomplete" unless `--accept-gaps`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageGap {
    pub path: NativePath,
    #[serde(flatten)]
    pub reason: GapReason,
    /// Raw OS error code (errno / Win32), when there was one.
    pub os_error: Option<i32>,
    pub detail: Untrusted<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum GapReason {
    PermissionDenied { macos_tcc_suspected: bool },
    ReparsePointSkipped,
    SymlinkSkipped,
    Unreadable,
    ParseFailed { format: String },
    UnsupportedLockVersion { found: Untrusted<String> },
    DepthLimit,
}

impl GapReason {
    /// Informational gaps do not make a scan incomplete (we skipped them on purpose and
    /// their targets are covered elsewhere or are not installs).
    pub fn is_informational(&self) -> bool {
        matches!(
            self,
            GapReason::SymlinkSkipped | GapReason::ReparsePointSkipped
        )
    }
}
