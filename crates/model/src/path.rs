//! Lossless, cross-platform path encoding (decision D10).
//!
//! JSON: a plain string when the path is valid Unicode; otherwise
//! `{"lossy": "<display>", "b64": "<native bytes>"}`. Native bytes are the raw bytes on Unix
//! and UTF-16LE code units on Windows. The same byte encoding is used for SQLite BLOB columns.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NativePath(pub PathBuf);

impl NativePath {
    pub fn as_path(&self) -> &Path {
        &self.0
    }
    pub fn render(&self) -> std::borrow::Cow<'_, str> {
        pkgw_sanitize::sanitize_path(&self.0)
    }
    pub fn to_native_bytes(&self) -> Vec<u8> {
        path_to_bytes(&self.0)
    }
    pub fn from_native_bytes(b: &[u8]) -> Self {
        NativePath(path_from_bytes(b))
    }
}

impl From<PathBuf> for NativePath {
    fn from(p: PathBuf) -> Self {
        NativePath(p)
    }
}
impl From<&Path> for NativePath {
    fn from(p: &Path) -> Self {
        NativePath(p.to_path_buf())
    }
}

#[cfg(unix)]
pub fn path_to_bytes(p: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt;
    p.as_os_str().as_bytes().to_vec()
}
#[cfg(unix)]
pub fn path_from_bytes(b: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    PathBuf::from(std::ffi::OsStr::from_bytes(b))
}
#[cfg(windows)]
pub fn path_to_bytes(p: &Path) -> Vec<u8> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str()
        .encode_wide()
        .flat_map(u16::to_le_bytes)
        .collect()
}
#[cfg(windows)]
pub fn path_from_bytes(b: &[u8]) -> PathBuf {
    use std::os::windows::ffi::OsStringExt;
    let wide: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    PathBuf::from(OsString::from_wide(&wide))
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Wire {
    Plain(String),
    Lossy { lossy: String, b64: String },
}

impl Serialize for NativePath {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0.to_str() {
            Some(p) => Wire::Plain(p.to_owned()).serialize(s),
            None => Wire::Lossy {
                lossy: self.0.to_string_lossy().into_owned(),
                b64: base64::engine::general_purpose::STANDARD.encode(path_to_bytes(&self.0)),
            }
            .serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for NativePath {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(match Wire::deserialize(d)? {
            Wire::Plain(p) => NativePath(PathBuf::from(OsString::from(p))),
            Wire::Lossy { b64, .. } => {
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(b64)
                    .map_err(serde::de::Error::custom)?;
                NativePath(path_from_bytes(&bytes))
            }
        })
    }
}
