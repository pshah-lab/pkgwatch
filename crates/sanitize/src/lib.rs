//! CWE-150 defence: every string that originated outside this binary (package names, versions,
//! advisory text, file paths, registry URLs) is wrapped in [`Untrusted`], which deliberately has
//! no `Display`, `Deref` or `AsRef<str>`. The only way to put one on a terminal is [`Untrusted::render`]
//! (or the free functions below), which makes every dangerous code point *visible* instead of
//! letting the terminal interpret it.
//!
//! Strategy: escape, don't parse. A terminal escape sequence cannot do anything without its
//! introducer (ESC, or a C1 control such as U+009B CSI / U+009D OSC). We replace every such code
//! point with a printable `\x1b` / `\u{9b}` spelling, so `"\x1b]52;c;…\x07"` renders as the inert
//! text `\x1b]52;c;…\x07`. This is simpler and harder to get wrong than a sequence parser, and the
//! tampering stays visible to the user.
//!
//! Escaped:
//! * C0 controls U+0000–U+001F (including TAB, CR, LF — callers that need multi-line output
//!   render line by line), DEL U+007F, C1 controls U+0080–U+009F;
//! * bidirectional overrides/isolates/marks ("Trojan Source", CVE-2021-42574): U+061C, U+200E,
//!   U+200F, U+202A–U+202E, U+2066–U+2069;
//! * invisible/zero-width and line-separator code points used for spoofing: U+200B–U+200D,
//!   U+2028, U+2029, U+FEFF;
//! * bytes that are not valid UTF-8 (rendered as `\xNN`, never as raw bytes).
//!
//! Known, accepted ambiguity: a literal backslash is not doubled, so an attacker can *spell* the
//! text `\x1b` — which is harmless (it is printable text), merely confusing.

use std::borrow::Cow;
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// Returns true if `c` must never reach a terminal unescaped.
#[inline]
pub fn is_dangerous(c: char) -> bool {
    matches!(c,
        '\u{0000}'..='\u{001F}'
        | '\u{007F}'..='\u{009F}'
        | '\u{061C}'
        | '\u{200B}'..='\u{200F}'
        | '\u{2028}'..='\u{202E}'
        | '\u{2066}'..='\u{2069}'
        | '\u{FEFF}')
}

fn push_escaped(out: &mut String, c: char) {
    let cp = c as u32;
    if cp < 0x80 {
        let _ = write!(out, "\\x{cp:02x}");
    } else {
        let _ = write!(out, "\\u{{{cp:x}}}");
    }
}

/// Sanitize a `&str`. Borrows when nothing needed escaping.
pub fn sanitize_str(s: &str) -> Cow<'_, str> {
    if !s.chars().any(is_dangerous) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if is_dangerous(c) {
            push_escaped(&mut out, c);
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Sanitize arbitrary bytes. Invalid UTF-8 is rendered as `\xNN` per byte.
pub fn sanitize_bytes(b: &[u8]) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(b) {
        return sanitize_str(s);
    }
    let mut out = String::with_capacity(b.len() + 8);
    for chunk in b.utf8_chunks() {
        out.push_str(&sanitize_str(chunk.valid()));
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    Cow::Owned(out)
}

/// Sanitize an OS string (paths). On Unix the raw bytes are used so non-UTF-8 names are shown
/// faithfully as `\xNN`; on Windows unpaired surrogates become U+FFFD before sanitizing.
pub fn sanitize_os(s: &OsStr) -> Cow<'_, str> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        sanitize_bytes(s.as_bytes())
    }
    #[cfg(not(unix))]
    {
        match s.to_string_lossy() {
            Cow::Borrowed(b) => sanitize_str(b),
            Cow::Owned(o) => Cow::Owned(sanitize_str(&o).into_owned()),
        }
    }
}

/// Sanitize a path for display.
pub fn sanitize_path(p: &Path) -> Cow<'_, str> {
    sanitize_os(p.as_os_str())
}

/// Make a serialized JSON document terminal-safe *losslessly*.
///
/// `serde_json` already escapes U+0000–U+001F, but emits C1 controls, bidi controls and U+2028/9
/// raw. Those code points can only legally occur inside JSON strings, so replacing each with its
/// `\uXXXX` escape yields an equivalent document that parses to the identical value.
pub fn json_safe(serialized: &str) -> Cow<'_, str> {
    if !serialized
        .chars()
        .any(|c| is_dangerous(c) && c as u32 >= 0x7F)
    {
        return Cow::Borrowed(serialized);
    }
    let mut out = String::with_capacity(serialized.len() + 16);
    for c in serialized.chars() {
        if is_dangerous(c) && c as u32 >= 0x7F {
            let _ = write!(out, "\\u{:04x}", c as u32);
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// A value that originated outside this binary. See the crate docs.
///
/// Serializes transparently as the raw value: machine output (JSON) is lossless, and is made
/// terminal-safe by [`json_safe`] at the output boundary.
#[derive(
    Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct Untrusted<T>(T);

impl<T> Untrusted<T> {
    pub fn new(v: T) -> Self {
        Self(v)
    }
    /// Access the raw value for *logic* (comparison, hashing, DB keys, query payloads).
    /// Never pass the result to a terminal writer. The name is deliberately grep-able.
    pub fn expose_for_logic(&self) -> &T {
        &self.0
    }
    pub fn into_inner_for_logic(self) -> T {
        self.0
    }
}

impl Untrusted<String> {
    pub fn render(&self) -> Cow<'_, str> {
        sanitize_str(&self.0)
    }
    pub fn as_logic_str(&self) -> &str {
        &self.0
    }
}

impl Untrusted<PathBuf> {
    pub fn render(&self) -> Cow<'_, str> {
        sanitize_path(&self.0)
    }
}

impl From<String> for Untrusted<String> {
    fn from(s: String) -> Self {
        Self(s)
    }
}
impl From<&str> for Untrusted<String> {
    fn from(s: &str) -> Self {
        Self(s.to_owned())
    }
}

/// Debug is sanitized too, so `{:?}` in logs/panics cannot smuggle escapes.
impl std::fmt::Debug for Untrusted<String> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Untrusted({:?})", self.render())
    }
}
impl std::fmt::Debug for Untrusted<PathBuf> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Untrusted({:?})", self.render())
    }
}
