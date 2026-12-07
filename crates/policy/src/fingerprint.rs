//! Plan fingerprint: SHA-256 over the RFC 8785 (JCS) canonical JSON of the exact selected plan.
//!
//! The canonical form contains only objects, arrays, strings, integers and booleans (no floats),
//! so JCS reduces to: no whitespace, object keys sorted by UTF-16 code units, and JSON string
//! escaping as `serde_json` emits it (which matches JCS for these value kinds).
//!
//! Paths, argv and environment entries are encoded as hex of their native bytes (Unix bytes,
//! Windows UTF-16LE), so non-UTF-8 `OsStr` values are hashed losslessly.
//!
//! Order is significant everywhere except maps (`env_set`, `tool_versions`, which are sorted):
//! reordering actions, commands, args or files yields a different fingerprint.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use pkgw_model::{Digest, Ecosystem, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::Digest as _;

/// Bump when the canonical form changes; it is part of the hashed input.
pub const FINGERPRINT_FORMAT: u32 = 1;
/// `--confirm` accepts a unique prefix of at least this many hex digits (D5).
pub const MIN_CONFIRM_PREFIX: usize = 16;
/// Plans older than this cannot be applied (D5).
pub const PLAN_TTL_MINUTES: i64 = 60;

/// Full 64-hex SHA-256.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Fingerprint(String);

impl Fingerprint {
    pub fn as_hex(&self) -> &str {
        &self.0
    }
    /// Parse a full 64-hex fingerprint (case-insensitive).
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim().to_ascii_lowercase();
        (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).then_some(Fingerprint(s))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfirmError {
    #[error("the confirmation must be at least {MIN_CONFIRM_PREFIX} hex digits")]
    TooShort,
    #[error("the confirmation is not a hex fingerprint")]
    NotHex,
    #[error("the confirmation does not match any current plan")]
    NoMatch,
    #[error("the confirmation matches more than one plan; give more digits")]
    Ambiguous,
    #[error("the plan has expired; run `plan` again")]
    Expired,
}

/// Resolve a user-typed confirmation against the candidate plans' fingerprints.
pub fn resolve_confirmation<'a>(
    given: &str,
    candidates: &'a [Fingerprint],
) -> Result<&'a Fingerprint, ConfirmError> {
    let g = given.trim().to_ascii_lowercase();
    if !g.bytes().all(|b| b.is_ascii_hexdigit()) || g.len() > 64 {
        return Err(ConfirmError::NotHex);
    }
    if g.len() < MIN_CONFIRM_PREFIX {
        return Err(ConfirmError::TooShort);
    }
    let mut hits = candidates.iter().filter(|f| f.0.starts_with(&g));
    match (hits.next(), hits.next()) {
        (Some(f), None) => Ok(f),
        (None, _) => Err(ConfirmError::NoMatch),
        (Some(_), Some(_)) => Err(ConfirmError::Ambiguous),
    }
}

pub fn plan_expired(created_at: Timestamp, now: Timestamp) -> bool {
    (now - created_at).whole_minutes() >= PLAN_TTL_MINUTES || now < created_at
}

/// argv form only, never a shell string (STEP0 §2.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub env_set: BTreeMap<OsString, OsString>,
    pub env_remove: Vec<OsString>,
    pub cwd: PathBuf,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub from_version: Option<String>,
    pub to_version: String,
}

/// A file the plan reads or writes, with its digest at plan time (`None`: must not exist).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDigest {
    pub path: PathBuf,
    pub sha256: Option<Digest>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedAction {
    pub env_id: String,
    pub finding_ids: Vec<String>,
    pub targets: Vec<Target>,
    pub commands: Vec<CommandSpec>,
    pub files: Vec<FileDigest>,
}

/// Everything the user confirms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanSelection {
    pub schema_version: u16,
    pub created_at: Timestamp,
    pub tool_versions: BTreeMap<String, String>,
    pub actions: Vec<SelectedAction>,
}

#[cfg(unix)]
fn native_hex(s: &OsStr) -> String {
    use std::os::unix::ffi::OsStrExt;
    hex::encode(s.as_bytes())
}
#[cfg(windows)]
fn native_hex(s: &OsStr) -> String {
    use std::os::windows::ffi::OsStrExt;
    hex::encode(
        s.encode_wide()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>(),
    )
}

fn command_value(c: &CommandSpec) -> Value {
    json!({
        "program": native_hex(c.program.as_os_str()),
        "args": c.args.iter().map(|a| native_hex(a)).collect::<Vec<_>>(),
        "env_set": c.env_set.iter()
            .map(|(k, v)| json!([native_hex(k), native_hex(v)]))
            .collect::<Vec<_>>(),
        "env_remove": c.env_remove.iter().map(|a| native_hex(a)).collect::<Vec<_>>(),
        "cwd": native_hex(c.cwd.as_os_str()),
    })
}

/// The canonical JSON value hashed by [`fingerprint`].
pub fn canonical_value(p: &PlanSelection) -> Value {
    let actions: Vec<Value> = p
        .actions
        .iter()
        .map(|a| {
            json!({
                "env_id": a.env_id,
                "finding_ids": a.finding_ids,
                "targets": a.targets.iter().map(|t| json!({
                    "ecosystem": t.ecosystem.osv_name(),
                    "name": t.name,
                    "from_version": t.from_version,
                    "to_version": t.to_version,
                })).collect::<Vec<_>>(),
                "commands": a.commands.iter().map(command_value).collect::<Vec<_>>(),
                "files": a.files.iter().map(|f| json!({
                    "path": native_hex(f.path.as_os_str()),
                    "sha256": f.sha256.as_ref().map(|d| d.0.to_ascii_lowercase()),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    json!({
        "format": FINGERPRINT_FORMAT,
        "kind": "pkgw-plan",
        "schema_version": p.schema_version,
        "created_at_unix_ns": p.created_at.unix_timestamp_nanos().to_string(),
        "tool_versions": p.tool_versions,
        "actions": actions,
    })
}

/// RFC 8785 serialization for values without floats (see module docs).
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_canonical(v, &mut out);
    out
}

fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            // serde_json's scalar output equals JCS for null/bool/integers/strings.
            out.push_str(&v.to_string());
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        Value::Object(m) => write_object(m, out),
    }
}

fn write_object(m: &Map<String, Value>, out: &mut String) {
    let mut keys: Vec<&String> = m.keys().collect();
    keys.sort_by(|a, b| a.encode_utf16().cmp(b.encode_utf16()));
    out.push('{');
    for (i, k) in keys.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&Value::String((*k).clone()).to_string());
        out.push(':');
        write_canonical(&m[*k], out);
    }
    out.push('}');
}

pub fn fingerprint(p: &PlanSelection) -> Fingerprint {
    let canon = canonical_json(&canonical_value(p));
    Fingerprint(hex::encode(sha2::Sha256::digest(canon.as_bytes())))
}
