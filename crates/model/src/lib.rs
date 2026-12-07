//! Plane-neutral data model. No I/O, no async, no network: every crate can depend on this.
//!
//! Invariants encoded in types:
//! * every externally sourced string is `Untrusted<_>` (no `Display`);
//! * [`VulnStatus`] has no `Default` and "clean" requires an [`IntelSource`];
//! * [`Tier`] is assigned with exactly one [`TierReason`]; signals are never combined numerically.

pub mod env;
pub mod finding;
pub mod gap;
pub mod package;
pub mod path;

pub use env::*;
pub use finding::*;
pub use gap::*;
pub use package::*;
pub use path::NativePath;
pub use pkgw_sanitize::Untrusted;
pub use pkgw_versions::Ecosystem;

pub type Timestamp = time::OffsetDateTime;

/// SHA-256 digest, hex encoded.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct Digest(pub String);

impl Digest {
    pub fn of(bytes: &[u8]) -> Self {
        use sha2::Digest as _;
        Digest(hex::encode(sha2::Sha256::digest(bytes)))
    }
}

/// Short stable identifier derived from a SHA-256 over tagged parts (first 16 hex chars).
pub fn stable_id(parts: &[&[u8]]) -> String {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    for p in parts {
        h.update((p.len() as u64).to_le_bytes());
        h.update(p);
    }
    hex::encode(h.finalize())[..16].to_owned()
}
