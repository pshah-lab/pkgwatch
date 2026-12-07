use serde::{Deserialize, Serialize};

use crate::{Ecosystem, EnvId, NativePath, Untrusted};

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PackageKey {
    pub ecosystem: Ecosystem,
    /// As written in the manifest/lockfile/METADATA.
    pub name: Untrusted<String>,
    /// PEP 503 for PyPI; unchanged for npm. Used for matching and DB keys.
    pub normalized: Untrusted<String>,
    pub version: Untrusted<String>,
}

impl PackageKey {
    pub fn new(ecosystem: Ecosystem, name: &str, version: &str) -> Self {
        PackageKey {
            ecosystem,
            name: name.into(),
            normalized: pkgw_versions::normalize_name(ecosystem, name).into(),
            version: version.trim().into(),
        }
    }
}

/// Minimal reference used inside dependency chains.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ChainLink {
    pub name: Untrusted<String>,
    pub version: Untrusted<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "relation", rename_all = "snake_case")]
pub enum Relation {
    Direct,
    /// Each path runs from a direct dependency down to (excluding) this package.
    Transitive {
        paths: Vec<Vec<ChainLink>>,
    },
    GlobalTool,
    Unknown,
}

impl Relation {
    pub fn is_direct(&self) -> bool {
        matches!(self, Relation::Direct | Relation::GlobalTool)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "evidence", rename_all = "snake_case")]
pub enum Evidence {
    DistInfo {
        metadata: NativePath,
    },
    EggInfo {
        pkg_info: NativePath,
    },
    PackageJson {
        path: NativePath,
    },
    LockEntry {
        lockfile: NativePath,
        /// The lockfile's own key for this entry. Renamed so it cannot collide with
        /// `InstalledPackage::key` when flattened.
        #[serde(rename = "lock_key")]
        key: Untrusted<String>,
    },
}

/// Where a package comes from. Only `Public` packages are ever sent to OSV.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "origin", rename_all = "snake_case")]
pub enum RegistryOrigin {
    Public,
    /// Private registry / non-registry source (git, path, file:, link:). Never queried.
    Private {
        rule: Untrusted<String>,
    },
    /// No source information (installed tree). Treated as public unless a scope rule matches.
    Unknown,
}

impl RegistryOrigin {
    pub fn may_query_osv(&self) -> bool {
        !matches!(self, RegistryOrigin::Private { .. })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPackage {
    pub env: EnvId,
    pub key: PackageKey,
    #[serde(flatten)]
    pub relation: Relation,
    #[serde(flatten)]
    pub evidence: Evidence,
    #[serde(flatten)]
    pub origin: RegistryOrigin,
}

impl InstalledPackage {
    pub fn evidence_path(&self) -> &NativePath {
        match &self.evidence {
            Evidence::DistInfo { metadata } => metadata,
            Evidence::EggInfo { pkg_info } => pkg_info,
            Evidence::PackageJson { path } => path,
            Evidence::LockEntry { lockfile, .. } => lockfile,
        }
    }
}
