//! Static lockfile parsers. Each returns packages plus the lockfile's format, or a gap.

pub mod graph;
pub mod npm;
pub mod pnpm;
pub mod pylock;
pub mod requirements;
pub mod uv;

use pkgw_model::{RegistryOrigin, Untrusted};

pub const NPM_PUBLIC_REGISTRIES: &[&str] = &[
    "https://registry.npmjs.org/",
    "https://registry.yarnpkg.com/",
];
pub const PYPI_PUBLIC_INDEXES: &[&str] = &[
    "https://pypi.org/simple",
    "https://pypi.org/simple/",
    "https://pypi.python.org/simple",
];

/// Classify an npm `resolved`/`tarball` URL.
pub fn npm_origin_from_url(url: &str) -> RegistryOrigin {
    if NPM_PUBLIC_REGISTRIES.iter().any(|r| url.starts_with(r)) {
        RegistryOrigin::Public
    } else if url.starts_with("https://") || url.starts_with("http://") {
        RegistryOrigin::Private {
            rule: Untrusted::new(format!("registry host {}", host_of(url))),
        }
    } else {
        RegistryOrigin::Private {
            rule: Untrusted::new("non-registry source".into()),
        }
    }
}

pub fn pypi_origin_from_index(url: &str) -> RegistryOrigin {
    if PYPI_PUBLIC_INDEXES
        .iter()
        .any(|r| url.trim_end_matches('/') == r.trim_end_matches('/'))
    {
        RegistryOrigin::Public
    } else {
        RegistryOrigin::Private {
            rule: Untrusted::new(format!("index host {}", host_of(url))),
        }
    }
}

/// Host part of a URL without credentials (never record `user:token@`).
pub fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    authority.rsplit('@').next().unwrap_or("").to_owned()
}
