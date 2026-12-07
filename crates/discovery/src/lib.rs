//! Plane 1 — read-only discovery.
//!
//! Hard invariants (see CLAUDE.md §3):
//! * no process is ever spawned (enforced by clippy `disallowed-methods` + CI grep);
//! * Python environments are inventoried statically (`*.dist-info/METADATA`, `RECORD`);
//! * pnpm's content-addressable store is never treated as installed packages;
//! * symlinks/junctions are not followed; every unreadable path becomes a [`CoverageGap`].

pub mod fsutil;
pub mod globals;
pub mod host;
pub mod lockfiles;
pub mod node;
pub mod privacy;
pub mod project;
pub mod python;
pub mod walk;

use std::path::{Path, PathBuf};

use pkgw_model::*;
use serde::Serialize;

pub use host::{HostContext, Os};

/// Accumulates discovery output.
#[derive(Default, Debug)]
pub struct Collector {
    pub environments: Vec<Environment>,
    pub packages: Vec<InstalledPackage>,
    pub gaps: Vec<CoverageGap>,
    /// Human-readable, count-only warnings (never contains untrusted text).
    pub notices: Vec<String>,
}

impl Collector {
    fn merge(&mut self, other: Collector) {
        self.environments.extend(other.environments);
        self.packages.extend(other.packages);
        self.gaps.extend(other.gaps);
        self.notices.extend(other.notices);
    }
}

#[derive(Clone, Debug)]
pub struct DiscoveryOptions {
    /// Roots for the project walk. Empty = no project walk (globals only).
    pub roots: Vec<PathBuf>,
    pub include_globals: bool,
    pub max_depth: usize,
    pub threads: usize,
}

impl Default for DiscoveryOptions {
    fn default() -> Self {
        DiscoveryOptions {
            roots: Vec::new(),
            include_globals: true,
            max_depth: 16,
            threads: 0,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DiscoveryStats {
    pub dirs_visited: u64,
    pub lockfiles_parsed: u64,
}

#[derive(Debug, Serialize)]
pub struct DiscoveryReport {
    pub environments: Vec<Environment>,
    pub packages: Vec<InstalledPackage>,
    pub gaps: Vec<CoverageGap>,
    pub notices: Vec<String>,
    pub stats: DiscoveryStats,
}

pub fn discover(ctx: &HostContext, opts: &DiscoveryOptions) -> DiscoveryReport {
    let mut out = Collector::default();
    if opts.include_globals {
        globals::collect_npm_globals(ctx, &mut out);
        globals::collect_pnpm_globals(ctx, &mut out);
        globals::collect_uv(ctx, &mut out);
        globals::collect_python_globals(ctx, &mut out);
    }

    let mut stats = DiscoveryStats {
        dirs_visited: 0,
        lockfiles_parsed: 0,
    };
    if !opts.roots.is_empty() {
        let found = walk::walk(
            ctx,
            &opts.roots,
            globals::owned_roots(ctx),
            opts.max_depth.max(1),
            opts.threads,
        );
        stats.dirs_visited = found.dirs_visited;
        out.gaps.extend(found.gaps);

        let has_sibling = |p: &Path, names: &[&str]| {
            let d = p.parent().unwrap_or(p);
            names.iter().any(|n| d.join(n).is_file())
        };
        type Job = (fn(&HostContext, &mut Collector, &Path), PathBuf);
        let mut jobs: Vec<Job> = Vec::new();
        jobs.extend(
            found
                .npm_locks
                .into_iter()
                .map(|p| (project::collect_npm_project as fn(&_, &mut _, &_), p)),
        );
        jobs.extend(
            found
                .pnpm_locks
                .into_iter()
                .map(|p| (project::collect_pnpm_project as fn(&_, &mut _, &_), p)),
        );
        jobs.extend(
            found
                .uv_locks
                .into_iter()
                .map(|p| (project::collect_uv_project as fn(&_, &mut _, &_), p)),
        );
        jobs.extend(
            found
                .pylocks
                .into_iter()
                .map(|p| (project::collect_pylock as fn(&_, &mut _, &_), p)),
        );
        jobs.extend(
            found
                .requirements
                .into_iter()
                .filter(|p| !has_sibling(p, &["uv.lock", "pylock.toml"]))
                .map(|p| (project::collect_requirements as fn(&_, &mut _, &_), p)),
        );
        jobs.extend(
            found
                .venvs
                .into_iter()
                .map(|p| (python::collect_venv as fn(&_, &mut _, &_), p)),
        );
        jobs.extend(
            found
                .node_modules_trees
                .into_iter()
                .map(|p| (project::collect_node_modules_tree as fn(&_, &mut _, &_), p)),
        );
        stats.lockfiles_parsed = jobs.len() as u64;

        let threads = if opts.threads == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
                .min(8)
        } else {
            opts.threads
        };
        let chunk = jobs.len().div_ceil(threads.max(1)).max(1);
        let results: Vec<Collector> = std::thread::scope(|s| {
            let handles: Vec<_> = jobs
                .chunks(chunk)
                .map(|c| {
                    s.spawn(move || {
                        let mut local = Collector::default();
                        for (f, p) in c {
                            f(ctx, &mut local, p);
                        }
                        local
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("parser thread panicked"))
                .collect()
        });
        for r in results {
            out.merge(r);
        }
    }

    // Config-declared private registries (.npmrc scopes, pip/uv default index).
    if let Some(n) = privacy::apply_private_rules(ctx, &mut out) {
        out.notices.push(n);
    }

    // Deterministic output.
    out.environments
        .sort_by(|a, b| a.path.cmp(&b.path).then(a.id.cmp(&b.id)));
    out.environments.dedup_by(|a, b| a.id == b.id);
    out.packages
        .sort_by(|a, b| a.env.cmp(&b.env).then(a.key.cmp(&b.key)));
    out.gaps.sort_by(|a, b| a.path.cmp(&b.path));
    DiscoveryReport {
        environments: out.environments,
        packages: out.packages,
        gaps: out.gaps,
        notices: out.notices,
        stats,
    }
}
