//! Project discovery: a parallel, read-only filesystem walk.
//!
//! * `follow_links(false)`; symlinks/junctions are never descended (no cycles possible).
//! * Excluded trees are pruned *before* descent (`filter_entry`).
//! * gitignore rules are NOT honoured — `.venv/` and `node_modules/` are usually ignored and are
//!   exactly what we must see.
//! * Every error becomes a [`CoverageGap`]; nothing is silently swallowed.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ignore::{DirEntry, WalkBuilder, WalkState};
use pkgw_model::*;

use crate::fsutil::*;
use crate::host::{HostContext, Os};

/// Directory names never worth descending into.
const PRUNE_NAMES: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".pnpm-store",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".next",
    ".nuxt",
    ".turbo",
    ".parcel-cache",
    ".gradle",
    ".idea",
    ".Trash",
    "$RECYCLE.BIN",
    "System Volume Information",
];
const NPM_LOCKS: &[&str] = &["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml"];
const SYS_PRUNE: &[&str] = &[
    "/proc",
    "/sys",
    "/dev",
    "/run",
    "/snap",
    "/var/lib/docker",
    "/private/var/vm",
    "/System/Volumes",
];

#[derive(Default)]
pub struct Found {
    pub npm_locks: Vec<PathBuf>,
    pub pnpm_locks: Vec<PathBuf>,
    pub uv_locks: Vec<PathBuf>,
    pub pylocks: Vec<PathBuf>,
    pub requirements: Vec<PathBuf>,
    pub venvs: Vec<PathBuf>,
    pub node_modules_trees: Vec<PathBuf>,
    pub gaps: Vec<CoverageGap>,
    pub dirs_visited: u64,
}

struct Filter {
    prune: HashSet<PathBuf>,
    os: Os,
    found: Mutex<Found>,
    ctx: HostContext,
}

impl Filter {
    fn keep(&self, e: &DirEntry) -> bool {
        if e.depth() == 0 {
            return true;
        }
        let Some(ft) = e.file_type() else { return true };
        let path = e.path();
        let name = e.file_name().to_string_lossy();
        if ft.is_symlink() {
            if matches!(name.as_ref(), "node_modules" | ".venv" | "venv")
                || NPM_LOCKS.contains(&name.as_ref())
            {
                self.gap(path, GapReason::SymlinkSkipped, "symlink not followed");
            }
            return false;
        }
        if !ft.is_dir() {
            return true;
        }
        if let Ok(meta) = e.metadata()
            && is_reparse_point(&meta)
        {
            self.gap(
                path,
                GapReason::ReparsePointSkipped,
                "NTFS reparse point (junction/link) not followed",
            );
            return false;
        }
        if PRUNE_NAMES.contains(&name.as_ref()) || self.prune.contains(path) {
            return false;
        }
        if self.os != Os::Windows && SYS_PRUNE.iter().any(|s| path == self.ctx.sys(s)) {
            return false;
        }
        if path.join("CACHEDIR.TAG").is_file() {
            return false; // standard cache-directory marker (cargo target/, etc.)
        }
        if path.join("pyvenv.cfg").is_file() {
            self.found.lock().unwrap().venvs.push(path.to_path_buf());
            return false;
        }
        if name == "node_modules" {
            let parent = path.parent().unwrap_or(path);
            if !NPM_LOCKS.iter().any(|l| parent.join(l).is_file()) {
                // No lockfile we understand (e.g. yarn): inventory the installed tree instead.
                self.found
                    .lock()
                    .unwrap()
                    .node_modules_trees
                    .push(path.to_path_buf());
            }
            return false;
        }
        true
    }

    fn gap(&self, path: &Path, reason: GapReason, detail: &str) {
        self.found.lock().unwrap().gaps.push(CoverageGap {
            path: path.into(),
            reason,
            os_error: None,
            detail: Untrusted::new(detail.into()),
        });
    }
}

fn err_path(e: &ignore::Error) -> Option<PathBuf> {
    match e {
        ignore::Error::WithPath { path, .. } => Some(path.clone()),
        ignore::Error::WithDepth { err, .. } | ignore::Error::WithLineNumber { err, .. } => {
            err_path(err)
        }
        ignore::Error::Loop { child, .. } => Some(child.clone()),
        ignore::Error::Partial(errs) => errs.iter().find_map(err_path),
        _ => None,
    }
}

pub fn walk(
    ctx: &HostContext,
    roots: &[PathBuf],
    prune: Vec<PathBuf>,
    max_depth: usize,
    threads: usize,
) -> Found {
    let filter = Arc::new(Filter {
        prune: prune.into_iter().collect(),
        os: ctx.os,
        found: Mutex::new(Found::default()),
        ctx: ctx.clone(),
    });
    for root in roots {
        if let Err(e) = std::fs::symlink_metadata(root) {
            filter
                .found
                .lock()
                .unwrap()
                .gaps
                .push(gap_from_io(ctx, root, &e));
            continue;
        }
        let f2 = Arc::clone(&filter);
        let walker = WalkBuilder::new(root)
            .standard_filters(false)
            .hidden(false)
            .follow_links(false)
            .same_file_system(false)
            .max_depth(Some(max_depth))
            .threads(threads)
            .filter_entry(move |e| f2.keep(e))
            .build_parallel();
        walker.run(|| {
            let filter = Arc::clone(&filter);
            Box::new(move |res| {
                match res {
                    Ok(e) => {
                        let is_dir = e.file_type().is_some_and(|t| t.is_dir());
                        let mut f = filter.found.lock().unwrap();
                        if is_dir {
                            f.dirs_visited += 1;
                            if e.depth() >= max_depth {
                                f.gaps.push(CoverageGap {
                                    path: e.path().into(),
                                    reason: GapReason::DepthLimit,
                                    os_error: None,
                                    detail: Untrusted::new(format!(
                                        "not descended: depth limit {max_depth}"
                                    )),
                                });
                            }
                        } else if e.file_type().is_some_and(|t| t.is_file()) {
                            let name = e.file_name().to_string_lossy();
                            let p = e.path().to_path_buf();
                            match name.as_ref() {
                                "package-lock.json" | "npm-shrinkwrap.json" => f.npm_locks.push(p),
                                "pnpm-lock.yaml" => f.pnpm_locks.push(p),
                                "uv.lock" => f.uv_locks.push(p),
                                n if n == "pylock.toml"
                                    || (n.starts_with("pylock.") && n.ends_with(".toml")) =>
                                {
                                    f.pylocks.push(p)
                                }
                                n if n.starts_with("requirements") && n.ends_with(".txt") => {
                                    f.requirements.push(p)
                                }
                                _ => {}
                            }
                        }
                    }
                    Err(err) => {
                        let path = err_path(&err).unwrap_or_default();
                        let gap = match err.io_error() {
                            Some(io) => gap_from_io(&filter.ctx, &path, io),
                            None => CoverageGap {
                                path: path.into(),
                                reason: GapReason::Unreadable,
                                os_error: None,
                                detail: Untrusted::new(err.to_string()),
                            },
                        };
                        filter.found.lock().unwrap().gaps.push(gap);
                    }
                }
                WalkState::Continue
            })
        });
    }
    let filter = Arc::try_unwrap(filter).ok().expect("walker threads joined");
    filter.found.into_inner().unwrap()
}
