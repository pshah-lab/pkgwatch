//! Everything discovery knows about the host comes through [`HostContext`], so tests can build a
//! fake home/system tree and a fake environment. Only `HostContext::from_process` reads the real
//! process environment.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Os {
    Linux,
    MacOs,
    Windows,
}

impl Os {
    pub fn current() -> Os {
        if cfg!(windows) {
            Os::Windows
        } else if cfg!(target_os = "macos") {
            Os::MacOs
        } else {
            Os::Linux
        }
    }
}

#[derive(Clone, Debug)]
pub struct HostContext {
    pub os: Os,
    pub home: PathBuf,
    /// Prefix for absolute system paths (`/` in production; a temp dir in tests).
    pub sys_root: PathBuf,
    pub env: BTreeMap<String, OsString>,
}

impl HostContext {
    pub fn from_process(home: PathBuf) -> Self {
        let env = std::env::vars_os()
            .filter_map(|(k, v)| k.into_string().ok().map(|k| (k, v)))
            .collect();
        HostContext {
            os: Os::current(),
            home,
            sys_root: if cfg!(windows) {
                PathBuf::from("C:\\")
            } else {
                PathBuf::from("/")
            },
            env,
        }
    }

    /// Non-empty environment variable as a path.
    pub fn var_path(&self, key: &str) -> Option<PathBuf> {
        let v = self.env.get(key)?;
        if v.is_empty() {
            None
        } else {
            Some(PathBuf::from(v))
        }
    }

    pub fn var_str(&self, key: &str) -> Option<String> {
        self.env
            .get(key)
            .and_then(|v| v.to_str())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    }

    /// Map an absolute system path (e.g. `/usr/local`) under `sys_root`.
    pub fn sys(&self, abs: &str) -> PathBuf {
        self.sys_root.join(abs.trim_start_matches('/'))
    }

    pub fn home_join(&self, rel: &str) -> PathBuf {
        let mut p = self.home.clone();
        for part in rel.split('/') {
            p.push(part);
        }
        p
    }

    /// XDG data home (Unix) — `$XDG_DATA_HOME` or `~/.local/share`.
    pub fn xdg_data_home(&self) -> PathBuf {
        self.var_path("XDG_DATA_HOME")
            .unwrap_or_else(|| self.home_join(".local/share"))
    }

    /// `%APPDATA%` (Roaming) on Windows.
    pub fn appdata(&self) -> PathBuf {
        self.var_path("APPDATA")
            .unwrap_or_else(|| self.home_join("AppData/Roaming"))
    }

    /// `%LOCALAPPDATA%` on Windows.
    pub fn local_appdata(&self) -> PathBuf {
        self.var_path("LOCALAPPDATA")
            .unwrap_or_else(|| self.home_join("AppData/Local"))
    }

    /// Entries of `PATH`, for deciding which Node install is *active* without running it.
    pub fn path_entries(&self) -> Vec<PathBuf> {
        match self.env.get("PATH").or_else(|| self.env.get("Path")) {
            Some(p) => std::env::split_paths(p).collect(),
            None => Vec::new(),
        }
    }

    pub fn on_path(&self, dir: &Path) -> bool {
        self.path_entries().iter().any(|p| same_path(p, dir))
    }
}

fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| p.components().collect::<PathBuf>();
    if cfg!(windows) {
        norm(a)
            .to_string_lossy()
            .eq_ignore_ascii_case(&norm(b).to_string_lossy())
    } else {
        norm(a) == norm(b)
    }
}
