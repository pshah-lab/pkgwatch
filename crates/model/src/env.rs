use serde::{Deserialize, Serialize};

use crate::{Digest, NativePath, Untrusted};

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Manager {
    Npm,
    Pnpm,
    Uv,
    Pip,
    Pipx,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSource {
    System,
    Nvm,
    NvmWindows,
    Fnm,
    Mise,
    Asdf,
    Pyenv,
    Conda,
    UvManaged,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeRef {
    pub source: RuntimeSource,
    /// Parsed from a directory name or pyvenv.cfg — never obtained by running the runtime.
    pub version: Option<Untrusted<String>>,
    pub root: NativePath,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnvKind {
    /// A global node_modules of one Node installation (active or inactive).
    NpmGlobal {
        runtime: RuntimeRef,
        active: bool,
    },
    /// `$PNPM_HOME/global/<n>/` install group.
    PnpmGlobalGroup,
    UvTool {
        tool: Untrusted<String>,
    },
    UvManagedPython {
        runtime: RuntimeRef,
    },
    PipxVenv {
        app: Untrusted<String>,
    },
    /// Per-user site-packages of one Python X.Y.
    UserSite {
        python: Untrusted<String>,
    },
    /// Interpreter-wide site-packages of a version manager install (pyenv/conda).
    RuntimeSite {
        runtime: RuntimeRef,
    },
    Venv,
    NpmProject,
    PnpmProject,
    UvProject,
    PipProject,
    /// A `node_modules` tree found without any lockfile next to it.
    NodeModulesTree,
}

impl EnvKind {
    pub fn tag(&self) -> &'static str {
        match self {
            EnvKind::NpmGlobal { .. } => "npm_global",
            EnvKind::PnpmGlobalGroup => "pnpm_global_group",
            EnvKind::UvTool { .. } => "uv_tool",
            EnvKind::UvManagedPython { .. } => "uv_managed_python",
            EnvKind::PipxVenv { .. } => "pipx_venv",
            EnvKind::UserSite { .. } => "user_site",
            EnvKind::RuntimeSite { .. } => "runtime_site",
            EnvKind::Venv => "venv",
            EnvKind::NpmProject => "npm_project",
            EnvKind::PnpmProject => "pnpm_project",
            EnvKind::UvProject => "uv_project",
            EnvKind::PipProject => "pip_project",
            EnvKind::NodeModulesTree => "node_modules_tree",
        }
    }
    pub fn is_global(&self) -> bool {
        !matches!(
            self,
            EnvKind::Venv
                | EnvKind::NpmProject
                | EnvKind::PnpmProject
                | EnvKind::UvProject
                | EnvKind::PipProject
                | EnvKind::NodeModulesTree
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EnvId(pub String);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "format", rename_all = "snake_case")]
pub enum LockFormat {
    NpmPackageLock { lockfile_version: u8 },
    PnpmLock { lockfile_version: Untrusted<String> },
    UvLock { version: u32 },
    Pylock,
    RequirementsTxt { hashed: bool },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockfileRef {
    pub path: NativePath,
    #[serde(flatten)]
    pub format: LockFormat,
    pub sha256: Digest,
}

/// A `.pth` file or interpreter-startup hook found in a site-packages directory. Listed only —
/// its content is never executed (and only read to report whether it contains `import` lines,
/// which are what CPython executes).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartupHook {
    pub path: NativePath,
    pub kind: StartupHookKind,
    /// Distribution whose RECORD lists this file, if any. Unowned hooks are suspicious.
    pub owner: Option<Untrusted<String>>,
    /// `.pth` lines beginning with `import` are executed by `site.py` at every interpreter start.
    pub executes_code: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartupHookKind {
    Pth,
    Sitecustomize,
    Usercustomize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Environment {
    pub id: EnvId,
    #[serde(flatten)]
    pub kind: EnvKind,
    pub manager: Manager,
    pub path: NativePath,
    pub manifest: Option<NativePath>,
    pub lockfile: Option<LockfileRef>,
    /// PEP 668 `EXTERNALLY-MANAGED` marker applies to this environment's interpreter.
    pub externally_managed: bool,
    pub startup_hooks: Vec<StartupHook>,
}

impl Environment {
    pub fn new(kind: EnvKind, manager: Manager, path: NativePath) -> Self {
        let id = EnvId(crate::stable_id(&[
            kind.tag().as_bytes(),
            &path.to_native_bytes(),
        ]));
        Environment {
            id,
            kind,
            manager,
            path,
            manifest: None,
            lockfile: None,
            externally_managed: false,
            startup_hooks: Vec::new(),
        }
    }
}
