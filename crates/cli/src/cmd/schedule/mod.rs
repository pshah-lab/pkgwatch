//! `pkgw schedule install|uninstall|status|print|run`: a periodic Level 0 monitor job through the
//! OS scheduler.
//!
//! pkgw never spawns a process outside the remediate runner, so it never runs launchctl,
//! systemctl or schtasks. `install` writes the definition file(s) atomically (no symlink is ever
//! followed or replaced; a file without our marker is never overwritten without `--force`) and
//! prints the exact commands that activate them. `uninstall` removes only files carrying our
//! marker and prints the deactivation commands. `status` is static: it reads the files and the
//! last scheduled run from the store and never asks the OS scheduler anything.

mod run;
mod units;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use pkgw_store::Store;
use serde::Serialize;

pub use units::{DEFAULT_EVERY_H, Platform};
use units::{GenError, Generated, MAX_EVERY_H, MIN_EVERY_H, Spec};

use crate::output::{Out, safe};
use crate::{ScheduleArgs, ScheduleCmd, ScheduleTarget, exit, paths};

/// Audit events (actor `cli` for install/uninstall, `schedule` for the job itself).
pub(crate) const EV_INSTALL: &str = "schedule_install";
pub(crate) const EV_UNINSTALL: &str = "schedule_uninstall";
pub(crate) const EV_RUN: &str = "schedule_run";

const WINDOWS_UNTESTED: &str = "Windows Task Scheduler output is generated but has not been tested on real Windows; review the XML before registering it.";

pub fn run(a: &ScheduleArgs, out: &Out) -> Result<u8> {
    match &a.cmd {
        ScheduleCmd::Install {
            target,
            every,
            force,
        } => install(target, *every, *force, out),
        ScheduleCmd::Uninstall { target } => uninstall(target, out),
        ScheduleCmd::Status { target } => status(target, out),
        ScheduleCmd::Print { platform, every } => print(*platform, *every, out),
        ScheduleCmd::Run { state_dir } => run::run(state_dir.as_deref(), out),
    }
}

fn platform_or_host(p: Option<Platform>) -> Result<Platform> {
    match p.or_else(Platform::host) {
        Some(p) => Ok(p),
        None => bail!("no supported scheduler on this OS; pass --platform launchd|systemd|windows"),
    }
}

/// `--every`, clamped to 1..=168 (with a warning when it had to be clamped).
fn clamp_every(every: u32, warnings: &mut Vec<String>) -> u32 {
    let e = every.clamp(MIN_EVERY_H, MAX_EVERY_H);
    if e != every {
        warnings.push(format!(
            "--every {every} is outside {MIN_EVERY_H}..={MAX_EVERY_H} hours; using {e}"
        ));
    }
    e
}

/// A random start offset in `0..every*60` minutes, so installs do not all hit OSV at the same
/// minute. The randomness is std's per-process `RandomState` keys (seeded from the OS RNG):
/// nothing derived from the machine id, hostname or user name.
fn random_offset(every: u32) -> u32 {
    use std::hash::BuildHasher;
    let r = std::hash::RandomState::new().hash_one(0x706b_6777_u64);
    (r % u64::from(every * 60)) as u32
}

fn path_str(what: &'static str, p: &Path) -> Result<String> {
    Ok(p.to_str().ok_or(GenError::NotUtf8 { what })?.to_owned())
}

fn build_spec(platform: Platform, every: u32) -> Result<Spec> {
    let exe =
        std::env::current_exe().context("cannot determine the path of the pkgw executable")?;
    let state = paths::state_dir()?;
    let spec = Spec {
        exe: path_str("pkgw executable", &exe)?,
        state_dir: path_str("state directory", &state)?,
        every_hours: every,
        offset_min: random_offset(every),
    };
    units::check_path(platform, "pkgw executable", &spec.exe)?;
    units::check_path(platform, "state directory", &spec.state_dir)?;
    Ok(spec)
}

/// Where the files go: `--dir`, then `PKGW_SCHEDULE_DIR`, then the per-user default. Returns
/// whether that is the default location (systemd only finds units in its search path).
fn target_dir(platform: Platform, t: &ScheduleTarget) -> Result<(PathBuf, bool)> {
    if let Some(d) = t.dir.clone().or_else(paths::schedule_dir_override) {
        return Ok((d, false));
    }
    if Some(platform) != Platform::host() {
        bail!("--platform differs from this host's scheduler; pass --dir for the output files");
    }
    let dir = match platform {
        // launchd(8) FILES: "~/Library/LaunchAgents  Per-user agents provided by the user."
        Platform::Launchd => paths::home_dir()?.join("Library/LaunchAgents"),
        // systemd.unit(5): "$XDG_CONFIG_HOME/systemd/user or $HOME/.config/systemd/user"
        // https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html
        Platform::Systemd => match std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            Some(x) => x.join("systemd/user"),
            None => paths::home_dir()?.join(".config/systemd/user"),
        },
        // Task Scheduler has no per-user definition directory: the XML is kept in the private
        // state directory and registered with `schtasks /create /xml`.
        Platform::Windows => paths::state_dir()?.join("schedule"),
    };
    Ok((dir, true))
}

/// Shell-quote a path for a printed command (POSIX sh or Windows cmd).
fn shq(platform: Platform, p: &Path) -> String {
    let s = p.to_string_lossy();
    match platform {
        Platform::Windows => format!("\"{s}\""),
        _ => format!("'{}'", s.replace('\'', r"'\''")),
    }
}

/// The user's uid for `launchctl ... gui/<uid>`: the owner of a file we just wrote (no libc,
/// no `id` subprocess). Falls back to a shell substitution.
fn uid_of(p: &Path) -> String {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = fs::symlink_metadata(p) {
            return m.uid().to_string();
        }
    }
    let _ = p;
    "$(id -u)".into()
}

// launchctl(1) (macOS man page): `bootstrap | bootout domain-target [service-path ...] |
// service-target`; `gui/<uid>/[service-name]` targets the user's GUI login domain.
// systemctl(1) (https://www.freedesktop.org/software/systemd/man/latest/systemctl.html):
// `--user` talks to the calling user's manager; `enable --now` also starts the unit;
// `daemon-reload` after creating or changing unit files.
// schtasks (https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create,
// .../schtasks-delete): `schtasks /create /tn <name> /xml <file>`, `schtasks /delete /tn <name> /f`.
fn activate_cmds(platform: Platform, dir: &Path, uid: &str) -> Vec<String> {
    match platform {
        Platform::Launchd => vec![format!(
            "launchctl bootstrap gui/{uid} {}",
            shq(platform, &dir.join(platform.file_names()[0]))
        )],
        Platform::Systemd => vec![
            "systemctl --user daemon-reload".into(),
            format!("systemctl --user enable --now {}.timer", units::UNIT_BASE),
        ],
        Platform::Windows => vec![format!(
            "schtasks /Create /TN {} /XML {}",
            units::TASK_NAME,
            shq(platform, &dir.join(platform.file_names()[0]))
        )],
    }
}

fn deactivate_cmds(platform: Platform, uid: &str) -> Vec<String> {
    match platform {
        Platform::Launchd => vec![format!(
            "launchctl bootout gui/{uid}/{}",
            units::LAUNCHD_LABEL
        )],
        Platform::Systemd => vec![
            format!("systemctl --user stop {}.timer", units::UNIT_BASE),
            "systemctl --user daemon-reload".into(),
        ],
        Platform::Windows => vec![format!("schtasks /Delete /TN {} /F", units::TASK_NAME)],
    }
}

/// What is at a scheduler file path. Never follows a link.
enum Existing {
    Absent,
    Symlink,
    NotFile,
    Ours(String),
    Foreign,
}

fn inspect(p: &Path) -> Result<Existing> {
    let meta = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Existing::Absent),
        Err(e) => return Err(e).with_context(|| format!("inspecting {}", safe_path(p))),
    };
    if meta.file_type().is_symlink() {
        return Ok(Existing::Symlink);
    }
    if !meta.is_file() {
        return Ok(Existing::NotFile);
    }
    match pkgw_snapshot::read_nofollow(p) {
        Ok(Some((bytes, _))) => Ok(match units::decode(&bytes) {
            Some(t) if units::is_managed(&t) => Existing::Ours(t),
            _ => Existing::Foreign,
        }),
        Ok(None) => Ok(Existing::Absent),
        Err(pkgw_snapshot::SnapshotError::Symlink { .. }) => Ok(Existing::Symlink),
        Err(e) => Err(anyhow::anyhow!("reading {}: {e}", safe_path(p))),
    }
}

fn safe_path(p: &Path) -> String {
    pkgw_sanitize::sanitize_path(p).into_owned()
}

/// Refuse a target directory that is a symlink (or not a directory); create it (0700) if missing.
fn ensure_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_symlink() => bail!(
            "{} is a symlink; refusing to follow it (pass --dir with the real directory)",
            safe_path(dir)
        ),
        Ok(m) if !m.is_dir() => bail!("{} is not a directory", safe_path(dir)),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut b = fs::DirBuilder::new();
            b.recursive(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                b.mode(0o700);
            }
            b.create(dir)
                .with_context(|| format!("creating {}", safe_path(dir)))
        }
        Err(e) => Err(e).with_context(|| format!("inspecting {}", safe_path(dir))),
    }
}

fn audit(actor: &str, event: &str, detail: serde_json::Value) -> Result<()> {
    let mut store = Store::open(&paths::state_dir()?).context("opening state")?;
    store.append_audit(actor, event, &detail)?;
    Ok(())
}

#[derive(Serialize)]
struct FileOut {
    name: &'static str,
    path: String,
    display_path: String,
}

#[derive(Serialize)]
struct InstallData {
    platform: Platform,
    tested_on_real_os: bool,
    dir: String,
    display_dir: String,
    every_hours: u32,
    offset_minutes: u32,
    cadence: String,
    files: Vec<FileOut>,
    replaced: Vec<&'static str>,
    /// Commands for the user to run; pkgw never runs them.
    activate: Vec<String>,
}

fn install(t: &ScheduleTarget, every: u32, force: bool, out: &Out) -> Result<u8> {
    let platform = platform_or_host(t.platform)?;
    let mut warnings = Vec::new();
    let every = clamp_every(every, &mut warnings);
    let (dir, default_loc) = target_dir(platform, t)?;
    let spec = build_spec(platform, every)?;
    let g: Generated = units::generate(platform, &spec)?;

    // Check every target before writing anything.
    let mut replaced = Vec::new();
    for f in &g.files {
        let p = dir.join(f.name);
        match inspect(&p)? {
            Existing::Absent => {}
            Existing::Ours(_) => replaced.push(f.name),
            Existing::Symlink => bail!(
                "{} is a symlink; refusing to write through it (even with --force)",
                safe_path(&p)
            ),
            Existing::NotFile => bail!("{} exists and is not a regular file", safe_path(&p)),
            Existing::Foreign if force => {
                warnings.push(format!(
                    "overwriting {} (not written by pkgw) because of --force",
                    safe_path(&p)
                ));
                replaced.push(f.name);
            }
            Existing::Foreign => bail!(
                "{} exists and was not written by pkgw; refusing to overwrite it (use --force)",
                safe_path(&p)
            ),
        }
    }
    ensure_dir(&dir)?;
    for f in &g.files {
        let p = dir.join(f.name);
        pkgw_snapshot::write_atomic(&p, &f.bytes, Some(f.mode))
            .map_err(|e| anyhow::anyhow!("writing {}: {e}", safe_path(&p)))?;
    }
    audit(
        "cli",
        EV_INSTALL,
        serde_json::json!({
            "platform": platform, "every_hours": every, "offset_minutes": spec.offset_min,
            "files": g.files.iter().map(|f| f.name).collect::<Vec<_>>(),
            "replaced": replaced,
        }),
    )?;
    if platform == Platform::Systemd && !default_loc {
        warnings.push(
            "these units are not in systemd's user search path (~/.config/systemd/user); systemctl will not find them there".into(),
        );
    }
    if !platform.tested_on_real_os() {
        warnings.push(WINDOWS_UNTESTED.into());
    }
    let uid = uid_of(&dir.join(g.files[0].name));
    let mut activate = activate_cmds(platform, &dir, &uid);
    if platform == Platform::Launchd && !replaced.is_empty() {
        // An already-loaded job must be booted out before it can be bootstrapped again.
        activate.insert(
            0,
            format!("launchctl bootout gui/{uid}/{}", units::LAUNCHD_LABEL),
        );
    }
    let data = InstallData {
        platform,
        tested_on_real_os: platform.tested_on_real_os(),
        dir: dir.to_string_lossy().into_owned(),
        display_dir: safe_path(&dir),
        every_hours: every,
        offset_minutes: spec.offset_min,
        cadence: g.cadence.clone(),
        files: g
            .files
            .iter()
            .map(|f| FileOut {
                name: f.name,
                path: dir.join(f.name).to_string_lossy().into_owned(),
                display_path: safe_path(&dir.join(f.name)),
            })
            .collect(),
        replaced,
        activate,
    };
    if out.json {
        out.emit_json("schedule-install", &data, &warnings)?;
    } else {
        for w in &warnings {
            out.warn(w);
        }
        for f in &data.files {
            out.line(&format!("wrote {}", f.display_path));
        }
        out.line(&format!(
            "Schedule: {} — Level 0 monitor (sync-db, a read-only scan, then a proposal staged for your review; nothing is ever applied unattended).",
            safe(&data.cadence)
        ));
        out.line("pkgw does not run the OS scheduler. To activate, run:");
        for c in &data.activate {
            out.line(&format!("  {}", safe(c)));
        }
    }
    Ok(exit::OK)
}

#[derive(Serialize)]
struct UninstallData {
    platform: Platform,
    dir: String,
    display_dir: String,
    removed: Vec<&'static str>,
    /// Present but not ours (or a symlink): left untouched.
    kept: Vec<&'static str>,
    /// systemd only: our `timers.target.wants` enablement link, if it pointed at our timer.
    removed_enable_link: bool,
    deactivate: Vec<String>,
}

fn uninstall(t: &ScheduleTarget, out: &Out) -> Result<u8> {
    let platform = platform_or_host(t.platform)?;
    let (dir, _) = target_dir(platform, t)?;
    let mut warnings = Vec::new();
    if let Ok(m) = fs::symlink_metadata(&dir)
        && m.file_type().is_symlink()
    {
        bail!(
            "{} is a symlink; refusing to follow it (pass --dir with the real directory)",
            safe_path(&dir)
        );
    }
    let first = dir.join(platform.file_names()[0]);
    let uid = uid_of(&first);
    let (mut removed, mut kept) = (Vec::new(), Vec::new());
    for name in platform.file_names() {
        let p = dir.join(name);
        match inspect(&p)? {
            Existing::Absent => {}
            Existing::Ours(_) => {
                fs::remove_file(&p).with_context(|| format!("removing {}", safe_path(&p)))?;
                removed.push(*name);
            }
            Existing::Symlink => {
                warnings.push(format!("{} is a symlink; left untouched", safe_path(&p)));
                kept.push(*name);
            }
            Existing::NotFile | Existing::Foreign => {
                warnings.push(format!(
                    "{} was not written by pkgw; left untouched",
                    safe_path(&p)
                ));
                kept.push(*name);
            }
        }
    }
    // `systemctl enable` links the timer into timers.target.wants/ (systemd.unit(5), [Install]
    // WantedBy=). Remove that link only if it is a symlink pointing at our timer file.
    let mut removed_enable_link = false;
    if platform == Platform::Systemd {
        let timer = platform.file_names()[1];
        let link = dir.join("timers.target.wants").join(timer);
        if let Ok(m) = fs::symlink_metadata(&link)
            && m.file_type().is_symlink()
            && let Ok(target) = fs::read_link(&link)
            && (target == dir.join(timer) || target == Path::new("..").join(timer))
        {
            fs::remove_file(&link).with_context(|| format!("removing {}", safe_path(&link)))?;
            removed_enable_link = true;
        }
    }
    if !removed.is_empty() {
        audit(
            "cli",
            EV_UNINSTALL,
            serde_json::json!({"platform": platform, "removed": removed}),
        )?;
    }
    let data = UninstallData {
        platform,
        dir: dir.to_string_lossy().into_owned(),
        display_dir: safe_path(&dir),
        removed,
        kept,
        removed_enable_link,
        deactivate: deactivate_cmds(platform, &uid),
    };
    let code = if data.kept.is_empty() {
        exit::OK
    } else {
        exit::ERROR
    };
    if out.json {
        out.emit_json("schedule-uninstall", &data, &warnings)?;
    } else {
        for w in &warnings {
            out.warn(w);
        }
        if data.removed.is_empty() {
            out.line(&format!("No pkgw scheduler files in {}.", data.display_dir));
        }
        for n in &data.removed {
            out.line(&format!("removed {}", safe_path(&dir.join(n))));
        }
        out.line("pkgw does not run the OS scheduler. To stop a job that is still loaded, run:");
        for c in &data.deactivate {
            out.line(&format!("  {}", safe(c)));
        }
    }
    Ok(code)
}

#[derive(Serialize)]
struct FileStatus {
    name: &'static str,
    path: String,
    display_path: String,
    present: bool,
    symlink: bool,
    /// Carries pkgw's marker.
    managed: bool,
    every_hours: Option<u32>,
    offset_minutes: Option<u32>,
}

#[derive(Serialize)]
struct LastRun {
    #[serde(with = "time::serde::rfc3339")]
    at: time::OffsetDateTime,
    audit_seq: i64,
    detail: serde_json::Value,
}

#[derive(Serialize)]
struct StatusData {
    platform: Platform,
    tested_on_real_os: bool,
    dir: String,
    display_dir: String,
    installed: bool,
    files: Vec<FileStatus>,
    /// pkgw never queries launchd/systemd/Task Scheduler, so whether the job is loaded is unknown.
    scheduler_queried: bool,
    last_run: Option<LastRun>,
    /// Additive (schema 1): proposals staged by scheduled runs and waiting for review.
    pending_proposals: usize,
}

fn status(t: &ScheduleTarget, out: &Out) -> Result<u8> {
    let platform = platform_or_host(t.platform)?;
    let (dir, _) = target_dir(platform, t)?;
    let mut warnings = Vec::new();
    let mut files = Vec::new();
    for name in platform.file_names() {
        let p = dir.join(name);
        let (present, symlink, text) = match inspect(&p)? {
            Existing::Absent => (false, false, None),
            Existing::Symlink => (true, true, None),
            Existing::NotFile | Existing::Foreign => (true, false, None),
            Existing::Ours(t) => (true, false, Some(t)),
        };
        let parsed = text.as_deref().and_then(units::parse_marker);
        files.push(FileStatus {
            name,
            path: p.to_string_lossy().into_owned(),
            display_path: safe_path(&p),
            present,
            symlink,
            managed: text.is_some(),
            every_hours: parsed.map(|x| x.0),
            offset_minutes: parsed.map(|x| x.1),
        });
    }
    let installed = files.iter().all(|f| f.managed);
    let store = Store::open(&paths::state_dir()?).context("opening state")?;
    let last_run = match store.last_audit("schedule", EV_RUN)? {
        Some(r) => Some(LastRun {
            at: pkgw_store::ms_to_time(r.at),
            audit_seq: r.seq,
            detail: serde_json::from_str(&r.detail_json)?,
        }),
        None => None,
    };
    if !platform.tested_on_real_os() {
        warnings.push(WINDOWS_UNTESTED.into());
    }
    let data = StatusData {
        platform,
        tested_on_real_os: platform.tested_on_real_os(),
        dir: dir.to_string_lossy().into_owned(),
        display_dir: safe_path(&dir),
        installed,
        files,
        scheduler_queried: false,
        last_run,
        pending_proposals: store.proposals(Some("pending"))?.len(),
    };
    if out.json {
        out.emit_json("schedule-status", &data, &warnings)?;
    } else {
        for w in &warnings {
            out.warn(w);
        }
        for f in &data.files {
            let state = match (f.present, f.symlink, f.managed) {
                (false, ..) => "absent".to_string(),
                (true, true, _) => "SYMLINK (not ours, untouched)".into(),
                (true, false, false) => "present, NOT written by pkgw".into(),
                (true, false, true) => match (f.every_hours, f.offset_minutes) {
                    (Some(e), Some(o)) => format!("installed (every {e} h, offset {o} min)"),
                    _ => "installed".into(),
                },
            };
            out.line(&format!("{}: {state}", f.display_path));
        }
        out.line(
            "Whether the OS scheduler has the job loaded is not checked (pkgw never queries it).",
        );
        if data.pending_proposals > 0 {
            out.line(&format!(
                "{} proposal(s) waiting for review: `pkgw plan --pending`.",
                data.pending_proposals
            ));
        }
        match &data.last_run {
            None => out.line("Last scheduled run: never."),
            Some(r) => {
                let d = &r.detail;
                out.line(&format!(
                    "Last scheduled run: {} — outcome {}, exit {}.",
                    r.at.format(&time::format_description::well_known::Rfc3339)
                        .unwrap_or_default(),
                    safe(d["outcome"].as_str().unwrap_or("?")),
                    d["exit_code"]
                ));
            }
        }
    }
    Ok(exit::OK)
}

#[derive(Serialize)]
struct PrintData {
    platform: Platform,
    tested_on_real_os: bool,
    every_hours: u32,
    offset_minutes: u32,
    cadence: String,
    files: Vec<units::GenFile>,
}

fn print(platform: Option<Platform>, every: u32, out: &Out) -> Result<u8> {
    let platform = platform_or_host(platform)?;
    let mut warnings = Vec::new();
    let every = clamp_every(every, &mut warnings);
    let spec = build_spec(platform, every)?;
    let g = units::generate(platform, &spec)?;
    if !platform.tested_on_real_os() {
        warnings.push(WINDOWS_UNTESTED.into());
    }
    if out.json {
        let data = PrintData {
            platform,
            tested_on_real_os: platform.tested_on_real_os(),
            every_hours: every,
            offset_minutes: spec.offset_min,
            cadence: g.cadence,
            files: g.files,
        };
        out.emit_json("schedule-print", &data, &warnings)?;
    } else {
        for w in &warnings {
            out.warn(w);
        }
        for f in &g.files {
            // The text holds only our constants plus two paths validated by units::check_path
            // (no control, newline or bidi characters); sanitize per line as a backstop,
            // keeping the plist's own tab indentation.
            out.line(&format!("==> {} <==", f.name));
            for l in f.text.lines() {
                let parts: Vec<String> = l.split('\t').map(safe).collect();
                out.line(&parts.join("\t"));
            }
        }
    }
    Ok(exit::OK)
}
