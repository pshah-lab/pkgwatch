//! Pure generation of OS scheduler definitions (no I/O, no clock, no randomness), so every
//! platform's output can be golden-tested from any host.
//!
//! The only caller-controlled strings in the output are the absolute path of the `pkgw`
//! executable and the state directory. Both are validated here (UTF-8, absolute, no control /
//! bidi characters, no newline) and then escaped for the target format. Everything else is a
//! constant of this module or a number we computed.
//!
//! The scheduled command line is fixed: `<exe> schedule run --state-dir <state>`. It is a Level 0
//! (monitor) job: `sync-db`, an online `scan`, then a pending proposal staged for human review; it
//! never applies or snapshots.

use serde::Serialize;

/// First token of the marker comment carried by every file we write. `uninstall` and an
/// overwriting `install` only touch files that carry it.
pub const MARKER: &str = "pkgwatch-managed: schedule v1";
/// launchd job label (macOS).
pub const LAUNCHD_LABEL: &str = "pkgwatch.monitor";
/// systemd unit base name (`.service` + `.timer`) and Windows task name.
pub const UNIT_BASE: &str = "pkgwatch-monitor";
pub const TASK_NAME: &str = "pkgwatch-monitor";
/// Log file (in the state directory) for launchd's stdout/stderr redirection.
pub const LOG_FILE: &str = "schedule.log";
/// Interval bounds for `--every` (hours).
pub const MIN_EVERY_H: u32 = 1;
pub const MAX_EVERY_H: u32 = 168;
pub const DEFAULT_EVERY_H: u32 = 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    /// macOS launchd user LaunchAgent.
    Launchd,
    /// Linux systemd user units (.service + .timer).
    Systemd,
    /// Windows Task Scheduler task XML. Generated but NOT tested on real Windows.
    Windows,
}

impl Platform {
    pub fn host() -> Option<Platform> {
        if cfg!(target_os = "macos") {
            Some(Platform::Launchd)
        } else if cfg!(target_os = "linux") {
            Some(Platform::Systemd)
        } else if cfg!(windows) {
            Some(Platform::Windows)
        } else {
            None
        }
    }
    /// Whether output for this platform has been exercised on the real OS scheduler.
    pub fn tested_on_real_os(self) -> bool {
        !matches!(self, Platform::Windows)
    }
    pub fn file_names(self) -> &'static [&'static str] {
        match self {
            Platform::Launchd => &["pkgwatch.monitor.plist"],
            Platform::Systemd => &["pkgwatch-monitor.service", "pkgwatch-monitor.timer"],
            Platform::Windows => &["pkgwatch-monitor.xml"],
        }
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum GenError {
    #[error("the {what} path is not valid UTF-8; scheduler files cannot represent it")]
    NotUtf8 { what: &'static str },
    #[error("the {what} path must be absolute")]
    NotAbsolute { what: &'static str },
    #[error(
        "the {what} path contains a control, newline or bidi character; refusing to write it into a scheduler file"
    )]
    Control { what: &'static str },
    #[error(
        "the {what} path contains {ch:?}, which Windows Task Scheduler fields cannot carry safely"
    )]
    WindowsChar { what: &'static str, ch: char },
    #[error("the {what} path is longer than {max} characters (Task Scheduler limit)")]
    TooLong { what: &'static str, max: usize },
    #[error("--every must be between 1 and 168 hours")]
    Every,
}

/// Everything a definition depends on. `offset_min` is the jittered start offset, in minutes,
/// in `0..every_hours*60` (chosen randomly by the caller at install time).
#[derive(Clone, Debug)]
pub struct Spec {
    pub exe: String,
    pub state_dir: String,
    pub every_hours: u32,
    pub offset_min: u32,
}

#[derive(Debug, Serialize)]
pub struct GenFile {
    pub name: &'static str,
    /// Unix permission bits for the written file.
    #[serde(skip)]
    pub mode: u32,
    /// Exact bytes written to disk (UTF-16LE with BOM for the Windows XML).
    #[serde(skip)]
    pub bytes: Vec<u8>,
    /// The same content as text (what `print` shows).
    pub text: String,
}

#[derive(Debug)]
pub struct Generated {
    pub files: Vec<GenFile>,
    /// Human description of the cadence, e.g. "daily at 03:17 (local time)".
    pub cadence: String,
}

/// Validate an absolute path string for `platform`.
pub fn check_path(platform: Platform, what: &'static str, s: &str) -> Result<(), GenError> {
    if s.chars()
        .any(|c| c == '\n' || c == '\r' || pkgw_sanitize::is_dangerous(c))
    {
        return Err(GenError::Control { what });
    }
    match platform {
        Platform::Launchd | Platform::Systemd => {
            if !s.starts_with('/') {
                return Err(GenError::NotAbsolute { what });
            }
        }
        Platform::Windows => {
            let b = s.as_bytes();
            let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
            if !(drive || s.starts_with("\\\\")) {
                return Err(GenError::NotAbsolute { what });
            }
            // `"` is not a legal Windows file name character anyway. `%` is refused because we
            // could not confirm from Microsoft's documentation whether Task Scheduler expands
            // %VAR% in Exec fields; refusing is the fail-closed choice.
            for ch in ['"', '%'] {
                if s.contains(ch) {
                    return Err(GenError::WindowsChar { what, ch });
                }
            }
            // Exec/Command is `pathType` (maxLength 260) in the task schema:
            // https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema
            if s.chars().count() > 260 {
                return Err(GenError::TooLong { what, max: 260 });
            }
        }
    }
    Ok(())
}

pub fn generate(platform: Platform, spec: &Spec) -> Result<Generated, GenError> {
    if !(MIN_EVERY_H..=MAX_EVERY_H).contains(&spec.every_hours) {
        return Err(GenError::Every);
    }
    check_path(platform, "pkgw executable", &spec.exe)?;
    check_path(platform, "state directory", &spec.state_dir)?;
    let c = Cadence::new(spec.every_hours, spec.offset_min);
    Ok(match platform {
        Platform::Launchd => launchd(spec, &c),
        Platform::Systemd => systemd(spec, &c),
        Platform::Windows => windows(spec, &c),
    })
}

/// The marker line's payload: `pkgwatch-managed: schedule v1 every=24h offset=197m`.
fn marker(spec: &Spec, c: &Cadence) -> String {
    format!("{MARKER} every={}h offset={}m", spec.every_hours, c.offset)
}

/// Parse `every=` / `offset=` back out of a managed file (for `status`).
pub fn parse_marker(text: &str) -> Option<(u32, u32)> {
    let line = text.lines().take(6).find(|l| l.contains(MARKER))?;
    let rest = &line[line.find(MARKER)? + MARKER.len()..];
    let mut every = None;
    let mut offset = None;
    for tok in rest.split_whitespace() {
        if let Some(v) = tok.strip_prefix("every=").and_then(|v| v.strip_suffix('h')) {
            every = v.parse().ok();
        } else if let Some(v) = tok
            .strip_prefix("offset=")
            .and_then(|v| v.strip_suffix('m'))
        {
            offset = v.parse().ok();
        }
    }
    Some((every?, offset?))
}

/// Whether `text` is a file we generated (the marker appears in the first lines).
pub fn is_managed(text: &str) -> bool {
    text.lines().take(6).any(|l| {
        let t = l.trim();
        (t.starts_with("<!-- ") || t.starts_with("# ")) && t.contains(MARKER)
    })
}

/// Decode a file we may have written: UTF-16LE with BOM (Windows XML) or UTF-8.
pub fn decode(bytes: &[u8]) -> Option<String> {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        if rest.len() % 2 != 0 {
            return None;
        }
        let units: Vec<u16> = rest
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16(&units).ok();
    }
    std::str::from_utf8(bytes).ok().map(str::to_owned)
}

// ───────── cadence ─────────

const DAY_MIN: u32 = 24 * 60;
const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];

/// How a cadence maps onto calendar fields. `every` hours, first run `offset` minutes after
/// the start of the period (midnight / Sunday midnight / the hour).
struct Cadence {
    every: u32,
    offset: u32,
    kind: Kind,
}

enum Kind {
    /// Every `every` hours where 24 % every == 0: hours h0, h0+every, ... at minute `minute`.
    DayDivisor { h0: u32, minute: u32 },
    /// Weekly (168 h): `weekday` (0 = Sunday) at hour:minute.
    Weekly {
        weekday: u32,
        hour: u32,
        minute: u32,
    },
    /// Not expressible as a calendar pattern (e.g. 5 h, 48 h): a plain interval.
    Interval,
}

impl Cadence {
    fn new(every: u32, offset_min: u32) -> Self {
        let offset = offset_min % (every * 60);
        let kind = if every == 168 {
            Kind::Weekly {
                weekday: offset / DAY_MIN,
                hour: offset % DAY_MIN / 60,
                minute: offset % 60,
            }
        } else if 24 % every == 0 {
            Kind::DayDivisor {
                h0: offset / 60,
                minute: offset % 60,
            }
        } else {
            Kind::Interval
        };
        Cadence {
            every,
            offset,
            kind,
        }
    }
    fn hours(&self) -> Vec<u32> {
        match self.kind {
            Kind::DayDivisor { h0, .. } => (h0..24).step_by(self.every as usize).collect(),
            _ => vec![],
        }
    }
    fn describe(&self) -> String {
        match self.kind {
            Kind::DayDivisor { h0, minute } if self.every == 24 => {
                format!("daily at {h0:02}:{minute:02} (local time)")
            }
            Kind::DayDivisor { minute, .. } if self.every == 1 => {
                format!("hourly at minute {minute:02}")
            }
            Kind::DayDivisor { h0, minute } => format!(
                "every {} hours from {h0:02}:{minute:02} (local time)",
                self.every
            ),
            Kind::Weekly {
                weekday,
                hour,
                minute,
            } => format!(
                "weekly on {} at {hour:02}:{minute:02} (local time)",
                WEEKDAYS[weekday as usize]
            ),
            Kind::Interval => format!("every {} hours", self.every),
        }
    }
}

// ───────── escaping ─────────

/// XML 1.0 character escaping for text and attribute content.
pub fn xml_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c => o.push(c),
        }
    }
    o
}

/// One systemd command-line argument, double-quoted.
///
/// * Quoting: inside quotes C-style escapes apply, so `\` → `\\` and `"` → `\"`
///   (systemd.syntax(7) "Quoting": https://www.freedesktop.org/software/systemd/man/latest/systemd.syntax.html).
/// * `%` → `%%`: "Use "%%" in place of "%" to specify a single percent sign"; ExecStart= accepts
///   specifiers (systemd.unit(5): https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html,
///   systemd.service(5): https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html).
/// * `$` → `$$`: "to pass a literal dollar sign, use "$$"" (systemd.service(5), ExecStart=).
pub fn systemd_quote(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '%' => o.push_str("%%"),
            '$' => o.push_str("$$"),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// One argument for a Windows command line parsed by the Microsoft C runtime rules
/// (https://learn.microsoft.com/en-us/cpp/c-language/parsing-c-command-line-arguments):
/// wrapped in double quotes; backslashes are literal unless they precede a `"`, so a trailing
/// run of backslashes is doubled before the closing quote. `"` itself was refused by
/// [`check_path`].
pub fn windows_quote_arg(s: &str) -> String {
    let trailing = s.len() - s.trim_end_matches('\\').len();
    let mut o = String::with_capacity(s.len() + trailing + 2);
    o.push('"');
    o.push_str(s);
    o.extend(std::iter::repeat_n('\\', trailing));
    o.push('"');
    o
}

fn join(platform: Platform, dir: &str, file: &str) -> String {
    let sep = if platform == Platform::Windows {
        '\\'
    } else {
        '/'
    };
    if dir.ends_with(sep) {
        format!("{dir}{file}")
    } else {
        format!("{dir}{sep}{file}")
    }
}

// ───────── launchd (macOS) ─────────
//
// Keys, from launchd.plist(5) (macOS man page; Apple's archived guide:
// https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html):
// * Label: "This required key uniquely identifies the job to launchd."
// * ProgramArguments: argument vector passed to execvp(3); no shell is involved.
// * StartCalendarInterval: Minute/Hour/Weekday (0 and 7 are Sunday) dictionaries, or an array of
//   them; unlike cron, a run missed while asleep starts on wake (coalesced).
// * StartInterval: every N seconds; "If the system is asleep ... that interval will be missed".
// * RunAtLoad: default false, and "This key should be avoided" (left false explicitly).
// * StandardOutPath / StandardErrorPath: files for stdout/stderr, created honouring Umask.
// * Umask: decimal integer ("property lists do not support encoding integers in octal"): 63 = 077.
// * ProcessType Background: resource limits "intended to prevent them from disrupting the user".
// * LowPriorityIO: low-priority filesystem I/O.
// Per-user agents live in ~/Library/LaunchAgents (launchd(8) FILES).

fn launchd(spec: &Spec, c: &Cadence) -> Generated {
    let mut x = String::new();
    x.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    x.push_str("<!DOCTYPE plist PUBLIC \"-//Apple Computer//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
    x.push_str(&format!("<!-- {} -->\n", marker(spec, c)));
    x.push_str("<!-- Level 0 monitor: `pkgw schedule run` = sync-db, then a read-only scan. -->\n");
    x.push_str("<plist version=\"1.0\">\n<dict>\n");
    x.push_str(&format!(
        "\t<key>Label</key>\n\t<string>{LAUNCHD_LABEL}</string>\n"
    ));
    x.push_str("\t<key>ProgramArguments</key>\n\t<array>\n");
    for a in argv(spec) {
        x.push_str(&format!("\t\t<string>{}</string>\n", xml_escape(&a)));
    }
    x.push_str("\t</array>\n");
    let dict = |hour: Option<u32>, minute: u32, weekday: Option<u32>, indent: &str| {
        let mut d = format!("{indent}<dict>\n");
        if let Some(w) = weekday {
            d.push_str(&format!(
                "{indent}\t<key>Weekday</key>\n{indent}\t<integer>{w}</integer>\n"
            ));
        }
        if let Some(h) = hour {
            d.push_str(&format!(
                "{indent}\t<key>Hour</key>\n{indent}\t<integer>{h}</integer>\n"
            ));
        }
        d.push_str(&format!(
            "{indent}\t<key>Minute</key>\n{indent}\t<integer>{minute}</integer>\n{indent}</dict>\n"
        ));
        d
    };
    match c.kind {
        Kind::Weekly {
            weekday,
            hour,
            minute,
        } => {
            x.push_str("\t<key>StartCalendarInterval</key>\n");
            x.push_str(&dict(Some(hour), minute, Some(weekday), "\t"));
        }
        Kind::DayDivisor { minute, .. } if c.every == 1 => {
            x.push_str("\t<key>StartCalendarInterval</key>\n");
            x.push_str(&dict(None, minute, None, "\t"));
        }
        Kind::DayDivisor { h0, minute } if c.every == 24 => {
            x.push_str("\t<key>StartCalendarInterval</key>\n");
            x.push_str(&dict(Some(h0), minute, None, "\t"));
        }
        Kind::DayDivisor { minute, .. } => {
            x.push_str("\t<key>StartCalendarInterval</key>\n\t<array>\n");
            for h in c.hours() {
                x.push_str(&dict(Some(h), minute, None, "\t\t"));
            }
            x.push_str("\t</array>\n");
        }
        Kind::Interval => {
            x.push_str(&format!(
                "\t<key>StartInterval</key>\n\t<integer>{}</integer>\n",
                c.every * 3600
            ));
        }
    }
    let log = xml_escape(&join(Platform::Launchd, &spec.state_dir, LOG_FILE));
    x.push_str("\t<key>RunAtLoad</key>\n\t<false/>\n");
    x.push_str("\t<key>ProcessType</key>\n\t<string>Background</string>\n");
    x.push_str("\t<key>LowPriorityIO</key>\n\t<true/>\n");
    x.push_str("\t<key>Umask</key>\n\t<integer>63</integer>\n");
    x.push_str(&format!(
        "\t<key>StandardOutPath</key>\n\t<string>{log}</string>\n"
    ));
    x.push_str(&format!(
        "\t<key>StandardErrorPath</key>\n\t<string>{log}</string>\n"
    ));
    x.push_str("</dict>\n</plist>\n");
    let mut cadence = c.describe();
    if matches!(c.kind, Kind::Interval) {
        cadence.push_str(" (launchd StartInterval: counted from load; intervals missed while asleep are skipped)");
    }
    Generated {
        files: vec![GenFile {
            name: Platform::Launchd.file_names()[0],
            mode: 0o644,
            bytes: x.clone().into_bytes(),
            text: x,
        }],
        cadence,
    }
}

// ───────── systemd (Linux, user manager) ─────────
//
// From systemd.timer(5) (https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html):
// * OnCalendar=: realtime (wallclock) timers with calendar event expressions.
// * Persistent=: "only has an effect on timers configured with OnCalendar="; a run missed while
//   the machine was off is triggered on activation, still subject to RandomizedDelaySec=.
// * OnActiveSec= / OnUnitActiveSec=: monotonic, relative to the timer's activation / the unit's
//   last activation (used when the interval is not a calendar pattern).
// * RandomizedDelaySec=: evenly distributed random delay (default 0); spreads catch-up runs.
// * Unit= defaults to the service with the same name as the timer.
// Calendar syntax from systemd.time(7) (https://www.freedesktop.org/software/systemd/man/latest/systemd.time.html):
// `Mon *-*-* 03:17:00`, `*-*-* *:17:00`, and "x/y" repetition (value plus multiples of y).
// [Install] WantedBy=timers.target: systemd.special(7)
// (https://www.freedesktop.org/software/systemd/man/latest/systemd.special.html), where
// timers.target is also listed among the special *user* units.
// User unit directory: `$XDG_CONFIG_HOME/systemd/user` or `$HOME/.config/systemd/user`
// (systemd.unit(5), "Load path when running in user mode").
// Type=oneshot: the unit waits for the process to exit, then becomes inactive (systemd.service(5)).

fn systemd(spec: &Spec, c: &Cadence) -> Generated {
    let m = marker(spec, c);
    let exec: Vec<String> = argv(spec).iter().map(|a| systemd_quote(a)).collect();
    let service = format!(
        "# {m}\n\
         # Level 0 monitor: `pkgw schedule run` = sync-db, then a read-only scan.\n\
         [Unit]\n\
         Description=pkgwatch scheduled monitor (read-only: sync-db, then scan)\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={}\n",
        exec.join(" ")
    );
    let mut timer = format!(
        "# {m}\n\
         [Unit]\n\
         Description=pkgwatch scheduled monitor timer ({})\n\
         \n\
         [Timer]\n",
        c.describe()
    );
    const DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    let calendar = match c.kind {
        Kind::Weekly {
            weekday,
            hour,
            minute,
        } => Some(format!(
            "{} *-*-* {hour:02}:{minute:02}:00",
            DAYS[weekday as usize]
        )),
        Kind::DayDivisor { minute, .. } if c.every == 1 => Some(format!("*-*-* *:{minute:02}:00")),
        Kind::DayDivisor { h0, minute } if c.every == 24 => {
            Some(format!("*-*-* {h0:02}:{minute:02}:00"))
        }
        Kind::DayDivisor { h0, minute } => {
            Some(format!("*-*-* {h0:02}/{}:{minute:02}:00", c.every))
        }
        Kind::Interval => None,
    };
    match calendar {
        Some(cal) => {
            timer.push_str(&format!("OnCalendar={cal}\nPersistent=true\n"));
        }
        None => {
            timer.push_str(&format!(
                "OnActiveSec={}min\nOnUnitActiveSec={}h\n",
                c.offset.max(1),
                c.every
            ));
        }
    }
    timer.push_str(&format!(
        "RandomizedDelaySec=15min\nUnit={UNIT_BASE}.service\n\n[Install]\nWantedBy=timers.target\n"
    ));
    let names = Platform::Systemd.file_names();
    Generated {
        files: vec![
            GenFile {
                name: names[0],
                mode: 0o644,
                bytes: service.clone().into_bytes(),
                text: service,
            },
            GenFile {
                name: names[1],
                mode: 0o644,
                bytes: timer.clone().into_bytes(),
                text: timer,
            },
        ],
        cadence: format!("{} (+ up to 15 min random delay)", c.describe()),
    }
}

// ───────── Windows Task Scheduler ─────────
//
// Element names, order and types from the Task Scheduler XSD
// (https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema):
// * Task version attribute is `fixed="1.3"`; namespace http://schemas.microsoft.com/windows/2004/02/mit/task.
// * Trigger base sequence: StartBoundary, Repetition, ExecutionTimeLimit; then RandomDelay; then
//   (CalendarTrigger) ScheduleByDay/DaysInterval or ScheduleByWeek/WeeksInterval+DaysOfWeek.
// * Repetition/Interval is PT1M..P31D; with no Duration "the pattern is repeated indefinitely"
//   (https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-duration-repetitiontype-element).
// * Principal LogonType InteractiveToken: "User must already be logged on. The task will be run
//   only in an existing interactive session."
//   (https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-logontype-principaltype-element);
//   RunLevel LeastPrivilege (runLevelType enumeration in the XSD).
// * Settings/StartWhenAvailable: start "at any time after its scheduled time has passed"
//   (https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-startwhenavailable-settingstype-element).
// * MultipleInstancesPolicy IgnoreNew (enumeration in the XSD).
// * Exec: Command (pathType, max 260) and Arguments.
// Registration: `schtasks /create /tn <taskname> /xml <xmlfile>`
// (https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create).
// UNTESTED on real Windows: written as UTF-16LE with a BOM (the encoding Windows itself exports);
// no UserId is written (registration as the current user is assumed, not confirmed).

fn windows(spec: &Spec, c: &Cadence) -> Generated {
    // A fixed past date keeps the output deterministic; only the time of day/week matters.
    // 2025-01-05 is a Sunday, so day offsets 0..6 map onto WEEKDAYS directly.
    let day = 5 + c.offset / DAY_MIN;
    let hm = c.offset % DAY_MIN;
    let start = format!("2025-01-{day:02}T{:02}:{:02}:00", hm / 60, hm % 60);
    let trigger = match c.kind {
        Kind::DayDivisor { .. } if c.every == 24 => format!(
            "    <CalendarTrigger>\n      <StartBoundary>{start}</StartBoundary>\n      <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>\n      <RandomDelay>PT15M</RandomDelay>\n      <ScheduleByDay>\n        <DaysInterval>1</DaysInterval>\n      </ScheduleByDay>\n    </CalendarTrigger>\n"
        ),
        Kind::Weekly { weekday, .. } => format!(
            "    <CalendarTrigger>\n      <StartBoundary>{start}</StartBoundary>\n      <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>\n      <RandomDelay>PT15M</RandomDelay>\n      <ScheduleByWeek>\n        <WeeksInterval>1</WeeksInterval>\n        <DaysOfWeek>\n          <{d} />\n        </DaysOfWeek>\n      </ScheduleByWeek>\n    </CalendarTrigger>\n",
            d = WEEKDAYS[weekday as usize]
        ),
        _ => format!(
            "    <TimeTrigger>\n      <StartBoundary>{start}</StartBoundary>\n      <Repetition>\n        <Interval>PT{}H</Interval>\n      </Repetition>\n      <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>\n      <RandomDelay>PT15M</RandomDelay>\n    </TimeTrigger>\n",
            c.every
        ),
    };
    let args = format!(
        "schedule run --state-dir {}",
        windows_quote_arg(&spec.state_dir)
    );
    let x = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n\
         <!-- {m} -->\n\
         <!-- Level 0 monitor: `pkgw schedule run` = sync-db, then a read-only scan. Generated; untested on real Windows. -->\n\
         <Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n\
         \x20 <RegistrationInfo>\n\
         \x20   <Source>pkgwatch</Source>\n\
         \x20   <Description>pkgwatch scheduled monitor (read-only: sync-db, then scan)</Description>\n\
         \x20 </RegistrationInfo>\n\
         \x20 <Triggers>\n\
         {trigger}\
         \x20 </Triggers>\n\
         \x20 <Principals>\n\
         \x20   <Principal id=\"Author\">\n\
         \x20     <LogonType>InteractiveToken</LogonType>\n\
         \x20     <RunLevel>LeastPrivilege</RunLevel>\n\
         \x20   </Principal>\n\
         \x20 </Principals>\n\
         \x20 <Settings>\n\
         \x20   <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n\
         \x20   <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n\
         \x20   <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n\
         \x20   <StartWhenAvailable>true</StartWhenAvailable>\n\
         \x20   <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>\n\
         \x20 </Settings>\n\
         \x20 <Actions Context=\"Author\">\n\
         \x20   <Exec>\n\
         \x20     <Command>{cmd}</Command>\n\
         \x20     <Arguments>{args}</Arguments>\n\
         \x20   </Exec>\n\
         \x20 </Actions>\n\
         </Task>\n",
        m = marker(spec, c),
        cmd = xml_escape(&spec.exe),
        args = xml_escape(&args),
    );
    let mut bytes = vec![0xFF, 0xFE];
    for u in x.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    Generated {
        files: vec![GenFile {
            name: Platform::Windows.file_names()[0],
            mode: 0o600,
            bytes,
            text: x,
        }],
        cadence: format!("{} (+ up to 15 min random delay)", c.describe()),
    }
}

/// The fixed argument vector of the scheduled job.
pub fn argv(spec: &Spec) -> Vec<String> {
    vec![
        spec.exe.clone(),
        "schedule".into(),
        "run".into(),
        "--state-dir".into(),
        spec.state_dir.clone(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(every: u32, offset: u32) -> Spec {
        Spec {
            exe: "/opt/pkgw/bin/pkgw".into(),
            state_dir: "/home/u/.local/state/pkgwatch".into(),
            every_hours: every,
            offset_min: offset,
        }
    }
    fn win_spec(every: u32, offset: u32) -> Spec {
        Spec {
            exe: r"C:\Program Files\pkgw\pkgw.exe".into(),
            state_dir: r"C:\Users\u\AppData\Local\pkgwatch\".into(),
            every_hours: every,
            offset_min: offset,
        }
    }
    fn text(g: &Generated, i: usize) -> &str {
        &g.files[i].text
    }

    #[test]
    fn launchd_daily_golden() {
        let g = generate(Platform::Launchd, &spec(24, 197)).unwrap();
        assert_eq!(g.files.len(), 1);
        assert_eq!(g.files[0].name, "pkgwatch.monitor.plist");
        assert_eq!(g.files[0].mode, 0o644);
        let want = "\
<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple Computer//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<!-- pkgwatch-managed: schedule v1 every=24h offset=197m -->
<!-- Level 0 monitor: `pkgw schedule run` = sync-db, then a read-only scan. -->
<plist version=\"1.0\">
<dict>
\t<key>Label</key>
\t<string>pkgwatch.monitor</string>
\t<key>ProgramArguments</key>
\t<array>
\t\t<string>/opt/pkgw/bin/pkgw</string>
\t\t<string>schedule</string>
\t\t<string>run</string>
\t\t<string>--state-dir</string>
\t\t<string>/home/u/.local/state/pkgwatch</string>
\t</array>
\t<key>StartCalendarInterval</key>
\t<dict>
\t\t<key>Hour</key>
\t\t<integer>3</integer>
\t\t<key>Minute</key>
\t\t<integer>17</integer>
\t</dict>
\t<key>RunAtLoad</key>
\t<false/>
\t<key>ProcessType</key>
\t<string>Background</string>
\t<key>LowPriorityIO</key>
\t<true/>
\t<key>Umask</key>
\t<integer>63</integer>
\t<key>StandardOutPath</key>
\t<string>/home/u/.local/state/pkgwatch/schedule.log</string>
\t<key>StandardErrorPath</key>
\t<string>/home/u/.local/state/pkgwatch/schedule.log</string>
</dict>
</plist>
";
        assert_eq!(text(&g, 0), want);
        assert_eq!(g.cadence, "daily at 03:17 (local time)");
        assert!(is_managed(text(&g, 0)));
        assert_eq!(parse_marker(text(&g, 0)), Some((24, 197)));
    }

    #[test]
    fn launchd_other_cadences() {
        let g = generate(Platform::Launchd, &spec(6, 125)).unwrap();
        let t = text(&g, 0);
        assert!(
            t.contains("\t<key>StartCalendarInterval</key>\n\t<array>\n"),
            "{t}"
        );
        // 02:05, 08:05, 14:05, 20:05
        assert_eq!(t.matches("<key>Hour</key>").count(), 4);
        for h in [2, 8, 14, 20] {
            assert!(t.contains(&format!("<integer>{h}</integer>")), "{t}");
        }
        let g = generate(Platform::Launchd, &spec(1, 42)).unwrap();
        let t = text(&g, 0);
        assert!(!t.contains("<key>Hour</key>") && t.contains("<integer>42</integer>"));
        let g = generate(Platform::Launchd, &spec(168, 3 * DAY_MIN + 61)).unwrap();
        let t = text(&g, 0);
        assert!(
            t.contains("<key>Weekday</key>\n\t\t<integer>3</integer>"),
            "{t}"
        );
        assert_eq!(g.cadence, "weekly on Wednesday at 01:01 (local time)");
        let g = generate(Platform::Launchd, &spec(5, 10)).unwrap();
        let t = text(&g, 0);
        assert!(t.contains("<key>StartInterval</key>\n\t<integer>18000</integer>"));
        assert!(!t.contains("StartCalendarInterval"));
    }

    #[test]
    fn systemd_daily_golden() {
        let g = generate(Platform::Systemd, &spec(24, 197)).unwrap();
        let names: Vec<_> = g.files.iter().map(|f| f.name).collect();
        assert_eq!(
            names,
            ["pkgwatch-monitor.service", "pkgwatch-monitor.timer"]
        );
        assert_eq!(
            text(&g, 0),
            "\
# pkgwatch-managed: schedule v1 every=24h offset=197m
# Level 0 monitor: `pkgw schedule run` = sync-db, then a read-only scan.
[Unit]
Description=pkgwatch scheduled monitor (read-only: sync-db, then scan)

[Service]
Type=oneshot
ExecStart=\"/opt/pkgw/bin/pkgw\" \"schedule\" \"run\" \"--state-dir\" \"/home/u/.local/state/pkgwatch\"
"
        );
        assert_eq!(
            text(&g, 1),
            "\
# pkgwatch-managed: schedule v1 every=24h offset=197m
[Unit]
Description=pkgwatch scheduled monitor timer (daily at 03:17 (local time))

[Timer]
OnCalendar=*-*-* 03:17:00
Persistent=true
RandomizedDelaySec=15min
Unit=pkgwatch-monitor.service

[Install]
WantedBy=timers.target
"
        );
        assert!(g.files.iter().all(|f| is_managed(&f.text)));
    }

    #[test]
    fn systemd_other_cadences() {
        let t = generate(Platform::Systemd, &spec(6, 125)).unwrap().files[1]
            .text
            .clone();
        assert!(t.contains("OnCalendar=*-*-* 02/6:05:00\n"), "{t}");
        let t = generate(Platform::Systemd, &spec(1, 7)).unwrap().files[1]
            .text
            .clone();
        assert!(t.contains("OnCalendar=*-*-* *:07:00\n"), "{t}");
        let t = generate(Platform::Systemd, &spec(168, 6 * DAY_MIN + 23 * 60 + 59))
            .unwrap()
            .files[1]
            .text
            .clone();
        assert!(t.contains("OnCalendar=Sat *-*-* 23:59:00\n"), "{t}");
        let t = generate(Platform::Systemd, &spec(48, 300)).unwrap().files[1]
            .text
            .clone();
        assert!(
            t.contains("OnActiveSec=300min\nOnUnitActiveSec=48h\n"),
            "{t}"
        );
        assert!(
            !t.contains("Persistent"),
            "Persistent only applies to OnCalendar"
        );
    }

    #[test]
    fn windows_daily_golden() {
        let g = generate(Platform::Windows, &win_spec(24, 197)).unwrap();
        assert_eq!(g.files[0].name, "pkgwatch-monitor.xml");
        assert_eq!(g.files[0].mode, 0o600);
        let want = "\
<?xml version=\"1.0\" encoding=\"UTF-16\"?>
<!-- pkgwatch-managed: schedule v1 every=24h offset=197m -->
<!-- Level 0 monitor: `pkgw schedule run` = sync-db, then a read-only scan. Generated; untested on real Windows. -->
<Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">
  <RegistrationInfo>
    <Source>pkgwatch</Source>
    <Description>pkgwatch scheduled monitor (read-only: sync-db, then scan)</Description>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>2025-01-05T03:17:00</StartBoundary>
      <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
      <RandomDelay>PT15M</RandomDelay>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
  </Triggers>
  <Principals>
    <Principal id=\"Author\">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
  </Settings>
  <Actions Context=\"Author\">
    <Exec>
      <Command>C:\\Program Files\\pkgw\\pkgw.exe</Command>
      <Arguments>schedule run --state-dir &quot;C:\\Users\\u\\AppData\\Local\\pkgwatch\\\\&quot;</Arguments>
    </Exec>
  </Actions>
</Task>
";
        assert_eq!(text(&g, 0), want);
        // On disk: UTF-16LE with BOM, and it round-trips through `decode`.
        assert_eq!(&g.files[0].bytes[..2], &[0xFF, 0xFE]);
        assert_eq!(decode(&g.files[0].bytes).as_deref(), Some(want));
        assert!(is_managed(want));
    }

    #[test]
    fn windows_other_cadences() {
        let t = generate(Platform::Windows, &win_spec(6, 125))
            .unwrap()
            .files[0]
            .text
            .clone();
        assert!(t.contains("<TimeTrigger>") && t.contains("<Interval>PT6H</Interval>"));
        assert!(t.contains("<StartBoundary>2025-01-05T02:05:00</StartBoundary>"));
        let t = generate(Platform::Windows, &win_spec(168, 2 * DAY_MIN + 600))
            .unwrap()
            .files[0]
            .text
            .clone();
        assert!(
            t.contains("<ScheduleByWeek>") && t.contains("<Tuesday />"),
            "{t}"
        );
        assert!(t.contains("<StartBoundary>2025-01-07T10:00:00</StartBoundary>"));
        let t = generate(Platform::Windows, &win_spec(100, 5000))
            .unwrap()
            .files[0]
            .text
            .clone();
        assert!(t.contains("<Interval>PT100H</Interval>"));
        assert!(
            t.contains("<StartBoundary>2025-01-08T11:20:00</StartBoundary>"),
            "{t}"
        );
    }

    #[test]
    fn hostile_paths_are_escaped_per_format() {
        let hostile = "/Users/a b/it's \"q\" & <x> 100% $HOME;`id`/pkgw";
        let s = Spec {
            exe: hostile.into(),
            state_dir: "/s\\t/$x%n".into(),
            every_hours: 24,
            offset_min: 0,
        };
        let plist = &generate(Platform::Launchd, &s).unwrap().files[0].text;
        assert!(plist.contains(
            "<string>/Users/a b/it&apos;s &quot;q&quot; &amp; &lt;x&gt; 100% $HOME;`id`/pkgw</string>"
        ));
        assert!(plist.contains("<string>/s\\t/$x%n/schedule.log</string>"));
        let svc = &generate(Platform::Systemd, &s).unwrap().files[0].text;
        assert!(
            svc.contains(
                "ExecStart=\"/Users/a b/it's \\\"q\\\" & <x> 100%% $$HOME;`id`/pkgw\" \"schedule\" \"run\" \"--state-dir\" \"/s\\\\t/$$x%%n\"\n"
            ),
            "{svc}"
        );
        // Exactly one ExecStart line: nothing can smuggle a new directive.
        assert_eq!(
            svc.lines().filter(|l| l.starts_with("ExecStart=")).count(),
            1
        );

        let w = Spec {
            exe: r"C:\a b\&<x>'\pkgw.exe".into(),
            state_dir: r"C:\st ate\".into(),
            every_hours: 24,
            offset_min: 0,
        };
        let xml = &generate(Platform::Windows, &w).unwrap().files[0].text;
        assert!(xml.contains(r"<Command>C:\a b\&amp;&lt;x&gt;&apos;\pkgw.exe</Command>"));
        assert!(xml.contains(r"--state-dir &quot;C:\st ate\\&quot;</Arguments>"));
    }

    #[test]
    fn hostile_paths_are_refused() {
        for bad in [
            "/a\nExecStartPre=/bin/sh",
            "/a\rb",
            "/a\u{1b}[2Kb",
            "/a\u{0}b",
            "/a\u{9b}b",
            "/a\u{202e}b",
            "/a\u{7f}b",
        ] {
            for p in [Platform::Launchd, Platform::Systemd] {
                let s = Spec {
                    exe: bad.into(),
                    ..spec(24, 0)
                };
                assert_eq!(
                    generate(p, &s).unwrap_err(),
                    GenError::Control {
                        what: "pkgw executable"
                    },
                    "{bad:?}"
                );
                let s = Spec {
                    state_dir: bad.into(),
                    ..spec(24, 0)
                };
                assert!(generate(p, &s).is_err());
            }
        }
        let rel = Spec {
            exe: "pkgw".into(),
            ..spec(24, 0)
        };
        assert!(matches!(
            generate(Platform::Systemd, &rel),
            Err(GenError::NotAbsolute { .. })
        ));
        for bad in [
            r"C:\a%PATH%\pkgw.exe",
            r#"C:\a"b\pkgw.exe"#,
            r"relative\pkgw.exe",
        ] {
            let s = Spec {
                exe: bad.into(),
                ..win_spec(24, 0)
            };
            assert!(generate(Platform::Windows, &s).is_err(), "{bad}");
        }
        let long = format!(r"C:\{}\pkgw.exe", "a".repeat(300));
        let s = Spec {
            exe: long,
            ..win_spec(24, 0)
        };
        assert!(matches!(
            generate(Platform::Windows, &s),
            Err(GenError::TooLong { .. })
        ));
        assert_eq!(
            generate(Platform::Systemd, &spec(0, 0)).unwrap_err(),
            GenError::Every
        );
        assert_eq!(
            generate(Platform::Systemd, &spec(169, 0)).unwrap_err(),
            GenError::Every
        );
    }

    #[test]
    fn windows_quoting_follows_msvc_rules() {
        assert_eq!(windows_quote_arg(r"C:\a b"), r#""C:\a b""#);
        assert_eq!(windows_quote_arg(r"C:\a\"), r#""C:\a\\""#);
        assert_eq!(windows_quote_arg(r"C:\a\\"), r#""C:\a\\\\""#);
        assert_eq!(windows_quote_arg(r"\\srv\share"), r#""\\srv\share""#);
    }

    #[test]
    fn marker_detection() {
        assert!(!is_managed("[Unit]\nDescription=someone else's unit\n"));
        assert!(!is_managed(
            "ExecStart=/bin/echo pkgwatch-managed: schedule v1\n"
        ));
        assert!(is_managed(
            "# pkgwatch-managed: schedule v1 every=1h offset=0m\n"
        ));
        assert_eq!(parse_marker("# pkgwatch-managed: schedule v1\n"), None);
        assert_eq!(decode(&[0xFF, 0xFE, 0x41]), None);
    }

    #[test]
    fn offsets_cover_every_cadence() {
        for every in MIN_EVERY_H..=MAX_EVERY_H {
            for offset in [0, 1, every * 60 - 1, every * 60 + 5] {
                for p in [Platform::Launchd, Platform::Systemd] {
                    let g = generate(p, &spec(every, offset)).unwrap();
                    let (e, o) = parse_marker(&g.files[0].text).unwrap();
                    assert_eq!(e, every);
                    assert!(o < every * 60);
                }
                generate(Platform::Windows, &win_spec(every, offset)).unwrap();
            }
        }
    }
}
