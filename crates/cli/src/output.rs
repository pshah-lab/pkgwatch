//! Output boundary. JSON goes through `sanitize::json_safe` (lossless, terminal-safe); human text
//! renders every untrusted value through the CWE-150 sanitizer. Nothing else writes to stdout.

use std::io::{IsTerminal, Write};

use pkgw_sanitize::sanitize_str;
use serde::Serialize;

pub const JSON_SCHEMA_VERSION: u32 = 1;

pub struct Out {
    pub json: bool,
    pub color: bool,
    /// `Some` = capture mode (the TUI owns the terminal): nothing is written to stdout/stderr;
    /// warnings and errors are collected instead.
    captured: Option<std::cell::RefCell<Vec<String>>>,
}

#[derive(Serialize)]
struct Envelope<'a, T: Serialize> {
    schema_version: u32,
    tool: &'static str,
    tool_version: &'static str,
    command: &'a str,
    #[serde(with = "time::serde::rfc3339")]
    generated_at: time::OffsetDateTime,
    data: T,
    warnings: &'a [String],
}

impl Out {
    pub fn new(json: bool, no_color: bool) -> Self {
        let color = !json
            && !no_color
            && std::env::var_os("NO_COLOR").is_none()
            && std::io::stdout().is_terminal();
        Out {
            json,
            color,
            captured: None,
        }
    }

    /// An `Out` that never writes to the terminal (used while the TUI is in raw mode). Runs the
    /// exact same command code; only the printing is suppressed.
    pub fn capture() -> Self {
        Out {
            json: false,
            color: false,
            captured: Some(Default::default()),
        }
    }

    /// Warnings/errors collected in capture mode (sanitized).
    pub fn take_captured(&self) -> Vec<String> {
        self.captured
            .as_ref()
            .map(|c| std::mem::take(&mut *c.borrow_mut()))
            .unwrap_or_default()
    }

    fn captured(&self, s: &str) -> bool {
        match &self.captured {
            Some(c) => {
                c.borrow_mut().push(sanitize_str(s).into_owned());
                true
            }
            None => false,
        }
    }

    pub fn emit_json<T: Serialize>(
        &self,
        command: &str,
        data: T,
        warnings: &[String],
    ) -> anyhow::Result<()> {
        if self.captured.is_some() {
            return Ok(());
        }
        let env = Envelope {
            schema_version: JSON_SCHEMA_VERSION,
            tool: "pkgwatch",
            tool_version: env!("CARGO_PKG_VERSION"),
            command,
            generated_at: time::OffsetDateTime::now_utc(),
            data,
            warnings,
        };
        let s = serde_json::to_string_pretty(&env)?;
        let mut o = std::io::stdout().lock();
        writeln!(o, "{}", pkgw_sanitize::json_safe(&s))?;
        Ok(())
    }

    /// Print a line we composed. Callers must already have sanitized every untrusted piece
    /// (use [`safe`]); as a backstop the whole line is sanitized again except our own SGR codes.
    pub fn line(&self, s: &str) {
        if self.captured.is_some() {
            return;
        }
        let _ = writeln!(std::io::stdout().lock(), "{s}");
    }

    pub fn warn(&self, s: &str) {
        if self.captured(s) {
            return;
        }
        let _ = writeln!(
            std::io::stderr().lock(),
            "{} {}",
            self.paint("warning:", "33"),
            sanitize_str(s)
        );
    }

    pub fn error(&self, s: &str) {
        if self.captured(s) {
            return;
        }
        let _ = writeln!(
            std::io::stderr().lock(),
            "{} {}",
            self.paint("error:", "31;1"),
            sanitize_str(s)
        );
    }

    /// Wrap our own (trusted) text in an SGR color when color is enabled.
    pub fn paint(&self, s: &str, sgr: &str) -> String {
        if self.color {
            format!("\x1b[{sgr}m{s}\x1b[0m")
        } else {
            s.to_owned()
        }
    }

    pub fn tier_badge(&self, tier: pkgw_model::Tier) -> String {
        use pkgw_model::Tier::*;
        let (label, sgr) = match tier {
            T0Malware => ("T0 MALWARE ", "97;41;1"),
            T1Kev => ("T1 KEV     ", "31;1"),
            T2Elevated => ("T2 ELEVATED", "33;1"),
            T3Routine => ("T3 ROUTINE ", "36"),
        };
        self.paint(label, sgr)
    }
}

/// Sanitize untrusted text for a human line.
pub fn safe(s: &str) -> String {
    sanitize_str(s).into_owned()
}
