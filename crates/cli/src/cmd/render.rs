//! Human rendering + JSON DTOs for findings. All untrusted text passes through the sanitizer.

use pkgw_model::*;
use serde::Serialize;

use crate::output::{Out, safe};

/// Shared with the TUI; defined next to the planner that blocks Tier 0.
pub use pkgw_remediate::plan::INCIDENT_CHECKLIST;

#[derive(Serialize)]
pub struct Display {
    pub package: String,
    pub summary: String,
    pub location: String,
}

#[derive(Serialize)]
pub struct FindingOut<'a> {
    #[serde(flatten)]
    pub finding: &'a Finding,
    /// Sanitized, terminal-safe renderings of the untrusted fields above (decision D9).
    pub display: Display,
}

pub fn finding_out<'a>(f: &'a Finding, envs: &[Environment]) -> FindingOut<'a> {
    FindingOut {
        finding: f,
        display: Display {
            package: format!(
                "{}@{}",
                f.package.key.name.render(),
                f.package.key.version.render()
            ),
            summary: f.group.summary.render().into_owned(),
            location: env_label(&f.package.env, envs),
        },
    }
}

pub fn env_label(id: &EnvId, envs: &[Environment]) -> String {
    match envs.iter().find(|e| &e.id == id) {
        Some(e) => {
            let mut path = e.path.render().into_owned();
            if let Some(home) = dirs::home_dir() {
                let h = home.to_string_lossy();
                if let Some(rest) = path.strip_prefix(h.as_ref()) {
                    path = format!("~{rest}");
                }
            }
            let extra = match &e.kind {
                EnvKind::NpmGlobal { runtime, active } => format!(
                    " [{}{}]",
                    runtime
                        .version
                        .as_ref()
                        .map(|v| v.render().into_owned())
                        .unwrap_or_else(|| "system".into()),
                    if *active { ", active" } else { ", inactive" }
                ),
                _ => String::new(),
            };
            format!("{path} ({}{extra})", e.kind.tag())
        }
        None => format!("env {}", id.0),
    }
}

fn fix_text(f: &FixAssessment) -> String {
    match f {
        FixAssessment::Fixed {
            version,
            chain_checked: true,
        } => format!("fix: {} (re-checked)", safe(version)),
        FixAssessment::Fixed {
            version,
            chain_checked: false,
        } => format!("fix: {} (not re-checked)", safe(version)),
        FixAssessment::FixedAfterChain {
            first_fix,
            version: Some(v),
            ..
        } => {
            format!(
                "fix: {} ({} is itself vulnerable)",
                safe(v),
                safe(first_fix)
            )
        }
        FixAssessment::FixedAfterChain {
            first_fix,
            version: None,
            ..
        } => {
            format!(
                "no clean fix found ({} is itself vulnerable)",
                safe(first_fix)
            )
        }
        FixAssessment::NoFix => "no fixed version".into(),
        FixAssessment::Unknown => "fix unknown".into(),
    }
}

pub fn print_findings(out: &Out, findings: &[Finding], envs: &[Environment]) {
    for f in findings {
        let rel = match &f.package.relation {
            Relation::Direct => "direct",
            Relation::GlobalTool => "global tool",
            Relation::Transitive { .. } => "transitive",
            Relation::Unknown => "relation unknown",
        };
        let others: Vec<String> = f
            .group
            .ids
            .iter()
            .filter(|i| **i != f.group.canonical)
            .map(|i| safe(i))
            .collect();
        out.line(&format!(
            "{}  {}@{}  {}{}  {}  [{}]",
            out.tier_badge(f.tier),
            f.package.key.name.render(),
            f.package.key.version.render(),
            safe(&f.group.canonical),
            if others.is_empty() {
                String::new()
            } else {
                format!(" ({})", others.join(", "))
            },
            fix_text(&f.fix),
            rel
        ));
        let mut sig = Vec::new();
        if let Some(k) = &f.signals.kev {
            sig.push(format!("KEV since {}", safe(&k.date_added)));
        }
        if let Some(e) = &f.signals.epss {
            sig.push(format!(
                "EPSS {:.3} ({})",
                e.probability,
                safe(&e.model_version)
            ));
        }
        if let Some(c) = &f.signals.cvss {
            sig.push(format!("CVSS {:.1}", c.base_score));
        }
        let summary: String = f.group.summary.render().chars().take(110).collect();
        out.line(&format!(
            "    {}{}",
            summary,
            if sig.is_empty() {
                String::new()
            } else {
                format!("  — {}", sig.join(" · "))
            }
        ));
        out.line(&format!("    in {}", env_label(&f.package.env, envs)));
        if let Relation::Transitive { paths } = &f.package.relation
            && let Some(p) = paths.first()
            && !p.is_empty()
        {
            let chain: Vec<String> = p.iter().map(|l| l.name.render().into_owned()).collect();
            out.line(&format!("    via {}", chain.join(" → ")));
        }
    }
    if findings.iter().any(|f| f.tier == Tier::T0Malware) {
        out.line("");
        out.line(&out.paint("MALWARE INCIDENT — isolation checklist:", "97;41;1"));
        for (i, step) in INCIDENT_CHECKLIST.iter().enumerate() {
            out.line(&format!("  {}. {step}", i + 1));
        }
    }
}
