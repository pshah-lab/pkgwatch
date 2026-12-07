//! Read-only health check. Opens no network connections and runs no programs.

use anyhow::Result;
use pkgw_discovery::{HostContext, globals};
use pkgw_store::Store;
use serde::Serialize;

use crate::output::{Out, safe};
use crate::{exit, paths};

#[derive(Serialize)]
struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
}

#[derive(Serialize)]
struct Location {
    manager: &'static str,
    path: String,
    present: bool,
}

#[derive(Serialize)]
struct Data {
    checks: Vec<Check>,
    locations: Vec<Location>,
    invariants: &'static [&'static str],
}

const INVARIANTS: &[&str] = &[
    "Discovery is static: no package manager, interpreter or lifecycle script is ever executed.",
    "pnpm's content-addressable store is never treated as installed packages.",
    "Private-registry and non-registry packages are never sent to OSV.",
    "Network/API failures are reported as UNSCANNED, never as clean.",
    "--offline never constructs an HTTP client.",
    "This build never modifies anything (permission Level 0).",
];

pub fn run(out: &Out) -> Result<u8> {
    let mut checks = Vec::new();
    let state = paths::state_dir()?;
    let store = match Store::open(&state) {
        Ok(s) => {
            checks.push(Check {
                name: "state",
                ok: true,
                detail: format!("{} (private)", state.display()),
            });
            Some(s)
        }
        Err(e) => {
            checks.push(Check {
                name: "state",
                ok: false,
                detail: e.to_string(),
            });
            None
        }
    };
    if let Some(s) = &store {
        checks.push(Check {
            name: "schema",
            ok: true,
            detail: format!("version {}", s.schema_version()?),
        });
        let now = pkgw_store::now_ms();
        for feed in ["kev", "epss"] {
            let st = s.sync_state(feed)?;
            let (ok, detail) = match &st {
                Some(x) => {
                    let age = x.last_success.map(|t| (now - t) / 86_400_000).unwrap_or(-1);
                    (
                        age >= 0 && age * 86_400_000 <= super::STALE_FEED_MS,
                        format!(
                            "synced {age} day(s) ago{}",
                            x.model_version
                                .as_ref()
                                .map(|m| format!(", model {m}"))
                                .unwrap_or_default()
                        ),
                    )
                }
                None => (false, "never synced — run `pkgw sync-db`".into()),
            };
            checks.push(Check {
                name: if feed == "kev" {
                    "feed:kev"
                } else {
                    "feed:epss"
                },
                ok,
                detail,
            });
        }
        // The offline OSV database is optional (online scans don't need it): never synced is
        // fine, a stale one is not.
        for d in super::osv_db_status(s)? {
            checks.push(Check {
                name: if d.ecosystem == "npm" {
                    "feed:osv:npm"
                } else {
                    "feed:osv:PyPI"
                },
                ok: !d.stale,
                detail: match d.age_days {
                    Some(age) => format!("offline database synced {age} day(s) ago"),
                    None => "offline database not synced (only `scan --offline` needs it)".into(),
                },
            });
        }
        match s.latest_finished_scan()? {
            Some(sc) => checks.push(Check {
                name: "last_scan",
                ok: sc.outcome.as_deref() == Some("complete"),
                detail: format!(
                    "#{} {} ({})",
                    sc.id,
                    sc.outcome.unwrap_or_default(),
                    sc.mode
                ),
            }),
            None => checks.push(Check {
                name: "last_scan",
                ok: false,
                detail: "no scan yet".into(),
            }),
        }
    }
    // Running under `uv run`/`uvx`: harmless for us — pkgw never invokes `uv cache` (decision D14).
    let under_uv = std::env::var_os("UV").is_some();
    checks.push(Check {
        name: "uv_parent",
        ok: true,
        detail: if under_uv {
            "launched by uv; pkgw never calls `uv cache` (no lock contention)".into()
        } else {
            "not launched by uv".into()
        },
    });

    let ctx = HostContext::from_process(paths::home_dir()?);
    let locations = vec![
        ("pnpm", globals::pnpm_home(&ctx)),
        ("uv tools", globals::uv_tool_dir(&ctx)),
        ("uv pythons", globals::uv_python_dir(&ctx)),
    ]
    .into_iter()
    .map(|(m, p)| Location {
        manager: m,
        present: p.is_dir(),
        path: p.to_string_lossy().into_owned(),
    })
    .collect::<Vec<_>>();

    let all_ok = checks.iter().all(|c| c.ok);
    if out.json {
        out.emit_json(
            "doctor",
            Data {
                checks,
                locations,
                invariants: INVARIANTS,
            },
            &[],
        )?;
    } else {
        for c in &checks {
            out.line(&format!(
                "{} {:<10} {}",
                if c.ok {
                    out.paint("ok ", "32")
                } else {
                    out.paint("!! ", "33")
                },
                c.name,
                safe(&c.detail)
            ));
        }
        for l in &locations {
            out.line(&format!(
                "   {:<10} {} {}",
                l.manager,
                safe(&l.path),
                if l.present { "" } else { "(not present)" }
            ));
        }
        out.line("");
        for i in INVARIANTS {
            out.line(&format!("   • {i}"));
        }
    }
    Ok(if all_ok { exit::OK } else { exit::INCOMPLETE })
}
