use anyhow::{Context, Result};
use pkgw_model::*;
use pkgw_store::Store;
use serde::Serialize;

use super::render::{FindingOut, INCIDENT_CHECKLIST, finding_out, print_findings};
use crate::output::Out;
use crate::{FindingsArgs, exit, paths};

#[derive(Serialize)]
struct Data<'a> {
    scan_id: i64,
    #[serde(with = "time::serde::rfc3339")]
    scanned_at: time::OffsetDateTime,
    mode: String,
    outcome: Option<String>,
    tier_filter: Option<u8>,
    findings: Vec<FindingOut<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    incident_checklist: Option<&'static [&'static str]>,
}

pub fn run(a: &FindingsArgs, out: &Out) -> Result<u8> {
    let store = Store::open(&paths::state_dir()?).context("opening state")?;
    let Some(scan) = store.latest_finished_scan()? else {
        anyhow::bail!("no completed scan yet — run `pkgw scan` first");
    };
    let findings = store.load_findings(scan.id, a.tier)?;
    let envs = store.load_environments(scan.id)?;
    let mut warnings = Vec::new();
    super::feed_warnings(&store, &mut warnings)?;
    let has_malware = findings.iter().any(|f| f.tier == Tier::T0Malware);
    if out.json {
        let data = Data {
            scan_id: scan.id,
            scanned_at: pkgw_store::ms_to_time(scan.started_at),
            mode: scan.mode.clone(),
            outcome: scan.outcome.clone(),
            tier_filter: a.tier,
            findings: findings.iter().map(|f| finding_out(f, &envs)).collect(),
            incident_checklist: has_malware.then_some(INCIDENT_CHECKLIST),
        };
        out.emit_json("findings", data, &warnings)?;
    } else {
        for w in &warnings {
            out.warn(w);
        }
        out.line(&format!(
            "{} finding(s) from scan #{} ({}).",
            findings.len(),
            scan.id,
            scan.mode
        ));
        print_findings(out, &findings, &envs);
    }
    Ok(if findings.is_empty() {
        exit::OK
    } else {
        exit::FINDINGS
    })
}
