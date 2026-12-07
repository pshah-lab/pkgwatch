//! OSV record → [`Advisory`]. Only `affected[]` entries for supported ecosystems are kept;
//! ids are validated before they are ever used in a URL or a DB key.
//!
//! Fields relied on (OSV schema, https://ossf.github.io/osv-schema/, checked 2026-12-07 at
//! v1.9.3): `id` (`<DB>-<ENTRYID>`, charset `^[a-zA-Z0-9:_.-]+$`), `modified` (RFC 3339 UTC),
//! `withdrawn` (absent = not withdrawn), `aliases`, `affected[].package.{ecosystem,name}`
//! (`npm`, `PyPI`; PyPI names are PEP 503-normalized), `affected[].ranges[].{type,events}`
//! (`SEMVER`/`ECOSYSTEM`/`GIT`; `introduced`/`fixed`/`last_affected`/`limit`, `"0"` = before
//! everything) and `affected[].versions` (affected if listed or inside any range).

use pkgw_model::*;
use pkgw_versions::{Event, OsvRange, RangeType};
use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

#[derive(Deserialize)]
struct RawRecord {
    id: String,
    modified: String,
    #[serde(default)]
    withdrawn: Option<String>,
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    summary: Option<String>,
    #[serde(default)]
    details: Option<String>,
    #[serde(default)]
    severity: Vec<SeverityVector>,
    #[serde(default)]
    affected: Vec<RawAffected>,
}

#[derive(Deserialize)]
struct RawAffected {
    package: Option<RawPkg>,
    #[serde(default)]
    ranges: Vec<RawRange>,
    #[serde(default)]
    versions: Vec<String>,
    #[serde(default)]
    severity: Vec<SeverityVector>,
}

#[derive(Deserialize)]
struct RawPkg {
    name: String,
    ecosystem: String,
}

#[derive(Deserialize)]
struct RawRange {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    events: Vec<serde_json::Map<String, serde_json::Value>>,
}

/// OSV ids are `PREFIX-rest` with a conservative character set.
pub fn valid_id(id: &str) -> bool {
    let ok_chars = id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'));
    ok_chars
        && id.len() <= 128
        && id.contains('-')
        && !id.starts_with(['-', '.'])
        && !id.contains("..")
}

pub fn parse_time(s: &str) -> Option<OffsetDateTime> {
    OffsetDateTime::parse(s, &Rfc3339).ok()
}

pub fn parse_record(json: &str) -> Result<Advisory, String> {
    let r: RawRecord = serde_json::from_str(json).map_err(|e| e.to_string())?;
    if !valid_id(&r.id) {
        return Err("invalid advisory id".into());
    }
    let modified = parse_time(&r.modified).ok_or("invalid modified timestamp")?;
    let mut severity = r.severity;
    let mut affected = Vec::new();
    for a in r.affected {
        let Some(pkg) = a.package else { continue };
        let Some(eco) = Ecosystem::from_osv(&pkg.ecosystem) else {
            continue;
        };
        severity.extend(a.severity);
        let ranges = a
            .ranges
            .into_iter()
            .filter_map(|rr| {
                let kind = match rr.kind.as_str() {
                    "ECOSYSTEM" => RangeType::Ecosystem,
                    "SEMVER" => RangeType::Semver,
                    _ => return None, // GIT and unknown types can't be evaluated against registry versions
                };
                let events = rr
                    .events
                    .into_iter()
                    .filter_map(|m| {
                        let (k, v) = m.into_iter().next()?;
                        let v = v.as_str()?.to_owned();
                        Some(match k.as_str() {
                            "introduced" => Event::Introduced(v),
                            "fixed" => Event::Fixed(v),
                            "last_affected" => Event::LastAffected(v),
                            "limit" => Event::Limit(v),
                            _ => return None,
                        })
                    })
                    .collect();
                Some(OsvRange { kind, events })
            })
            .collect();
        affected.push(AffectedPackage {
            ecosystem: eco,
            normalized: pkgw_versions::normalize_name(eco, &pkg.name).into(),
            name: pkg.name.into(),
            ranges,
            versions: a.versions,
        });
    }
    let summary = r.summary.filter(|s| !s.trim().is_empty()).or_else(|| {
        r.details.map(|d| {
            d.lines()
                .map(str::trim)
                .find(|l| !l.is_empty() && !l.starts_with("---"))
                .unwrap_or("")
                .chars()
                .take(200)
                .collect()
        })
    });
    Ok(Advisory {
        id: r.id,
        modified,
        withdrawn: r.withdrawn.is_some(),
        aliases: r.aliases.into_iter().filter(|a| valid_id(a)).collect(),
        summary: Untrusted::new(summary.unwrap_or_default()),
        severity,
        affected,
    })
}

/// Affected entries of this advisory that name exactly this package.
pub fn entries_for<'a>(
    adv: &'a Advisory,
    eco: Ecosystem,
    normalized: &str,
) -> impl Iterator<Item = &'a AffectedPackage> {
    adv.affected
        .iter()
        .filter(move |a| a.ecosystem == eco && a.normalized.as_logic_str() == normalized)
}
