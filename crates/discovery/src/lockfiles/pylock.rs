//! PEP 751 `pylock.toml` / `pylock.<name>.toml`.

use pkgw_model::*;

use super::pypi_origin_from_index;

pub fn parse(text: &str) -> Result<Vec<(PackageKey, Relation, RegistryOrigin, String)>, String> {
    let doc: toml::Table = text.parse().map_err(|e: toml::de::Error| e.to_string())?;
    let empty = Vec::new();
    let mut out = Vec::new();
    for p in doc
        .get("packages")
        .and_then(toml::Value::as_array)
        .unwrap_or(&empty)
    {
        let name = p.get("name").and_then(toml::Value::as_str);
        let version = p.get("version").and_then(toml::Value::as_str);
        let (Some(name), Some(version)) = (name, version) else {
            continue;
        };
        let origin =
            if p.get("vcs").is_some() || p.get("directory").is_some() || p.get("archive").is_some()
            {
                RegistryOrigin::Private {
                    rule: Untrusted::new("non-index source".into()),
                }
            } else if let Some(idx) = p.get("index").and_then(toml::Value::as_str) {
                pypi_origin_from_index(idx)
            } else {
                RegistryOrigin::Unknown
            };
        out.push((
            PackageKey::new(Ecosystem::PyPI, name, version),
            Relation::Unknown,
            origin,
            format!("{name}=={version}"),
        ));
    }
    Ok(out)
}
