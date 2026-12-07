//! Preview-able, minimal text edits for ladder step 3 (scoped overrides) and pip pins.
//!
//! Edits are surgical text insertions, not re-serialisation: key order, indentation and comments of
//! the user's file are kept, so the diff shows only the new entry. Every result is re-parsed and
//! checked to contain exactly the intended value before it is accepted; anything ambiguous (an
//! existing conflicting entry, an unusual layout) is an error and the ladder defers instead.

use pkgw_model::Ecosystem;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EditError {
    #[error("the file is not valid {0}")]
    Unparseable(&'static str),
    #[error("an entry for this package already exists ({0}); merge it by hand")]
    Conflict(String),
    #[error("unsupported layout: {0}")]
    Layout(&'static str),
    #[error("the edited file did not contain the intended value")]
    Verify,
}

// ───────────────────────── minimal JSON span scanner ─────────────────────────

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && b[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

fn string_end(b: &[u8], i: usize) -> Option<usize> {
    // b[i] == '"'; returns index after the closing quote.
    let mut j = i + 1;
    while j < b.len() {
        match b[j] {
            b'\\' => j += 2,
            b'"' => return Some(j + 1),
            _ => j += 1,
        }
    }
    None
}

fn value_end(b: &[u8], i: usize) -> Option<usize> {
    match *b.get(i)? {
        b'"' => string_end(b, i),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            while j < b.len() {
                match b[j] {
                    b'"' => {
                        j = string_end(b, j)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(j + 1);
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            None
        }
        _ => {
            let mut j = i;
            while j < b.len() && !matches!(b[j], b',' | b'}' | b']') && !b[j].is_ascii_whitespace()
            {
                j += 1;
            }
            Some(j)
        }
    }
}

struct Member {
    key: String,
    key_start: usize,
    value_start: usize,
    value_end: usize,
}

/// Members of the object whose `{` is at `open`, and the index of its `}`.
fn members(text: &str, open: usize) -> Option<(Vec<Member>, usize)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = skip_ws(b, open + 1);
    if b.get(i) == Some(&b'}') {
        return Some((out, i));
    }
    loop {
        if b.get(i) != Some(&b'"') {
            return None;
        }
        let ks = i;
        let ke = string_end(b, i)?;
        let key: String = serde_json::from_str(&text[i..ke]).ok()?;
        i = skip_ws(b, ke);
        if b.get(i) != Some(&b':') {
            return None;
        }
        let vs = skip_ws(b, i + 1);
        let ve = value_end(b, vs)?;
        out.push(Member {
            key,
            key_start: ks,
            value_start: vs,
            value_end: ve,
        });
        i = skip_ws(b, ve);
        match b.get(i) {
            Some(b',') => i = skip_ws(b, i + 1),
            Some(b'}') => return Some((out, i)),
            _ => return None,
        }
    }
}

fn indent_of_line_at(text: &str, idx: usize) -> String {
    let line_start = text[..idx].rfind('\n').map_or(0, |p| p + 1);
    text[line_start..]
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .collect()
}

/// Insert `"key": value_json` as the first member of the object whose `{` is at `open`.
fn insert_first(text: &str, open: usize, key: &str, value_json: &str) -> Option<String> {
    let (ms, close) = members(text, open)?;
    let k = serde_json::to_string(key).ok()?;
    let outer = indent_of_line_at(text, open);
    let inner = match ms.first() {
        Some(m) if text[open..m.key_start].contains('\n') => indent_of_line_at(text, m.key_start),
        _ => format!("{outer}  "),
    };
    let mut s = String::with_capacity(text.len() + 64);
    s.push_str(&text[..=open]);
    if ms.is_empty() {
        s.push_str(&format!("\n{inner}{k}: {value_json}\n{outer}"));
        s.push_str(&text[close..]);
    } else {
        s.push_str(&format!("\n{inner}{k}: {value_json},"));
        s.push_str(&text[open + 1..]);
    }
    Some(s)
}

fn get_path<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(v, |acc, k| acc.get(*k))
}

fn object_open(text: &str, path: &[&str]) -> Option<usize> {
    let b = text.as_bytes();
    let mut open = skip_ws(b, 0);
    if b.get(open) != Some(&b'{') {
        return None;
    }
    for k in path {
        let (ms, _) = members(text, open)?;
        let m = ms.into_iter().find(|m| m.key == *k)?;
        if b.get(m.value_start) != Some(&b'{') {
            return None;
        }
        open = m.value_start;
    }
    Some(open)
}

fn verify_json(new: &str, path: &[&str], expected: &str) -> Result<String, EditError> {
    let v: Value = serde_json::from_str(new).map_err(|_| EditError::Verify)?;
    match get_path(&v, path).and_then(Value::as_str) {
        Some(s) if s == expected => Ok(new.to_owned()),
        _ => Err(EditError::Verify),
    }
}

/// npm parent-scoped override: `"overrides": { "<parent>": { "<child>": "<version>" } }`
/// (npm docs: an object keyed by the parent overrides the child only beneath that parent).
pub fn npm_override(
    package_json: &str,
    parent: &str,
    child: &str,
    version: &str,
) -> Result<String, EditError> {
    let v: Value =
        serde_json::from_str(package_json).map_err(|_| EditError::Unparseable("JSON"))?;
    if !v.is_object() {
        return Err(EditError::Unparseable("JSON"));
    }
    let child_json = serde_json::to_string(version).map_err(|_| EditError::Verify)?;
    let new = match v.get("overrides") {
        None => {
            let root =
                object_open(package_json, &[]).ok_or(EditError::Layout("package.json root"))?;
            let inner = format!(
                "{{ {}: {{ {}: {child_json} }} }}",
                serde_json::to_string(parent).map_err(|_| EditError::Verify)?,
                serde_json::to_string(child).map_err(|_| EditError::Verify)?
            );
            let (ms, close) =
                members(package_json, root).ok_or(EditError::Layout("package.json root"))?;
            let key = "\"overrides\"";
            match ms.last() {
                None => insert_first(package_json, root, "overrides", &inner)
                    .ok_or(EditError::Layout("package.json root"))?,
                Some(last) => {
                    let ind = indent_of_line_at(package_json, last.key_start);
                    let nl = if package_json[root..close].contains('\n') {
                        "\n"
                    } else {
                        " "
                    };
                    format!(
                        "{},{nl}{ind}{key}: {inner}{}",
                        &package_json[..last.value_end],
                        &package_json[last.value_end..]
                    )
                }
            }
        }
        Some(Value::Object(o)) => match o.get(parent) {
            None => {
                let open = object_open(package_json, &["overrides"])
                    .ok_or(EditError::Layout("overrides"))?;
                let inner = format!(
                    "{{ {}: {child_json} }}",
                    serde_json::to_string(child).map_err(|_| EditError::Verify)?
                );
                insert_first(package_json, open, parent, &inner)
                    .ok_or(EditError::Layout("overrides"))?
            }
            Some(Value::Object(po)) if !po.contains_key(child) => {
                let open = object_open(package_json, &["overrides", parent])
                    .ok_or(EditError::Layout("overrides"))?;
                insert_first(package_json, open, child, &child_json)
                    .ok_or(EditError::Layout("overrides"))?
            }
            Some(_) => return Err(EditError::Conflict(format!("overrides.{parent}"))),
        },
        Some(_) => return Err(EditError::Layout("overrides is not an object")),
    };
    verify_json(&new, &["overrides", parent, child], version)
}

/// pnpm parent-scoped override `"<parent>><child>": "<version>"` in `package.json`'s
/// `pnpm.overrides`. Only used when that object already exists: newer pnpm releases read overrides
/// from `pnpm-workspace.yaml` instead, so the presence of the field is our evidence that this
/// project's pnpm reads it (TODO(V7): version-gate once verified).
pub fn pnpm_override(
    package_json: &str,
    parent: &str,
    child: &str,
    version: &str,
) -> Result<String, EditError> {
    let v: Value =
        serde_json::from_str(package_json).map_err(|_| EditError::Unparseable("JSON"))?;
    let key = format!("{parent}>{child}");
    match get_path(&v, &["pnpm", "overrides"]) {
        Some(Value::Object(o)) => {
            if o.contains_key(&key) || o.contains_key(child) {
                return Err(EditError::Conflict(format!("pnpm.overrides.{key}")));
            }
        }
        _ => {
            return Err(EditError::Layout(
                "package.json has no pnpm.overrides object",
            ));
        }
    }
    let open = object_open(package_json, &["pnpm", "overrides"])
        .ok_or(EditError::Layout("pnpm.overrides"))?;
    let val = serde_json::to_string(version).map_err(|_| EditError::Verify)?;
    let new =
        insert_first(package_json, open, &key, &val).ok_or(EditError::Layout("pnpm.overrides"))?;
    verify_json(&new, &["pnpm", "overrides", &key], version)
}

/// Keep only characters that are safe inside a one-line TOML comment.
pub fn comment_safe(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ' ' | ',' | '.'))
        .take(200)
        .collect()
}

/// Add `"<requirement>",  # <comment>` to `[tool.uv] <key>` (`constraint-dependencies` or
/// `override-dependencies`) in a `pyproject.toml`.
pub fn uv_dependency_entry(
    pyproject: &str,
    key: &str,
    child: &str,
    requirement: &str,
    comment: &str,
) -> Result<String, EditError> {
    let doc: toml::Table = pyproject
        .parse()
        .map_err(|_| EditError::Unparseable("TOML"))?;
    let norm = pkgw_versions::normalize_name(Ecosystem::PyPI, child);
    let existing = doc
        .get("tool")
        .and_then(|t| t.get("uv"))
        .and_then(|u| u.get(key));
    if let Some(arr) = existing {
        let arr = arr.as_array().ok_or(EditError::Layout("not an array"))?;
        for e in arr.iter().filter_map(toml::Value::as_str) {
            let name: String = e
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                .collect();
            if pkgw_versions::normalize_name(Ecosystem::PyPI, &name) == norm {
                return Err(EditError::Conflict(format!("tool.uv.{key}: {e}")));
            }
        }
    }
    let entry = format!(
        "    {}, # {}",
        toml::Value::String(requirement.to_owned()),
        comment_safe(comment)
    );
    let lines: Vec<&str> = pyproject.split_inclusive('\n').collect();
    let header = lines.iter().position(|l| l.trim() == "[tool.uv]");
    let mut out = String::with_capacity(pyproject.len() + 128);
    match header {
        None => {
            if doc.get("tool").and_then(|t| t.get("uv")).is_some() {
                return Err(EditError::Layout("tool.uv is not a [tool.uv] table header"));
            }
            out.push_str(pyproject);
            if !pyproject.is_empty() && !pyproject.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(&format!("\n[tool.uv]\n{key} = [\n{entry}\n]\n"));
        }
        Some(h) => {
            let end = lines[h + 1..]
                .iter()
                .position(|l| l.trim_start().starts_with('['))
                .map_or(lines.len(), |p| h + 1 + p);
            let key_line = (h + 1..end).find(|&i| {
                let t = lines[i].trim_start();
                t.strip_prefix(key)
                    .is_some_and(|r| r.trim_start().starts_with('='))
            });
            match key_line {
                Some(i) => {
                    let l = lines[i];
                    let eq = l.find('=').ok_or(EditError::Layout(key_static(key)))?;
                    let br = l[eq..]
                        .find('[')
                        .map(|p| eq + p)
                        .ok_or(EditError::Layout("array does not start on the key's line"))?;
                    for x in &lines[..i] {
                        out.push_str(x);
                    }
                    out.push_str(&l[..=br]);
                    out.push('\n');
                    out.push_str(&entry);
                    out.push('\n');
                    let rest = l[br + 1..].trim_start_matches([' ', '\t']);
                    out.push_str(rest.strip_prefix('\n').unwrap_or(rest));
                    for x in &lines[i + 1..] {
                        out.push_str(x);
                    }
                }
                None => {
                    for x in &lines[..=h] {
                        out.push_str(x);
                    }
                    if !lines[h].ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str(&format!("{key} = [\n{entry}\n]\n"));
                    for x in &lines[h + 1..] {
                        out.push_str(x);
                    }
                }
            }
        }
    }
    let check: toml::Table = out.parse().map_err(|_| EditError::Verify)?;
    let ok = check
        .get("tool")
        .and_then(|t| t.get("uv"))
        .and_then(|u| u.get(key))
        .and_then(toml::Value::as_array)
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(requirement)));
    if ok { Ok(out) } else { Err(EditError::Verify) }
}

fn key_static(key: &str) -> &'static str {
    if key == "override-dependencies" {
        "override-dependencies"
    } else {
        "constraint-dependencies"
    }
}

/// Replace the exact pin `name==from` with `name==to` in a requirements file. Exactly one line
/// must match (comparing PEP 503-normalised names, extras and markers allowed).
pub fn requirements_pin(text: &str, name: &str, from: &str, to: &str) -> Result<String, EditError> {
    let norm = pkgw_versions::normalize_name(Ecosystem::PyPI, name);
    let mut hit: Option<(usize, usize, usize)> = None; // (line start, version start, version end)
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let body = line.split('#').next().unwrap_or("");
        let n: String = body
            .trim_start()
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            .collect();
        if !n.is_empty() && pkgw_versions::normalize_name(Ecosystem::PyPI, &n) == norm {
            if body.contains("--hash") {
                return Err(EditError::Layout("hashed requirement"));
            }
            let Some(p) = body.find("==") else {
                return Err(EditError::Layout("requirement is not an exact == pin"));
            };
            let vs = p + 2;
            let vlen = body[vs..]
                .trim_start()
                .chars()
                .take_while(|c| !c.is_whitespace() && *c != ';' && *c != ',')
                .map(char::len_utf8)
                .sum::<usize>();
            let lead = body[vs..].len() - body[vs..].trim_start().len();
            if body[vs + lead..vs + lead + vlen] != *from {
                return Err(EditError::Conflict(format!(
                    "pinned to a different version than {from}"
                )));
            }
            if hit.is_some() {
                return Err(EditError::Conflict("listed more than once".into()));
            }
            hit = Some((offset, offset + vs + lead, offset + vs + lead + vlen));
        }
        offset += line.len();
    }
    let (_, a, b) = hit.ok_or(EditError::Layout("no matching requirement line"))?;
    Ok(format!("{}{to}{}", &text[..a], &text[b..]))
}

/// A compact line diff (common prefix/suffix trimmed, two lines of context). Untrusted content:
/// callers render it through `pkgw_sanitize`.
pub fn preview_diff(label: &str, old: &str, new: &str) -> String {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let pre = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let suf = a[pre..]
        .iter()
        .rev()
        .zip(b[pre..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let mut out = format!("--- {label}\n+++ {label}\n");
    let ctx_start = pre.saturating_sub(2);
    for l in &a[ctx_start..pre] {
        out.push_str(&format!(" {l}\n"));
    }
    for l in &a[pre..a.len() - suf] {
        out.push_str(&format!("-{l}\n"));
    }
    for l in &b[pre..b.len() - suf] {
        out.push_str(&format!("+{l}\n"));
    }
    for l in a[a.len() - suf..].iter().take(2) {
        out.push_str(&format!(" {l}\n"));
    }
    out
}
