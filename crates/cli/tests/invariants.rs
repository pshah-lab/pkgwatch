//! `scripts/check-invariants.sh` passes on this tree and catches the Phase 3c violations it is
//! meant to catch (schedule reaching apply/refresh/grants, staging storing a confirmable plan,
//! L2 being named outside policy). Each case runs the script on a temporary copy of the tree.
#![cfg(unix)]
#![allow(clippy::disallowed_methods)] // runs `bash` on the invariants script (test only)

use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
        .to_path_buf()
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let ty = e.file_type().unwrap();
        let dst = to.join(e.file_name());
        if ty.is_dir() {
            if e.file_name() != "target" {
                copy_dir(&e.path(), &dst);
            }
        } else if ty.is_file() {
            std::fs::copy(e.path(), dst).unwrap();
        }
    }
}

fn tree() -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    for d in ["crates", "scripts", "packaging"] {
        copy_dir(&repo().join(d), &t.path().join(d));
    }
    t
}

fn check(root: &Path) -> (i32, String) {
    let o = Command::new("bash")
        .arg("scripts/check-invariants.sh")
        .current_dir(root)
        .output()
        .unwrap();
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
    )
}

fn append(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    let mut s = std::fs::read_to_string(&p).unwrap();
    s.push_str(text);
    std::fs::write(p, s).unwrap();
}

#[test]
fn passes_on_this_tree() {
    let (code, out) = check(&repo());
    assert_eq!(code, 0, "{out}");
}

#[test]
fn catches_schedule_reaching_apply_refresh_or_grants() {
    for (snippet, want) in [
        (
            "\nfn x() { super::super::apply::execute_apply(\"\", false, \"schedule\"); }\n",
            "schedule code reaches beyond",
        ),
        (
            "\nfn x() { super::super::proposals::refresh(1, m, \"schedule\"); }\n",
            "schedule code uses proposals beyond stage",
        ),
        (
            "\nfn x() { let _ = pkgw_policy::issue_grant; }\n",
            "schedule code reaches beyond",
        ),
        (
            "\nfn x() { super::super::plan::build(t, None, true, m); }\n",
            "schedule code reaches beyond",
        ),
    ] {
        let t = tree();
        append(t.path(), "crates/cli/src/cmd/schedule/run.rs", snippet);
        let (code, out) = check(t.path());
        assert_eq!(code, 1, "{snippet}: {out}");
        assert!(out.contains(want), "{snippet}: {out}");
    }
}

#[test]
fn catches_staging_that_could_be_confirmed_or_applied() {
    let t = tree();
    let p = t.path().join("crates/cli/src/cmd/proposals.rs");
    let s = std::fs::read_to_string(&p).unwrap().replace(
        "plan::build(STAGE_TIER, None, false, RegistryMode::Online)",
        "plan::build(STAGE_TIER, None, true, RegistryMode::Online)",
    );
    std::fs::write(&p, s).unwrap();
    let (code, out) = check(t.path());
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("build its plan unstored"), "{out}");

    let t = tree();
    append(
        t.path(),
        "crates/cli/src/cmd/proposals.rs",
        "\nfn x() { super::apply::execute_apply(\"\", false, \"x\"); }\n",
    );
    let (code, out) = check(t.path());
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("staging reaches apply"), "{out}");
}

#[test]
fn catches_level2_outside_policy() {
    // Spelled in pieces: this file itself must not name the variant (the script checks it).
    let l2 = concat!("L2", "ScopedAuto");
    let t = tree();
    append(
        t.path(),
        "crates/cli/src/cmd/apply.rs",
        &format!(
            "\nfn x() -> pkgw_policy::PermissionLevel {{ pkgw_policy::PermissionLevel::{l2} {{ scope: Default::default() }} }}\n"
        ),
    );
    let (code, out) = check(t.path());
    assert_eq!(code, 1, "{out}");
    assert!(out.contains(&format!("{l2} named outside policy")), "{out}");

    let t = tree();
    let p = t.path().join("crates/policy/src/permission.rs");
    let s = std::fs::read_to_string(&p).unwrap().replace(
        &format!("{l2} {{ .. }} => return Err(GrantDenied::Level2Disabled)"),
        &format!("{l2} {{ .. }} => {{}}"),
    );
    std::fs::write(&p, s).unwrap();
    let (code, out) = check(t.path());
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains(&format!("issue_grant must refuse {l2}")),
        "{out}"
    );
}
