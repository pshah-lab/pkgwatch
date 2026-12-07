use std::fs;
use std::path::{Path, PathBuf};

use pkgw_snapshot::*;
use pkgw_store::Store;

const FP: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MANIFEST: &[u8] = b"{\"dependencies\":{\"lodash\":\"^4.17.20\"}}\n";
const LOCK: &[u8] =
    b"{\"lockfileVersion\":3,\"packages\":{\"node_modules/lodash\":{\"version\":\"4.17.20\"}}}\n";

struct Fx {
    _tmp: tempfile::TempDir,
    state: PathBuf,
    manifest: PathBuf,
    lock: PathBuf,
}

fn fixture() -> Fx {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let proj = tmp.path().join("proj");
    fs::create_dir(&proj).unwrap();
    let manifest = proj.join("package.json");
    let lock = proj.join("package-lock.json");
    fs::write(&manifest, MANIFEST).unwrap();
    fs::write(&lock, LOCK).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&lock, fs::Permissions::from_mode(0o640)).unwrap();
    }
    let store = Store::open(&state).unwrap();
    store.save_plan(FP, 0, "{}", i64::MAX).unwrap();
    Fx {
        _tmp: tmp,
        state,
        manifest,
        lock,
    }
}

fn guards(fx: &Fx) -> Vec<FileGuard> {
    vec![
        FileGuard::capture(&fx.manifest).unwrap(),
        FileGuard::capture(&fx.lock).unwrap(),
    ]
}

fn read(p: &Path) -> Vec<u8> {
    fs::read(p).unwrap()
}

fn state_of(fx: &Fx, id: &str) -> String {
    Store::open(&fx.state)
        .unwrap()
        .snapshot_state(id)
        .unwrap()
        .unwrap()
}

fn injected() -> BoxError {
    "injected failure".into()
}

// ───── (1) TOCTOU: lockfile mutated between plan and apply → abort, no writes ─────

#[test]
fn lockfile_changed_after_prepare_aborts_apply_without_writing() {
    let fx = fixture();
    let g = guards(&fx);
    let mut store = Store::open(&fx.state).unwrap();
    let mut s = Snapshotter::new(&mut store, &fx.state).unwrap();
    let snap = s.prepare(FP, "env-1", &g).unwrap();

    // Someone edits the lockfile (same length, different bytes).
    let mut edited = LOCK.to_vec();
    edited[30] = b'X';
    fs::write(&fx.lock, &edited).unwrap();

    let mut called = false;
    let err = s
        .apply(&snap, || {
            called = true;
            write_atomic(&fx.manifest, b"{}", None)?;
            Ok(())
        })
        .unwrap_err();
    assert!(matches!(err, SnapshotError::Changed { .. }), "{err}");
    assert!(!called, "mutation ran despite TOCTOU mismatch");
    assert_eq!(read(&fx.manifest), MANIFEST);
    assert_eq!(read(&fx.lock), edited, "the user's edit was overwritten");
    drop(s);
    assert_eq!(store.snapshot_state(&snap.id).unwrap().unwrap(), "failed");
    assert!(store.open_journal_entries().unwrap().is_empty());
}

#[test]
fn lockfile_changed_between_plan_and_prepare_records_nothing() {
    let fx = fixture();
    let g = guards(&fx);
    fs::write(&fx.lock, b"{}").unwrap();
    let mut store = Store::open(&fx.state).unwrap();
    let mut s = Snapshotter::new(&mut store, &fx.state).unwrap();
    let err = s.prepare(FP, "env-1", &g).unwrap_err();
    assert!(matches!(err, SnapshotError::Changed { .. }), "{err}");
    drop(s);
    assert_eq!(store.count("snapshots").unwrap(), 0);
    assert_eq!(read(&fx.manifest), MANIFEST);
}

#[test]
fn mtime_only_change_is_detected() {
    let fx = fixture();
    let g = guards(&fx);
    let f = fs::OpenOptions::new().write(true).open(&fx.lock).unwrap();
    f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5))
        .unwrap();
    drop(f);
    let err = verify_all(&g).unwrap_err();
    assert!(
        matches!(
            err,
            SnapshotError::Changed {
                what: "modification time",
                ..
            }
        ),
        "{err}"
    );
}

#[test]
fn guarded_absent_file_that_appears_is_detected() {
    let fx = fixture();
    let new = fx.manifest.with_file_name("pnpm-lock.yaml");
    let g = FileGuard::capture(&new).unwrap();
    assert!(g.expected.is_none());
    g.verify().unwrap();
    fs::write(&new, b"x").unwrap();
    assert!(matches!(g.verify(), Err(SnapshotError::Changed { .. })));
}

// ───── (2) failure after the first of two writes → both restored byte-identically ─────

#[test]
fn failure_after_first_write_restores_both_files() {
    let fx = fixture();
    let created = fx.manifest.with_file_name("npm-shrinkwrap.json");
    let mut g = guards(&fx);
    g.push(FileGuard::capture(&created).unwrap()); // absent at plan time
    let mut store = Store::open(&fx.state).unwrap();
    let mut s = Snapshotter::new(&mut store, &fx.state).unwrap();
    let snap = s.prepare(FP, "env-1", &g).unwrap();
    let err = s
        .apply(&snap, || {
            write_atomic(&fx.manifest, b"{\"dependencies\":{}}", None)?;
            write_atomic(&created, b"new", Some(0o644))?;
            Err(injected()) // the second write (lockfile) never happens
        })
        .unwrap_err();
    assert!(matches!(err, SnapshotError::MutationFailed { .. }), "{err}");
    assert_eq!(read(&fx.manifest), MANIFEST);
    assert_eq!(read(&fx.lock), LOCK);
    assert!(
        !created.exists(),
        "a file that did not exist must be removed"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&fx.lock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o640);
    }
    drop(s);
    assert_eq!(state_of(&fx, &snap.id), "rolled_back");
    assert!(store.open_journal_entries().unwrap().is_empty());
}

#[test]
fn rollback_second_file_failure_puts_first_back() {
    let fx = fixture();
    let g = guards(&fx);
    let mut store = Store::open(&fx.state).unwrap();
    let mut s = Snapshotter::new(&mut store, &fx.state).unwrap();
    let snap = s.prepare(FP, "env-1", &g).unwrap();
    s.apply(&snap, || {
        write_atomic(&fx.manifest, b"M2", None)?;
        write_atomic(&fx.lock, b"L2", None)?;
        Ok(())
    })
    .unwrap();
    assert_eq!(state_of(&fx, &snap.id), "committed");

    s.inject_fault(Some(Fault::FailRestoreAt(1)));
    let err = s.rollback(&snap.id).unwrap_err();
    assert!(
        matches!(err, SnapshotError::RestoreFailed { put_back: true, .. }),
        "{err}"
    );
    // all-or-nothing: the first file was rolled back to its post-apply bytes
    assert_eq!(read(&fx.manifest), b"M2");
    assert_eq!(read(&fx.lock), b"L2");
    assert_eq!(state_of(&fx, &snap.id), "committed");

    s.inject_fault(None);
    s.rollback(&snap.id).unwrap();
    assert_eq!(read(&fx.manifest), MANIFEST);
    assert_eq!(read(&fx.lock), LOCK);
    assert_eq!(state_of(&fx, &snap.id), "rolled_back");
    // no restore temp files left behind
    let leftovers: Vec<_> = fs::read_dir(fx.manifest.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| n.to_string_lossy().starts_with('.'))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

// ───── (3) crash mid-apply → next start replays the journal ─────

#[test]
fn crash_mid_apply_is_recovered_on_next_start() {
    let fx = fixture();
    let g = guards(&fx);
    let id;
    {
        let mut store = Store::open(&fx.state).unwrap();
        let mut s = Snapshotter::new(&mut store, &fx.state).unwrap();
        let snap = s.prepare(FP, "env-1", &g).unwrap();
        id = snap.id.clone();
        s.inject_fault(Some(Fault::CrashAfterMutate));
        let err = s
            .apply(&snap, || {
                write_atomic(&fx.manifest, b"half", None)?;
                Ok(())
            })
            .unwrap_err();
        assert!(matches!(err, SnapshotError::SimulatedCrash));
        // process "dies" here: store and snapshotter dropped, journal left open
    }
    assert_eq!(read(&fx.manifest), b"half");
    assert_eq!(state_of(&fx, &id), "applying");

    let mut store = Store::open(&fx.state).unwrap();
    let mut s = Snapshotter::new(&mut store, &fx.state).unwrap();
    let rec = s.recover().unwrap();
    assert_eq!(
        rec,
        vec![Recovered {
            snapshot_id: id.clone(),
            ops: vec!["apply_begin".into()]
        }]
    );
    assert_eq!(read(&fx.manifest), MANIFEST);
    assert_eq!(read(&fx.lock), LOCK);
    assert!(
        s.recover().unwrap().is_empty(),
        "recovery must be idempotent"
    );
    drop(s);
    assert_eq!(store.snapshot_state(&id).unwrap().unwrap(), "rolled_back");
}

#[test]
fn crash_mid_rollback_is_completed_on_next_start() {
    let fx = fixture();
    let g = guards(&fx);
    let id;
    {
        let mut store = Store::open(&fx.state).unwrap();
        let mut s = Snapshotter::new(&mut store, &fx.state).unwrap();
        let snap = s.prepare(FP, "env-1", &g).unwrap();
        id = snap.id.clone();
        s.apply(&snap, || {
            write_atomic(&fx.manifest, b"M2", None)?;
            write_atomic(&fx.lock, b"L2", None)?;
            Ok(())
        })
        .unwrap();
        s.inject_fault(Some(Fault::CrashAfterRestoreRenames(1)));
        assert!(matches!(
            s.rollback(&id),
            Err(SnapshotError::SimulatedCrash)
        ));
    }
    assert_eq!(read(&fx.manifest), MANIFEST); // first rename landed
    assert_eq!(read(&fx.lock), b"L2"); // second did not
    let mut store = Store::open(&fx.state).unwrap();
    let mut s = Snapshotter::new(&mut store, &fx.state).unwrap();
    let rec = s.recover().unwrap();
    assert_eq!(rec[0].ops, vec!["rollback_begin".to_owned()]);
    assert_eq!(read(&fx.manifest), MANIFEST);
    assert_eq!(read(&fx.lock), LOCK);
    assert!(
        !fx.lock
            .with_file_name(".package-lock.json.pkgw-restore")
            .exists()
    );
}

// ───── links, permissions, paths, rendering ─────

#[cfg(unix)]
#[test]
fn symlinks_are_never_followed() {
    let fx = fixture();
    let secret = fx.state.parent().unwrap().join("secret");
    fs::write(&secret, b"top secret").unwrap();
    let link = fx.manifest.with_file_name("linked.json");
    std::os::unix::fs::symlink(&secret, &link).unwrap();
    assert!(matches!(
        FileGuard::capture(&link),
        Err(SnapshotError::Symlink { .. })
    ));
    assert!(matches!(
        write_atomic(&link, b"x", None),
        Err(SnapshotError::Symlink { .. })
    ));

    // A guarded file replaced by a link after apply: restore refuses and leaves the target alone.
    let g = guards(&fx);
    let mut store = Store::open(&fx.state).unwrap();
    let mut s = Snapshotter::new(&mut store, &fx.state).unwrap();
    let snap = s.prepare(FP, "env-1", &g).unwrap();
    s.apply(&snap, || {
        fs::remove_file(&fx.lock)?;
        std::os::unix::fs::symlink(&secret, &fx.lock)?;
        Ok(())
    })
    .unwrap();
    assert!(s.rollback(&snap.id).is_err());
    assert_eq!(read(&secret), b"top secret");
    assert_eq!(read(&fx.manifest), MANIFEST);
}

#[cfg(unix)]
#[test]
fn state_and_blobs_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let fx = fixture();
    let g = guards(&fx);
    let mut store = Store::open(&fx.state).unwrap();
    let mut s = Snapshotter::new(&mut store, &fx.state).unwrap();
    s.prepare(FP, "env-1", &g).unwrap();
    let blobs = fx.state.join("blobs");
    assert_eq!(
        fs::metadata(&blobs).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for e in fs::read_dir(&blobs).unwrap() {
        let m = e.unwrap().metadata().unwrap().permissions().mode() & 0o777;
        assert_eq!(m, 0o600);
    }
    fs::set_permissions(&blobs, fs::Permissions::from_mode(0o777)).unwrap();
    drop(s);
    assert!(matches!(
        Snapshotter::new(&mut store, &fx.state),
        Err(SnapshotError::InsecurePermissions { .. })
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn non_utf8_paths_round_trip() {
    use std::os::unix::ffi::OsStrExt;
    let fx = fixture();
    let odd = fx
        .manifest
        .with_file_name(std::ffi::OsStr::from_bytes(b"lock-\xff.json"));
    fs::write(&odd, b"orig").unwrap();
    let g = vec![FileGuard::capture(&odd).unwrap()];
    let mut store = Store::open(&fx.state).unwrap();
    let mut s = Snapshotter::new(&mut store, &fx.state).unwrap();
    let snap = s.prepare(FP, "env-1", &g).unwrap();
    let _ = s.apply(&snap, || {
        write_atomic(&odd, b"new", None)?;
        Err(injected())
    });
    assert_eq!(read(&odd), b"orig");
}

#[test]
fn errors_render_paths_sanitized() {
    let e = SnapshotError::Symlink {
        path: pkgw_sanitize::Untrusted::new(PathBuf::from("evil\x1b]52;c;aGk=\x07\x1b[2K.json")),
    };
    let shown = e.to_string();
    assert!(
        !shown.contains('\x1b') && !shown.contains('\x07'),
        "{shown:?}"
    );
}

#[test]
fn duplicate_paths_and_wrong_states_are_refused() {
    let fx = fixture();
    let g = FileGuard::capture(&fx.lock).unwrap();
    let mut store = Store::open(&fx.state).unwrap();
    let mut s = Snapshotter::new(&mut store, &fx.state).unwrap();
    assert!(matches!(
        s.prepare(FP, "env-1", &[g.clone(), g.clone()]),
        Err(SnapshotError::DuplicatePath { .. })
    ));
    let snap = s.prepare(FP, "env-1", &[g]).unwrap();
    assert!(matches!(
        s.rollback(&snap.id),
        Err(SnapshotError::InvalidState { .. })
    ));
    s.apply(&snap, || Ok(())).unwrap();
    assert!(matches!(
        s.apply(&snap, || Ok(())),
        Err(SnapshotError::InvalidState { .. })
    ));
}
