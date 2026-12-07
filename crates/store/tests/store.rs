use pkgw_model::*;
use pkgw_store::*;

#[test]
fn migrates_fresh_db_and_reopens() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    {
        let s = Store::open(&state).unwrap();
        assert_eq!(s.schema_version().unwrap(), SCHEMA_VERSION);
    }
    let s = Store::open(&state).unwrap();
    assert_eq!(s.schema_version().unwrap(), SCHEMA_VERSION);
    assert_eq!(SCHEMA_VERSION, 4);
}

#[cfg(unix)]
#[test]
fn creates_private_files_and_refuses_world_writable() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    Store::open(&state).unwrap();
    assert_eq!(
        std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(state.join(DB_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        Store::open(&state),
        Err(StoreError::InsecurePermissions { .. })
    ));
}

#[test]
fn refuses_newer_schema() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("s");
    drop(Store::open(&state).unwrap());
    let c = rusqlite::Connection::open(state.join(DB_FILE)).unwrap();
    c.pragma_update(None, "user_version", 99).unwrap();
    drop(c);
    assert!(matches!(
        Store::open(&state),
        Err(StoreError::TooNew { found: 99, .. })
    ));
}

#[test]
fn unscanned_can_never_be_cached_as_a_result() {
    let s = Store::open_in_memory().unwrap();
    let err = s.conn().execute(
        "INSERT INTO osv_query_cache VALUES ('npm','x','1.0.0',0,'unscanned','[]')",
        [],
    );
    assert!(err.is_err(), "CHECK constraint must reject unscanned");
    s.put_cached_query(Ecosystem::Npm, "x", "1.0.0", &[])
        .unwrap();
    let c = s
        .cached_query(Ecosystem::Npm, "x", "1.0.0")
        .unwrap()
        .unwrap();
    assert!(!c.affected);
}

#[test]
fn audit_log_is_append_only() {
    let s = Store::open_in_memory().unwrap();
    s.conn()
        .execute("INSERT INTO audit_log(at, actor, event, detail_json, prev_hash, hash) VALUES (1,'cli','plan','{}',x'00',x'01')", [])
        .unwrap();
    assert!(
        s.conn()
            .execute("UPDATE audit_log SET event = 'x'", [])
            .is_err()
    );
    assert!(s.conn().execute("DELETE FROM audit_log", []).is_err());
}

#[test]
fn kev_and_epss_roundtrip() {
    let mut s = Store::open_in_memory().unwrap();
    s.replace_kev(
        &[KevEntry {
            cve: "CVE-2021-44228".into(),
            date_added: "2021-12-10".into(),
            due_date: None,
            known_ransomware: Some("Known".into()),
        }],
        "2026.12.01",
    )
    .unwrap();
    assert!(s.kev("CVE-2021-44228").unwrap().is_some());
    assert!(s.kev("CVE-2000-0001").unwrap().is_none());
    s.replace_epss(
        &[("CVE-2021-44228".into(), 0.97, 0.999)],
        "v2025.03.14",
        "2026-12-05",
    )
    .unwrap();
    let e = s.epss("CVE-2021-44228").unwrap().unwrap();
    assert_eq!(e.model_version, "v2025.03.14");
    assert!(
        s.conn()
            .execute("INSERT INTO epss VALUES ('CVE-1', 1.5, 0.1)", [])
            .is_err(),
        "probability range CHECK"
    );
}

#[test]
fn proposals_supersede_per_env_set_and_are_capped() {
    let mut s = Store::open_in_memory().unwrap();
    let scan = s.begin_scan("online", &[]).unwrap();
    let fp = "ab".repeat(32);
    let new = |t: i64, env_set: &'static str| NewProposal {
        created_at: t,
        actor: "schedule",
        scan_id: scan,
        env_set,
        tier_filter: 2,
        fingerprint: fp.as_str(),
        plan_json: "{}",
    };
    let (a, sup) = s.insert_proposal(&new(1, "[\"e1\"]"), 20).unwrap();
    assert_eq!(sup, 0);
    let (b, _) = s.insert_proposal(&new(2, "[\"e2\"]"), 20).unwrap();
    let (c, sup) = s.insert_proposal(&new(3, "[\"e1\"]"), 20).unwrap();
    assert_eq!(sup, 1, "same env set: the older one is superseded");
    let st = |id| s.proposal(id).unwrap().unwrap().status;
    assert_eq!(st(a), "superseded");
    assert_eq!(st(b), "pending");
    assert_eq!(st(c), "pending");
    let pend: Vec<i64> = s
        .proposals(Some("pending"))
        .unwrap()
        .iter()
        .map(|p| p.id)
        .collect();
    assert_eq!(pend, [c, b], "newest first");
    assert!(s.mark_proposal_refreshed(b, Some(&fp)).unwrap());
    assert!(
        !s.mark_proposal_refreshed(b, None).unwrap(),
        "only pending ones"
    );
    assert_eq!(st(b), "refreshed");
    // the cap keeps only the newest N (any status)
    for t in 10..40 {
        s.insert_proposal(&new(t, "[\"e3\"]"), 20).unwrap();
    }
    assert_eq!(s.count("proposals").unwrap(), 20);
    assert!(s.proposal(a).unwrap().is_none());
    assert_eq!(s.proposals(Some("pending")).unwrap().len(), 1);
    // CHECK constraints
    assert!(
        s.conn()
            .execute("UPDATE proposals SET status = 'applied'", [])
            .is_err()
    );
}
