//! Rendering into a ratatui `TestBackend`: every view at 80x24 with empty and populated data,
//! terminal-size handling, and the CWE-150 hostile-string test.

mod common;

use common::*;
use pkgw_model::{EnvKind, Manager};
use pkgw_sanitize::is_dangerous;
use pkgw_tui::app::Modal;
use pkgw_tui::{App, Dashboard};
use ratatui::crossterm::event::KeyCode;

fn at_view(d: Dashboard, v: char) -> App {
    let mut a = App::new(d);
    a.handle_key(ch(v));
    a
}

fn assert_has(screen: &str, needles: &[&str]) {
    for n in needles {
        assert!(screen.contains(n), "missing {n:?} in:\n{screen}");
    }
}

#[test]
fn empty_data_renders_every_view() {
    let want: [(char, &[&str]); 5] = [
        (
            '1',
            &[
                "Overview",
                "No completed scan yet",
                "Press r to scan",
                "T0 MALWARE",
            ],
        ),
        ('2', &["Environments", "No environments discovered"]),
        ('3', &["Red Flags", "No findings.", "(0 of 0)"]),
        ('4', &["Remediation Queue", "No remediation plan"]),
        (
            '5',
            &["Snapshots (0)", "No snapshots yet", "Audit log: 0 entries"],
        ),
    ];
    for (v, needles) in want {
        let s = text(&render(&at_view(Dashboard::default(), v), 80, 24));
        assert_has(&s, needles);
        assert_has(&s, &["Level 0 (monitor)"]);
    }
}

#[test]
fn populated_views_at_80x24() {
    let d = dashboard(false);
    let s = text(&render(&at_view(d.clone(), '1'), 80, 24));
    assert_has(
        &s,
        &[
            "Posture: complete",
            "scan #7 (offline)",
            "affected 4",
            "T0 MALWARE",
            "T1 KEV",
            "MALWARE present",
            "1 blocking",
            "/home/u/secret",
            "KEV synced",
            "EPSS never synced",
            "schema v2",
            "audit chain intact (2 entries)",
        ],
    );
    let s = text(&render(&at_view(d.clone(), '2'), 80, 24));
    assert_has(
        &s,
        &[
            "Global managers (1)",
            "Runtimes",
            "Local projects (3)",
            "uv_tool tool ruff",
            "(inactive)",
            "unowned startup hook",
        ],
    );
    let s = text(&render(&at_view(d.clone(), '3'), 80, 24));
    assert_has(
        &s,
        &[
            "Tier",
            "Advisory",
            "evil-pkg@6.6.6",
            "MAL-2026-1",
            "left-pad@1.0.0",
            "CVE-2026-0001",
            "KEV E0.42",
            "transitive",
            "direct",
            "(4 of 4)",
            // T0 is the first (selected) row: the checklist replaces the detail pane
            "INCIDENT ISOLATION CHECKLIST",
            "Do NOT start Python or Node",
        ],
    );
    // KEV row: chain, fix, provenance, cooldown in the detail pane (taller terminal)
    let mut a = at_view(d.clone(), '3');
    a.handle_key(ch('j'));
    let s = text(&render(&a, 120, 40));
    assert_has(
        &s,
        &[
            "Detail (Enter: expand)",
            "Also: GHSA-aaaa-bbbb-cccc",
            "Chain: transitive via mkdirp -> left-pad",
            "Fix: 9.9.9",
            "Provenance: not evaluated",
            "cooldown ok: aged 30d",
            "KEV since 2026-01-02",
        ],
    );
    // T2 row: deferred by the cooldown gate -> warning
    a.handle_key(ch('j'));
    let s = text(&render(&a, 120, 40));
    assert_has(&s, &["wait", "COOLDOWN WAIT: 10h left in window"]);

    let mut a = at_view(d.clone(), '4');
    let s = text(&render(&a, 80, 24));
    assert_has(
        &s,
        &[
            "2 action(s)",
            "0 staged",
            "1 deferred",
            "1 blocked",
            "[ ] T1 KEV",
            "Environment:",
            "upgrade direct dependency left-pad 1.0.0 -> 1.0.1",
        ],
    );
    a.handle_key(ch(' '));
    a.handle_key(key(KeyCode::Enter));
    let s = text(&render(&a, 80, 24));
    assert_has(
        &s,
        &[
            "Action detail",
            "$ /usr/bin/npm install --ignore-scripts left-pad@1.0.1",
            "Diff preview:",
            "-  \"a\": 1",
            "+  \"a\": 2",
        ],
    );
    a.handle_key(key(KeyCode::Backspace));
    assert_has(&text(&render(&a, 80, 24)), &["[x] T1 KEV", "1 staged"]);

    let s = text(&render(&at_view(d, '5'), 80, 24));
    assert_has(
        &s,
        &[
            "Snapshots (2)",
            "committed",
            "rolled_back",
            "1 cooldown bypass(es)",
            "chain intact",
            "cooldown bypass",
            "interactive",
        ],
    );
}

#[test]
fn modals_render() {
    let d = dashboard(false);
    let mut a = App::new(d.clone());
    a.handle_key(ch('?'));
    assert_has(&text(&render(&a, 80, 24)), &["Help", "Space", "rescan"]);
    a.handle_key(ch('x'));
    let p = d.queue.clone().unwrap();
    let fp = p.fingerprint.as_hex().to_owned();
    a.on_staged(p);
    type_str_into(&mut a, "abc");
    let s = text(&render(&a, 80, 24));
    assert_has(
        &s,
        &[
            "Confirm plan fingerprint",
            &fp[..32],
            &fp[32..],
            "at least 16 hex digits",
            "> abc_",
        ],
    );
    a.modal = Some(Modal::ConfirmRollback {
        snapshot_id: "01JSNAP".into(),
    });
    assert_has(
        &text(&render(&a, 80, 24)),
        &["Confirm rollback", "01JSNAP", "y: roll back"],
    );
}

fn type_str_into(a: &mut App, s: &str) {
    for c in s.chars() {
        a.handle_key(ch(c));
    }
}

#[test]
fn too_small_and_resizes_never_panic() {
    for v in ['1', '2', '3', '4', '5'] {
        for d in [Dashboard::default(), dashboard(true)] {
            let mut a = at_view(d, v);
            a.handle_key(key(KeyCode::Enter));
            let s = text(&render(&a, 79, 24));
            assert_has(&s, &["Terminal too small", "79x24"]);
            assert_has(&text(&render(&a, 80, 23)), &["Terminal too small"]);
            for (w, h) in [(1, 1), (5, 2), (80, 24), (81, 25), (200, 60), (300, 24)] {
                render(&a, w, h);
            }
            a.handle_key(ch('?'));
            render(&a, 80, 24);
            render(&a, 3, 3);
        }
    }
}

/// CWE-150: hostile package names, versions, advisory ids/summaries, paths, command argv, diff
/// previews, audit details, snapshot ids and host error text must reach no cell raw.
#[test]
fn hostile_strings_never_reach_a_cell_raw() {
    let d = dashboard(true);
    let mut screens = Vec::new();
    for v in ['1', '2', '3', '4', '5'] {
        let mut a = at_view(d.clone(), v);
        a.status = format!("error: {HOSTILE}");
        a.filter.text = HOSTILE.into(); // even if a control char got into the filter
        screens.push((format!("view {v}"), render(&a, 80, 24)));
        screens.push((format!("view {v} wide"), render(&a, 160, 50)));
        // detail modes / other rows
        a.handle_key(key(KeyCode::Enter));
        screens.push((format!("view {v} enter"), render(&a, 120, 40)));
        a.handle_key(key(KeyCode::Backspace));
        a.handle_key(ch('j'));
        screens.push((format!("view {v} row 2"), render(&a, 120, 40)));
    }
    let mut a = App::new(d.clone());
    a.on_staged(d.queue.clone().unwrap());
    screens.push(("apply modal".into(), render(&a, 80, 24)));
    a.modal = Some(Modal::ConfirmRollback {
        snapshot_id: d.snapshots[0].id.clone(),
    });
    screens.push(("rollback modal".into(), render(&a, 80, 24)));

    let mut saw_escaped = 0;
    for (name, buf) in &screens {
        for cell in buf.content() {
            let sym = cell.symbol();
            assert!(
                !sym.chars().any(is_dangerous),
                "{name}: raw control/bidi char {sym:?} in a cell"
            );
            assert!(
                !sym.contains('\x1b') && !sym.contains('\u{9b}'),
                "{name}: {sym:?}"
            );
        }
        let s = text(buf);
        if s.contains("\\x1b") {
            saw_escaped += 1;
        }
    }
    // the hostile data was drawn (visibly escaped), not silently dropped
    assert!(
        saw_escaped >= screens.len() - 2,
        "{saw_escaped} / {}",
        screens.len()
    );
    let s = text(&render(&at_view(d.clone(), '3'), 160, 50));
    assert!(s.contains("evil-pkg") && s.contains("\\x1b[2K") && s.contains("\\x0d"));
    assert!(s.contains("\\x1b]52;c;"), "OSC 52 visible as inert text");
    assert!(
        s.contains("\\u{9b}") || s.contains("\\u{9d}"),
        "C1 visible as inert text"
    );
}

#[test]
fn hostile_host_errors_are_sanitized_in_the_status_line() {
    let mut a = App::new(dashboard(true));
    let mut host = FakeHost {
        dash: dashboard(true),
        fail: true,
        ..Default::default()
    };
    for e in a.handle_key(ch('r')) {
        pkgw_tui::perform(&mut host, &mut a, e);
    }
    let buf = render(&a, 80, 24);
    assert!(
        buf.content()
            .iter()
            .all(|c| !c.symbol().chars().any(is_dangerous))
    );
    assert!(text(&buf).contains("error: network down evil\\x1b[2K"));
}

#[test]
fn long_environment_paths_keep_their_distinctive_tail() {
    let mut d = dashboard(false);
    let long = format!(
        "/home/u/{}/client-portal-frontend",
        "nested-directory/".repeat(8)
    );
    d.environments = vec![env(EnvKind::NpmProject, Manager::Npm, &long)];
    let a = at_view(d, '2');
    let screen = text(&render(&a, 80, 24));
    assert!(
        screen.contains("client-portal-frontend"),
        "tail of a long path must stay visible:\n{screen}"
    );
    assert!(screen.contains('~'), "the cut is marked:\n{screen}");
}

#[test]
fn proposals_show_on_overview_and_queue() {
    let mut d = dashboard(false);
    d.proposals = vec![pkgw_tui::ProposalInfo {
        id: 9,
        created_at: 1_700_000_000_000,
        actions: 1,
        items: 1,
        tiers: vec![2],
        deferred: 0,
        blocked: 0,
        refresh_needed: true,
        stale_reasons: vec!["a newer scan finished".into()],
        refresh_command: "pkgw plan --refresh 9".into(),
    }];
    let a = App::new(d.clone());
    let screen = text(&render(&a, 160, 40));
    assert_has(&screen, &["1 proposal(s) waiting", "(1 refresh needed)"]);
    let a = at_view(d, '4');
    let screen = text(&render(&a, 160, 40));
    assert_has(
        &screen,
        &[
            "Proposals waiting for review (1)",
            "#9 staged",
            "refresh needed: a newer scan finished",
            "pkgw plan --refresh 9",
        ],
    );
}
