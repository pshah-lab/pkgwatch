//! Key handling and the confirmation gates, through the pure state machine and a fake host.

mod common;

use common::*;
use pkgw_model::Tier;
use pkgw_tui::app::{Modal, perform};
use pkgw_tui::{App, Dashboard, Effect, ViewId};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

fn app() -> App {
    App::new(dashboard(false))
}

fn type_str(a: &mut App, s: &str) -> Vec<Effect> {
    s.chars().flat_map(|c| a.handle_key(ch(c))).collect()
}

#[test]
fn q_and_ctrl_c_quit() {
    let mut a = app();
    assert_eq!(a.handle_key(ch('q')), vec![Effect::Quit]);
    assert!(a.quit);
    let mut a = app();
    let e = a.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
    assert_eq!(e, vec![Effect::Quit]);
    assert!(a.quit);
}

#[test]
fn digits_and_tab_switch_views() {
    let mut a = app();
    for (c, v) in ('1'..='5').zip(ViewId::ALL) {
        assert!(a.handle_key(ch(c)).is_empty());
        assert_eq!(a.view, v);
    }
    a.handle_key(key(KeyCode::Tab));
    assert_eq!(a.view, ViewId::Overview);
    a.handle_key(key(KeyCode::BackTab));
    assert_eq!(a.view, ViewId::History);
}

#[test]
fn release_events_are_ignored() {
    let mut a = app();
    let mut k = ch('q');
    k.kind = KeyEventKind::Release;
    assert!(a.handle_key(k).is_empty());
    assert!(!a.quit);
}

#[test]
fn j_k_and_arrows_move_within_bounds() {
    let mut a = app();
    a.handle_key(ch('3'));
    let n = a.visible_findings().len();
    assert_eq!(n, 4);
    for _ in 0..10 {
        a.handle_key(ch('j'));
    }
    assert_eq!(a.cursor(ViewId::RedFlags), n - 1);
    a.handle_key(key(KeyCode::Up));
    assert_eq!(a.cursor(ViewId::RedFlags), n - 2);
    for _ in 0..10 {
        a.handle_key(ch('k'));
    }
    assert_eq!(a.cursor(ViewId::RedFlags), 0);
    a.handle_key(key(KeyCode::Down));
    assert_eq!(a.cursor(ViewId::RedFlags), 1);
    // empty data: movement is a no-op, never panics
    let mut e = App::new(Dashboard::default());
    for v in '1'..='5' {
        e.handle_key(ch(v));
        e.handle_key(ch('j'));
        e.handle_key(ch('k'));
        e.handle_key(key(KeyCode::Enter));
        e.handle_key(key(KeyCode::Backspace));
        e.handle_key(ch(' '));
        assert_eq!(e.cursor(e.view), 0);
    }
}

#[test]
fn red_flags_most_urgent_first() {
    let a = app();
    let tiers: Vec<Tier> = a
        .visible_findings()
        .iter()
        .map(|&i| a.data.findings[i].tier)
        .collect();
    assert_eq!(
        tiers,
        [
            Tier::T0Malware,
            Tier::T1Kev,
            Tier::T2Elevated,
            Tier::T3Routine
        ]
    );
}

#[test]
fn enter_and_backspace_navigate() {
    let mut a = app();
    a.handle_key(ch('2'));
    // env order: globals, runtimes, projects. First is the uv tool (global).
    let i = a.selected_env().unwrap();
    let id = a.data.environments[i].id.0.clone();
    a.handle_key(key(KeyCode::Enter));
    assert_eq!(a.view, ViewId::RedFlags);
    assert_eq!(a.filter.env.as_deref(), Some(id.as_str()));
    assert!(
        a.visible_findings()
            .iter()
            .all(|&f| a.data.findings[f].package.env.0 == id)
    );
    a.handle_key(key(KeyCode::Enter));
    assert!(a.detail);
    a.handle_key(key(KeyCode::Backspace));
    assert!(!a.detail);
    a.handle_key(key(KeyCode::Backspace));
    assert_eq!(a.view, ViewId::Environments);
    assert!(a.filter.env.is_none());
}

#[test]
fn help_opens_and_any_key_closes_without_acting() {
    let mut a = app();
    a.handle_key(ch('?'));
    assert_eq!(a.modal, Some(Modal::Help));
    assert!(a.handle_key(ch('q')).is_empty());
    assert!(!a.quit);
    assert!(a.modal.is_none());
}

#[test]
fn r_requests_rescan() {
    let mut a = app();
    assert_eq!(a.handle_key(ch('r')), vec![Effect::Rescan]);
    assert!(a.status.contains("offline"));
}

#[test]
fn filter_text_tier_and_clear() {
    let mut a = app();
    a.handle_key(ch('3'));
    a.handle_key(ch('/'));
    assert!(a.filter.editing);
    // while editing, 'q' and digits are text, not commands
    assert!(type_str(&mut a, "LEFT").is_empty());
    assert!(!a.quit);
    a.handle_key(key(KeyCode::Enter));
    assert!(!a.filter.editing);
    let v = a.visible_findings();
    assert_eq!(v.len(), 1);
    assert_eq!(a.data.findings[v[0]].id, "f-kev");
    // advisory ids match too (alias)
    a.handle_key(ch('/'));
    for _ in 0..4 {
        a.handle_key(key(KeyCode::Backspace));
    }
    type_str(&mut a, "ghsa-aaaa");
    a.handle_key(key(KeyCode::Enter));
    assert_eq!(a.visible_findings().len(), 4);
    // control characters are never accepted into the filter
    a.handle_key(ch('/'));
    a.handle_key(ch('\x1b'));
    assert!(!a.filter.text.contains('\x1b'));
    a.handle_key(key(KeyCode::Esc));
    assert!(a.filter.text.is_empty());
    // tier cycle: all -> <=0 -> <=1 -> <=2 -> all
    let counts: Vec<usize> = (0..4)
        .map(|_| {
            a.handle_key(ch('t'));
            a.visible_findings().len()
        })
        .collect();
    assert_eq!(counts, [1, 2, 3, 4]);
    a.handle_key(ch('t'));
    a.handle_key(key(KeyCode::Esc));
    assert_eq!(a.filter, Default::default());
}

#[test]
fn space_toggles_queue_staging() {
    let mut a = app();
    a.handle_key(ch('4'));
    let env0 = a.data.queue.as_ref().unwrap().actions[0].env_id.clone();
    a.handle_key(ch(' '));
    assert!(a.staged.contains(&env0));
    a.handle_key(ch(' '));
    assert!(a.staged.is_empty());
    a.handle_key(ch(' '));
    a.handle_key(ch('j'));
    a.handle_key(ch(' '));
    assert_eq!(a.staged.len(), 2);
    // Space does nothing outside the queue
    a.handle_key(ch('3'));
    a.handle_key(ch(' '));
    assert_eq!(a.staged.len(), 2);
}

#[test]
fn apply_needs_staging_then_a_matching_fingerprint() {
    let mut a = app();
    a.handle_key(ch('4'));
    assert!(a.handle_key(ch('a')).is_empty(), "nothing staged");
    assert!(a.status.contains("Nothing staged"));
    a.handle_key(ch(' '));
    let eff = a.handle_key(ch('A'));
    let [Effect::Stage(envs)] = eff.as_slice() else {
        panic!("{eff:?}")
    };
    assert_eq!(envs, &a.staged);
    assert!(
        a.modal.is_none(),
        "no modal until the stored plan comes back"
    );

    let staged = a.data.queue.clone().unwrap();
    let fp = staged.fingerprint.as_hex().to_owned();
    a.on_staged(staged);
    assert!(matches!(a.modal, Some(Modal::ConfirmApply(_))));

    // too short
    assert!(type_str(&mut a, &fp[..8]).is_empty());
    assert!(a.handle_key(key(KeyCode::Enter)).is_empty());
    let Some(Modal::ConfirmApply(c)) = &a.modal else {
        panic!()
    };
    assert!(c.error.as_deref().unwrap().contains("at least 16"));
    // wrong fingerprint (16+ hex digits that do not prefix it)
    for _ in 0..8 {
        a.handle_key(key(KeyCode::Backspace));
    }
    let wrong: String = fp[..16]
        .chars()
        .map(|c| if c == '0' { '1' } else { '0' })
        .collect();
    type_str(&mut a, &wrong);
    assert!(a.handle_key(key(KeyCode::Enter)).is_empty());
    let Some(Modal::ConfirmApply(c)) = &a.modal else {
        panic!("modal must stay open")
    };
    assert!(c.error.as_deref().unwrap().contains("does not match"));
    // non-hex keys are ignored (and 'q' cancels, tested below)
    for _ in 0..16 {
        a.handle_key(key(KeyCode::Backspace));
    }
    type_str(&mut a, "xyz!");
    let Some(Modal::ConfirmApply(c)) = &a.modal else {
        panic!()
    };
    assert!(c.input.is_empty());
    // correct prefix, uppercase accepted
    type_str(&mut a, &fp[..20].to_ascii_uppercase());
    let eff = a.handle_key(key(KeyCode::Enter));
    assert_eq!(
        eff,
        vec![Effect::Apply {
            confirmation: fp[..20].to_owned(),
            dry_run: false
        }]
    );
    assert!(a.modal.is_none());
}

#[test]
fn apply_modal_dry_run_and_cancel() {
    let mut a = app();
    let p = a.data.queue.clone().unwrap();
    let fp = p.fingerprint.as_hex().to_owned();
    a.on_staged(p.clone());
    a.handle_key(key(KeyCode::Tab));
    type_str(&mut a, &fp);
    assert_eq!(
        a.handle_key(key(KeyCode::Enter)),
        vec![Effect::Apply {
            confirmation: fp.clone(),
            dry_run: true
        }]
    );
    for cancel in [key(KeyCode::Esc), ch('q')] {
        a.on_staged(p.clone());
        type_str(&mut a, &fp);
        assert!(a.handle_key(cancel).is_empty());
        assert!(a.modal.is_none());
        assert!(!a.quit);
        assert!(a.status.contains("cancelled"));
    }
    // an empty staged plan never opens the modal
    let mut empty = p;
    empty.actions.clear();
    a.on_staged(empty);
    assert!(a.modal.is_none());
}

#[test]
fn rollback_requires_confirmation() {
    let mut a = app();
    a.handle_key(ch('5'));
    let id = a.data.snapshots[0].id.clone();
    assert!(a.handle_key(ch('u')).is_empty());
    assert_eq!(
        a.modal,
        Some(Modal::ConfirmRollback {
            snapshot_id: id.clone()
        })
    );
    // unrelated keys neither confirm nor close
    for k in [ch('x'), key(KeyCode::Enter), ch(' '), ch('a')] {
        assert!(a.handle_key(k).is_empty());
        assert!(a.modal.is_some());
    }
    assert!(a.handle_key(ch('n')).is_empty());
    assert!(a.modal.is_none());
    a.handle_key(ch('u'));
    assert_eq!(a.handle_key(ch('y')), vec![Effect::Rollback(id)]);
    // a rolled-back snapshot cannot be rolled back again
    a.handle_key(ch('j'));
    assert!(a.handle_key(ch('u')).is_empty());
    assert!(a.modal.is_none());
    assert!(a.status.contains("Only committed"));
}

#[test]
fn perform_routes_effects_and_survives_host_errors() {
    let mut a = app();
    let mut host = FakeHost {
        dash: dashboard(false),
        staged: a.data.queue.clone(),
        ..Default::default()
    };
    a.handle_key(ch('4'));
    a.handle_key(ch(' '));
    for e in a.handle_key(ch('a')) {
        perform(&mut host, &mut a, e);
    }
    let fp = host
        .staged
        .as_ref()
        .unwrap()
        .fingerprint
        .as_hex()
        .to_owned();
    assert!(host.calls[0].starts_with("stage "));
    assert!(host.calls.iter().all(|c| !c.starts_with("apply")));
    // wrong confirmation: the host is never asked to apply
    type_str(&mut a, &"f".repeat(16));
    for e in a.handle_key(key(KeyCode::Enter)) {
        perform(&mut host, &mut a, e);
    }
    assert!(host.calls.iter().all(|c| !c.starts_with("apply")));
    a.modal = None;
    a.on_staged(host.staged.clone().unwrap());
    type_str(&mut a, &fp[..16]);
    for e in a.handle_key(key(KeyCode::Enter)) {
        perform(&mut host, &mut a, e);
    }
    assert!(
        host.calls
            .contains(&format!("apply {} dry=false", &fp[..16]))
    );
    assert_eq!(host.calls.last().unwrap(), "load");
    assert!(a.staged.is_empty(), "a committed apply clears staging");

    host.fail = true;
    for e in a.handle_key(ch('r')) {
        perform(&mut host, &mut a, e);
    }
    assert!(a.status.starts_with("error:"));
    assert!(!a.quit);
    a.handle_key(ch('4'));
    a.handle_key(ch(' '));
    for e in a.handle_key(ch('a')) {
        perform(&mut host, &mut a, e);
    }
    assert!(a.modal.is_none());
    assert!(a.status.contains("no scan"));
}

#[test]
fn reload_drops_staging_for_vanished_actions() {
    let mut a = app();
    a.handle_key(ch('4'));
    a.handle_key(ch(' '));
    let mut d = dashboard(false);
    d.queue = None;
    a.set_data(d);
    assert!(a.staged.is_empty());
    assert_eq!(a.cursor(ViewId::Queue), 0);
}

fn proposal(id: i64, stale: bool) -> pkgw_tui::ProposalInfo {
    pkgw_tui::ProposalInfo {
        id,
        created_at: 1_700_000_000_000,
        actions: 1,
        items: 2,
        tiers: vec![1, 2],
        deferred: 0,
        blocked: 0,
        refresh_needed: stale,
        stale_reasons: if stale {
            vec!["older than the plan expiry".into()]
        } else {
            vec![]
        },
        refresh_command: format!("pkgw plan --refresh {id}"),
    }
}

#[test]
fn proposals_refresh_then_need_a_typed_fingerprint() {
    let mut d = dashboard(false);
    d.proposals = vec![proposal(5, true), proposal(3, false)];
    let mut a = App::new(d.clone());
    // R does nothing outside the Queue view, and never applies
    assert!(a.handle_key(ch('R')).is_empty());
    a.handle_key(ch('4'));
    assert_eq!(a.handle_key(ch('R')), vec![Effect::RefreshProposal(5)]);
    assert!(a.status.contains("pkgw plan --refresh 5"), "{}", a.status);
    a.handle_key(ch('p'));
    assert_eq!(a.handle_key(ch('R')), vec![Effect::RefreshProposal(3)]);
    a.handle_key(ch('p'));
    assert_eq!(a.proposal_cursor, 0, "p wraps");

    // perform: the host re-plans; the result opens the confirmation modal, nothing is applied
    let mut host = FakeHost {
        dash: d,
        staged: a.data.queue.clone(),
        ..Default::default()
    };
    for e in a.handle_key(ch('R')) {
        perform(&mut host, &mut a, e);
    }
    assert_eq!(host.calls[0], "refresh 5");
    assert!(host.calls.iter().all(|c| !c.starts_with("apply")));
    assert!(matches!(a.modal, Some(Modal::ConfirmApply(_))));
    let fp = host
        .staged
        .as_ref()
        .unwrap()
        .fingerprint
        .as_hex()
        .to_owned();
    type_str(&mut a, &fp[..16]);
    for e in a.handle_key(key(KeyCode::Enter)) {
        perform(&mut host, &mut a, e);
    }
    assert!(
        host.calls
            .contains(&format!("apply {} dry=false", &fp[..16]))
    );

    // no proposals: R and p only explain
    let mut a = app();
    a.handle_key(ch('4'));
    assert!(a.handle_key(ch('R')).is_empty());
    assert!(a.status.contains("No proposals"));
    assert!(a.handle_key(ch('p')).is_empty());

    // a failed refresh never opens the modal
    let mut d = dashboard(false);
    d.proposals = vec![proposal(5, true)];
    let mut a = App::new(d.clone());
    let mut host = FakeHost {
        dash: d,
        fail: true,
        ..Default::default()
    };
    a.handle_key(ch('4'));
    for e in a.handle_key(ch('R')) {
        perform(&mut host, &mut a, e);
    }
    assert!(a.modal.is_none());
    assert!(a.status.starts_with("error:"));
}
