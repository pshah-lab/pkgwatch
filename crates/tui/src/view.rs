//! Drawing. Pure functions of [`App`]; no I/O. All text goes through [`crate::text`].

use pkgw_model::{
    EnvKind, Environment, Finding, FixAssessment, GapReason, Relation, Tier, TierReason,
};
use pkgw_policy::{BlockReason, CooldownDecision, CooldownStatus, MIN_CONFIRM_PREFIX};
use pkgw_remediate::ladder::{DeferReason, LadderStep};
use pkgw_remediate::plan::{INCIDENT_CHECKLIST, PlanDoc, PlannedAction};
use pkgw_remediate::runner::argv::display_argv;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Table, TableState, Wrap,
};

use crate::app::{App, EnvGroup, Modal, ViewId, env_group};
use crate::text::{line, line_st, p, s, st, trunc, trunc_tail, u};

pub const MIN_WIDTH: u16 = 80;
pub const MIN_HEIGHT: u16 = 24;

fn bold() -> Style {
    Style::default().add_modifier(Modifier::BOLD)
}
fn dim() -> Style {
    Style::default().fg(Color::DarkGray)
}
fn sel() -> Style {
    Style::default().add_modifier(Modifier::REVERSED)
}

pub fn tier_style(t: Tier) -> Style {
    match t {
        Tier::T0Malware => Style::default()
            .fg(Color::White)
            .bg(Color::Red)
            .add_modifier(Modifier::BOLD),
        Tier::T1Kev => Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        Tier::T2Elevated => Style::default()
            .fg(Color::Yellow)
            .add_modifier(Modifier::BOLD),
        Tier::T3Routine => Style::default().fg(Color::Cyan),
    }
}

pub fn tier_badge(t: Tier) -> Span<'static> {
    st(&format!("T{} {:<8}", t.number(), t.label()), tier_style(t))
}

fn block(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .title(line_st(&format!(" {title} "), bold()))
}

fn now_ms() -> i64 {
    (time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

pub fn fmt_ms(ms: i64) -> String {
    let fmt = time::macros::format_description!("[year]-[month]-[day] [hour]:[minute] UTC");
    time::OffsetDateTime::from_unix_timestamp_nanos(ms as i128 * 1_000_000)
        .ok()
        .and_then(|t| t.format(&fmt).ok())
        .unwrap_or_else(|| "?".into())
}

fn ago(ms: i64) -> String {
    let d = (now_ms() - ms).max(0) / 1000;
    match d {
        0..=59 => "just now".into(),
        60..=3599 => format!("{}m ago", d / 60),
        3600..=86_399 => format!("{}h ago", d / 3600),
        _ => format!("{}d ago", d / 86_400),
    }
}

/// Draw the whole UI. Never panics on any size or on empty data.
pub fn draw(f: &mut Frame, app: &App) {
    let area = f.area();
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let msg = vec![
            line_st("Terminal too small", bold()),
            line(&format!(
                "pkgw tui needs at least {MIN_WIDTH}x{MIN_HEIGHT}; this terminal is {}x{}.",
                area.width, area.height
            )),
            line("Resize the window, or press q to quit."),
        ];
        f.render_widget(Paragraph::new(msg).wrap(Wrap { trim: true }), area);
        return;
    }
    let [tabs, body, status, hints] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(area);
    draw_tabs(f, app, tabs);
    match app.view {
        ViewId::Overview => draw_overview(f, app, body),
        ViewId::Environments => draw_envs(f, app, body),
        ViewId::RedFlags => draw_redflags(f, app, body),
        ViewId::Queue => draw_queue(f, app, body),
        ViewId::History => draw_history(f, app, body),
    }
    f.render_widget(
        Paragraph::new(Line::from(st(
            &app.status,
            Style::default().fg(Color::Yellow),
        ))),
        status,
    );
    f.render_widget(Paragraph::new(line_st(hints_for(app), dim())), hints);
    match &app.modal {
        Some(Modal::Help) => draw_help(f, area),
        Some(Modal::ConfirmApply(c)) => draw_confirm_apply(f, area, c),
        Some(Modal::ConfirmRollback { snapshot_id }) => draw_confirm_rollback(f, area, snapshot_id),
        None => {}
    }
}

fn hints_for(app: &App) -> &'static str {
    if app.filter.editing {
        return "type to filter · Enter done · Esc clear";
    }
    match app.view {
        ViewId::Overview => "1-5 views · r rescan · ? help · q quit",
        ViewId::Environments => "j/k move · Enter show findings · r rescan · ? help · q quit",
        ViewId::RedFlags => "j/k move · / filter · t tier · Esc clear · Enter detail · Bksp back",
        ViewId::Queue => {
            "j/k move · Space stage · a apply staged (confirm) · p next proposal · R refresh it · Enter detail"
        }
        ViewId::History => "j/k move · u roll back snapshot (confirm) · r rescan · q quit",
    }
}

fn draw_tabs(f: &mut Frame, app: &App, area: Rect) {
    const SHORT: [&str; 5] = ["Overview", "Envs", "Red Flags", "Queue", "History"];
    let mut spans = vec![st(" pkgw ", bold())];
    for (i, v) in ViewId::ALL.iter().enumerate() {
        let label = format!(" {} {} ", i + 1, SHORT[i]);
        spans.push(if *v == app.view {
            st(&label, sel().add_modifier(Modifier::BOLD))
        } else {
            s(&label)
        });
    }
    spans.push(st(
        &format!(
            "  L0 · rescan {}",
            if app.data.offline {
                "offline"
            } else {
                "online"
            }
        ),
        dim(),
    ));
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

// ───────────────────────── 1 Overview ─────────────────────────

fn draw_overview(f: &mut Frame, app: &App, area: Rect) {
    let d = &app.data;
    let mut l: Vec<Line> = Vec::new();
    match &d.scan {
        None => {
            l.push(line_st("No completed scan yet.", bold()));
            l.push(line(&format!(
                "Press r to scan ({}).",
                if d.offline {
                    "offline: local database only"
                } else {
                    "online: OSV"
                }
            )));
        }
        Some(sc) => {
            l.push(Line::from(vec![
                st("Posture: ", bold()),
                st(
                    sc.outcome.as_deref().unwrap_or("unfinished"),
                    match sc.outcome.as_deref() {
                        Some("complete") => Style::default().fg(Color::Green),
                        _ => Style::default().fg(Color::Yellow),
                    },
                ),
                s(&format!(
                    "   scan #{} ({}) · {} ({})",
                    sc.id,
                    sc.mode,
                    fmt_ms(sc.started_at),
                    ago(sc.started_at)
                )),
            ]));
            let counts: Vec<String> = d
                .status_counts
                .iter()
                .map(|(k, n)| format!("{k} {n}"))
                .collect();
            l.push(line(&format!(
                "Packages: {}",
                if counts.is_empty() {
                    "none".into()
                } else {
                    counts.join(" · ")
                }
            )));
        }
    }
    if !d.proposals.is_empty() {
        let stale = d.proposals.iter().filter(|p| p.refresh_needed).count();
        l.push(Line::from(vec![
            st("Proposals: ", bold()),
            st(
                &format!(
                    "{} proposal(s) waiting{}",
                    d.proposals.len(),
                    if stale > 0 {
                        format!(" ({stale} refresh needed)")
                    } else {
                        String::new()
                    }
                ),
                Style::default().fg(Color::Yellow),
            ),
            s(" · review in Queue (4): R re-plans, then confirm the fingerprint"),
        ]));
    }
    l.push(line(""));
    l.push(line_st("Findings by tier", bold()));
    for t in [
        Tier::T0Malware,
        Tier::T1Kev,
        Tier::T2Elevated,
        Tier::T3Routine,
    ] {
        let n = d.findings.iter().filter(|x| x.tier == t).count();
        l.push(Line::from(vec![
            s("  "),
            tier_badge(t),
            s(&format!("  {n}")),
        ]));
    }
    if app.has_malware() {
        l.push(line_st(
            "  MALWARE present: see Red Flags (3) for the Incident Isolation Checklist.",
            tier_style(Tier::T0Malware),
        ));
    }
    l.push(line(""));
    let blocking: Vec<_> = d
        .gaps
        .iter()
        .filter(|g| !g.reason.is_informational())
        .collect();
    l.push(Line::from(vec![
        st("Coverage gaps: ", bold()),
        s(&format!(
            "{} blocking · {} informational",
            blocking.len(),
            d.gaps.len() - blocking.len()
        )),
    ]));
    for g in blocking.iter().take(3) {
        l.push(line(&format!("  {} ({})", p(&g.path), gap_text(&g.reason))));
    }
    let (mut gl, mut rt, mut pr) = (0, 0, 0);
    for e in &d.environments {
        match env_group(e) {
            EnvGroup::Global => gl += 1,
            EnvGroup::Runtime => rt += 1,
            EnvGroup::Project => pr += 1,
        }
    }
    l.push(Line::from(vec![
        st("Environments: ", bold()),
        s(&format!(
            "{} ({gl} global, {rt} runtimes, {pr} projects)",
            d.environments.len()
        )),
    ]));
    let feeds: Vec<String> = d
        .feeds
        .iter()
        .map(|fd| match fd.last_success {
            None => format!("{} never synced", fd.name),
            Some(t) => format!(
                "{} synced {}{}",
                fd.name,
                ago(t),
                fd.model_version
                    .as_deref()
                    .map(|m| format!(" (model {m})"))
                    .unwrap_or_default()
            ),
        })
        .collect();
    l.push(Line::from(vec![
        st("Intelligence: ", bold()),
        s(&if feeds.is_empty() {
            "no feed state".to_owned()
        } else {
            feeds.join(" · ")
        }),
    ]));
    l.push(Line::from(vec![
        st("State DB: ", bold()),
        s(&format!(
            "schema {} · audit chain {} ({} entries) · {} snapshot(s)",
            d.db_schema
                .map(|v| format!("v{v}"))
                .unwrap_or_else(|| "?".into()),
            match d.audit_broken_at {
                None => "intact".to_owned(),
                Some(seq) => format!("BROKEN at #{seq}"),
            },
            d.audit.len(),
            d.snapshots.len()
        )),
    ]));
    for w in &d.warnings {
        l.push(line_st(
            &format!("warning: {w}"),
            Style::default().fg(Color::Yellow),
        ));
    }
    f.render_widget(
        Paragraph::new(l)
            .block(block(ViewId::Overview.title()))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn gap_text(r: &GapReason) -> String {
    match r {
        GapReason::PermissionDenied {
            macos_tcc_suspected: true,
        } => "permission denied; macOS privacy (TCC) suspected".into(),
        GapReason::PermissionDenied { .. } => "permission denied".into(),
        GapReason::ReparsePointSkipped => "reparse point skipped".into(),
        GapReason::SymlinkSkipped => "symlink skipped".into(),
        GapReason::Unreadable => "unreadable".into(),
        GapReason::ParseFailed { format } => format!("could not parse {format}"),
        GapReason::UnsupportedLockVersion { found } => {
            format!("unsupported lockfile version {}", u(found))
        }
        GapReason::DepthLimit => "depth limit".into(),
    }
}

// ───────────────────────── 2 Environments ─────────────────────────

/// Kind tag plus the runtime/tool detail, e.g. `npm_global node v18.0.0 (inactive)`.
pub fn env_kind_label(e: &Environment) -> String {
    let extra = match &e.kind {
        EnvKind::NpmGlobal { runtime, active } => format!(
            " node {}{}",
            runtime
                .version
                .as_ref()
                .map(u)
                .unwrap_or_else(|| "system".into()),
            if *active { " (active)" } else { " (inactive)" }
        ),
        EnvKind::UvTool { tool } => format!(" tool {}", u(tool)),
        EnvKind::PipxVenv { app } => format!(" app {}", u(app)),
        EnvKind::UserSite { python } => format!(" python {}", u(python)),
        EnvKind::RuntimeSite { runtime } | EnvKind::UvManagedPython { runtime } => format!(
            " python {}",
            runtime
                .version
                .as_ref()
                .map(u)
                .unwrap_or_else(|| "?".into())
        ),
        _ => String::new(),
    };
    format!("{}{extra}", e.kind.tag())
}

pub fn env_label(e: &Environment) -> String {
    format!("{} [{}]", p(&e.path), env_kind_label(e))
}

fn env_label_by_id(app: &App, id: &str) -> String {
    app.data
        .environments
        .iter()
        .find(|e| e.id.0 == id)
        .map(env_label)
        .unwrap_or_else(|| format!("env {id}"))
}

fn draw_envs(f: &mut Frame, app: &App, area: Rect) {
    let envs = &app.data.environments;
    let cur = app.selected_env();
    let mut items: Vec<ListItem> = Vec::new();
    let mut selected_row = None;
    for g in EnvGroup::ORDER {
        let members: Vec<usize> = (0..envs.len())
            .filter(|&i| env_group(&envs[i]) == g)
            .collect();
        items.push(ListItem::new(line_st(
            &format!("{} ({})", g.title(), members.len()),
            bold(),
        )));
        for i in members {
            let e = &envs[i];
            let nf = app
                .data
                .findings
                .iter()
                .filter(|f| f.package.env == e.id)
                .collect::<Vec<_>>();
            let worst = nf.iter().map(|f| f.tier).min();
            // short, fixed-meaning columns first so a long path is what gets clipped
            let mut spans = vec![s("  ")];
            spans.push(match worst {
                Some(t) => st(&format!("{:>2} finding(s)", nf.len()), tier_style(t)),
                None => st("    no findings", dim()),
            });
            spans.push(s(&format!(
                "  {:?}{}  ",
                e.manager,
                if e.lockfile.is_some() { "+lock" } else { "" }
            )));
            spans.push(st(&format!("[{}]", env_kind_label(e)), bold()));
            if e.startup_hooks
                .iter()
                .any(|h| h.executes_code && h.owner.is_none())
            {
                spans.push(st(" unowned startup hook", Style::default().fg(Color::Red)));
            }
            // the path comes last and keeps its tail: that is the part that tells paths apart
            let used: usize = spans.iter().map(|sp| sp.content.chars().count()).sum();
            let room = (area.width as usize).saturating_sub(2 + used + 2);
            spans.push(s(&format!("  {}", trunc_tail(&p(&e.path), room.max(8)))));
            if Some(i) == cur {
                selected_row = Some(items.len());
            }
            items.push(ListItem::new(Line::from(spans)));
        }
    }
    if envs.is_empty() {
        items.push(ListItem::new(line_st(
            "  No environments discovered yet (press r to scan).",
            dim(),
        )));
    }
    let list = List::new(items)
        .block(block(ViewId::Environments.title()))
        .highlight_style(sel());
    let mut state = ListState::default().with_selected(selected_row);
    f.render_stateful_widget(list, area, &mut state);
}

// ───────────────────────── 3 Red Flags ─────────────────────────

fn signals_short(f: &Finding) -> String {
    let mut v = Vec::new();
    if f.signals.kev.is_some() {
        v.push("KEV".to_owned());
    }
    if let Some(e) = &f.signals.epss {
        v.push(format!("E{:.2}", e.probability));
    }
    if let Some(c) = &f.signals.cvss {
        v.push(format!("C{:.1}", c.base_score));
    }
    if v.is_empty() {
        "-".into()
    } else {
        v.join(" ")
    }
}

fn relation_text(r: &Relation) -> &'static str {
    match r {
        Relation::Direct => "direct",
        Relation::GlobalTool => "global",
        Relation::Transitive { .. } => "transitive",
        Relation::Unknown => "unknown",
    }
}

pub fn status_text(s: &CooldownStatus) -> String {
    match s {
        CooldownStatus::Aged { age_minutes, .. } => format!("aged {}d", age_minutes / 1440),
        CooldownStatus::InWindow {
            remaining_minutes, ..
        } => format!("{}h left in window", (remaining_minutes + 59) / 60),
        CooldownStatus::Unknown => "publish time unknown (fail closed)".into(),
    }
}

pub fn gate_text(d: &CooldownDecision) -> String {
    match d {
        CooldownDecision::Allow { status } => format!("cooldown ok: {}", status_text(status)),
        CooldownDecision::Wait {
            status,
            bypass_checks,
        } => format!(
            "COOLDOWN WAIT: {}{}",
            status_text(status),
            bypass_checks
                .as_ref()
                .map(|b| format!(
                    " (bypass: osv-fix {} · no MAL {} · provenance {})",
                    yn(b.fixed_version_matches_osv),
                    yn(b.zero_mal_hits),
                    yn(b.provenance_continuous)
                ))
                .unwrap_or_default()
        ),
        CooldownDecision::Bypass { status, .. } => format!(
            "cooldown BYPASS (Tier 1, logged to audit): {}",
            status_text(status)
        ),
        CooldownDecision::Block { reason } => match reason {
            BlockReason::Malware => "BLOCKED: malware".into(),
            BlockReason::TrustRegression { .. } => "BLOCKED: provenance trust regression".into(),
        },
    }
}

fn yn(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

fn gate_short(plan: Option<&PlanDoc>, fid: &str) -> &'static str {
    let Some(p) = plan else { return "-" };
    for a in &p.actions {
        for it in &a.items {
            if it.finding_ids.iter().any(|x| x == fid) {
                return match &it.gate {
                    CooldownDecision::Allow { .. } => "ok",
                    CooldownDecision::Bypass { .. } => "bypass",
                    CooldownDecision::Wait { .. } => "wait",
                    CooldownDecision::Block { .. } => "block",
                };
            }
        }
    }
    for d in &p.deferred {
        if d.finding_ids.iter().any(|x| x == fid) {
            return match &d.step {
                LadderStep::Deferred {
                    why: DeferReason::GatesNotMet { .. },
                } => "wait",
                _ => "defer",
            };
        }
    }
    if p.blocked
        .iter()
        .any(|b| b.finding_ids.iter().any(|x| x == fid))
    {
        return "block";
    }
    "-"
}

fn cooldown_note(plan: Option<&PlanDoc>, fid: &str) -> String {
    let Some(p) = plan else {
        return "not planned (no scan or no plan)".into();
    };
    for a in &p.actions {
        for it in &a.items {
            if it.finding_ids.iter().any(|x| x == fid) {
                return gate_text(&it.gate);
            }
        }
    }
    for d in &p.deferred {
        if d.finding_ids.iter().any(|x| x == fid) {
            return match &d.step {
                LadderStep::Deferred { why } => format!("deferred: {}", defer_text(why)),
                other => step_text(other),
            };
        }
    }
    if p.blocked
        .iter()
        .any(|b| b.finding_ids.iter().any(|x| x == fid))
    {
        return "BLOCKED: malware is never remediated automatically".into();
    }
    "not in the queue (Tier 3 is reported, not planned)".into()
}

fn fix_text(f: &FixAssessment) -> String {
    match f {
        FixAssessment::Fixed {
            version,
            chain_checked,
        } => format!(
            "{} ({})",
            version,
            if *chain_checked {
                "re-checked clean"
            } else {
                "not re-checked"
            }
        ),
        FixAssessment::FixedAfterChain {
            first_fix,
            version: Some(v),
            ..
        } => format!("{v} ({first_fix} is itself vulnerable)"),
        FixAssessment::FixedAfterChain {
            first_fix,
            version: None,
            ..
        } => format!("no clean fix found ({first_fix} is itself vulnerable)"),
        FixAssessment::NoFix => "no fixed version".into(),
        FixAssessment::Unknown => "unknown".into(),
    }
}

fn reason_text(r: &TierReason) -> String {
    match r {
        TierReason::MalwareRecord { id } => format!("malware record {id}"),
        TierReason::KevListed { cve } => format!("{cve} is in CISA KEV"),
        TierReason::EpssAtOrAbove {
            cve,
            probability,
            threshold,
        } => format!("{cve} EPSS {probability:.3} >= {threshold}"),
        TierReason::DirectCritical {
            base_score,
            threshold,
        } => format!("direct dependency, CVSS {base_score:.1} >= {threshold}"),
        TierReason::Routine => "routine".into(),
    }
}

fn finding_detail(app: &App, f: &Finding, full: bool) -> Vec<Line<'static>> {
    let k = &f.package.key;
    let mut l = vec![Line::from(vec![
        tier_badge(f.tier),
        s(" "),
        st(&format!("{}@{}", u(&k.name), u(&k.version)), bold()),
        s(&format!("  {}", f.group.canonical)),
    ])];
    let others: Vec<&str> = f
        .group
        .ids
        .iter()
        .filter(|i| **i != f.group.canonical)
        .map(String::as_str)
        .collect();
    if !others.is_empty() {
        l.push(line(&format!("Also: {}", others.join(", "))));
    }
    l.push(line(&format!(
        "in {}",
        env_label_by_id(app, &f.package.env.0)
    )));
    if f.tier == Tier::T0Malware {
        l.push(line_st(
            "Never remediated automatically. Follow these steps:",
            tier_style(Tier::T0Malware),
        ));
        for (i, step) in INCIDENT_CHECKLIST.iter().enumerate() {
            l.push(line(&format!("{}. {step}", i + 1)));
        }
        if !full {
            return l;
        }
    }
    let mut sig = Vec::new();
    if let Some(kv) = &f.signals.kev {
        sig.push(format!("KEV since {}", kv.date_added));
    } else if !f.signals.kev_data_available {
        sig.push("KEV data missing".into());
    }
    if let Some(e) = &f.signals.epss {
        sig.push(format!("EPSS {:.3} ({})", e.probability, e.model_version));
    } else if !f.signals.epss_data_available {
        sig.push("EPSS data missing".into());
    }
    if let Some(c) = &f.signals.cvss {
        sig.push(format!("CVSS {:.1}", c.base_score));
    }
    l.push(line(&format!(
        "Tier reason: {} · signals: {}",
        reason_text(&f.reason),
        if sig.is_empty() {
            "none".into()
        } else {
            sig.join(" · ")
        }
    )));
    let chain = match &f.package.relation {
        Relation::Transitive { paths } => paths
            .first()
            .map(|pth| {
                let mut v: Vec<String> = pth.iter().map(|c| u(&c.name)).collect();
                v.push(u(&k.name));
                format!("transitive via {}", v.join(" -> "))
            })
            .unwrap_or_else(|| "transitive".into()),
        r => relation_text(r).into(),
    };
    l.push(line(&format!("Chain: {chain}")));
    l.push(line(&format!("Fix: {}", fix_text(&f.fix))));
    l.push(line(&format!(
        "Provenance: not evaluated in this build · Cooldown: {}",
        cooldown_note(app.data.queue.as_ref(), &f.id)
    )));
    // free text last: it is the part allowed to be clipped in the compact pane
    l.push(line(&u(&f.group.summary)));
    l
}

fn draw_redflags(f: &mut Frame, app: &App, area: Rect) {
    let vis = app.visible_findings();
    let selected = app.selected_finding();
    if app.detail
        && let Some(fd) = selected
    {
        let title = if fd.tier == Tier::T0Malware {
            "INCIDENT ISOLATION CHECKLIST (Tier 0 malware)"
        } else {
            "Finding detail (Backspace: back)"
        };
        f.render_widget(
            Paragraph::new(finding_detail(app, fd, true))
                .block(block(title))
                .wrap(Wrap { trim: false }),
            area,
        );
        return;
    }
    // Tier 0: the isolation checklist gets most of the height
    let detail_h = if selected.is_some_and(|fd| fd.tier == Tier::T0Malware) {
        14
    } else {
        9
    };
    let [fbar, table_area, detail_area] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(4),
        Constraint::Length(detail_h),
    ])
    .areas(area);
    let mut fs = vec![st("Filter ", bold())];
    fs.push(s(&if app.filter.editing {
        format!("/{}_", app.filter.text)
    } else if app.filter.text.is_empty() {
        "(/ to search)".into()
    } else {
        format!("/{}", app.filter.text)
    }));
    fs.push(s(&format!(
        "  tier {}",
        app.filter
            .max_tier
            .map(|t| format!("<= {t}"))
            .unwrap_or_else(|| "all".into())
    )));
    if let Some(e) = &app.filter.env {
        fs.push(s(&format!("  env {}", trunc(&env_label_by_id(app, e), 30))));
    }
    fs.push(s(&format!(
        "  ({} of {})",
        vis.len(),
        app.data.findings.len()
    )));
    f.render_widget(Paragraph::new(Line::from(fs)), fbar);

    let header = Row::new(
        ["Tier", "Package", "Advisory", "Signals", "Chain", "Gate"]
            .into_iter()
            .map(|h| Cell::from(line_st(h, bold()))),
    );
    let rows: Vec<Row> = vis
        .iter()
        .map(|&i| {
            let fd = &app.data.findings[i];
            let k = &fd.package.key;
            Row::new(vec![
                Cell::from(Line::from(tier_badge(fd.tier))),
                Cell::from(line(&format!("{}@{}", u(&k.name), u(&k.version)))),
                Cell::from(line(&fd.group.canonical)),
                Cell::from(line(&signals_short(fd))),
                Cell::from(line(relation_text(&fd.package.relation))),
                Cell::from(line(gate_short(app.data.queue.as_ref(), &fd.id))),
            ])
        })
        .collect();
    let empty = rows.is_empty();
    let table = Table::new(
        rows,
        [
            Constraint::Length(11),
            Constraint::Fill(2),
            Constraint::Length(19),
            Constraint::Fill(1),
            Constraint::Length(10),
            Constraint::Length(5),
        ],
    )
    .header(header)
    .block(block(ViewId::RedFlags.title()))
    .row_highlight_style(sel());
    let mut ts =
        TableState::default().with_selected((!empty).then(|| app.cursor(ViewId::RedFlags)));
    f.render_stateful_widget(table, table_area, &mut ts);

    let (title, body) = match selected {
        Some(fd) if fd.tier == Tier::T0Malware => (
            "INCIDENT ISOLATION CHECKLIST (Tier 0 malware)",
            finding_detail(app, fd, false),
        ),
        Some(fd) => ("Detail (Enter: expand)", finding_detail(app, fd, false)),
        None => (
            "Detail",
            vec![line_st(
                if app.data.findings.is_empty() {
                    "No findings."
                } else {
                    "No findings match the filter (Esc clears it)."
                },
                dim(),
            )],
        ),
    };
    f.render_widget(
        Paragraph::new(body)
            .block(block(title))
            .wrap(Wrap { trim: false }),
        detail_area,
    );
}

// ───────────────────────── 4 Remediation Queue ─────────────────────────

pub fn step_text(st_: &LadderStep) -> String {
    match st_ {
        LadderStep::DirectUpgrade { package, from, to } => {
            format!("upgrade direct dependency {package} {from} -> {to}")
        }
        LadderStep::UpgradeParent {
            parent,
            parent_to,
            child,
            child_to,
            ..
        } => format!("upgrade parent {parent} to {parent_to} (accepts {child} {child_to})"),
        LadderStep::InRangeRefresh { child, from, to } => {
            format!("refresh {child} within its declared range ({from} -> {to})")
        }
        LadderStep::ScopedOverride {
            mechanism,
            child,
            to,
            ..
        } => format!("scoped override ({mechanism:?}) {child} >= {to}"),
        LadderStep::Deferred { why } => format!("deferred: {}", defer_text(why)),
    }
}

pub fn defer_text(w: &DeferReason) -> String {
    match w {
        DeferReason::NoFix => "no fixed version".into(),
        DeferReason::FixUnknown => "fix unknown".into(),
        DeferReason::ChainUnresolved { .. } => "every fix is itself vulnerable".into(),
        DeferReason::MajorJump { from, to } => format!("major version jump {from} -> {to}"),
        DeferReason::NoSafeStep { detail } => format!("no safe step: {detail}"),
        DeferReason::UnsupportedEnvironment { detail } => format!("unsupported: {detail}"),
        DeferReason::ExternallyManaged => "externally managed (PEP 668)".into(),
        DeferReason::HashedRequirements => "hashed requirements".into(),
        DeferReason::InvalidName => "invalid package name".into(),
        DeferReason::ManagerNotFound { program } => format!("{program} not found on PATH"),
        DeferReason::EditFailed { detail } => format!("edit failed: {detail}"),
        DeferReason::EnvironmentHasMalware => "environment contains malware".into(),
        DeferReason::GatesNotMet { decision } => gate_text(decision),
    }
}

fn action_detail(a: &PlannedAction) -> Vec<Line<'static>> {
    let mut l = vec![Line::from(vec![
        st("Environment: ", bold()),
        s(&format!("{} ({:?})", p(&a.env_path), a.manager)),
    ])];
    for it in &a.items {
        l.push(Line::from(vec![
            s("  "),
            tier_badge(it.tier),
            s(" "),
            s(&step_text(&it.step)),
        ]));
        let gate_style = if it.gate.permits_update() {
            Style::default().fg(Color::Green)
        } else {
            Style::default().fg(Color::Yellow)
        };
        l.push(Line::from(vec![
            s("      "),
            st(&gate_text(&it.gate), gate_style),
        ]));
    }
    l.push(line_st("Exact commands (argv, no shell):", bold()));
    if a.commands.is_empty() {
        l.push(line_st("  (none: manifest edit only)", dim()));
    }
    for c in &a.commands {
        l.push(line(&format!(
            "  $ {}",
            display_argv(&c.to_spec()).join(" ")
        )));
    }
    for e in &a.edits {
        l.push(line_st(&format!("Diff preview: {}", p(&e.path)), bold()));
        for row in e.preview.lines() {
            let style = if row.starts_with('+') && !row.starts_with("+++") {
                Style::default().fg(Color::Green)
            } else if row.starts_with('-') && !row.starts_with("---") {
                Style::default().fg(Color::Red)
            } else {
                Style::default()
            };
            l.push(line_st(&format!("  {row}"), style));
        }
    }
    l
}

/// The pending proposals staged by scheduled runs (never applicable as-is).
fn proposal_lines(app: &App) -> Vec<Line<'static>> {
    let ps = &app.data.proposals;
    if ps.is_empty() {
        return vec![];
    }
    let mut l = vec![line_st(
        &format!(
            "Proposals waiting for review ({}): p select · R re-plan now (fresh fingerprint), then confirm",
            ps.len()
        ),
        bold(),
    )];
    for (i, p) in ps.iter().enumerate() {
        let tiers: Vec<String> = p.tiers.iter().map(|t| format!("T{t}")).collect();
        let mark = if i == app.proposal_cursor { "> " } else { "  " };
        let mut spans = vec![
            st(mark, bold()),
            s(&format!(
                "#{} staged {} · {} action(s), {} fix(es) [{}] · {} deferred · {} blocked",
                p.id,
                ago(p.created_at),
                p.actions,
                p.items,
                tiers.join(" "),
                p.deferred,
                p.blocked
            )),
        ];
        if p.refresh_needed {
            spans.push(st(
                &format!("  refresh needed: {}", p.stale_reasons.join("; ")),
                Style::default().fg(Color::Yellow),
            ));
        }
        l.push(Line::from(spans));
        if i == app.proposal_cursor {
            l.push(line_st(
                &format!(
                    "    online refresh (registry metadata): {}",
                    p.refresh_command
                ),
                dim(),
            ));
        }
    }
    l.push(line(""));
    l
}

fn draw_queue(f: &mut Frame, app: &App, area: Rect) {
    let Some(plan) = app.data.queue.as_ref() else {
        let mut l = proposal_lines(app);
        l.push(line("No remediation plan: run a scan first (r)."));
        l.push(line_st(
            "Level 0: the queue only previews fixes; applying needs a typed fingerprint.",
            dim(),
        ));
        f.render_widget(
            Paragraph::new(l)
                .block(block(ViewId::Queue.title()))
                .wrap(Wrap { trim: false }),
            area,
        );
        return;
    };
    let cur = app.cursor(ViewId::Queue);
    let title = format!(
        "{}: {} action(s) · {} staged · {} deferred · {} blocked",
        ViewId::Queue.title(),
        plan.actions.len(),
        app.staged.len(),
        plan.deferred.len(),
        plan.blocked.len()
    );
    if app.detail
        && let Some(a) = plan.actions.get(cur)
    {
        f.render_widget(
            Paragraph::new(action_detail(a))
                .block(block("Action detail (Backspace: back)"))
                .wrap(Wrap { trim: false }),
            area,
        );
        return;
    }
    let [top, bottom] =
        Layout::vertical([Constraint::Percentage(40), Constraint::Percentage(60)]).areas(area);
    let mut items: Vec<ListItem> = plan
        .actions
        .iter()
        .map(|a| {
            let mark = if app.staged.contains(&a.env_id) {
                "[x] "
            } else {
                "[ ] "
            };
            let gated = a.items.iter().any(|i| !i.gate.permits_update());
            let mut spans = vec![
                st(mark, bold()),
                tier_badge(a.tier),
                s(&format!(
                    " {:?} {} · {} fix(es)",
                    a.manager,
                    p(&a.env_path),
                    a.items.len()
                )),
            ];
            if gated {
                spans.push(st(
                    "  cooldown/provenance gate",
                    Style::default().fg(Color::Yellow),
                ));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();
    let n_actions = items.len();
    if items.is_empty() {
        items.push(ListItem::new(line_st(
            "  Nothing to apply at Tier 0-2.",
            dim(),
        )));
    }
    let list = List::new(items).block(block(&title)).highlight_style(sel());
    let mut state = ListState::default().with_selected((n_actions > 0).then_some(cur));
    f.render_stateful_widget(list, top, &mut state);

    let mut l = proposal_lines(app);
    l.extend(plan.actions.get(cur).map(action_detail).unwrap_or_default());
    if !plan.deferred.is_empty() {
        l.push(line_st("Deferred (not applicable now):", bold()));
        for d in &plan.deferred {
            l.push(Line::from(vec![
                s("  "),
                tier_badge(d.tier),
                s(&format!(
                    " {}@{}: {}",
                    u(&d.package),
                    u(&d.version),
                    step_text(&d.step)
                )),
            ]));
        }
    }
    if !plan.blocked.is_empty() {
        l.push(line_st(
            "Blocked (malware; never auto-remediated, see Red Flags checklist):",
            tier_style(Tier::T0Malware),
        ));
        for b in &plan.blocked {
            l.push(line(&format!("  {}@{}", u(&b.package), u(&b.version))));
        }
    }
    f.render_widget(
        Paragraph::new(l)
            .block(block("Selected fix"))
            .wrap(Wrap { trim: false }),
        bottom,
    );
}

// ───────────────────────── 5 Snapshots & History ─────────────────────────

fn draw_history(f: &mut Frame, app: &App, area: Rect) {
    let d = &app.data;
    let [top, bottom] =
        Layout::vertical([Constraint::Percentage(40), Constraint::Percentage(60)]).areas(area);
    let mut items: Vec<ListItem> = d
        .snapshots
        .iter()
        .map(|sn| {
            let style = match sn.state.as_str() {
                "committed" => Style::default().fg(Color::Green),
                "rolled_back" => dim(),
                "failed" => Style::default().fg(Color::Red),
                _ => Style::default().fg(Color::Yellow),
            };
            ListItem::new(Line::from(vec![
                s(&format!("{} ", trunc(&sn.id, 26))),
                st(&format!("{:<11}", sn.state), style),
                s(&format!(
                    " plan {} · {} · {}",
                    trunc(&sn.plan_fingerprint, 16),
                    fmt_ms(sn.created_at),
                    trunc(&env_label_by_id(app, &sn.env_id), 40)
                )),
            ]))
        })
        .collect();
    let n = items.len();
    if items.is_empty() {
        items.push(ListItem::new(line_st("  No snapshots yet.", dim())));
    }
    let list = List::new(items)
        .block(block(&format!(
            "Snapshots ({n}) · u: roll back the selected committed snapshot"
        )))
        .highlight_style(sel());
    let mut state =
        ListState::default().with_selected((n > 0).then(|| app.cursor(ViewId::History)));
    f.render_stateful_widget(list, top, &mut state);

    let bypasses = d.audit.iter().filter(|a| a.event == "bypass").count();
    let title = format!(
        "Audit log: {} entries · {} cooldown bypass(es) · chain {}",
        d.audit.len(),
        bypasses,
        match d.audit_broken_at {
            None => "intact".into(),
            Some(seq) => format!("BROKEN at #{seq}"),
        }
    );
    let rows: Vec<Row> = d
        .audit
        .iter()
        .rev()
        .map(|a| {
            let style = if a.event == "bypass" {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default()
            };
            let ev = if a.event == "bypass" {
                "cooldown bypass".to_owned()
            } else {
                a.event.clone()
            };
            Row::new(vec![
                Cell::from(line(&format!("#{}", a.seq))),
                Cell::from(line(&fmt_ms(a.at))),
                Cell::from(line(&a.actor)),
                Cell::from(line_st(&ev, style)),
                Cell::from(line(&trunc(&a.detail_json, 200))),
            ])
        })
        .collect();
    let empty = rows.is_empty();
    let header = Row::new(
        ["Seq", "When", "Actor", "Event", "Detail"]
            .into_iter()
            .map(|h| Cell::from(line_st(h, bold()))),
    );
    let mut table = Table::new(
        rows,
        [
            Constraint::Length(5),
            Constraint::Length(20),
            Constraint::Length(11),
            Constraint::Length(15),
            Constraint::Fill(1),
        ],
    )
    .header(header)
    .block(block(&title));
    if empty {
        table = table.footer(Row::new(vec![Cell::from(line_st(
            "No audit entries yet.",
            dim(),
        ))]));
    }
    f.render_widget(table, bottom);
}

// ───────────────────────── modals ─────────────────────────

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

fn draw_help(f: &mut Frame, area: Rect) {
    let r = centered(area, 72, 20);
    let rows = [
        ("1-5, Tab", "jump to a view / next view"),
        ("j/k, Down/Up", "move the selection"),
        ("Enter", "open (env -> its findings, finding/fix -> detail)"),
        ("Backspace", "back (close detail, clear env filter)"),
        ("Space", "Queue: stage / unstage the selected fix"),
        ("a / A", "Queue: confirm and apply the staged fixes"),
        (
            "p / R",
            "Queue: next proposal / re-plan it now, then confirm",
        ),
        ("u", "History: roll back the selected snapshot (confirm)"),
        ("/ t Esc", "Red Flags: search, cycle tier filter, clear"),
        ("r", "rescan (same offline/online rule as pkgw scan)"),
        ("?", "this help"),
        ("q, Ctrl-C", "quit"),
    ];
    let mut l = vec![line_st("Keys", bold())];
    for (k, d) in rows {
        l.push(Line::from(vec![st(&format!("  {k:<14}"), bold()), s(d)]));
    }
    l.push(line(""));
    l.push(line(
        "Level 0 (monitor) by default: applying needs the plan fingerprint typed in; \
         rollback needs y. Press any key to close.",
    ));
    f.render_widget(Clear, r);
    f.render_widget(
        Paragraph::new(l)
            .block(block("Help"))
            .wrap(Wrap { trim: false }),
        r,
    );
}

fn draw_confirm_apply(f: &mut Frame, area: Rect, c: &crate::app::ApplyConfirm) {
    let r = centered(area, 76, 18);
    let fp = c.plan.fingerprint.as_hex();
    let mut l = vec![
        line_st(
            if c.dry_run {
                "Dry run: run every check (gates, preflight, TOCTOU) but write nothing"
            } else {
                "Apply these fixes? Files change (snapshot first, rollback on failure)."
            },
            bold(),
        ),
        line(&format!(
            "{} fix(es) in {} environment(s); the plan expires {} min after planning.",
            c.plan.actions.iter().map(|a| a.items.len()).sum::<usize>(),
            c.plan.actions.len(),
            pkgw_policy::PLAN_TTL_MINUTES
        )),
    ];
    for a in c.plan.actions.iter().take(4) {
        l.push(line(&format!("  - {}", trunc(&p(&a.env_path), 66))));
    }
    l.push(line_st("Plan fingerprint:", bold()));
    l.push(line(&format!("  {}", &fp[..32.min(fp.len())])));
    l.push(line(&format!("  {}", fp.get(32..).unwrap_or(""))));
    l.push(line(&format!(
        "Type at least {MIN_CONFIRM_PREFIX} hex digits of it, then Enter:"
    )));
    l.push(Line::from(vec![
        st("> ", bold()),
        st(&format!("{}_", c.input), bold()),
    ]));
    if let Some(e) = &c.error {
        l.push(line_st(e, Style::default().fg(Color::Red)));
    }
    l.push(line_st(
        "Tab: toggle dry run · Esc: cancel (nothing is modified)",
        dim(),
    ));
    f.render_widget(Clear, r);
    f.render_widget(
        Paragraph::new(l)
            .block(block("Confirm plan fingerprint"))
            .wrap(Wrap { trim: false }),
        r,
    );
}

fn draw_confirm_rollback(f: &mut Frame, area: Rect, id: &str) {
    let r = centered(area, 70, 8);
    let l = vec![
        line_st("Roll back this snapshot?", bold()),
        line(&format!("  {id}")),
        line("Every file it covers is restored byte-for-byte; logged to the audit log."),
        line(""),
        line_st("y: roll back · n/Esc: cancel", bold()),
    ];
    f.render_widget(Clear, r);
    f.render_widget(
        Paragraph::new(l)
            .block(block("Confirm rollback"))
            .wrap(Wrap { trim: false }),
        r,
    );
}
