//! Pure state machine: `handle_key(KeyEvent) -> Vec<Effect>`. No terminal, no I/O, no store.
//! [`perform`] executes effects through a [`Host`] and feeds the results back, so the whole
//! interaction (including the confirmation gates) is unit-testable with a fake host.

use std::collections::BTreeSet;

use pkgw_model::{EnvKind, Environment, Finding, Tier};
use pkgw_remediate::plan::PlanDoc;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::data::{Dashboard, Host};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewId {
    Overview,
    Environments,
    RedFlags,
    Queue,
    History,
}

impl ViewId {
    pub const ALL: [ViewId; 5] = [
        ViewId::Overview,
        ViewId::Environments,
        ViewId::RedFlags,
        ViewId::Queue,
        ViewId::History,
    ];
    pub fn index(self) -> usize {
        self as usize
    }
    pub fn title(self) -> &'static str {
        match self {
            ViewId::Overview => "Overview",
            ViewId::Environments => "Environments",
            ViewId::RedFlags => "Red Flags",
            ViewId::Queue => "Remediation Queue",
            ViewId::History => "Snapshots & History",
        }
    }
}

/// Typed fingerprint confirmation for one staged (stored) plan.
#[derive(Clone, Debug, PartialEq)]
pub struct ApplyConfirm {
    pub plan: Box<PlanDoc>,
    pub input: String,
    pub dry_run: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Modal {
    Help,
    ConfirmApply(ApplyConfirm),
    ConfirmRollback { snapshot_id: String },
}

/// Work the binary must do. Only `Apply` and `Rollback` modify files, and both are emitted only
/// from a confirmation modal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    Quit,
    Rescan,
    /// Build and store a plan restricted to these environments' actions, then confirm it.
    Stage(BTreeSet<String>),
    /// Re-plan a pending proposal now (fresh fingerprint), then confirm it.
    RefreshProposal(i64),
    Apply {
        confirmation: String,
        dry_run: bool,
    },
    Rollback(String),
}

/// Red Flags filter. `max_tier` keeps findings at or more urgent than that tier.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filter {
    pub text: String,
    pub editing: bool,
    pub max_tier: Option<u8>,
    pub env: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvGroup {
    Global,
    Runtime,
    Project,
}

impl EnvGroup {
    pub const ORDER: [EnvGroup; 3] = [EnvGroup::Global, EnvGroup::Runtime, EnvGroup::Project];
    pub fn title(self) -> &'static str {
        match self {
            EnvGroup::Global => "Global managers",
            EnvGroup::Runtime => "Runtimes (inactive Node, Python interpreters)",
            EnvGroup::Project => "Local projects",
        }
    }
}

pub fn env_group(e: &Environment) -> EnvGroup {
    match &e.kind {
        EnvKind::NpmGlobal { active: false, .. }
        | EnvKind::RuntimeSite { .. }
        | EnvKind::UvManagedPython { .. } => EnvGroup::Runtime,
        k if k.is_global() => EnvGroup::Global,
        _ => EnvGroup::Project,
    }
}

/// Environment indices in display order (grouped, stable within a group).
pub fn env_order(envs: &[Environment]) -> Vec<usize> {
    EnvGroup::ORDER
        .iter()
        .flat_map(|g| {
            envs.iter()
                .enumerate()
                .filter(move |(_, e)| env_group(e) == *g)
                .map(|(i, _)| i)
        })
        .collect()
}

pub struct App {
    pub view: ViewId,
    pub data: Dashboard,
    pub filter: Filter,
    /// Queue actions staged with Space, keyed by env id (one action per environment).
    pub staged: BTreeSet<String>,
    pub modal: Option<Modal>,
    /// Red Flags: show the selected finding full-height.
    pub detail: bool,
    pub status: String,
    pub quit: bool,
    /// Queue view: the selected pending proposal (index into `data.proposals`).
    pub proposal_cursor: usize,
    cursors: [usize; 5],
}

pub const LEVEL0_NOTICE: &str =
    "Level 0 (monitor): nothing changes without a typed confirmation. ? for help.";

impl App {
    pub fn new(data: Dashboard) -> Self {
        App {
            view: ViewId::Overview,
            data,
            filter: Filter::default(),
            staged: BTreeSet::new(),
            modal: None,
            detail: false,
            status: LEVEL0_NOTICE.into(),
            quit: false,
            proposal_cursor: 0,
            cursors: [0; 5],
        }
    }

    /// Replace the data (after a reload). Staging survives only for actions still in the queue.
    pub fn set_data(&mut self, data: Dashboard) {
        self.data = data;
        let still: BTreeSet<String> = self
            .data
            .queue
            .iter()
            .flat_map(|p| p.actions.iter().map(|a| a.env_id.clone()))
            .collect();
        self.staged.retain(|e| still.contains(e));
        if let Some(env) = &self.filter.env
            && !self.data.environments.iter().any(|e| &e.id.0 == env)
        {
            self.filter.env = None;
        }
        for v in ViewId::ALL {
            self.clamp(v);
        }
        self.proposal_cursor = self
            .proposal_cursor
            .min(self.data.proposals.len().saturating_sub(1));
    }

    pub fn selected_proposal(&self) -> Option<&crate::data::ProposalInfo> {
        self.data.proposals.get(self.proposal_cursor)
    }

    pub fn cursor(&self, v: ViewId) -> usize {
        self.cursors[v.index()]
    }

    fn len(&self, v: ViewId) -> usize {
        match v {
            ViewId::Overview => 0,
            ViewId::Environments => self.data.environments.len(),
            ViewId::RedFlags => self.visible_findings().len(),
            ViewId::Queue => self.data.queue.as_ref().map_or(0, |p| p.actions.len()),
            ViewId::History => self.data.snapshots.len(),
        }
    }

    fn clamp(&mut self, v: ViewId) {
        let n = self.len(v);
        let c = &mut self.cursors[v.index()];
        *c = if n == 0 { 0 } else { (*c).min(n - 1) };
    }

    fn move_cursor(&mut self, down: bool) {
        let v = self.view;
        let n = self.len(v);
        let c = &mut self.cursors[v.index()];
        if n == 0 {
            *c = 0;
        } else if down {
            *c = (*c + 1).min(n - 1);
        } else {
            *c = c.saturating_sub(1);
        }
    }

    /// Indices into `data.findings` that pass the filter, most urgent first.
    pub fn visible_findings(&self) -> Vec<usize> {
        let needle = self.filter.text.to_lowercase();
        let mut v: Vec<usize> = self
            .data
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| self.filter.max_tier.is_none_or(|t| f.tier.number() <= t))
            .filter(|(_, f)| {
                self.filter
                    .env
                    .as_ref()
                    .is_none_or(|e| &f.package.env.0 == e)
            })
            .filter(|(_, f)| needle.is_empty() || finding_matches(f, &needle))
            .map(|(i, _)| i)
            .collect();
        v.sort_by_key(|&i| (self.data.findings[i].tier, i));
        v
    }

    pub fn selected_finding(&self) -> Option<&Finding> {
        self.visible_findings()
            .get(self.cursor(ViewId::RedFlags))
            .map(|&i| &self.data.findings[i])
    }

    /// Environment index under the Environments cursor.
    pub fn selected_env(&self) -> Option<usize> {
        env_order(&self.data.environments)
            .get(self.cursor(ViewId::Environments))
            .copied()
    }

    pub fn has_malware(&self) -> bool {
        self.data.findings.iter().any(|f| f.tier == Tier::T0Malware)
    }

    /// Handle one key. Returns the effects to perform (usually none).
    pub fn handle_key(&mut self, k: KeyEvent) -> Vec<Effect> {
        if k.kind == KeyEventKind::Release {
            return vec![];
        }
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            self.quit = true;
            return vec![Effect::Quit];
        }
        if let Some(m) = self.modal.take() {
            return self.modal_key(m, k);
        }
        if self.filter.editing {
            self.filter_key(k);
            return vec![];
        }
        match k.code {
            KeyCode::Char('q') => {
                self.quit = true;
                return vec![Effect::Quit];
            }
            KeyCode::Char('?') => self.modal = Some(Modal::Help),
            KeyCode::Char(c @ '1'..='5') => {
                self.view = ViewId::ALL[(c as u8 - b'1') as usize];
                self.detail = false;
            }
            KeyCode::Tab => self.view = ViewId::ALL[(self.view.index() + 1) % 5],
            KeyCode::BackTab => self.view = ViewId::ALL[(self.view.index() + 4) % 5],
            KeyCode::Char('j') | KeyCode::Down => self.move_cursor(true),
            KeyCode::Char('k') | KeyCode::Up => self.move_cursor(false),
            KeyCode::Char('r') => {
                self.status = if self.data.offline {
                    "Rescanning (offline: no network)...".into()
                } else {
                    "Rescanning (online: OSV)...".into()
                };
                return vec![Effect::Rescan];
            }
            KeyCode::Enter => self.enter(),
            KeyCode::Backspace => self.back(),
            _ => return self.view_key(k),
        }
        vec![]
    }

    fn enter(&mut self) {
        match self.view {
            ViewId::Environments => {
                if let Some(i) = self.selected_env() {
                    self.filter.env = Some(self.data.environments[i].id.0.clone());
                    self.view = ViewId::RedFlags;
                    self.cursors[ViewId::RedFlags.index()] = 0;
                    self.clamp(ViewId::RedFlags);
                }
            }
            ViewId::RedFlags | ViewId::Queue => self.detail = !self.detail,
            _ => {}
        }
    }

    fn back(&mut self) {
        if self.detail {
            self.detail = false;
        } else if self.view == ViewId::RedFlags && self.filter.env.is_some() {
            self.filter.env = None;
            self.view = ViewId::Environments;
            self.clamp(ViewId::RedFlags);
        }
    }

    fn view_key(&mut self, k: KeyEvent) -> Vec<Effect> {
        match (self.view, k.code) {
            (ViewId::RedFlags, KeyCode::Char('/')) => self.filter.editing = true,
            (ViewId::RedFlags, KeyCode::Char('t')) => {
                self.filter.max_tier = match self.filter.max_tier {
                    None => Some(0),
                    Some(t) if t < 2 => Some(t + 1),
                    Some(_) => None,
                };
                self.clamp(ViewId::RedFlags);
            }
            (ViewId::RedFlags, KeyCode::Esc) => {
                self.filter = Filter::default();
                self.clamp(ViewId::RedFlags);
            }
            (ViewId::Queue, KeyCode::Char(' ')) => self.toggle_staged(),
            (ViewId::Queue, KeyCode::Char('a' | 'A')) => {
                if self.staged.is_empty() {
                    self.status = "Nothing staged: select fixes with Space first.".into();
                } else {
                    self.status = "Building the plan for the staged fixes...".into();
                    return vec![Effect::Stage(self.staged.clone())];
                }
            }
            (ViewId::Queue, KeyCode::Char('p')) => {
                let n = self.data.proposals.len();
                if n == 0 {
                    self.status = "No proposals waiting.".into();
                } else {
                    self.proposal_cursor = (self.proposal_cursor + 1) % n;
                }
            }
            (ViewId::Queue, KeyCode::Char('R')) => match self
                .selected_proposal()
                .map(|p| (p.id, p.refresh_command.clone()))
            {
                // Never applies: re-plans now (fresh fingerprint), then the typed confirmation.
                Some((id, cmd)) => {
                    self.status = format!(
                        "Refreshing proposal #{id} from the registry caches (for an online refresh run `{cmd}`)..."
                    );
                    return vec![Effect::RefreshProposal(id)];
                }
                None => self.status = "No proposals waiting.".into(),
            },
            (ViewId::History, KeyCode::Char('u')) => {
                match self.data.snapshots.get(self.cursor(ViewId::History)) {
                    Some(s) if s.can_roll_back() => {
                        self.modal = Some(Modal::ConfirmRollback {
                            snapshot_id: s.id.clone(),
                        })
                    }
                    Some(_) => self.status = "Only committed snapshots can be rolled back.".into(),
                    None => self.status = "No snapshot selected.".into(),
                }
            }
            _ => {}
        }
        vec![]
    }

    fn toggle_staged(&mut self) {
        let Some(a) = self
            .data
            .queue
            .as_ref()
            .and_then(|p| p.actions.get(self.cursor(ViewId::Queue)))
        else {
            return;
        };
        if !self.staged.remove(&a.env_id) {
            self.staged.insert(a.env_id.clone());
        }
    }

    fn filter_key(&mut self, k: KeyEvent) {
        match k.code {
            KeyCode::Enter => self.filter.editing = false,
            KeyCode::Esc => {
                self.filter.text.clear();
                self.filter.editing = false;
            }
            KeyCode::Backspace => {
                self.filter.text.pop();
            }
            // Printable only: the filter text is drawn back, so it gets the same treatment as
            // any other text (and is sanitized again when rendered).
            KeyCode::Char(c) if !c.is_control() && self.filter.text.chars().count() < 64 => {
                self.filter.text.push(c)
            }
            _ => {}
        }
        self.clamp(ViewId::RedFlags);
    }

    fn modal_key(&mut self, m: Modal, k: KeyEvent) -> Vec<Effect> {
        match m {
            Modal::Help => {
                // any key closes help; it never acts
                vec![]
            }
            Modal::ConfirmRollback { snapshot_id } => match k.code {
                KeyCode::Char('y') => {
                    self.status = "Rolling back...".into();
                    vec![Effect::Rollback(snapshot_id)]
                }
                KeyCode::Char('n' | 'q') | KeyCode::Esc => {
                    self.status = "Rollback cancelled.".into();
                    vec![]
                }
                _ => {
                    self.modal = Some(Modal::ConfirmRollback { snapshot_id });
                    vec![]
                }
            },
            Modal::ConfirmApply(mut c) => match k.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.status = "Apply cancelled; nothing was modified.".into();
                    vec![]
                }
                KeyCode::Tab => {
                    c.dry_run = !c.dry_run;
                    self.modal = Some(Modal::ConfirmApply(c));
                    vec![]
                }
                KeyCode::Backspace => {
                    c.input.pop();
                    c.error = None;
                    self.modal = Some(Modal::ConfirmApply(c));
                    vec![]
                }
                KeyCode::Char(ch) if ch.is_ascii_hexdigit() => {
                    if c.input.len() < 64 {
                        c.input.push(ch.to_ascii_lowercase());
                    }
                    c.error = None;
                    self.modal = Some(Modal::ConfirmApply(c));
                    vec![]
                }
                KeyCode::Enter => {
                    // Same resolution rule as `pkgw apply --confirm` (prefix >= 16 hex digits),
                    // against the one plan shown. The binary re-checks it against the store.
                    let fp = std::slice::from_ref(&c.plan.fingerprint);
                    match pkgw_policy::resolve_confirmation(&c.input, fp) {
                        Ok(_) => {
                            self.status = if c.dry_run {
                                "Dry run: checking every gate...".into()
                            } else {
                                "Applying (snapshot first)...".into()
                            };
                            vec![Effect::Apply {
                                confirmation: c.input,
                                dry_run: c.dry_run,
                            }]
                        }
                        Err(e) => {
                            c.error = Some(format!("{e}; nothing was applied"));
                            self.modal = Some(Modal::ConfirmApply(c));
                            vec![]
                        }
                    }
                }
                _ => {
                    self.modal = Some(Modal::ConfirmApply(c));
                    vec![]
                }
            },
        }
    }

    /// A staged plan came back from the host: ask for its fingerprint.
    pub fn on_staged(&mut self, plan: PlanDoc) {
        if plan.actions.is_empty() {
            self.status =
                "The staged fixes are no longer applicable (re-planned); nothing to confirm."
                    .into();
            return;
        }
        self.status = "Confirm the fingerprint to apply.".into();
        self.modal = Some(Modal::ConfirmApply(ApplyConfirm {
            plan: Box::new(plan),
            input: String::new(),
            dry_run: false,
            error: None,
        }));
    }
}

fn finding_matches(f: &Finding, needle: &str) -> bool {
    let k = &f.package.key;
    let hay = [
        k.name.render(),
        k.version.render(),
        std::borrow::Cow::Borrowed(f.group.canonical.as_str()),
        f.group.summary.render(),
    ];
    hay.iter().any(|h| h.to_lowercase().contains(needle))
        || f.group
            .ids
            .iter()
            .any(|i| i.to_lowercase().contains(needle))
}

/// Execute one effect through the host and update the app. Never panics on host errors.
pub fn perform(host: &mut dyn Host, app: &mut App, eff: Effect) {
    let err = |e: anyhow::Error| format!("error: {e:#}");
    match eff {
        Effect::Quit => app.quit = true,
        Effect::Rescan => {
            app.status = match host.rescan() {
                Ok(s) => s,
                Err(e) => err(e),
            };
            reload(host, app);
        }
        Effect::Stage(envs) => match host.stage(&envs) {
            Ok(plan) => app.on_staged(plan),
            Err(e) => app.status = err(e),
        },
        Effect::RefreshProposal(id) => {
            let r = host.refresh_proposal(id);
            // The proposal is now `refreshed`: reload first so it leaves the list, then confirm.
            reload(host, app);
            match r {
                Ok(plan) => app.on_staged(plan),
                Err(e) => app.status = err(e),
            }
        }
        Effect::Apply {
            confirmation,
            dry_run,
        } => {
            app.status = match host.apply(&confirmation, dry_run) {
                Ok(s) => {
                    if !dry_run {
                        app.staged.clear();
                    }
                    s
                }
                Err(e) => err(e),
            };
            reload(host, app);
        }
        Effect::Rollback(id) => {
            app.status = match host.rollback(&id) {
                Ok(s) => s,
                Err(e) => err(e),
            };
            reload(host, app);
        }
    }
}

/// Reload data; keeps the current status unless loading itself fails.
pub fn reload(host: &mut dyn Host, app: &mut App) {
    match host.load() {
        Ok(d) => app.set_data(d),
        Err(e) => app.status = format!("error: reloading state failed: {e:#}"),
    }
}
