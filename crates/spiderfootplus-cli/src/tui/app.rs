//! What the TUI shows, and what a key does to it.
//!
//! Nothing here touches the terminal or the database. A key press changes
//! the state and returns the work it needs as [`Effect`]s, which
//! `backend.rs` carries out and writes back into the state. That split is
//! what lets the tests press keys and read the screen without a terminal.

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::widgets::{ListState, TableState};
use spiderfootplus_core::diff::Diff;
use spiderfootplus_core::store::{LogLine, ScanRecord};
use spiderfootplus_core::{Correlation, Event, ModuleHealth};
use std::collections::HashMap;
use uuid::Uuid;

/// Events read from the database at a time.
pub const PAGE: i64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Findings,
    Events,
    Modules,
    Changes,
}

impl Tab {
    pub const ALL: [Tab; 5] = [
        Tab::Overview,
        Tab::Findings,
        Tab::Events,
        Tab::Modules,
        Tab::Changes,
    ];

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }

    pub fn name(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Findings => "Findings",
            Tab::Events => "Events",
            Tab::Modules => "Modules",
            Tab::Changes => "Changes",
        }
    }
}

/// One line of the scan list.
#[derive(Debug, Clone)]
pub struct ScanRow {
    pub rec: ScanRecord,
    /// Grade and number of findings, for a scan that has ended.
    pub posture: Option<(char, usize)>,
}

/// A profile the new-scan dialog offers.
#[derive(Debug, Clone)]
pub struct ProfileChoice {
    pub name: String,
    pub about: String,
    pub modules: usize,
    /// Modules that open their own connections to the target, past a proxy.
    pub direct: usize,
}

#[derive(Debug, Clone, Default)]
pub struct NewScan {
    pub target: String,
    pub profile: usize,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EventDetail {
    pub event: Event,
    /// Where it came from: the scan's target first, the event's parent last.
    pub lineage: Vec<Event>,
    pub scroll: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirm {
    Delete {
        id: Uuid,
        target: String,
    },
    Stop,
    /// Leave while scans started here are still running.
    Quit {
        running: usize,
    },
}

#[derive(Debug, Clone)]
pub enum Modal {
    Help,
    NewScan(NewScan),
    /// Typing the text events must contain.
    Search(String),
    Confirm(Confirm),
    Event(Box<EventDetail>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub text: String,
    pub error: bool,
}

/// Scroll positions of the lists of a scan. Kept between frames so a list
/// moves only when the selection leaves what is shown.
#[derive(Debug, Default)]
pub struct Lists {
    pub findings: ListState,
    pub evidence: TableState,
    pub types: ListState,
    pub events: TableState,
    pub modules: TableState,
}

/// An open scan.
#[derive(Debug)]
pub struct ScanView {
    pub rec: ScanRecord,
    pub tab: Tab,
    /// Events per type, most first.
    pub counts: Vec<(String, i64)>,
    pub findings: Vec<Correlation>,
    pub health: Vec<ModuleHealth>,
    pub logs: Vec<LogLine>,
    /// What changed since the previous scan of the target, when there is one.
    pub changes: Option<Diff>,
    pub changes_scroll: u16,

    pub finding_sel: usize,
    /// The events the selected finding rests on.
    pub evidence: Vec<Event>,
    pub evidence_sel: usize,
    /// The right-hand pane has the keys (evidence, or the event table).
    pub in_detail: bool,

    /// 0 is every type; n is `counts[n - 1]`.
    pub type_sel: usize,
    pub events: Vec<Event>,
    pub events_total: i64,
    pub event_sel: usize,
    /// Events must contain this text.
    pub search: String,

    pub module_sel: usize,
    /// Started from this window, so it can be paused and stopped here.
    pub controllable: bool,
    pub paused: bool,
    /// The newest events, shown while the scan runs.
    pub recent: Vec<Event>,
    pub lists: Lists,
}

impl ScanView {
    pub fn new(rec: ScanRecord) -> Self {
        Self {
            rec,
            tab: Tab::Overview,
            counts: Vec::new(),
            findings: Vec::new(),
            health: Vec::new(),
            logs: Vec::new(),
            changes: None,
            changes_scroll: 0,
            finding_sel: 0,
            evidence: Vec::new(),
            evidence_sel: 0,
            in_detail: false,
            type_sel: 0,
            events: Vec::new(),
            events_total: 0,
            event_sel: 0,
            search: String::new(),
            module_sel: 0,
            controllable: false,
            paused: false,
            recent: Vec::new(),
            lists: Lists::default(),
        }
    }

    pub fn running(&self) -> bool {
        !self.rec.status.is_terminal()
    }

    pub fn total_events(&self) -> i64 {
        self.counts.iter().map(|(_, n)| n).sum()
    }

    /// The event type the table is narrowed to.
    pub fn selected_type(&self) -> Option<&str> {
        self.type_sel
            .checked_sub(1)
            .and_then(|i| self.counts.get(i))
            .map(|(t, _)| t.as_str())
    }

    /// The event under the cursor in the pane that has the keys.
    pub fn focused_event(&self) -> Option<&Event> {
        if !self.in_detail {
            return None;
        }
        match self.tab {
            Tab::Findings => self.evidence.get(self.evidence_sel),
            Tab::Events => self.events.get(self.event_sel),
            _ => None,
        }
    }

    /// Keep every selection inside its list after the data changed.
    pub fn clamp(&mut self) {
        let fit = |sel: &mut usize, len: usize| *sel = (*sel).min(len.saturating_sub(1));
        fit(&mut self.finding_sel, self.findings.len());
        fit(&mut self.evidence_sel, self.evidence.len());
        fit(&mut self.type_sel, self.counts.len() + 1);
        fit(&mut self.event_sel, self.events.len());
        fit(&mut self.module_sel, self.health.len());
        if self.in_detail && self.focused_event().is_none() {
            self.in_detail = false;
        }
    }
}

/// Work a key press asks for. `Backend::apply` does it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Read the scan list again (from the server too, with `--server`).
    ReloadScans,
    OpenScan(Uuid),
    /// Read the open scan again.
    Refresh,
    /// The first page of events for the chosen type and search text.
    LoadEvents,
    MoreEvents,
    LoadEvidence,
    ShowEvent(Uuid),
    SetFalsePositive {
        event: Uuid,
        value: bool,
    },
    DeleteScan(Uuid),
    StartScan {
        target: String,
        profile: String,
    },
    Pause(bool),
    Stop,
}

pub enum Screen {
    Scans,
    Scan(Box<ScanView>),
}

pub struct App {
    pub screen: Screen,
    pub scans: Vec<ScanRow>,
    pub scans_sel: usize,
    pub scans_state: TableState,
    pub modal: Option<Modal>,
    pub notice: Option<Notice>,
    pub quit: bool,
    /// Where the scans are read from, for the top line.
    pub source: String,
    /// Reading a server's scans: nothing here can be changed.
    pub read_only: bool,
    pub profiles: Vec<ProfileChoice>,
    /// The proxy scans started here go through, if one is set.
    pub proxy: Option<String>,
    /// What each rule means, by rule id.
    pub rule_help: HashMap<String, String>,
    /// Scans started from this window that have not ended.
    pub running_here: usize,
    /// Counts redraws that animate (the spinner).
    pub frame: usize,
    pub color: bool,
}

impl App {
    pub fn new(source: String, read_only: bool) -> Self {
        Self {
            screen: Screen::Scans,
            scans: Vec::new(),
            scans_sel: 0,
            scans_state: TableState::default(),
            modal: None,
            notice: None,
            quit: false,
            source,
            read_only,
            profiles: Vec::new(),
            proxy: None,
            rule_help: HashMap::new(),
            running_here: 0,
            frame: 0,
            color: true,
        }
    }

    pub fn scan(&self) -> Option<&ScanView> {
        match &self.screen {
            Screen::Scan(v) => Some(v),
            Screen::Scans => None,
        }
    }

    pub fn scan_mut(&mut self) -> Option<&mut ScanView> {
        match &mut self.screen {
            Screen::Scan(v) => Some(v),
            Screen::Scans => None,
        }
    }

    pub fn say(&mut self, text: impl Into<String>) {
        self.notice = Some(Notice {
            text: text.into(),
            error: false,
        });
    }

    pub fn fail(&mut self, text: impl Into<String>) {
        self.notice = Some(Notice {
            text: text.into(),
            error: true,
        });
    }

    fn refuse_read_only(&mut self, what: &str) -> bool {
        if self.read_only {
            self.fail(format!(
                "{what} is not available with --server: this window only reads the server's scans"
            ));
        }
        self.read_only
    }

    /// A key was pressed. Returns the work it needs.
    pub fn on_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return self.ask_quit();
        }
        self.notice = None;
        if self.modal.is_some() {
            return self.modal_key(key);
        }
        if key.code == KeyCode::Char('?') {
            self.modal = Some(Modal::Help);
            return Vec::new();
        }
        match self.screen {
            Screen::Scans => self.scans_key(key),
            Screen::Scan(_) => self.scan_key(key),
        }
    }

    fn ask_quit(&mut self) -> Vec<Effect> {
        if self.running_here > 0
            && !matches!(self.modal, Some(Modal::Confirm(Confirm::Quit { .. })))
        {
            self.modal = Some(Modal::Confirm(Confirm::Quit {
                running: self.running_here,
            }));
        } else {
            self.quit = true;
        }
        Vec::new()
    }

    fn modal_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        let Some(modal) = self.modal.as_mut() else {
            return Vec::new();
        };
        match modal {
            Modal::Help => self.modal = None,
            Modal::NewScan(form) => match key.code {
                KeyCode::Esc => self.modal = None,
                KeyCode::Enter => {
                    let target = form.target.trim().to_string();
                    if target.is_empty() {
                        form.error = Some("type a target first".into());
                        return Vec::new();
                    }
                    let Some(profile) = self.profiles.get(form.profile) else {
                        form.error = Some("no profile to scan with".into());
                        return Vec::new();
                    };
                    form.error = None;
                    return vec![Effect::StartScan {
                        target,
                        profile: profile.name.clone(),
                    }];
                }
                // The profile is drawn between ‹ and ›, so the arrows turn it.
                KeyCode::Tab | KeyCode::Down | KeyCode::Right => {
                    form.profile = (form.profile + 1) % self.profiles.len().max(1);
                }
                KeyCode::BackTab | KeyCode::Up | KeyCode::Left => {
                    let n = self.profiles.len().max(1);
                    form.profile = (form.profile + n - 1) % n;
                }
                KeyCode::Backspace => {
                    form.target.pop();
                    form.error = None;
                }
                KeyCode::Char(c) if form.target.chars().count() < 253 => {
                    form.target.push(c);
                    form.error = None;
                }
                _ => {}
            },
            Modal::Search(text) => match key.code {
                KeyCode::Esc => self.modal = None,
                KeyCode::Enter => {
                    let text = text.trim().to_string();
                    self.modal = None;
                    if let Some(v) = self.scan_mut() {
                        v.search = text;
                        v.tab = Tab::Events;
                        return vec![Effect::LoadEvents];
                    }
                }
                KeyCode::Backspace => {
                    text.pop();
                }
                KeyCode::Char(c) if text.chars().count() < 120 => text.push(c),
                _ => {}
            },
            Modal::Confirm(what) => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    let what = what.clone();
                    self.modal = None;
                    return match what {
                        Confirm::Delete { id, .. } => vec![Effect::DeleteScan(id)],
                        Confirm::Stop => vec![Effect::Stop],
                        Confirm::Quit { .. } => {
                            self.quit = true;
                            Vec::new()
                        }
                    };
                }
                _ => self.modal = None,
            },
            Modal::Event(detail) => match key.code {
                KeyCode::Down | KeyCode::Char('j') => {
                    detail.scroll = detail.scroll.saturating_add(1)
                }
                KeyCode::Up | KeyCode::Char('k') => detail.scroll = detail.scroll.saturating_sub(1),
                KeyCode::PageDown | KeyCode::Char(' ') => {
                    detail.scroll = detail.scroll.saturating_add(10)
                }
                KeyCode::PageUp => detail.scroll = detail.scroll.saturating_sub(10),
                KeyCode::Char('f') => {
                    let (event, value) = (detail.event.id, !detail.event.false_positive);
                    if detail.event.is_root() {
                        self.fail("the scan's target cannot be a false positive");
                    } else if !self.refuse_read_only("Marking a false positive") {
                        self.modal = None;
                        return vec![Effect::SetFalsePositive { event, value }];
                    }
                }
                _ => self.modal = None,
            },
        }
        Vec::new()
    }

    fn scans_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        let len = self.scans.len();
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return self.ask_quit(),
            KeyCode::Char('r') => return vec![Effect::ReloadScans],
            KeyCode::Char('n') => {
                if !self.refuse_read_only("Starting a scan") {
                    self.modal = Some(Modal::NewScan(NewScan::default()));
                }
            }
            KeyCode::Char('d') | KeyCode::Delete => {
                if let Some(row) = self.scans.get(self.scans_sel) {
                    let (id, target) = (row.rec.id, row.rec.target.clone());
                    if !self.refuse_read_only("Deleting a scan") {
                        self.modal = Some(Modal::Confirm(Confirm::Delete { id, target }));
                    }
                }
            }
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                if let Some(row) = self.scans.get(self.scans_sel) {
                    return vec![Effect::OpenScan(row.rec.id)];
                }
            }
            code => {
                step(&mut self.scans_sel, len, code);
            }
        }
        Vec::new()
    }

    fn scan_key(&mut self, key: KeyEvent) -> Vec<Effect> {
        let read_only = self.read_only;
        let Screen::Scan(v) = &mut self.screen else {
            return Vec::new();
        };
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc | KeyCode::Backspace => {
                if v.in_detail {
                    v.in_detail = false;
                } else {
                    self.screen = Screen::Scans;
                    return vec![Effect::ReloadScans];
                }
            }
            KeyCode::Char(c @ '1'..='5') => {
                v.tab = Tab::ALL[c as usize - '1' as usize];
                v.in_detail = false;
            }
            KeyCode::Tab => {
                v.tab = Tab::ALL[(v.tab.index() + 1) % Tab::ALL.len()];
                v.in_detail = false;
            }
            KeyCode::BackTab => {
                v.tab = Tab::ALL[(v.tab.index() + Tab::ALL.len() - 1) % Tab::ALL.len()];
                v.in_detail = false;
            }
            KeyCode::Char('r') => return vec![Effect::Refresh],
            KeyCode::Char('/') => {
                self.modal = Some(Modal::Search(v.search.clone()));
            }
            KeyCode::Char('p') => {
                if !v.running() {
                    self.fail("this scan has ended");
                } else if !v.controllable {
                    self.fail("this scan was started somewhere else; pause it there");
                } else {
                    return vec![Effect::Pause(!v.paused)];
                }
            }
            KeyCode::Char('s') => {
                if !v.running() {
                    self.fail("this scan has ended");
                } else if !v.controllable {
                    self.fail("this scan was started somewhere else; stop it there");
                } else {
                    self.modal = Some(Modal::Confirm(Confirm::Stop));
                }
            }
            KeyCode::Char('f') => match v.focused_event() {
                Some(e) if e.is_root() => self.fail("the scan's target cannot be a false positive"),
                Some(e) => {
                    let fx = Effect::SetFalsePositive {
                        event: e.id,
                        value: !e.false_positive,
                    };
                    if read_only {
                        self.refuse_read_only("Marking a false positive");
                    } else {
                        return vec![fx];
                    }
                }
                None => self.say("select an event first (Findings or Events, then →)"),
            },
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
                if let Some(e) = v.focused_event() {
                    if key.code == KeyCode::Enter {
                        return vec![Effect::ShowEvent(e.id)];
                    }
                } else {
                    match v.tab {
                        Tab::Findings if !v.evidence.is_empty() => v.in_detail = true,
                        Tab::Events if !v.events.is_empty() => v.in_detail = true,
                        // From the overview, Enter goes to what matters most.
                        Tab::Overview if key.code == KeyCode::Enter => v.tab = Tab::Findings,
                        _ => {}
                    }
                }
            }
            KeyCode::Left | KeyCode::Char('h') => v.in_detail = false,
            code => return Self::move_in_tab(v, code),
        }
        Vec::new()
    }

    /// Up, down, page and home/end inside the tab that is showing.
    fn move_in_tab(v: &mut ScanView, code: KeyCode) -> Vec<Effect> {
        match (v.tab, v.in_detail) {
            (Tab::Findings, false) => {
                if step(&mut v.finding_sel, v.findings.len(), code) {
                    v.evidence_sel = 0;
                    return vec![Effect::LoadEvidence];
                }
            }
            (Tab::Findings, true) => {
                step(&mut v.evidence_sel, v.evidence.len(), code);
            }
            (Tab::Events, false) => {
                if step(&mut v.type_sel, v.counts.len() + 1, code) {
                    return vec![Effect::LoadEvents];
                }
            }
            (Tab::Events, true) => {
                let len = v.events.len();
                let at_end = v.event_sel + 1 >= len;
                let down = matches!(
                    code,
                    KeyCode::Down | KeyCode::Char('j') | KeyCode::PageDown | KeyCode::End
                );
                step(&mut v.event_sel, len, code);
                if down && (at_end || v.event_sel + 1 >= len) && (len as i64) < v.events_total {
                    return vec![Effect::MoreEvents];
                }
            }
            (Tab::Modules, _) => {
                step(&mut v.module_sel, v.health.len(), code);
            }
            (Tab::Changes, _) => match code {
                KeyCode::Down | KeyCode::Char('j') => {
                    v.changes_scroll = v.changes_scroll.saturating_add(1)
                }
                KeyCode::Up | KeyCode::Char('k') => {
                    v.changes_scroll = v.changes_scroll.saturating_sub(1)
                }
                KeyCode::PageDown => v.changes_scroll = v.changes_scroll.saturating_add(15),
                KeyCode::PageUp => v.changes_scroll = v.changes_scroll.saturating_sub(15),
                KeyCode::Home | KeyCode::Char('g') => v.changes_scroll = 0,
                _ => {}
            },
            (Tab::Overview, _) => {}
        }
        Vec::new()
    }
}

/// Move a selection in a list of `len` rows. True when it moved.
fn step(sel: &mut usize, len: usize, code: KeyCode) -> bool {
    if len == 0 {
        return false;
    }
    let last = len - 1;
    let to = match code {
        KeyCode::Down | KeyCode::Char('j') => (*sel + 1).min(last),
        KeyCode::Up | KeyCode::Char('k') => sel.saturating_sub(1),
        KeyCode::PageDown => (*sel + 15).min(last),
        KeyCode::PageUp => sel.saturating_sub(15),
        KeyCode::Home | KeyCode::Char('g') => 0,
        KeyCode::End | KeyCode::Char('G') => last,
        _ => return false,
    };
    let moved = to != *sel;
    *sel = to;
    moved
}
