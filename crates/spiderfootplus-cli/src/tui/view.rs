//! Drawing. Reads the [`App`] state and paints one frame; the only thing it
//! writes back is where each list is scrolled to.

use super::app::{App, Confirm, EventDetail, Modal, NewScan, ScanView, Screen, Tab};
use crate::scanref;
use chrono::{DateTime, Utc};
use ratatui::layout::{Alignment, Constraint, Flex, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{
    Block, BorderType, Cell, Clear, List, ListItem, Padding, Paragraph, Row, Table, Tabs, Wrap,
};
use ratatui::Frame;
use spiderfootplus_core::store::ScanRecord;
use spiderfootplus_core::{correlation, Event, EventKind, EventTypes, ScanStatus};
use std::collections::HashMap;

const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
/// Below this the panes have no room; say so instead of drawing a mess.
const MIN_W: u16 = 64;
const MIN_H: u16 = 14;

/// The same small palette as the command line: one green accent, cyan for
/// sources, amber and red for risk. With `NO_COLOR` only bold, dim and
/// reverse are used.
#[derive(Clone, Copy)]
struct Theme {
    color: bool,
}

impl Theme {
    fn fg(self, c: Color) -> Style {
        if self.color {
            Style::new().fg(c)
        } else {
            Style::new()
        }
    }
    fn accent(self) -> Style {
        self.fg(Color::Green)
    }
    fn dim(self) -> Style {
        if self.color {
            Style::new().fg(Color::DarkGray)
        } else {
            Style::new().add_modifier(Modifier::DIM)
        }
    }
    fn bold(self) -> Style {
        Style::new().add_modifier(Modifier::BOLD)
    }
    fn error(self) -> Style {
        self.fg(Color::LightRed).add_modifier(Modifier::BOLD)
    }
    fn selected(self) -> Style {
        Style::new().add_modifier(Modifier::REVERSED)
    }
    fn risk(self, risk: &str) -> Style {
        let c = match risk.to_ascii_uppercase().as_str() {
            "CRITICAL" => Color::LightMagenta,
            "HIGH" => Color::LightRed,
            "MEDIUM" => Color::Yellow,
            "LOW" => Color::LightBlue,
            _ => Color::DarkGray,
        };
        self.fg(c).add_modifier(Modifier::BOLD)
    }
    fn status(self, s: ScanStatus) -> Style {
        let c = match s {
            ScanStatus::Finished => Color::Green,
            ScanStatus::Running | ScanStatus::Created => Color::Cyan,
            ScanStatus::Paused | ScanStatus::Stopping | ScanStatus::Aborted => Color::Yellow,
            ScanStatus::Failed => Color::LightRed,
        };
        self.fg(c)
    }
    fn grade(self, g: char) -> Style {
        let c = match g {
            'A' | 'B' => Color::Green,
            'C' => Color::Yellow,
            'D' => Color::LightRed,
            _ => Color::LightMagenta,
        };
        self.fg(c).add_modifier(Modifier::BOLD)
    }
    fn kind(self, event_type: &str) -> Style {
        match EventTypes::global().get(event_type).map(|t| t.kind) {
            Some(EventKind::Entity) => self.fg(Color::LightGreen),
            Some(EventKind::Subentity) => self.fg(Color::Cyan),
            Some(EventKind::Descriptor) => self.fg(Color::Yellow),
            _ => self.dim(),
        }
    }
    /// A bordered pane; the one that has the keys stands out.
    fn pane<'a>(self, title: impl Into<Line<'a>>, focused: bool) -> Block<'a> {
        let b = Block::bordered().title(title);
        match (focused, self.color) {
            (true, true) => b.border_style(self.accent()),
            (true, false) => b.border_type(BorderType::Thick),
            (false, _) => b.border_style(self.dim()),
        }
    }
}

/// Text for one row: no line breaks or control characters, and no more than
/// a row could ever show.
fn clean(s: &str, max: usize) -> String {
    s.chars()
        .take(max)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// 12345 -> "12,345".
fn num(n: i64) -> String {
    let digits = n.unsigned_abs().to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    if n < 0 {
        out.insert(0, '-');
    }
    out
}

fn span_of(secs: i64) -> String {
    let s = secs.max(0);
    if s >= 3600 {
        format!("{}h{:02}m", s / 3600, (s % 3600) / 60)
    } else if s >= 60 {
        format!("{}m{:02}s", s / 60, s % 60)
    } else {
        format!("{s}s")
    }
}

/// How long the scan ran, or has run so far.
fn took(rec: &ScanRecord, now: DateTime<Utc>) -> Option<String> {
    let start = rec.started?;
    let end = rec.ended.unwrap_or(now);
    Some(span_of((end - start).num_seconds()))
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let [r] = Layout::horizontal([Constraint::Length(width.min(area.width))])
        .flex(Flex::Center)
        .areas(area);
    let [r] = Layout::vertical([Constraint::Length(height.min(area.height))])
        .flex(Flex::Center)
        .areas(r);
    r
}

pub fn draw(f: &mut Frame, app: &mut App) {
    let th = Theme { color: app.color };
    let area = f.area();
    if area.width < MIN_W || area.height < MIN_H {
        let msg = format!(
            "This window is {}×{}. Spiderfootplus needs {MIN_W}×{MIN_H} or more.",
            area.width, area.height
        );
        f.render_widget(Paragraph::new(msg).wrap(Wrap { trim: true }), area);
        return;
    }
    let [head, body, foot] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(area);

    draw_head(f, head, app, th);
    match &mut app.screen {
        Screen::Scans => draw_scans(f, body, app, th),
        Screen::Scan(v) => draw_scan(f, body, v, &app.rule_help, app.frame, th),
    }
    draw_foot(f, foot, app, th);
    if let Some(modal) = &app.modal {
        draw_modal(f, area, modal, app, th);
    }
}

fn draw_head(f: &mut Frame, area: Rect, app: &App, th: Theme) {
    let mut left = vec![Span::styled(
        " spiderfootplus ",
        th.accent().add_modifier(Modifier::BOLD),
    )];
    match &app.screen {
        Screen::Scans => left.push(Span::styled("scans", th.bold())),
        Screen::Scan(v) => {
            left.push(Span::styled("scans › ", th.dim()));
            left.push(Span::styled(clean(&v.rec.target, 80), th.bold()));
        }
    }
    // A long database path is told apart by its end, so keep that.
    let room = (area.width as usize / 2).clamp(16, 60);
    let source: Vec<char> = clean(&app.source, 400).chars().collect();
    let mut right: String = if source.len() > room {
        std::iter::once('…')
            .chain(source[source.len() - (room - 1)..].iter().copied())
            .collect()
    } else {
        source.into_iter().collect()
    };
    if app.running_here > 0 {
        right = format!("{} running here · {right}", app.running_here);
    }
    right.push(' ');
    let w = Line::from(right.as_str()).width() as u16;
    let [l, r] = Layout::horizontal([Constraint::Min(0), Constraint::Length(w)]).areas(area);
    f.render_widget(Paragraph::new(Line::from(left)), l);
    f.render_widget(Paragraph::new(Span::styled(right, th.dim())), r);
}

fn draw_foot(f: &mut Frame, area: Rect, app: &App, th: Theme) {
    if let Some(n) = &app.notice {
        let style = if n.error { th.error() } else { th.accent() };
        f.render_widget(
            Paragraph::new(Span::styled(format!(" {}", clean(&n.text, 400)), style)),
            area,
        );
        return;
    }
    let keys: &[(&str, &str)] = match (&app.modal, &app.screen) {
        (Some(_), _) => &[],
        (None, Screen::Scans) => &[
            ("enter", "open"),
            ("n", "new scan"),
            ("d", "delete"),
            ("r", "reload"),
            ("?", "help"),
            ("q", "quit"),
        ],
        (None, Screen::Scan(v)) => match (v.tab, v.in_detail) {
            (Tab::Findings, false) => &[
                ("↑↓", "finding"),
                ("→", "evidence"),
                ("1-5", "tab"),
                ("?", "help"),
                ("q", "back"),
            ],
            (Tab::Events, false) => &[
                ("↑↓", "type"),
                ("→", "events"),
                ("/", "search"),
                ("1-5", "tab"),
                ("q", "back"),
            ],
            (Tab::Findings | Tab::Events, true) => &[
                ("↑↓", "event"),
                ("enter", "details"),
                ("f", "false positive"),
                ("/", "search"),
                ("←", "back"),
            ],
            _ if v.running() && v.controllable => &[
                ("1-5", "tab"),
                ("p", "pause"),
                ("s", "stop"),
                ("r", "reload"),
                ("?", "help"),
                ("q", "back"),
            ],
            _ => &[
                ("1-5", "tab"),
                ("/", "search"),
                ("r", "reload"),
                ("?", "help"),
                ("q", "back"),
            ],
        },
    };
    let mut spans = vec![Span::raw(" ")];
    for (i, (k, what)) in keys.iter().enumerate() {
        if i > 0 {
            spans.push(Span::styled(" · ", th.dim()));
        }
        spans.push(Span::styled(*k, th.bold()));
        spans.push(Span::styled(format!(" {what}"), th.dim()));
    }
    f.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn status_word(s: ScanStatus) -> &'static str {
    s.as_str()
}

fn draw_scans(f: &mut Frame, area: Rect, app: &mut App, th: Theme) {
    let title = format!(" Scans ({}) ", app.scans.len());
    let block = th.pane(title, true);
    if app.scans.is_empty() {
        let what = if app.read_only {
            "The server has no scans yet."
        } else {
            "No scans yet. Press n to start one."
        };
        let text = Text::from(vec![
            Line::raw(""),
            Line::styled(what, th.bold()),
            Line::styled(
                "Scan only what you own or are authorised, in writing, to test.",
                th.dim(),
            ),
        ]);
        f.render_widget(
            Paragraph::new(text)
                .alignment(Alignment::Center)
                .block(block),
            area,
        );
        return;
    }
    // The target is what a row is for: in a narrow window the columns that
    // can be read elsewhere go first, so the target keeps its room.
    let with_created = area.width >= 96;
    let with_findings = area.width >= 76;
    let mut header = vec!["ID", "STATUS", "GRADE"];
    let mut widths = vec![
        Constraint::Length(8),
        Constraint::Length(9),
        Constraint::Length(5),
    ];
    if with_findings {
        header.push("FINDINGS");
        widths.push(Constraint::Length(8));
    }
    header.extend([" EVENTS", "TARGET"]);
    widths.extend([Constraint::Length(7), Constraint::Fill(1)]);
    if with_created {
        header.push("CREATED (UTC)");
        widths.push(Constraint::Length(16));
    }
    let rows = app.scans.iter().map(|r| {
        let (grade, found) = match r.posture {
            Some((g, n)) => (
                Cell::from(Span::styled(format!("  {g}"), th.grade(g))),
                Cell::from(format!("{n:>5}")),
            ),
            None => (
                Cell::from(Span::styled("  ·", th.dim())),
                Cell::from(Span::styled("    ·", th.dim())),
            ),
        };
        let mut cells = vec![
            Cell::from(scanref::short(r.rec.id)),
            Cell::from(Span::styled(
                status_word(r.rec.status),
                th.status(r.rec.status),
            )),
            grade,
        ];
        if with_findings {
            cells.push(found);
        }
        cells.push(Cell::from(format!("{:>7}", num(r.rec.event_count))));
        cells.push(Cell::from(Span::styled(
            clean(&r.rec.target, 120),
            th.bold(),
        )));
        if with_created {
            cells.push(Cell::from(Span::styled(
                r.rec.created.format("%Y-%m-%d %H:%M").to_string(),
                th.dim(),
            )));
        }
        Row::new(cells)
    });
    let table = Table::new(rows, widths)
        .header(Row::new(header).style(th.dim()))
        .block(block)
        .column_spacing(2)
        .row_highlight_style(th.selected());
    app.scans_state.select(Some(app.scans_sel));
    f.render_stateful_widget(table, area, &mut app.scans_state);
}

fn draw_scan(
    f: &mut Frame,
    area: Rect,
    v: &mut ScanView,
    rule_help: &HashMap<String, String>,
    frame: usize,
    th: Theme,
) {
    let [summary, tabs, body] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(0),
    ])
    .areas(area);

    // One line that says where the scan stands.
    let now = Utc::now();
    let mut line = vec![Span::raw(" ")];
    if v.running() {
        let glyph = if v.paused {
            "‖"
        } else {
            SPINNER[frame % SPINNER.len()]
        };
        line.push(Span::styled(format!("{glyph} "), th.accent()));
    }
    let status = if v.paused && v.running() {
        "PAUSED"
    } else {
        status_word(v.rec.status)
    };
    line.push(Span::styled(
        status,
        th.status(v.rec.status).add_modifier(Modifier::BOLD),
    ));
    let sep = || Span::styled("  ·  ", th.dim());
    if v.rec.status.is_terminal() {
        let (g, score) = correlation::grade(&v.findings);
        line.push(sep());
        line.push(Span::raw("grade "));
        line.push(Span::styled(g.to_string(), th.grade(g)));
        line.push(Span::styled(format!(" {score:.0}/100"), th.dim()));
    }
    line.push(sep());
    line.push(Span::raw(format!("{} events", num(v.total_events()))));
    line.push(sep());
    line.push(Span::raw(format!("{} modules", v.rec.modules.len())));
    if let Some(t) = took(&v.rec, now) {
        line.push(sep());
        line.push(Span::raw(t));
    }
    line.push(sep());
    line.push(Span::styled(scanref::short(v.rec.id), th.dim()));
    f.render_widget(Paragraph::new(Line::from(line)), summary);

    let changed = v.changes.as_ref().map_or(0, |d| {
        d.deltas.len() + d.findings_new.len() + d.findings_gone.len()
    });
    let titles: Vec<Line> = Tab::ALL
        .iter()
        .map(|t| {
            let n = match t {
                Tab::Overview => None,
                Tab::Findings => Some(v.findings.len() as i64),
                Tab::Events => Some(v.total_events()),
                Tab::Modules => Some(v.health.len() as i64),
                Tab::Changes => (changed > 0).then_some(changed as i64),
            };
            let mut s = format!("{} {}", t.index() + 1, t.name());
            if let Some(n) = n {
                s.push_str(&format!(" {}", num(n)));
            }
            Line::from(s)
        })
        .collect();
    f.render_widget(
        Tabs::new(titles)
            .select(v.tab.index())
            .style(th.dim())
            .highlight_style(
                th.accent()
                    .add_modifier(Modifier::BOLD | Modifier::UNDERLINED),
            )
            .divider("│"),
        tabs,
    );

    match v.tab {
        Tab::Overview => draw_overview(f, body, v, th),
        Tab::Findings => draw_findings(f, body, v, rule_help, th),
        Tab::Events => draw_events(f, body, v, th),
        Tab::Modules => draw_modules(f, body, v, th),
        Tab::Changes => draw_changes(f, body, v, th),
    }
}

fn kv<'a>(key: &'a str, value: impl Into<Span<'a>>, th: Theme) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("{key:<10}"), th.dim()),
        value.into(),
    ])
}

fn event_row<'a>(e: &Event, th: Theme) -> Row<'a> {
    let mut data = Span::raw(clean(&e.data, 400));
    let mark = if e.false_positive {
        data = data.style(th.dim().add_modifier(Modifier::CROSSED_OUT));
        Span::styled("fp", th.dim())
    } else {
        Span::raw("")
    };
    Row::new(vec![
        Cell::from(mark),
        Cell::from(Span::styled(
            clean(&e.event_type, 40),
            th.kind(&e.event_type),
        )),
        Cell::from(data),
        Cell::from(Span::styled(clean(&e.module, 24), th.fg(Color::Cyan))),
    ])
}

/// Columns of an event table `width` wide: the mark, the type, the data and
/// the module. The data is what is read, so a narrow pane shortens the type
/// and leaves the module out before the data loses its room.
fn event_widths(width: u16) -> [Constraint; 4] {
    [
        Constraint::Length(2),
        Constraint::Length(if width >= 84 { 26 } else { 16 }),
        Constraint::Min(12),
        Constraint::Length(if width >= 64 { 16 } else { 0 }),
    ]
}

fn draw_overview(f: &mut Frame, area: Rect, v: &ScanView, th: Theme) {
    let bottom_h = (area.height / 3).clamp(5, 11);
    let [top, bottom] =
        Layout::vertical([Constraint::Min(6), Constraint::Length(bottom_h)]).areas(area);
    let [left, right] =
        Layout::horizontal([Constraint::Length(44), Constraint::Min(18)]).areas(top);

    // Left: the facts, then the posture.
    let rec = &v.rec;
    let mut lines = vec![
        kv(
            "target",
            Span::styled(clean(&rec.target, 60), th.bold()),
            th,
        ),
        kv("kind", rec.target_kind.clone(), th),
        kv(
            "status",
            Span::styled(status_word(rec.status), th.status(rec.status)),
            th,
        ),
        kv(
            "created",
            rec.created.format("%Y-%m-%d %H:%M UTC").to_string(),
            th,
        ),
    ];
    if let Some(t) = took(rec, Utc::now()) {
        lines.push(kv(
            if rec.ended.is_some() {
                "took"
            } else {
                "running"
            },
            t,
            th,
        ));
    }
    let failing = v.health.iter().filter(|m| m.errors > 0).count();
    let skipped = v.health.iter().filter(|m| m.skipped).count();
    let mut mods = format!("{}", rec.modules.len());
    if failing > 0 {
        mods.push_str(&format!(" · {failing} with errors"));
    }
    if skipped > 0 {
        mods.push_str(&format!(" · {skipped} skipped"));
    }
    lines.push(kv("modules", mods, th));
    lines.push(Line::raw(""));
    if rec.status.is_terminal() {
        let (g, score) = correlation::grade(&v.findings);
        lines.push(Line::from(vec![
            Span::styled(format!("{:<10}", "grade"), th.dim()),
            Span::styled(
                format!(" {g} "),
                th.grade(g).add_modifier(Modifier::REVERSED),
            ),
            Span::styled(format!("  {score:.0} of 100"), th.dim()),
        ]));
        let mut by_risk: Vec<Span> = Vec::new();
        for risk in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] {
            let n = v
                .findings
                .iter()
                .filter(|c| c.risk.eq_ignore_ascii_case(risk))
                .count();
            if n > 0 {
                if !by_risk.is_empty() {
                    by_risk.push(Span::styled(" · ", th.dim()));
                }
                by_risk.push(Span::styled(
                    format!("{n} {}", risk.to_ascii_lowercase()),
                    th.risk(risk),
                ));
            }
        }
        if by_risk.is_empty() {
            by_risk.push(Span::styled("none", th.accent()));
        }
        let mut l = vec![Span::styled(format!("{:<10}", "findings"), th.dim())];
        l.extend(by_risk);
        lines.push(Line::from(l));
    } else {
        lines.push(kv(
            "grade",
            Span::styled("when the scan ends", th.dim()),
            th,
        ));
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(th.pane(" Scan ", false).padding(Padding::horizontal(1))),
        left,
    );

    // Right: what was found, most first, as bars.
    let block = th
        .pane(" What was found ", false)
        .padding(Padding::horizontal(1));
    let inner = block.inner(right);
    f.render_widget(block, right);
    if v.counts.is_empty() {
        let msg = if v.running() {
            "Nothing yet."
        } else {
            "The scan found nothing."
        };
        f.render_widget(Paragraph::new(Span::styled(msg, th.dim())), inner);
    } else {
        let max = v.counts.iter().map(|(_, n)| *n).max().unwrap_or(1).max(1);
        let label_w = (inner.width as usize / 2).clamp(12, 30);
        let count_w = num(max).len();
        let bar_w = (inner.width as usize).saturating_sub(label_w + count_w + 2);
        let rows: Vec<Line> = v
            .counts
            .iter()
            .take(inner.height as usize)
            .map(|(t, n)| {
                let filled = (((*n as f64) / (max as f64)) * bar_w as f64).ceil() as usize;
                Line::from(vec![
                    Span::styled(format!("{:<label_w$.label_w$} ", t), th.kind(t)),
                    Span::styled("█".repeat(filled.min(bar_w)), th.accent()),
                    Span::raw(" ".repeat(bar_w.saturating_sub(filled))),
                    Span::raw(format!(" {:>count_w$}", num(*n))),
                ])
            })
            .collect();
        f.render_widget(Paragraph::new(rows), inner);
    }

    // Bottom: what is arriving while it runs, what matters once it ended.
    if v.running() {
        let rows = v.recent.iter().rev().map(|e| event_row(e, th));
        f.render_widget(
            Table::new(rows, event_widths(bottom.width))
                .column_spacing(1)
                .block(th.pane(" Latest ", false)),
            bottom,
        );
    } else if v.findings.is_empty() {
        let text = vec![
            Line::styled("No findings.", th.accent()),
            Line::styled(
                "None of the rules matched what the scan found. 3 lists every event.",
                th.dim(),
            ),
        ];
        f.render_widget(
            Paragraph::new(text).block(
                th.pane(" Top findings ", false)
                    .padding(Padding::horizontal(1)),
            ),
            bottom,
        );
    } else {
        let items: Vec<ListItem> = v
            .findings
            .iter()
            .map(|c| finding_line(c, th))
            .map(ListItem::new)
            .collect();
        f.render_widget(
            List::new(items).block(th.pane(" Top findings — 2 opens them ", false)),
            bottom,
        );
    }
}

fn finding_line<'a>(c: &spiderfootplus_core::Correlation, th: Theme) -> Line<'a> {
    Line::from(vec![
        Span::styled(
            format!(" {:<9}", c.risk.to_ascii_uppercase()),
            th.risk(&c.risk),
        ),
        Span::raw(clean(&c.title, 300)),
    ])
}

fn draw_findings(
    f: &mut Frame,
    area: Rect,
    v: &mut ScanView,
    rule_help: &HashMap<String, String>,
    th: Theme,
) {
    if v.findings.is_empty() {
        let msg = if v.running() {
            "Findings are worked out when the scan ends."
        } else {
            "No findings: none of the rules matched what the scan found."
        };
        f.render_widget(
            Paragraph::new(Span::styled(msg, th.dim()))
                .block(th.pane(" Findings ", true).padding(Padding::uniform(1))),
            area,
        );
        return;
    }
    let [left, right] =
        Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)]).areas(area);

    let items: Vec<ListItem> = v
        .findings
        .iter()
        .map(|c| ListItem::new(finding_line(c, th)))
        .collect();
    let list = List::new(items)
        .block(th.pane(format!(" Findings ({}) ", v.findings.len()), !v.in_detail))
        .highlight_style(th.selected());
    v.lists.findings.select(Some(v.finding_sel));
    f.render_stateful_widget(list, left, &mut v.lists.findings);

    let Some(c) = v.findings.get(v.finding_sel) else {
        return;
    };
    let about = rule_help.get(&c.rule_id).map(String::as_str).unwrap_or("");
    let mut text = vec![
        Line::styled(clean(&c.title, 600), th.bold()),
        Line::from(vec![
            Span::styled(c.risk.to_ascii_uppercase(), th.risk(&c.risk)),
            Span::styled(
                format!(
                    "  ·  {} ({})",
                    clean(&c.rule_name, 120),
                    clean(&c.rule_id, 60)
                ),
                th.dim(),
            ),
        ]),
    ];
    if !about.is_empty() {
        text.push(Line::raw(""));
        text.push(Line::raw(clean(about, 900)));
    }
    let about_h = (right.height / 2).clamp(5, 11);
    let [top, bottom] =
        Layout::vertical([Constraint::Length(about_h), Constraint::Min(3)]).areas(right);
    f.render_widget(
        Paragraph::new(text)
            .wrap(Wrap { trim: true })
            .block(th.pane(" Finding ", false).padding(Padding::horizontal(1))),
        top,
    );

    let shown = v.evidence.len();
    let title = if c.event_ids.len() > shown {
        format!(" Evidence (first {shown} of {}) ", c.event_ids.len())
    } else {
        format!(" Evidence ({shown}) ")
    };
    let table = Table::new(
        v.evidence.iter().map(|e| event_row(e, th)),
        event_widths(bottom.width),
    )
    .column_spacing(1)
    .block(th.pane(title, v.in_detail))
    .row_highlight_style(if v.in_detail {
        th.selected()
    } else {
        Style::new()
    });
    v.lists.evidence.select(Some(v.evidence_sel));
    f.render_stateful_widget(table, bottom, &mut v.lists.evidence);
}

fn draw_events(f: &mut Frame, area: Rect, v: &mut ScanView, th: Theme) {
    let [left, right] =
        Layout::horizontal([Constraint::Length(34), Constraint::Min(30)]).areas(area);

    let row = |name: &str, n: i64, style: Style| {
        ListItem::new(Line::from(vec![
            Span::styled(format!(" {:<22.22} ", name), style),
            Span::raw(format!("{:>7}", num(n))),
        ]))
    };
    let mut items = vec![row("Every type", v.total_events(), th.bold())];
    items.extend(v.counts.iter().map(|(t, n)| row(t, *n, th.kind(t))));
    let list = List::new(items)
        .block(th.pane(format!(" Types ({}) ", v.counts.len()), !v.in_detail))
        .highlight_style(th.selected());
    v.lists.types.select(Some(v.type_sel));
    f.render_stateful_widget(list, left, &mut v.lists.types);

    let mut title = format!(
        " Events {} of {} ",
        num(v.events.len() as i64),
        num(v.events_total)
    );
    if !v.search.is_empty() {
        title.push_str(&format!("containing \"{}\" ", clean(&v.search, 40)));
    }
    let block = th.pane(title, v.in_detail);
    if v.events.is_empty() {
        let msg = if !v.search.is_empty() {
            "No event contains that text. / changes it; an empty search shows everything."
        } else if v.running() {
            "Nothing yet."
        } else {
            "No events."
        };
        f.render_widget(
            Paragraph::new(Span::styled(msg, th.dim()))
                .wrap(Wrap { trim: true })
                .block(block.padding(Padding::uniform(1))),
            right,
        );
        return;
    }
    let header = Row::new(["", "TYPE", "DATA", "MODULE"]).style(th.dim());
    let table = Table::new(
        v.events.iter().map(|e| event_row(e, th)),
        event_widths(right.width),
    )
    .header(header)
    .column_spacing(1)
    .block(block)
    .row_highlight_style(if v.in_detail {
        th.selected()
    } else {
        Style::new()
    });
    v.lists.events.select(Some(v.event_sel));
    f.render_stateful_widget(table, right, &mut v.lists.events);
}

fn draw_modules(f: &mut Frame, area: Rect, v: &mut ScanView, th: Theme) {
    let log_h = (area.height / 3).clamp(4, 10);
    let [top, bottom] =
        Layout::vertical([Constraint::Min(4), Constraint::Length(log_h)]).areas(area);

    let header = Row::new([
        "MODULE", "STATE", "  FOUND", "HANDLED", " ERRORS", "    TIME",
    ])
    .style(th.dim());
    let rows = v.health.iter().map(|m| {
        let state = if m.skipped {
            Span::styled("skipped", th.dim())
        } else if m.errors > 0 {
            Span::styled("errors", th.error())
        } else {
            Span::styled("ok", th.accent())
        };
        Row::new(vec![
            Cell::from(Span::styled(clean(&m.module, 40), th.fg(Color::Cyan))),
            Cell::from(state),
            Cell::from(format!("{:>7}", num(m.events))),
            Cell::from(format!("{:>7}", num(m.handled as i64))),
            Cell::from(format!("{:>7}", num(m.errors))),
            Cell::from(format!("{:>8}", span_ms(m.busy_ms))),
        ])
    });
    let widths = [
        Constraint::Fill(1),
        Constraint::Length(8),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Length(7),
        Constraint::Length(8),
    ];
    let table = Table::new(rows, widths)
        .header(header)
        .column_spacing(2)
        .block(th.pane(format!(" Modules ({}) ", v.health.len()), true))
        .row_highlight_style(th.selected());
    v.lists.modules.select(Some(v.module_sel));
    f.render_stateful_widget(table, top, &mut v.lists.modules);

    let name = v
        .health
        .get(v.module_sel)
        .map(|m| m.module.as_str())
        .unwrap_or("");
    let lines: Vec<Line> = v
        .logs
        .iter()
        .filter(|l| l.module == name)
        .take(bottom.height as usize)
        .map(|l| {
            let style = if l.level.eq_ignore_ascii_case("ERROR") {
                th.error()
            } else {
                th.dim()
            };
            Line::from(vec![
                Span::styled(format!("{} ", l.at.format("%H:%M:%S")), th.dim()),
                Span::styled(format!("{:<5} ", clean(&l.level, 5)), style),
                Span::raw(clean(&l.message, 500)),
            ])
        })
        .collect();
    let body = if lines.is_empty() {
        Paragraph::new(Span::styled(
            "This module logged nothing in this scan.",
            th.dim(),
        ))
    } else {
        Paragraph::new(lines)
    };
    f.render_widget(
        body.block(
            th.pane(format!(" Log: {} ", clean(name, 40)), false)
                .padding(Padding::horizontal(1)),
        ),
        bottom,
    );
}

fn span_ms(ms: u64) -> String {
    if ms >= 60_000 {
        span_of((ms / 1000) as i64)
    } else if ms >= 1000 {
        format!("{:.1}s", ms as f64 / 1000.0)
    } else {
        format!("{ms}ms")
    }
}

fn draw_changes(f: &mut Frame, area: Rect, v: &ScanView, th: Theme) {
    let block = th.pane(" Changes ", true).padding(Padding::horizontal(1));
    let plain = |msg: String| Paragraph::new(Span::styled(msg, th.dim())).wrap(Wrap { trim: true });
    let Some(d) = &v.changes else {
        let msg = if v.running() {
            "Changes are compared with the previous scan when this one ends.".to_string()
        } else {
            format!(
                "This is the first scan of {}. Scan it again and what changed shows here.",
                clean(&v.rec.target, 80)
            )
        };
        f.render_widget(plain(msg).block(block), area);
        return;
    };
    let mut lines = vec![Line::from(vec![
        Span::styled("compared with scan ", th.dim()),
        Span::styled(scanref::short(d.old_id), th.bold()),
        Span::styled(" of the same target", th.dim()),
    ])];
    if d.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::styled("Nothing changed.", th.accent()));
    }
    let plus = th.fg(Color::Green).add_modifier(Modifier::BOLD);
    let minus = th.fg(Color::LightRed).add_modifier(Modifier::BOLD);
    if !d.findings_new.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!("New findings ({})", d.findings_new.len()),
            th.bold(),
        ));
        for x in &d.findings_new {
            lines.push(Line::from(vec![
                Span::styled("  + ", plus),
                Span::raw(clean(x, 400)),
            ]));
        }
    }
    if !d.findings_gone.is_empty() {
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            format!("Resolved ({})", d.findings_gone.len()),
            th.bold(),
        ));
        for x in &d.findings_gone {
            lines.push(Line::from(vec![
                Span::styled("  - ", minus),
                Span::styled(clean(x, 400), th.dim()),
            ]));
        }
    }
    for delta in &d.deltas {
        lines.push(Line::raw(""));
        lines.push(Line::from(vec![
            Span::styled(delta.label.clone(), th.bold()),
            Span::styled(format!("  +{}", delta.added.len()), plus),
            Span::styled(format!(" -{}", delta.removed.len()), minus),
        ]));
        for x in delta.added.iter().take(200) {
            lines.push(Line::from(vec![
                Span::styled("  + ", plus),
                Span::raw(clean(x, 400)),
            ]));
        }
        for x in delta.removed.iter().take(200) {
            lines.push(Line::from(vec![
                Span::styled("  - ", minus),
                Span::styled(clean(x, 400), th.dim()),
            ]));
        }
    }
    // Stop scrolling once the last line is on screen.
    let room = area.height.saturating_sub(2) as usize;
    let scroll = (v.changes_scroll as usize).min(lines.len().saturating_sub(room)) as u16;
    f.render_widget(Paragraph::new(lines).scroll((scroll, 0)).block(block), area);
}

fn draw_modal(f: &mut Frame, area: Rect, modal: &Modal, app: &App, th: Theme) {
    match modal {
        Modal::Help => draw_help(f, area, th),
        Modal::NewScan(form) => draw_new_scan(f, area, form, app, th),
        Modal::Search(text) => {
            let r = centered(area, 64, 5);
            f.render_widget(Clear, r);
            let lines = vec![
                Line::from(vec![
                    Span::styled("containing  ", th.dim()),
                    Span::styled(clean(text, 120), th.bold()),
                    Span::styled("▏", th.accent()),
                ]),
                Line::raw(""),
                Line::styled(
                    "enter search · empty shows everything · esc cancel",
                    th.dim(),
                ),
            ];
            f.render_widget(
                Paragraph::new(lines).block(
                    th.pane(" Search events ", true)
                        .padding(Padding::horizontal(1)),
                ),
                r,
            );
        }
        Modal::Confirm(what) => {
            let (title, lines) = match what {
                Confirm::Delete { id, target } => (
                    " Delete scan ",
                    vec![
                        Line::from(vec![
                            Span::raw("Delete scan "),
                            Span::styled(scanref::short(*id), th.bold()),
                            Span::raw(" of "),
                            Span::styled(clean(target, 60), th.bold()),
                            Span::raw("?"),
                        ]),
                        Line::styled(
                            "Its events and findings are removed. This cannot be undone.",
                            th.dim(),
                        ),
                    ],
                ),
                Confirm::Stop => (
                    " Stop scan ",
                    vec![
                        Line::raw("Stop this scan?"),
                        Line::styled(
                            "What it found is kept, and `resume` continues it later.",
                            th.dim(),
                        ),
                    ],
                ),
                Confirm::Quit { running } => (
                    " Quit ",
                    vec![
                        Line::raw(format!(
                            "{running} scan{} started here {} still running. Quit and stop {}?",
                            if *running == 1 { "" } else { "s" },
                            if *running == 1 { "is" } else { "are" },
                            if *running == 1 { "it" } else { "them" },
                        )),
                        Line::styled(
                            "What was found is kept, and `resume` continues a scan later.",
                            th.dim(),
                        ),
                    ],
                ),
            };
            let mut lines = lines;
            lines.push(Line::raw(""));
            lines.push(Line::from(vec![
                Span::styled("y", th.bold()),
                Span::styled(" yes · ", th.dim()),
                Span::styled("any other key", th.bold()),
                Span::styled(" no", th.dim()),
            ]));
            let r = centered(area, 72, lines.len() as u16 + 3);
            f.render_widget(Clear, r);
            f.render_widget(
                Paragraph::new(lines)
                    .wrap(Wrap { trim: true })
                    .block(th.pane(title, true).padding(Padding::horizontal(1))),
                r,
            );
        }
        Modal::Event(detail) => draw_event(f, area, detail, th),
    }
}

fn draw_help(f: &mut Frame, area: Rect, th: Theme) {
    const KEYS: &[(&str, &str)] = &[
        ("↑ ↓  j k", "move"),
        ("PgUp PgDn  g G", "a page, the top, the end"),
        ("enter", "open a scan, or an event's details"),
        ("→ ←  l h", "into the right-hand pane, and back"),
        ("1-5  tab", "Overview, Findings, Events, Modules, Changes"),
        ("/", "show only events containing a text"),
        (
            "f",
            "mark the selected event as a false positive (or clear it)",
        ),
        ("n", "new scan"),
        ("p  s", "pause or stop a scan started here"),
        ("d", "delete the selected scan"),
        ("r", "read again"),
        ("q  esc", "back; quit from the scan list"),
        ("ctrl+c", "quit"),
    ];
    let mut lines: Vec<Line> = KEYS
        .iter()
        .map(|(k, what)| {
            Line::from(vec![
                Span::styled(format!("{k:<18}"), th.bold()),
                Span::raw(*what),
            ])
        })
        .collect();
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "A false positive stays in the scan; findings are worked out without it and what came from it.",
        th.dim(),
    ));
    lines.push(Line::styled(
        "Reports and exports: `report <scan>` and `export <scan>` on the command line.",
        th.dim(),
    ));
    let r = centered(area, 78, lines.len() as u16 + 4);
    f.render_widget(Clear, r);
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(th.pane(" Keys ", true).padding(Padding::uniform(1))),
        r,
    );
}

fn draw_new_scan(f: &mut Frame, area: Rect, form: &NewScan, app: &App, th: Theme) {
    let profile = app.profiles.get(form.profile);
    let mut lines = vec![
        Line::from(vec![
            Span::styled("target   ", th.dim()),
            Span::styled(clean(&form.target, 253), th.bold()),
            Span::styled("▏", th.accent()),
        ]),
        Line::styled(
            "         a domain, IP, netblock, ASN, email, phone, username:… or name:…",
            th.dim(),
        ),
        Line::raw(""),
    ];
    match profile {
        Some(p) => {
            lines.push(Line::from(vec![
                Span::styled("profile  ", th.dim()),
                Span::styled(
                    format!("‹ {} ›", p.name),
                    th.accent().add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(
                        "  {} modules · {} of {}",
                        p.modules,
                        form.profile + 1,
                        app.profiles.len()
                    ),
                    th.dim(),
                ),
            ]));
            lines.push(Line::styled(
                format!("         {}", clean(&p.about, 300)),
                th.dim(),
            ));
            if let Some(proxy) = &app.proxy {
                lines.push(Line::raw(""));
                lines.push(Line::from(vec![
                    Span::styled("proxy    ", th.dim()),
                    Span::raw(clean(proxy, 80)),
                ]));
                if p.direct > 0 {
                    lines.push(Line::styled(
                        format!(
                            "         {} of these modules connect to the target directly, past the proxy, and show your address. `scan --strict` leaves them out.",
                            p.direct
                        ),
                        th.fg(Color::Yellow),
                    ));
                }
            }
        }
        None => lines.push(Line::styled("no profiles found", th.error())),
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "Scan only what you own or are authorised, in writing, to test.",
        th.bold(),
    ));
    if let Some(e) = &form.error {
        lines.push(Line::raw(""));
        lines.push(Line::styled(clean(e, 400), th.error()));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "enter start · tab profile · esc cancel",
        th.dim(),
    ));
    let width = 84.min(area.width);
    // Room for the lines that wrap (the about text, an error).
    let wrapped: u16 = lines
        .iter()
        .map(|l| {
            (l.width() as u16)
                .div_ceil(width.saturating_sub(4).max(1))
                .max(1)
        })
        .sum();
    let r = centered(area, width, wrapped + 2);
    f.render_widget(Clear, r);
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(th.pane(" New scan ", true).padding(Padding::horizontal(1))),
        r,
    );
}

fn draw_event(f: &mut Frame, area: Rect, d: &EventDetail, th: Theme) {
    let e = &d.event;
    let r = centered(
        area,
        area.width.saturating_sub(6).min(120),
        area.height.saturating_sub(2),
    );
    let about = EventTypes::global()
        .get(&e.event_type)
        .map(|t| t.description.clone())
        .unwrap_or_default();
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                clean(&e.event_type, 60),
                th.kind(&e.event_type).add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("  {}", clean(&about, 200)), th.dim()),
        ]),
        Line::raw(""),
        kv(
            "module",
            Span::styled(clean(&e.module, 60), th.fg(Color::Cyan)),
            th,
        ),
        kv(
            "found",
            e.generated.format("%Y-%m-%d %H:%M:%S UTC").to_string(),
            th,
        ),
        kv(
            "scores",
            format!(
                "confidence {} · visibility {} · risk {}",
                e.confidence, e.visibility, e.risk
            ),
            th,
        ),
        kv("id", Span::styled(e.id.to_string(), th.dim()), th),
    ];
    if e.false_positive {
        lines.push(kv(
            "marked",
            Span::styled(
                "false positive: findings leave this out",
                th.fg(Color::Yellow),
            ),
            th,
        ));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled("Data", th.bold()));
    let mut shown = 0;
    for l in e.data.lines().take(400) {
        lines.push(Line::raw(clean(l, 2000)));
        shown += 1;
    }
    if e.data.lines().count() > shown {
        lines.push(Line::styled(
            "… more lines; `events` or `export` on the command line has all of it",
            th.dim(),
        ));
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled("How it was found", th.bold()));
    if d.lineage.is_empty() {
        lines.push(Line::styled("This is the scan's target.", th.dim()));
    }
    for (depth, p) in d.lineage.iter().enumerate() {
        lines.push(Line::from(vec![
            Span::raw("  ".repeat(depth.min(12))),
            Span::styled(if depth == 0 { "" } else { "└ " }, th.dim()),
            Span::styled(clean(&p.event_type, 40), th.kind(&p.event_type)),
            Span::raw(format!("  {}", clean(&p.data, 160))),
            Span::styled(format!("  {}", clean(&p.module, 24)), th.dim()),
        ]));
    }
    if !d.lineage.is_empty() {
        lines.push(Line::from(vec![
            Span::raw("  ".repeat(d.lineage.len().min(12))),
            Span::styled("└ ", th.dim()),
            Span::styled("this event", th.bold()),
        ]));
    }
    f.render_widget(Clear, r);
    let foot = Line::styled(
        " ↑↓ scroll · f false positive · any other key closes ",
        th.dim(),
    );
    // Keep the last lines reachable without scrolling past the end.
    let scroll = d.scroll.min(lines.len().saturating_sub(3) as u16);
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0))
            .block(
                th.pane(" Event ", true)
                    .title_bottom(foot)
                    .padding(Padding::horizontal(1)),
            ),
        r,
    );
}
