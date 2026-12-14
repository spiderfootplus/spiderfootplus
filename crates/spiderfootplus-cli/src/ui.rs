//! Presentation layer for the terminal.
//!
//! Everything a person sees — the scan read-out, the lists, the findings — is
//! rendered here so the look stays consistent and in one place. Colour and the
//! boxed/aligned layout only appear on a real terminal; when output is piped or
//! redirected (or `NO_COLOR` is set) the same calls fall back to plain,
//! tab-separated text that other tools can parse. `colored` makes that decision
//! for us, so the rest of the CLI never has to ask "is this a tty".

use colored::{Color, Colorize};
use spiderfootplus_core::{Correlation, Event, EventKind, EventTypes};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

/// True while the live dashboard owns the terminal. Log output (tracing) must
/// not write to stderr during this window: the panel redraws on stderr too, so
/// a stray log line lands in the middle of the panel and desyncs the in-place
/// redraw, stranding "ghost" copies of it. The logger consults this and discards
/// console output while it's set; errors are still recorded to the scan store
/// and shown in the end-of-scan module health and confidence read-outs.
static LIVE_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Whether console logging should be suppressed right now (live panel active).
pub fn live_panel_active() -> bool {
    LIVE_ACTIVE.load(Ordering::Relaxed)
}

/// The full-screen `tui` takes the terminal over the same way: hold the log
/// lines while it is up, and print them once it has given the screen back.
pub fn hold_logs(on: bool) {
    LIVE_ACTIVE.store(on, Ordering::Relaxed);
    if !on {
        release_held_logs();
    }
}

/// Whether a scan's read-out will be the live panel: a terminal, the default
/// tab output, no `--stream`, no `-q`.
pub fn live_panel_wanted(output: &str, stream: bool) -> bool {
    fancy() && output == "tab" && !stream && !quiet()
}

/// Hold log lines from before a scan starts. Modules warn while they are set
/// up ("skipped: no API key set"), which happens as the scan starts and before
/// the live panel exists; without this those lines land where the panel is
/// about to draw. The panel's `finish` prints what was held; if the scan never
/// gets that far, dropping this does.
#[must_use]
pub struct LogHold(());

impl LogHold {
    pub fn start() -> Self {
        LIVE_ACTIVE.store(true, Ordering::Relaxed);
        LogHold(())
    }
}

impl Drop for LogHold {
    fn drop(&mut self) {
        if LIVE_ACTIVE.swap(false, Ordering::Relaxed) {
            release_held_logs();
        }
    }
}

/// Log lines written while the live panel was up, printed once it is gone.
static HELD_LOGS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
static HELD_DROPPED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
const HELD_MAX: usize = 200;
const HELD_SHOWN: usize = 10;

/// Keep a log line written while the live panel owns the screen.
pub fn hold_log(buf: &[u8]) {
    let mut held = HELD_LOGS.lock().unwrap_or_else(|e| e.into_inner());
    if held.len() < HELD_MAX {
        held.push(String::from_utf8_lossy(buf).into_owned());
    } else {
        HELD_DROPPED.fetch_add(1, Ordering::Relaxed);
    }
}

/// Print the first few log lines held back during the scan, and how many
/// more there were.
fn release_held_logs() {
    let held = std::mem::take(&mut *HELD_LOGS.lock().unwrap_or_else(|e| e.into_inner()));
    let total = held.len() + HELD_DROPPED.swap(0, Ordering::Relaxed);
    if total == 0 {
        return;
    }
    eprintln!(
        "{}",
        format!(
            "{total} log message{} while the scan ran:",
            if total == 1 { "" } else { "s" }
        )
        .bright_black()
    );
    for line in held.iter().take(HELD_SHOWN) {
        eprint!("{line}");
        if !line.ends_with('\n') {
            eprintln!();
        }
    }
    if total > HELD_SHOWN {
        eprintln!(
            "{}",
            format!(
                "  … and {} more; `scan --stream` prints them as they happen",
                total - HELD_SHOWN
            )
            .bright_black()
        );
    }
}

/// `-q`: no banner, live panel, summary or hints; only errors and results.
static QUIET: AtomicBool = AtomicBool::new(false);

pub fn set_quiet(on: bool) {
    QUIET.store(on, Ordering::Relaxed);
}

pub fn quiet() -> bool {
    QUIET.load(Ordering::Relaxed)
}

/// True when we should draw the decorated, human-facing layout. False when
/// output is redirected — callers then emit machine-friendly plain text.
pub fn fancy() -> bool {
    colored::control::SHOULD_COLORIZE.should_colorize()
}

/// Force colour and layout off (used for `--output json|csv`, where even on a
/// terminal the stream must stay clean).
pub fn plain_mode() {
    colored::control::set_override(false);
}

/// Usable terminal width, clamped to something sane for very wide/narrow shells.
pub fn width() -> usize {
    terminal_size::terminal_size()
        .map(|(terminal_size::Width(w), _)| w as usize)
        .unwrap_or(100)
        .clamp(48, 220)
}

// ---- palette -------------------------------------------------------------
// One phosphor-green accent, a cool cyan for sources, amber/red for risk. Kept
// deliberately small so the output reads as designed rather than decorated.

const ACCENT: Color = Color::Green;

fn risk_color(risk: &str) -> Color {
    match risk.to_ascii_uppercase().as_str() {
        "CRITICAL" => Color::BrightMagenta,
        "HIGH" => Color::BrightRed,
        "MEDIUM" => Color::Yellow,
        "LOW" => Color::BrightBlue,
        _ => Color::BrightBlack,
    }
}

fn kind_color(kind: EventKind) -> Color {
    match kind {
        EventKind::Entity => Color::BrightGreen,
        EventKind::Subentity => Color::Cyan,
        EventKind::Descriptor => Color::Yellow,
        EventKind::Data => Color::BrightBlack,
        EventKind::Internal => Color::BrightBlack,
    }
}

/// A dim horizontal rule across the terminal.
pub fn rule() -> String {
    "─".repeat(width()).bright_black().to_string()
}

/// A section heading: an accent bar, the bold title, then a dim rule filling the
/// rest of the line. Used for every block (summary, findings, modules…) so the
/// read-out has one consistent rhythm. `note` is an optional right-hand tag.
pub fn section(title: &str, note: &str) {
    if !fancy() {
        eprintln!("\n{title}  {note}");
        return;
    }
    let shown = title.chars().count() + 2; // "▌ "
    let note_len = if note.is_empty() {
        0
    } else {
        note.chars().count() + 1
    };
    let tail = width().saturating_sub(shown + note_len + 1);
    eprintln!();
    eprint!("{}{}", "▌ ".color(ACCENT), title.bold());
    eprint!(" {}", "─".repeat(tail).bright_black());
    if note.is_empty() {
        eprintln!();
    } else {
        eprintln!(" {}", note.bright_black());
    }
}

/// Event types that are high-volume plumbing: shown, but dimmed so the eye lands
/// on the signal (ports, certs, headers, secrets, contacts).
fn is_noise(t: &str) -> bool {
    matches!(
        t,
        "LINKED_URL_INTERNAL"
            | "LINKED_URL_EXTERNAL"
            | "RAW_RIR_DATA"
            | "RAW_DNS_RECORDS"
            | "WEBSERVER_HTTPHEADERS"
            | "WEB_ROBOTS"
            | "WEB_SITEMAP"
            | "SSL_CERTIFICATE_RAW"
            | "TARGET_WEB_CONTENT"
            | "TARGET_WEB_COOKIE"
    )
}

/// Event types worth a marker in the live stream — the things a finding is
/// usually built from.
fn is_signal(t: &str) -> bool {
    matches!(
        t,
        "SECURITY_HEADER_MISSING"
            | "SOFTWARE_END_OF_LIFE"
            | "TCP_PORT_OPEN"
            | "EMAILADDR"
            | "HUMAN_NAME"
            | "DOMAIN_REGISTRAR"
            | "SSL_CERTIFICATE_EXPIRING"
            | "SSL_CERTIFICATE_EXPIRED"
            | "SSL_CERTIFICATE_MISMATCH"
    ) || t.starts_with("VULNERABILITY")
        || t.starts_with("MALICIOUS")
        || t.starts_with("BLACKLISTED")
}

fn truncate(s: &str, max: usize) -> String {
    let flat = s.replace('\n', " ");
    if flat.chars().count() <= max {
        return flat;
    }
    let keep = max.saturating_sub(1);
    let mut out: String = flat.chars().take(keep).collect();
    out.push('…');
    out
}

/// Pack `names` into lines no wider than `avail` columns, joined by two spaces,
/// so the whole list shows across however many lines it needs without any name
/// being cut. Returns the indices of the names on each line, in order.
fn wrap_modules(names: &[String], avail: usize) -> Vec<Vec<usize>> {
    let mut lines: Vec<Vec<usize>> = Vec::new();
    let mut cur: Vec<usize> = Vec::new();
    let mut w = 0usize;
    for (i, name) in names.iter().enumerate() {
        let len = name.chars().count();
        let add = if cur.is_empty() { len } else { 2 + len };
        if w + add > avail && !cur.is_empty() {
            lines.push(std::mem::take(&mut cur));
            w = 0;
        }
        if !cur.is_empty() {
            w += 2;
        }
        w += len;
        cur.push(i);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
}

// ---- scan read-out -------------------------------------------------------

/// The masthead printed at the start of a scan (to stderr).
pub fn banner(target: &str, kind: &str, scope: &str, scan_id: &str, limits: &[(&str, String)]) {
    if !fancy() {
        return;
    }
    let w = width();
    let field = |k: &str| format!("{:<7}", k).bright_black().to_string();
    eprintln!();
    eprintln!(
        "{}  {}   {}",
        "◢◤".color(ACCENT).bold(),
        "SPIDERFOOTPLUS".bold(),
        "attack-surface & OSINT recon".bright_black()
    );
    eprintln!("{}", "━".repeat(w).color(ACCENT));
    eprintln!(
        "  {}{}  {}",
        field("target"),
        target.bold(),
        format!("({kind})").bright_black()
    );
    eprintln!("  {}{}", field("scope"), scope);
    for (k, v) in limits {
        eprintln!("  {}{}", field(k), v);
    }
    eprintln!("  {}{}", field("scan"), scan_id.bright_black());
    eprintln!("{}", rule());
}

/// Banner rows for `--skip` / `--only`, shortened when the lists are long.
pub fn scope_rows(scope: &spiderfootplus_core::Scope) -> Vec<(&'static str, String)> {
    let mut rows = Vec::new();
    if !scope.skip.is_empty() {
        rows.push(("skip", short_list(&scope.skip, 6)));
    }
    if !scope.only.is_empty() {
        rows.push(("only", short_list(&scope.only, 6)));
    }
    rows
}

/// "a, b, c +4 more"
pub fn short_list(items: &[String], max: usize) -> String {
    let shown: Vec<&str> = items.iter().take(max).map(String::as_str).collect();
    let more = items.len().saturating_sub(shown.len());
    if more > 0 {
        format!("{} +{more} more", shown.join(", "))
    } else {
        shown.join(", ")
    }
}

/// What the scan left alone because of `--skip` / `--only`.
pub fn out_of_scope(left: &[String]) {
    if left.is_empty() {
        return;
    }
    let n = left.len();
    let ips = left
        .iter()
        .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
        .count();
    let what = match (ips, n - ips, n == 1) {
        (0, _, true) => "host",
        (0, _, false) => "hosts",
        (_, 0, true) => "address",
        (_, 0, false) => "addresses",
        _ => "hosts and addresses",
    };
    if !fancy() {
        eprintln!(
            "\nOUT OF SCOPE  {n} {what} not scanned: {}",
            left.join(", ")
        );
        return;
    }
    eprintln!(
        "  {} {n} {what} not scanned · {}",
        "out of scope".bright_black(),
        short_list(left, 8).bright_black()
    );
}

/// Renders scan events as they stream. Built once per scan so the event-type
/// taxonomy is only indexed a single time.
pub struct EventPrinter {
    format: String,
    kinds: HashMap<String, EventKind>,
    mod_w: usize,
    type_w: usize,
}

impl EventPrinter {
    pub fn new(format: &str) -> Self {
        let kinds = EventTypes::global()
            .all()
            .map(|t| (t.name.clone(), t.kind))
            .collect();
        Self {
            format: format.to_string(),
            kinds,
            mod_w: 20,
            type_w: 30,
        }
    }

    /// Column header — only in the decorated `tab` layout.
    pub fn header(&self) {
        if self.format == "tab" && fancy() {
            println!(
                "  {:<mw$} {:<tw$} {}",
                "MODULE".bright_black(),
                "TYPE".bright_black(),
                "DATA".bright_black(),
                mw = self.mod_w,
                tw = self.type_w,
            );
        }
    }

    pub fn print(&self, ev: &Event) {
        match self.format.as_str() {
            "json" => println!("{}", serde_json::to_string(ev).unwrap_or_default()),
            "csv" => println!(
                "{},{},\"{}\"",
                ev.module,
                ev.event_type,
                ev.data.replace('"', "\"\"").replace('\n', " ")
            ),
            _ if !fancy() => {
                // Plain, full-width, tab-separated for pipes.
                println!(
                    "{}\t{}\t{}",
                    ev.module,
                    ev.event_type,
                    ev.data.replace('\n', " ")
                );
            }
            _ => {
                let data_w = width().saturating_sub(self.mod_w + self.type_w + 4);
                let module = truncate(&ev.module, self.mod_w);
                let ty = truncate(&ev.event_type, self.type_w);
                let data = truncate(&ev.data, data_w);
                if is_noise(&ev.event_type) {
                    // Recede: the whole row is dim.
                    println!(
                        "  {:<mw$} {:<tw$} {}",
                        module.bright_black(),
                        ty.bright_black(),
                        data.bright_black(),
                        mw = self.mod_w,
                        tw = self.type_w,
                    );
                } else {
                    let kc = self
                        .kinds
                        .get(&ev.event_type)
                        .map(|k| kind_color(*k))
                        .unwrap_or(Color::White);
                    let signal = is_signal(&ev.event_type);
                    let marker = if signal {
                        "▸".color(ACCENT).to_string()
                    } else {
                        " ".to_string()
                    };
                    let data = if signal {
                        data.bold().to_string()
                    } else {
                        data
                    };
                    println!(
                        "{} {:<mw$} {:<tw$} {}",
                        marker,
                        module.cyan(),
                        ty.color(kc),
                        data,
                        mw = self.mod_w,
                        tw = self.type_w,
                    );
                }
            }
        }
    }
}

/// A live, in-place progress dashboard shown while a scan runs, so a scan that
/// produces hundreds of events shows a fixed-height, redrawing panel (clock,
/// running type tallies, the latest signal events) instead of a firehose that
/// scrolls the terminal for pages. Rendered to stderr; cleared before the final
/// summary prints. Only used on a real terminal — piped output streams plain.
pub struct LiveProgress {
    target: String,
    start: std::time::Instant,
    /// Modules in the scan, for "7/22 modules" and to size the module rows.
    planned: usize,
    total: u64,
    counts: HashMap<String, u64>,
    modules: std::collections::BTreeSet<String>,
    last_module: String,
    signals: std::collections::VecDeque<(String, String)>,
    frame: usize,
    lines: usize,
}

const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
// Fixed panel height so the in-place redraw never leaves orphan lines behind.
const TYPE_SLOTS: usize = 6;
const SIGNAL_SLOTS: usize = 5;
const PANEL_H: usize = 1 + 1 + 1 + TYPE_SLOTS + 1 + 1 + SIGNAL_SLOTS;

impl LiveProgress {
    pub fn new(target: &str, planned: usize) -> Self {
        let it = Self {
            target: target.to_string(),
            start: std::time::Instant::now(),
            planned,
            total: 0,
            counts: HashMap::new(),
            modules: std::collections::BTreeSet::new(),
            last_module: String::new(),
            signals: std::collections::VecDeque::new(),
            frame: 0,
            lines: 0,
        };
        // The dashboard is about to take over stderr — silence console logging so
        // it can't interleave with and corrupt the in-place redraw.
        LIVE_ACTIVE.store(true, Ordering::Relaxed);
        it
    }

    /// Fold one event into the running state.
    pub fn record(&mut self, ev: &Event) {
        self.total += 1;
        *self.counts.entry(ev.event_type.clone()).or_insert(0) += 1;
        if ev.module != "spiderfootplus" {
            self.modules.insert(ev.module.clone());
        }
        self.last_module = ev.module.clone();
        if is_signal(&ev.event_type) {
            self.signals
                .push_back((ev.event_type.clone(), ev.data.replace('\n', " ")));
            while self.signals.len() > SIGNAL_SLOTS {
                self.signals.pop_front();
            }
        }
    }

    fn elapsed(&self) -> String {
        let s = self.start.elapsed().as_secs();
        if s >= 60 {
            format!("{}m{:02}s", s / 60, s % 60)
        } else {
            format!("{s}s")
        }
    }

    fn compose(&self) -> Vec<String> {
        let w = width();
        let mut lines: Vec<String> = Vec::with_capacity(PANEL_H);

        // Header: spinner + SCANNING + target, rule fill, then clock/counts tag.
        let spin = SPINNER[self.frame % SPINNER.len()];
        // Modules that have found something, out of the modules in the scan.
        let mods = if self.planned > 0 {
            format!("{}/{} modules", self.modules.len(), self.planned)
        } else {
            format!("{} modules", self.modules.len())
        };
        let tag = format!("{} · {} events · {mods}", self.elapsed(), self.total);
        let head_left = format!("{spin} SCANNING  {}", self.target);
        let left_len = head_left.chars().count();
        // Fill to one column short of the width: a line exactly as wide as the
        // terminal wraps to a second row on terminals that wrap at the last
        // column, which would desync the in-place redraw and leave ghost frames.
        // Leave a two-column margin: some terminals reserve/auto-wrap the last
        // column, so a line of exactly w-1 can still wrap and desync the redraw.
        let fill = (w.saturating_sub(2)).saturating_sub(left_len + tag.chars().count() + 2);
        lines.push(format!(
            "{} {}  {} {}",
            format!("{spin} SCANNING").color(ACCENT).bold(),
            self.target.bold(),
            "─".repeat(fill).bright_black(),
            tag.bright_black()
        ));

        // Modules seen so far — chips, the most recent one lit. Every module is
        // shown: the list wraps onto as many lines as it needs (never a "+N
        // more"), each line kept within the width so nothing wraps on its own.
        //
        // The module area is held at a STABLE number of rows for the whole scan.
        // The panel's height changing mid-scan (a new module pushing the list
        // onto another row) is what used to desync the in-place redraw and leave
        // "ghost" copies of the header behind. We reserve enough rows up front
        // for the largest module set a scan could show at this width, and pad
        // with blanks, so the panel never grows and the redraw stays in lockstep.
        let avail = w.saturating_sub(4);
        let mods: Vec<String> = self.modules.iter().cloned().collect();
        let rows = wrap_modules(&mods, avail);
        // Upper bound: every module in the scan, each with a generous
        // name+separator budget, is never more than this many rows.
        const NAME_BUDGET: usize = 17;
        let most = if self.planned > 0 { self.planned } else { 22 };
        let reserved = (most * NAME_BUDGET).div_ceil(avail.max(1)).max(1);
        let module_rows = rows.len().max(reserved);
        for r in 0..module_rows {
            match rows.get(r) {
                Some(group) => {
                    let row = group
                        .iter()
                        .map(|&i| {
                            if mods[i] == self.last_module {
                                mods[i].color(ACCENT).to_string()
                            } else {
                                mods[i].bright_black().to_string()
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("  ");
                    lines.push(format!("  {row}"));
                }
                None => lines.push(String::new()),
            }
        }

        lines.push(String::new());

        // Running type tallies, top by count, with a small proportional bar.
        // On a wide terminal they flow into several columns so more types show
        // at once instead of leaving the right of the panel empty; a narrow one
        // falls back to a single column. Row count is fixed so the in-place
        // redraw height never changes.
        const BAR: usize = 18;
        let mut sorted: Vec<(&String, &u64)> = self.counts.iter().collect();
        sorted.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let max = sorted.first().map(|(_, n)| **n).unwrap_or(1).max(1);
        let label_w = sorted
            .iter()
            .take(TYPE_SLOTS * 3)
            .map(|(t, _)| t.chars().count())
            .max()
            .unwrap_or(1)
            .clamp(1, 24);
        let cell_w = label_w + 1 + 5 + 2 + BAR; // label · space · count(5) · gap · bar
                                                // Most columns that fit: "  " indent + cells + "  " gaps, within w-1.
        let ncols = (1..=3)
            .rev()
            .find(|n| 2 + n * cell_w + (n - 1) * 2 <= w.saturating_sub(2))
            .unwrap_or(1);
        let shown = sorted.len().min(TYPE_SLOTS * ncols);
        for row in 0..TYPE_SLOTS {
            let mut cells: Vec<String> = Vec::new();
            for col in 0..ncols {
                // Column-major: the left column holds the highest ranks.
                let idx = col * TYPE_SLOTS + row;
                if idx < shown {
                    let (t, n) = sorted[idx];
                    let units = (((*n as f64 / max as f64) * BAR as f64).round().max(1.0) as usize)
                        .min(BAR);
                    cells.push(format!(
                        "{:<lw$} {:>5}  {}{}",
                        truncate(t, label_w),
                        n,
                        "▮".repeat(units).color(ACCENT),
                        " ".repeat(BAR - units),
                        lw = label_w
                    ));
                }
            }
            if cells.is_empty() {
                lines.push(String::new());
            } else {
                lines.push(format!("  {}", cells.join("  ")));
            }
        }

        lines.push(String::new());
        lines.push(format!("  {}", "latest signals".bright_black()));
        for slot in 0..SIGNAL_SLOTS {
            if let Some((t, d)) = self
                .signals
                .get(self.signals.len().saturating_sub(SIGNAL_SLOTS) + slot)
            {
                let line = format!("{t}  {d}");
                lines.push(format!(
                    "  {} {}",
                    "▸".color(ACCENT),
                    truncate(&line, w.saturating_sub(6))
                ));
            } else {
                lines.push(String::new());
            }
        }
        lines
    }

    /// Redraw the panel in place.
    ///
    /// The redraw is correct-by-construction rather than relying on an exact
    /// line count surviving terminal quirks (the earlier approach regressed into
    /// "ghost SCANNING" frames on some terminals, notably Windows, whenever the
    /// panel height changed — a new module row appearing — or the reported width
    /// flickered). Two things make it robust on any VT terminal:
    ///
    /// 1. After moving to the panel top, `ESC[0J` erases from there to the end of
    ///    the screen, so the *entire* previous panel is wiped before the new one
    ///    is drawn. A change in height — or a stranded/scrolled copy from a
    ///    previous frame — cannot survive, so no ghost can accumulate.
    /// 2. Auto-wrap is disabled for the draw (`ESC[?7l` … `ESC[?7h`). If any line
    ///    is ever a column too wide, the terminal truncates it at the margin
    ///    instead of wrapping onto a second physical row, so the physical row
    ///    count always equals the logical line count and the cursor-up lands
    ///    exactly on the panel's top line.
    pub fn render(&mut self) {
        if !fancy() {
            return;
        }
        self.frame += 1;
        let lines = self.compose();
        let mut out = String::new();
        out.push_str("\x1b[?7l"); // auto-wrap off while drawing
        if self.lines > 0 {
            out.push_str(&format!("\x1b[{}A", self.lines)); // up to the panel top
            out.push('\r');
            out.push_str("\x1b[0J"); // erase the whole previous panel and below
        }
        for l in &lines {
            out.push_str(l);
            out.push('\n');
        }
        out.push_str("\x1b[?7h"); // auto-wrap back on
        self.lines = lines.len();
        eprint!("{out}");
        let _ = std::io::Write::flush(&mut std::io::stderr());
    }

    /// Wipe the panel so the final read-out prints in its place.
    pub fn finish(&mut self) {
        if !fancy() || self.lines == 0 {
            return;
        }
        // Up to the panel top, then erase it and everything below; the cursor is
        // left at the top so the final read-out prints exactly where it was.
        let out = format!("\x1b[{}A\r\x1b[0J", self.lines);
        eprint!("{out}");
        let _ = std::io::Write::flush(&mut std::io::stderr());
        self.lines = 0;
        // Panel is gone — let console logging through again (summary, errors),
        // starting with what was held back while it drew.
        LIVE_ACTIVE.store(false, Ordering::Relaxed);
        release_held_logs();
    }
}

impl Drop for LiveProgress {
    fn drop(&mut self) {
        // Safety net: if the scan ended without an explicit finish() (an early
        // return or panic), make sure logging is re-enabled.
        if LIVE_ACTIVE.swap(false, Ordering::Relaxed) {
            release_held_logs();
        }
    }
}

/// A count-per-type summary with proportional bars (to stderr).
/// Bulk record types (crawled URLs, raw headers and certificates, the root
/// record): counted, but kept out of the summary chart so they don't drown
/// the types that say something about the target.
fn is_bulk(t: &str) -> bool {
    // Archived scripts and static files are pure volume; archived URLs with
    // parameters (URL_PARAMETER) stay in the chart as real attack surface.
    t == "ROOT" || t == "URL_JAVASCRIPT_HISTORIC" || t == "URL_STATIC_HISTORIC" || is_noise(t)
}

/// Summary rows split into (shown with bars, rolled into the bulk line).
/// One row of the type summary: (event type, count).
type CountRow = (String, i64);

pub fn split_summary(rows: &[CountRow]) -> (Vec<&CountRow>, Vec<&CountRow>) {
    rows.iter().partition(|(t, _)| !is_bulk(t))
}

pub fn summary(rows: &[(String, i64)]) {
    if rows.is_empty() {
        return;
    }
    let total: i64 = rows.iter().map(|(_, n)| *n).sum();
    if !fancy() {
        eprintln!("\nSUMMARY  {total} events");
        for (t, n) in rows {
            eprintln!("  {n:>6}  {t}");
        }
        return;
    }
    section("SUMMARY", &format!("{total} events"));
    let (signal, bulk) = split_summary(rows);
    let w = width();
    let label_w = signal
        .iter()
        .map(|(t, _)| t.chars().count())
        .max()
        .unwrap_or(1)
        .clamp(1, 24);
    let max = signal.iter().map(|(_, n)| *n).max().unwrap_or(1).max(1);
    // Square-root scale so one large type doesn't flatten the rest to a
    // single block; eighth-blocks give sub-character resolution.
    const EIGHTHS: [&str; 8] = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"];
    let smax = (max as f64).sqrt();
    // One formatted cell: label, count, proportional bar padded to a fixed
    // width, and the share. The fixed widths let cells line up in columns.
    let cell = |t: &str, n: i64, bar_max: usize| -> String {
        let units = ((n as f64).sqrt() / smax * bar_max as f64 * 8.0)
            .round()
            .max(1.0) as usize;
        let bar = format!("{}{}", "█".repeat(units / 8), EIGHTHS[units % 8]);
        let visible = units / 8 + usize::from(!units.is_multiple_of(8));
        let pad = " ".repeat(bar_max.saturating_sub(visible));
        let pct = n as f64 * 100.0 / total.max(1) as f64;
        format!(
            "{:<lw$}  {:>5}  {}{pad} {}",
            t,
            n,
            bar.color(ACCENT),
            format!("{pct:>4.1}%").bright_black(),
            lw = label_w,
        )
    };
    // How many columns fit, using a compact bar. A wide terminal then shows far
    // more types at once; a narrow one keeps the single rich column.
    let compact_bar = 10usize;
    let cell_w = label_w + 2 + 5 + 2 + compact_bar + 1 + 5;
    let ncols = (1..=3)
        .rev()
        .find(|n| 2 + n * cell_w + (n - 1) * 2 <= w.saturating_sub(1))
        .unwrap_or(1);
    if ncols == 1 {
        // Narrow: the original tall column with a wide, detailed bar.
        const CAP: usize = 22;
        for (t, n) in signal.iter().take(CAP) {
            eprintln!("  {}", cell(t, *n, 28));
        }
        if signal.len() > CAP {
            let tail: i64 = signal[CAP..].iter().map(|(_, n)| *n).sum();
            eprintln!(
                "  {}",
                format!("+{} more types · {} events", signal.len() - CAP, tail).bright_black()
            );
        }
    } else {
        // Wide: lay the types out column-major so the left column holds the top
        // ranks, showing many more types across the width.
        let shown = signal.len().min((ncols * 12).max(22));
        let rows_n = shown.div_ceil(ncols);
        for row in 0..rows_n {
            let mut cells: Vec<String> = Vec::new();
            for col in 0..ncols {
                let idx = col * rows_n + row;
                if idx < shown {
                    let (t, n) = &signal[idx];
                    cells.push(cell(t, *n, compact_bar));
                }
            }
            eprintln!("  {}", cells.join("  "));
        }
        if signal.len() > shown {
            let tail: i64 = signal[shown..].iter().map(|(_, n)| *n).sum();
            eprintln!(
                "  {}",
                format!("+{} more types · {} events", signal.len() - shown, tail).bright_black()
            );
        }
    }
    // ROOT is internal bookkeeping: left out of the chart and not mentioned.
    let bulk: Vec<_> = bulk.into_iter().filter(|(t, _)| t != "ROOT").collect();
    let bulk_n: i64 = bulk.iter().map(|(_, n)| *n).sum();
    if bulk_n > 0 {
        let parts: Vec<String> = bulk
            .iter()
            .take(4)
            .map(|(t, n)| format!("{t} {n}"))
            .collect();
        let noun = if bulk_n == 1 { "record" } else { "records" };
        eprintln!(
            "  {}",
            format!("+ {bulk_n} bulk {noun} · {}", parts.join(" · ")).bright_black()
        );
    }
}

/// Correlation findings, risk-coloured (to stderr).
pub fn findings(found: &[Correlation]) {
    if found.is_empty() {
        return;
    }
    if !fancy() {
        eprintln!("\nFINDINGS  {}", found.len());
        for c in found {
            eprintln!(
                "  [{}] {}  ({} events, {})",
                c.risk,
                c.title,
                c.event_ids.len(),
                c.rule_id
            );
        }
        return;
    }
    // Risk tally for the section header, e.g. "1 high · 10 medium · 1 low".
    let mut counts: std::collections::BTreeMap<u8, (String, usize)> =
        std::collections::BTreeMap::new();
    for c in found {
        let r = c.risk.to_ascii_uppercase();
        let rank = match r.as_str() {
            "CRITICAL" => 0,
            "HIGH" => 1,
            "MEDIUM" => 2,
            "LOW" => 3,
            _ => 4,
        };
        let e = counts.entry(rank).or_insert((r.to_lowercase(), 0));
        e.1 += 1;
    }
    let tally: Vec<String> = counts
        .values()
        .map(|(name, n)| format!("{n} {name}"))
        .collect();
    section("FINDINGS", &tally.join(" · "));
    let risk_w = found.iter().map(|c| c.risk.len()).max().unwrap_or(0).max(6);
    for c in found {
        let rc = risk_color(&c.risk);
        let n = c.event_ids.len();
        let evs = if n == 1 { "event" } else { "events" };
        eprintln!(
            "  {} {:<rw$}  {}  {}",
            "▌".color(rc),
            c.risk.color(rc).bold(),
            c.title,
            format!("{n} {evs} · {}", c.rule_id).bright_black(),
            rw = risk_w,
        );
    }
}

/// A weighted security grade from the findings: start at 100, subtract a penalty
/// per finding by risk, and map the score to a letter. Returns (grade, score).
///
/// Repeats of one rule (the same gap on another host) count half, and a single
/// rule costs at most three times its weight, so discovering more subdomains
/// with the same missing header does not sink the grade on its own.
pub fn grade_for(found: &[Correlation]) -> (char, f64) {
    spiderfootplus_core::correlation::grade(found)
}

fn grade_color(g: char) -> Color {
    match g {
        'A' | 'B' => Color::Green,
        'C' => Color::Yellow,
        'D' => Color::BrightRed,
        _ => Color::BrightMagenta,
    }
}

fn grade_word(g: char) -> &'static str {
    match g {
        'A' => "strong",
        'B' => "good",
        'C' => "fair",
        'D' => "weak",
        _ => "poor",
    }
}

/// The security-posture scorecard: a grade, a phosphor meter and the risk tally
/// (to stderr). Shown after findings.
pub fn posture(found: &[Correlation], conf: Option<&crate::confidence::Confidence>) {
    let (grade, score) = grade_for(found);
    let col = grade_color(grade);
    if !fancy() {
        eprintln!(
            "\nPOSTURE  {grade} ({}) {:.0}/100",
            grade_word(grade),
            score
        );
        if let Some(c) = conf {
            eprintln!("  confidence {}", c.summary());
        }
        return;
    }
    section("POSTURE", &format!("{}  {}", grade, grade_word(grade)));
    // 20-cell meter, filled proportional to the score.
    let cells = 20usize;
    let filled = ((score / 100.0) * cells as f64).round() as usize;
    let meter = format!(
        "{}{}",
        "█".repeat(filled).color(col),
        "░".repeat(cells - filled).bright_black()
    );
    eprintln!("  {}  {}", meter, format!("{score:.0} / 100").bold());
    if found.is_empty() {
        eprintln!("  {}", "no findings".green());
    }
    if let Some(c) = conf {
        use crate::confidence::Level;
        let (mark, colr) = match c.level {
            Level::High => ("●●●", Color::Green),
            Level::Medium => ("●●○", Color::Yellow),
            Level::Low => ("●○○", Color::BrightRed),
        };
        eprintln!(
            "  {} {} {}",
            "confidence".bright_black(),
            format!("{mark} {}", c.level.word()).color(colr).bold(),
            if c.reasons.is_empty() {
                "every module completed".bright_black().to_string()
            } else {
                format!("· {}", c.reasons.join(" · "))
                    .bright_black()
                    .to_string()
            }
        );
        if c.level != Level::High {
            eprintln!(
                "  {}",
                "this grade only covers what the scan could see — re-run before relying on it"
                    .bright_black()
                    .italic()
            );
        }
    }
}

/// The closing status line for a scan (to stderr). `issues` is the count of
/// modules that failed or were skipped, so a clean-looking "finished" still
/// shows when half the modules never ran.
pub fn scan_result(
    status: &str,
    events: u64,
    elapsed: std::time::Duration,
    target: &str,
    issues: usize,
    grade: Option<char>,
    confidence: Option<crate::confidence::Level>,
) {
    let up = status.to_ascii_uppercase();
    let (mut mark, mut color) = match up.as_str() {
        "FINISHED" => ("✓", Color::Green),
        "ABORTED" | "STOPPING" | "PAUSED" => ("◼", Color::Yellow),
        "FAILED" => ("✗", Color::BrightRed),
        _ => ("·", Color::White),
    };
    let label = if up == "FINISHED" && issues > 0 {
        mark = "◼";
        color = Color::Yellow;
        format!("finished, {issues} module(s) with issues")
    } else {
        up.to_lowercase()
    };
    eprintln!();
    let dot = "·".bright_black();
    let conf_tag = match confidence {
        Some(crate::confidence::Level::High) | None => String::new(),
        Some(l) => format!(" {}", format!("({} confidence)", l.word()).yellow()),
    };
    let grade_tag = match grade {
        Some(g) => format!(
            "{}{conf_tag} {} ",
            format!("grade {g}").color(grade_color(g)).bold(),
            dot
        ),
        None => String::new(),
    };
    eprintln!(
        "{} {} {dot} {}{} {dot} {} {dot} {}",
        mark.color(color).bold(),
        label.color(color),
        grade_tag,
        format!("{events} events").bold(),
        format!("{:.1?}", elapsed).bright_black(),
        target.bright_black(),
    );
}

/// A clickable link to a local file: a `file://` URL, wrapped in an OSC 8
/// terminal hyperlink so modern terminals (Windows Terminal, iTerm2, etc.) make
/// it click/Ctrl-click to open. Terminals that don't support OSC 8 still show
/// the plain URL, which Windows Terminal auto-links anyway.
pub fn file_link(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    // Strip Windows' \\?\ verbatim prefix if canonicalize added it.
    let raw = raw.strip_prefix("//?/").unwrap_or(&raw);
    let url = if raw.starts_with('/') {
        format!("file://{raw}") // unix absolute
    } else {
        format!("file:///{raw}") // windows drive path
    };
    if !fancy() {
        return url;
    }
    let shown = format!("open → {url}");
    // OSC 8 hyperlink: ESC ] 8 ;; URL ST  text  ESC ] 8 ;; ST
    format!("\x1b]8;;{url}\x1b\\{}\x1b]8;;\x1b\\", shown.color(ACCENT))
}

/// A dim footer pointing at the ways to drill into a finished scan — above all
/// the interactive HTML report, so the summarised read-out leads straight into
/// the full analysis. Terminal only.
/// Footer with the commands worth running next. `explore` is an event type
/// this scan actually produced (open ports, software…), so the suggested
/// `events` command always shows something.
pub fn next_steps(scan_ref: &str, explore: Option<&str>) {
    if !fancy() {
        return;
    }
    let exe = invoked_as();
    let dot = "·".bright_black();
    eprintln!(
        "  {} {}",
        "full report".bright_black(),
        format!("{exe} report {scan_ref} -o html --open").color(ACCENT),
    );
    let show = format!("{exe} show {scan_ref}").bright_black();
    match explore {
        Some(t) => eprintln!(
            "  {} {show} {dot} {}",
            "       more".bright_black(),
            format!("{exe} events {scan_ref} -t {t}").bright_black(),
        ),
        None => eprintln!("  {} {show}", "       more".bright_black()),
    }
}

/// The most useful event type to suggest exploring, from a scan's type counts.
pub fn explore_hint(counts: &[(String, i64)]) -> Option<&'static str> {
    const PREFERRED: &[&str] = &[
        "TCP_PORT_OPEN",
        "SOFTWARE_USED",
        "INTERNET_NAME",
        "SECURITY_HEADER_MISSING",
        "EMAILADDR",
    ];
    PREFERRED.iter().copied().find(|t| {
        counts
            .iter()
            .any(|(name, n)| name == t && *n > 0 && (*t != "INTERNET_NAME" || *n > 1))
    })
}

/// After a scan: the modules skipped because they need an API key, and the
/// command that adds one. To stderr, with the rest of the read-out.
pub fn missing_keys(modules: &[String]) {
    if modules.is_empty() {
        return;
    }
    let exe = invoked_as();
    let n = modules.len();
    eprintln!(
        "  {} {} skipped for want of an API key: {}",
        "keys".yellow(),
        if n == 1 {
            "1 module".to_string()
        } else {
            format!("{n} modules")
        },
        short_list(modules, 6).cyan()
    );
    eprintln!(
        "        {} {}   {} {}",
        "add one:".bright_black(),
        format!("{exe} keys set {}", modules[0]).color(ACCENT),
        "all keyed modules:".bright_black(),
        format!("{exe} modules --needs-key").bright_black()
    );
}

/// The closest of `options` to a mistyped `name`, when one is close enough to
/// be what was meant (edit distance at most 2, or a prefix of it).
pub fn did_you_mean<'a>(name: &str, options: &'a [String]) -> Option<&'a str> {
    fn distance(a: &str, b: &str) -> usize {
        let b: Vec<char> = b.chars().collect();
        let mut prev: Vec<usize> = (0..=b.len()).collect();
        for (i, ca) in a.chars().enumerate() {
            let mut cur = vec![i + 1];
            for (j, cb) in b.iter().enumerate() {
                let sub = prev[j] + usize::from(ca != *cb);
                cur.push(sub.min(prev[j + 1] + 1).min(cur[j] + 1));
            }
            prev = cur;
        }
        prev[b.len()]
    }
    let name = name.to_lowercase();
    options
        .iter()
        .map(|o| (o, distance(&name, &o.to_lowercase())))
        .filter(|(o, d)| *d <= 2 || (name.len() >= 3 && o.starts_with(&name)))
        .min_by_key(|(_, d)| *d)
        .map(|(o, _)| o.as_str())
}

/// What `spiderfootplus` prints with no command: what it is, and the handful
/// of commands that get someone from nothing to a result. To stdout, so it
/// can be read with a pager like any help text.
pub fn welcome() {
    let exe = invoked_as();
    let fresh = spiderfootplus_core::config::find_config().is_none()
        && !spiderfootplus_core::config::default_database().exists();
    println!(
        "{} {}  OSINT and attack-surface scanner\n",
        "Spiderfootplus".bold(),
        env!("CARGO_PKG_VERSION").bright_black()
    );
    let mut rows: Vec<(&str, String)> = Vec::new();
    if fresh {
        rows.push(("set up (once)", format!("{exe} init")));
    }
    rows.push(("scan a target", format!("{exe} scan example.com")));
    rows.push(("read the result", format!("{exe} report last --brief")));
    rows.push(("browse the scans", format!("{exe} tui")));
    rows.push(("open the web UI", format!("{exe} serve")));
    rows.push(("what can run", format!("{exe} modules")));
    if !fresh {
        rows.push(("check the setup", format!("{exe} config")));
    }
    for (what, cmd) in rows {
        println!("  {:<16} {}", what.bright_black(), cmd.color(ACCENT));
    }
    println!(
        "\n  {} {}   {} https://spiderfootplus.com/docs",
        "every command:".bright_black(),
        format!("{exe} --help").color(ACCENT),
        "docs:".bright_black()
    );
    println!(
        "  {} {}",
        "bug or idea?".bright_black(),
        format!("{exe} feedback").color(ACCENT)
    );
}

/// How to type this program so a printed command can be pasted back as-is:
/// `spiderfootplus` when it is on PATH, otherwise its path relative to the current
/// folder (e.g. `.\target\release\spiderfootplus`), quoted for the shell if needed.
pub fn invoked_as() -> String {
    let Ok(exe) = std::env::current_exe() else {
        return "spiderfootplus".into();
    };
    let stem = exe
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "spiderfootplus".into());
    if let (Some(dir), Some(path)) = (exe.parent(), std::env::var_os("PATH")) {
        let on_path = std::env::split_paths(&path)
            .any(|p| std::fs::canonicalize(&p).ok() == std::fs::canonicalize(dir).ok());
        if on_path {
            return stem;
        }
    }
    let shown = match std::env::current_dir().ok().and_then(|cwd| {
        exe.parent()
            .and_then(|d| d.strip_prefix(&cwd).ok())
            .map(|r| r.join(&stem))
    }) {
        Some(rel) if cfg!(windows) => format!(".\\{}", rel.display()),
        Some(rel) => format!("./{}", rel.display()),
        None => exe.with_file_name(&stem).display().to_string(),
    };
    if shown.contains(' ') {
        if cfg!(windows) {
            format!("& \"{shown}\"")
        } else {
            format!("'{shown}'")
        }
    } else {
        shown
    }
}

/// Per-module health after a scan (to stderr). Shows only when something is
/// off, or always in `show`; pass `force` to always print.
pub fn modules_health(health: &[spiderfootplus_core::ModuleHealth], force: bool) {
    if health.is_empty() {
        return;
    }
    let bad: Vec<&spiderfootplus_core::ModuleHealth> = health.iter().filter(|h| !h.ok()).collect();
    let quiet: Vec<&spiderfootplus_core::ModuleHealth> =
        health.iter().filter(|h| h.ok() && h.events == 0).collect();
    if !force && bad.is_empty() {
        return;
    }
    if !fancy() {
        eprintln!(
            "\nMODULES  {} ran · {} with issues",
            health.len(),
            bad.len()
        );
    } else {
        section(
            "MODULES",
            &format!("{} ran · {} with issues", health.len(), bad.len()),
        );
    }
    let name_w = health
        .iter()
        .map(|h| h.module.len())
        .max()
        .unwrap_or(0)
        .min(24);
    let mut show: Vec<&spiderfootplus_core::ModuleHealth> = bad;
    if force {
        // In `show`, list every module: ok ones too.
        show = health.iter().collect();
    }
    for h in show {
        let (mark, col) = if h.skipped {
            ("skipped", Color::Yellow)
        } else if h.errors > 0 {
            ("errors", Color::BrightRed)
        } else {
            ("ok", Color::Green)
        };
        let detail = if h.skipped {
            "no API key or setup failed".to_string()
        } else if h.errors > 0 {
            format!("{} event(s), {} error(s)", h.events, h.errors)
        } else {
            format!("{} event(s)", h.events)
        };
        eprintln!(
            "  {} {:<nw$}  {}",
            format!("{mark:>7}").color(col),
            h.module.cyan(),
            detail.bright_black(),
            nw = name_w,
        );
    }
    if !force && !quiet.is_empty() {
        let names: Vec<&str> = quiet.iter().map(|h| h.module.as_str()).collect();
        eprintln!(
            "  {}  {}",
            "quiet".bright_black(),
            names.join(", ").bright_black()
        );
    }
}

// ---- generic list helpers ------------------------------------------------

/// Column header line for list commands (dim; suppressed when piped).
pub fn columns(cols: &str) {
    if fancy() {
        println!("{}", cols.bright_black());
    }
}

/// A footer count, e.g. "37 rules" (to stderr).
pub fn count(n: usize, noun: &str) {
    let noun = if n == 1 {
        noun.trim_end_matches('s').to_string()
    } else {
        noun.to_string()
    };
    eprintln!(
        "{} {}",
        n.to_string().color(ACCENT).bold(),
        noun.bright_black()
    );
}

/// Accent / dim helpers for one-off lines (key/value screens like `config`).
pub fn key(k: &str) -> String {
    if fancy() {
        format!("{:<13}", k).bright_black().to_string()
    } else {
        format!("{k:<13}")
    }
}

pub fn accent(s: &str) -> String {
    s.color(ACCENT).to_string()
}

pub fn sev_color(sev: &str) -> Color {
    risk_color(sev)
}

#[cfg(test)]
mod tests {
    use super::{explore_hint, grade_for, wrap_modules, LiveProgress};
    use spiderfootplus_core::correlation::Correlation;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    // The live panel's height must stay constant for the whole scan: a height
    // change mid-scan is what desynced the in-place redraw and left "ghost"
    // SCANNING headers behind. Modules appear over time, so this records them one
    // by one and asserts the composed panel is always the same number of lines.
    #[test]
    fn panel_height_is_stable_as_modules_grow() {
        use spiderfootplus_core::Event;
        let scan = uuid::Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let mut lp = LiveProgress::new("example.com", 21);
        let mods = [
            "spiderfootplus",
            "dns_resolve",
            "http_probe",
            "security_headers",
            "tech_detect",
            "tls_cert",
            "well_known",
            "site_map",
            "crtsh",
            "certspotter",
            "template_scan",
            "secret_scan",
            "takeover_check",
            "js_endpoints",
            "cors_check",
            "archive_urls",
            "code_host_recon",
            "cms_detect",
            "port_scan",
            "whois",
            "ip_owner",
            "dns_records",
        ];
        let mut seen_heights = std::collections::BTreeSet::new();
        for m in mods {
            let ev = Event::new(scan, "INTERNET_NAME", "x", m, Some(&root));
            lp.record(&ev);
            seen_heights.insert(lp.compose().len());
        }
        assert_eq!(
            seen_heights.len(),
            1,
            "panel height changed as modules grew (would strand ghost frames): {seen_heights:?}"
        );
    }

    // A full profile runs far more than the 22 modules the panel used to
    // reserve rows for; its height must still hold as they all report.
    #[test]
    fn panel_height_is_stable_for_a_scan_of_many_modules() {
        use spiderfootplus_core::Event;
        let scan = uuid::Uuid::new_v4();
        let root = Event::root(scan, "example.com");
        let mods: Vec<String> = (0..55).map(|i| format!("some_module_{i:02}")).collect();
        let mut lp = LiveProgress::new("example.com", mods.len());
        let mut heights = std::collections::BTreeSet::new();
        for m in &mods {
            lp.record(&Event::new(scan, "INTERNET_NAME", "x", m, Some(&root)));
            heights.insert(lp.compose().len());
        }
        assert_eq!(heights.len(), 1, "panel height changed: {heights:?}");
    }

    #[test]
    fn wrap_modules_keeps_everything_on_one_line_when_it_fits() {
        let m = names(&["dns_resolve", "http_probe", "whois"]);
        let lines = wrap_modules(&m, 200);
        assert_eq!(lines, vec![vec![0, 1, 2]]);
    }

    #[test]
    fn wrap_modules_wraps_and_shows_every_module() {
        let m = names(&["aaaa", "bbbb", "cccc", "dddd", "eeee"]);
        // "aaaa  bbbb" = 10 fits 10; the third pushes over.
        let lines = wrap_modules(&m, 10);
        // Every index appears exactly once, in order, across the lines.
        let flat: Vec<usize> = lines.iter().flatten().copied().collect();
        assert_eq!(flat, vec![0, 1, 2, 3, 4]);
        // No line exceeds the width.
        for line in &lines {
            let w: usize = line.iter().map(|&i| m[i].len()).sum::<usize>() + 2 * (line.len() - 1);
            assert!(w <= 10, "line width {w} > 10");
        }
    }

    #[test]
    fn wrap_modules_never_drops_a_name() {
        let m = names(&["dns_resolve", "http_probe", "security_headers", "tls_cert"]);
        let lines = wrap_modules(&m, 28);
        let flat: Vec<usize> = lines.iter().flatten().copied().collect();
        assert_eq!(flat.len(), 4, "all four modules must appear");
    }

    fn f(rule: &str, risk: &str) -> Correlation {
        Correlation {
            id: uuid::Uuid::nil(),
            scan_id: uuid::Uuid::nil(),
            rule_id: rule.into(),
            rule_name: rule.into(),
            risk: risk.into(),
            title: String::new(),
            event_ids: vec![],
        }
    }

    #[test]
    fn repeated_findings_have_diminishing_weight() {
        // The 18 Oct osintverse.com scan: a second CT source found more hosts,
        // each missing the same headers, and the grade fell from C to F.
        let mut v: Vec<Correlation> = (0..9)
            .map(|_| f("weak_security_headers", "MEDIUM"))
            .collect();
        v.push(f("admin_path_exposed", "LOW"));
        v.push(f("vulnerability_low", "LOW"));
        v.push(f("vulnerability_low", "LOW"));
        v.push(f("root_path_needs_auth", "INFO"));
        let (g, s) = grade_for(&v);
        assert_eq!(s, 100.0 - (18.0 + 2.0 + 3.0 + 0.5));
        assert_eq!(g, 'B');

        // One host or nine with the same gap: the cap stops the slide.
        let one = grade_for(&[f("weak_security_headers", "MEDIUM")]).1;
        assert_eq!(one, 94.0);
        let five: Vec<_> = (0..5)
            .map(|_| f("weak_security_headers", "MEDIUM"))
            .collect();
        assert_eq!(grade_for(&five).1, 82.0);

        // Different problems still add up in full.
        let mixed = [f("a", "HIGH"), f("b", "HIGH"), f("c", "MEDIUM")];
        assert_eq!(grade_for(&mixed).1, 100.0 - 36.0);
        assert_eq!(grade_for(&[]), ('A', 100.0));
    }

    fn c(v: &[(&str, i64)]) -> Vec<(String, i64)> {
        v.iter().map(|(k, n)| (k.to_string(), *n)).collect()
    }

    #[test]
    fn bulk_types_leave_the_chart() {
        // The 17 Oct osintverse.com scan: 328 crawled URLs drowned the rest.
        let rows = c(&[
            ("LINKED_URL_INTERNAL", 328),
            ("SECURITY_HEADER_MISSING", 14),
            ("TCP_PORT_OPEN", 2),
            ("WEBSERVER_HTTPHEADERS", 2),
            ("SSL_CERTIFICATE_RAW", 2),
            ("ROOT", 1),
            ("EMAILADDR", 1),
            // The 17 Oct re-run, when the web archive answered.
            ("URL_JAVASCRIPT_HISTORIC", 141),
            ("URL_STATIC_HISTORIC", 102),
            ("URL_PARAMETER", 59),
        ]);
        let (signal, bulk) = super::split_summary(&rows);
        let s: Vec<&str> = signal.iter().map(|(t, _)| t.as_str()).collect();
        let b: Vec<&str> = bulk.iter().map(|(t, _)| t.as_str()).collect();
        assert_eq!(
            s,
            [
                "SECURITY_HEADER_MISSING",
                "TCP_PORT_OPEN",
                "EMAILADDR",
                "URL_PARAMETER"
            ]
        );
        assert_eq!(
            b,
            [
                "LINKED_URL_INTERNAL",
                "WEBSERVER_HTTPHEADERS",
                "SSL_CERTIFICATE_RAW",
                "ROOT",
                "URL_JAVASCRIPT_HISTORIC",
                "URL_STATIC_HISTORIC"
            ]
        );
    }

    #[test]
    fn hint_only_suggests_types_the_scan_produced() {
        // A quick-profile scan: no port scan, so no TCP_PORT_OPEN hint.
        let quick = c(&[
            ("INTERNET_NAME", 1),
            ("SOFTWARE_USED", 2),
            ("SECURITY_HEADER_MISSING", 8),
        ]);
        assert_eq!(explore_hint(&quick), Some("SOFTWARE_USED"));
        let ports = c(&[("TCP_PORT_OPEN", 3), ("SOFTWARE_USED", 2)]);
        assert_eq!(explore_hint(&ports), Some("TCP_PORT_OPEN"));
        // A lone hostname (the target itself) is not worth a hint.
        assert_eq!(explore_hint(&c(&[("INTERNET_NAME", 1)])), None);
        assert_eq!(
            explore_hint(&c(&[("INTERNET_NAME", 4)])),
            Some("INTERNET_NAME")
        );
        assert_eq!(explore_hint(&[]), None);
    }
}
