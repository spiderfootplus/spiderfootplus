//! The TUI without a terminal: scans are put into an in-memory store, keys
//! are pressed through the same `on_key` → `apply` path the real loop uses,
//! and the frame is drawn into a buffer whose text the tests read.

use super::app::{App, Confirm, Modal, Screen, Tab};
use super::backend::Backend;
use super::view;
use chrono::{DateTime, Duration, Utc};
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::Color;
use ratatui::Terminal;
use spiderfootplus_core::store::ScanRecord;
use spiderfootplus_core::{correlation, Event, GlobalConfig, ScanStatus, Scanner, Store};
use uuid::Uuid;

/// A scan of `target` with a few hosts, one of them with an expired
/// certificate when `expired` is set (the `cert_expired` rule fires on it).
async fn add_scan(
    store: &Store,
    target: &str,
    created: DateTime<Utc>,
    status: ScanStatus,
    hosts: &[&str],
    expired: bool,
) -> Uuid {
    let id = Uuid::new_v4();
    store
        .create_scan(&ScanRecord {
            id,
            name: target.into(),
            target: target.into(),
            target_kind: "domain".into(),
            status: ScanStatus::Created,
            modules: vec!["dns_resolve".into(), "tls_cert".into()],
            created,
            started: Some(created),
            ended: None,
            event_count: 0,
        })
        .await
        .unwrap();
    let root = Event::root(id, target);
    let mut events = Vec::new();
    for h in hosts {
        let host = Event::new(
            id,
            "INTERNET_NAME",
            format!("{h}.{target}"),
            "dns_resolve",
            Some(&root),
        );
        events.push(Event::new(
            id,
            "IP_ADDRESS",
            format!("192.0.2.{}", events.len() + 1),
            "dns_resolve",
            Some(&host),
        ));
        if expired && events.len() == 1 {
            events.push(Event::new(
                id,
                "SSL_CERTIFICATE_EXPIRED",
                format!("certificate of {h}.{target} expired on 2026-01-01"),
                "tls_cert",
                Some(&host),
            ));
        }
        events.push(host);
    }
    events.push(root);
    store.insert_events(&events).await.unwrap();
    store.set_status(id, status).await.unwrap();
    if status.is_terminal() {
        let found = correlation::correlate_scan(store, id).await.unwrap();
        store.replace_correlations(id, &found).await.unwrap();
    }
    id
}

/// One finished scan of example.com with an expired certificate.
async fn seeded() -> (Backend, App, Uuid) {
    let store = Store::open_memory().await.unwrap();
    let id = add_scan(
        &store,
        "example.com",
        Utc::now(),
        ScanStatus::Finished,
        &["legacy", "www"],
        true,
    )
    .await;
    let (be, app) = opened(store).await;
    (be, app, id)
}

async fn opened(store: Store) -> (Backend, App) {
    let mut be = Backend::reader(store);
    let mut app = App::new("test database".into(), false);
    be.prepare(&mut app);
    be.load_scans(&mut app).await.unwrap();
    (be, app)
}

async fn press(be: &mut Backend, app: &mut App, code: KeyCode) {
    for fx in app.on_key(KeyEvent::new(code, KeyModifiers::NONE)) {
        be.apply(app, fx).await;
    }
}

async fn type_text(be: &mut Backend, app: &mut App, text: &str) {
    for c in text.chars() {
        press(be, app, KeyCode::Char(c)).await;
    }
}

fn screen_sized(app: &mut App, w: u16, h: u16) -> String {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    t.draw(|f| view::draw(f, app)).unwrap();
    let buf = t.backend().buffer();
    (0..h)
        .map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

fn screen(app: &mut App) -> String {
    screen_sized(app, 120, 34)
}

fn has(s: &str, what: &str) {
    assert!(s.contains(what), "{what:?} is not on the screen:\n{s}");
}

fn hasnt(s: &str, what: &str) {
    assert!(!s.contains(what), "{what:?} is on the screen:\n{s}");
}

fn findings(app: &App) -> Vec<String> {
    app.scan()
        .map(|v| v.findings.iter().map(|c| c.rule_id.clone()).collect())
        .unwrap_or_default()
}

#[tokio::test]
async fn the_list_shows_each_scan_with_its_grade() {
    let (_be, mut app, id) = seeded().await;
    let s = screen(&mut app);
    has(&s, "Scans (1)");
    has(&s, "example.com");
    has(&s, "FINISHED");
    has(&s, &crate::scanref::short(id));
    has(&s, "test database");
    let (grade, found) = app.scans[0].posture.expect("a finished scan is graded");
    assert!(found >= 1 && grade.is_ascii_uppercase());
    has(&s, "n new scan");
}

#[tokio::test]
async fn an_empty_database_says_how_to_start() {
    let (_be, mut app) = opened(Store::open_memory().await.unwrap()).await;
    let s = screen(&mut app);
    has(&s, "No scans yet. Press n to start one.");
    has(&s, "authorised");
}

#[tokio::test]
async fn opening_a_scan_shows_the_overview_and_every_tab() {
    let (mut be, mut app, _) = seeded().await;
    press(&mut be, &mut app, KeyCode::Enter).await;
    let s = screen(&mut app);
    has(&s, "scans › example.com");
    has(&s, "grade");
    has(&s, "What was found");
    has(&s, "INTERNET_NAME");
    has(&s, "Top findings");
    has(&s, "Expired SSL certificate found");

    press(&mut be, &mut app, KeyCode::Char('2')).await;
    let s = screen(&mut app);
    has(&s, "Evidence");
    has(&s, "cert_expired");
    // The rule's own explanation, from the bundled rule file.
    has(&s, "expired SSL certificate");

    press(&mut be, &mut app, KeyCode::Char('3')).await;
    let s = screen(&mut app);
    has(&s, "Every type");
    has(&s, "www.example.com");
    has(&s, "dns_resolve");

    press(&mut be, &mut app, KeyCode::Char('4')).await;
    let s = screen(&mut app);
    has(&s, "MODULE");
    has(&s, "tls_cert");

    press(&mut be, &mut app, KeyCode::Char('5')).await;
    has(&screen(&mut app), "This is the first scan of example.com");

    // Tab goes round; q goes back to the list.
    press(&mut be, &mut app, KeyCode::Tab).await;
    assert_eq!(app.scan().unwrap().tab, Tab::Overview);
    press(&mut be, &mut app, KeyCode::Char('q')).await;
    assert!(matches!(app.screen, Screen::Scans));
    assert!(!app.quit);
}

#[tokio::test]
async fn a_false_positive_takes_its_finding_away_and_comes_back() {
    let (mut be, mut app, id) = seeded().await;
    press(&mut be, &mut app, KeyCode::Enter).await;
    press(&mut be, &mut app, KeyCode::Char('2')).await;
    let at = findings(&app)
        .iter()
        .position(|r| r == "cert_expired")
        .expect("the expired certificate is a finding");
    for _ in 0..at {
        press(&mut be, &mut app, KeyCode::Down).await;
    }
    // Without an event selected, f says what to do instead of guessing.
    press(&mut be, &mut app, KeyCode::Char('f')).await;
    has(&screen(&mut app), "select an event first");

    press(&mut be, &mut app, KeyCode::Right).await;
    let ev = app.scan().unwrap().focused_event().unwrap().clone();
    assert_eq!(ev.event_type, "SSL_CERTIFICATE_EXPIRED");
    press(&mut be, &mut app, KeyCode::Char('f')).await;
    assert!(!findings(&app).contains(&"cert_expired".to_string()));
    has(&screen(&mut app), "marked as a false positive");
    // Stored, not only shown.
    let stored = be.store.get_event(id, ev.id).await.unwrap().unwrap();
    assert!(stored.false_positive);
    assert!(!be
        .store
        .correlations(id)
        .await
        .unwrap()
        .iter()
        .any(|c| c.rule_id == "cert_expired"));

    // Clear the mark from the event table: the finding is back.
    press(&mut be, &mut app, KeyCode::Char('3')).await;
    press(&mut be, &mut app, KeyCode::Right).await;
    let row = app
        .scan()
        .unwrap()
        .events
        .iter()
        .position(|e| e.id == ev.id)
        .unwrap();
    for _ in 0..row {
        press(&mut be, &mut app, KeyCode::Down).await;
    }
    has(&screen(&mut app), "fp");
    press(&mut be, &mut app, KeyCode::Char('f')).await;
    assert!(findings(&app).contains(&"cert_expired".to_string()));
    has(&screen(&mut app), "no longer a false positive");
    // The cursor stayed on the event.
    assert_eq!(app.scan().unwrap().focused_event().unwrap().id, ev.id);
}

#[tokio::test]
async fn search_narrows_the_events_and_an_empty_search_clears_it() {
    let (mut be, mut app, _) = seeded().await;
    press(&mut be, &mut app, KeyCode::Enter).await;
    let all = app.scan().unwrap().events_total;
    press(&mut be, &mut app, KeyCode::Char('/')).await;
    has(&screen(&mut app), "Search events");
    type_text(&mut be, &mut app, "www").await;
    press(&mut be, &mut app, KeyCode::Enter).await;
    let v = app.scan().unwrap();
    assert_eq!(v.tab, Tab::Events);
    assert_eq!(v.events_total, 1);
    assert_eq!(v.events[0].data, "www.example.com");
    let s = screen(&mut app);
    has(&s, "containing \"www\"");
    hasnt(&s, "legacy.example.com");

    press(&mut be, &mut app, KeyCode::Char('/')).await;
    for _ in 0..3 {
        press(&mut be, &mut app, KeyCode::Backspace).await;
    }
    press(&mut be, &mut app, KeyCode::Enter).await;
    assert_eq!(app.scan().unwrap().events_total, all);

    // Nothing matches: say so.
    press(&mut be, &mut app, KeyCode::Char('/')).await;
    type_text(&mut be, &mut app, "zzz-no-such").await;
    press(&mut be, &mut app, KeyCode::Enter).await;
    has(&screen(&mut app), "No event contains that text");
}

#[tokio::test]
async fn choosing_a_type_narrows_the_table() {
    let (mut be, mut app, _) = seeded().await;
    press(&mut be, &mut app, KeyCode::Enter).await;
    press(&mut be, &mut app, KeyCode::Char('3')).await;
    let v = app.scan().unwrap();
    let at = v
        .counts
        .iter()
        .position(|(t, _)| t == "IP_ADDRESS")
        .unwrap();
    for _ in 0..=at {
        press(&mut be, &mut app, KeyCode::Down).await;
    }
    let v = app.scan().unwrap();
    assert_eq!(v.selected_type(), Some("IP_ADDRESS"));
    assert_eq!(v.events_total, 2);
    assert!(v.events.iter().all(|e| e.event_type == "IP_ADDRESS"));
    // The scan's ROOT event is plumbing: never a type, never a row.
    assert!(!v.counts.iter().any(|(t, _)| t == "ROOT"));
}

#[tokio::test]
async fn an_event_opens_with_where_it_came_from() {
    let (mut be, mut app, _) = seeded().await;
    press(&mut be, &mut app, KeyCode::Enter).await;
    press(&mut be, &mut app, KeyCode::Char('3')).await;
    press(&mut be, &mut app, KeyCode::Right).await;
    let row = app
        .scan()
        .unwrap()
        .events
        .iter()
        .position(|e| e.event_type == "SSL_CERTIFICATE_EXPIRED")
        .unwrap();
    for _ in 0..row {
        press(&mut be, &mut app, KeyCode::Down).await;
    }
    press(&mut be, &mut app, KeyCode::Enter).await;
    let Some(Modal::Event(d)) = &app.modal else {
        panic!("the event did not open");
    };
    // Target first, then the host the certificate is on.
    assert_eq!(d.lineage.len(), 2);
    assert_eq!(d.lineage[0].event_type, "ROOT");
    assert_eq!(d.lineage[1].data, "legacy.example.com");
    let s = screen(&mut app);
    has(&s, "How it was found");
    has(&s, "expired on 2026-01-01");
    has(&s, "this event");
    press(&mut be, &mut app, KeyCode::Esc).await;
    assert!(app.modal.is_none());
}

#[tokio::test]
async fn changes_compare_with_the_previous_scan_of_the_target() {
    let store = Store::open_memory().await.unwrap();
    let now = Utc::now();
    add_scan(
        &store,
        "example.com",
        now - Duration::days(1),
        ScanStatus::Finished,
        &["www"],
        false,
    )
    .await;
    add_scan(
        &store,
        "example.com",
        now,
        ScanStatus::Finished,
        &["legacy", "www"],
        true,
    )
    .await;
    let (mut be, mut app) = opened(store).await;
    // Newest first.
    press(&mut be, &mut app, KeyCode::Enter).await;
    press(&mut be, &mut app, KeyCode::Char('5')).await;
    let s = screen(&mut app);
    has(&s, "compared with scan");
    has(&s, "Hostnames");
    has(&s, "+ legacy.example.com");
    has(&s, "New findings");
    has(&s, "Expired SSL certificate found");
}

#[tokio::test]
async fn a_running_scan_is_followed_and_not_controlled_from_elsewhere() {
    let store = Store::open_memory().await.unwrap();
    let id = add_scan(
        &store,
        "example.org",
        Utc::now(),
        ScanStatus::Running,
        &["www"],
        false,
    )
    .await;
    let (mut be, mut app) = opened(store).await;
    assert!(app.scans[0].posture.is_none());
    press(&mut be, &mut app, KeyCode::Enter).await;
    let s = screen(&mut app);
    has(&s, "RUNNING");
    has(&s, "Latest");
    has(&s, "when the scan ends");
    press(&mut be, &mut app, KeyCode::Char('p')).await;
    has(&screen(&mut app), "started somewhere else");
    press(&mut be, &mut app, KeyCode::Char('s')).await;
    assert!(app.modal.is_none());

    // It ends in the other process: the next tick shows the result.
    let more = Event::new(id, "INTERNET_NAME", "new.example.org", "dns_resolve", None);
    be.store.insert_events(&[more]).await.unwrap();
    be.store.set_status(id, ScanStatus::Finished).await.unwrap();
    be.tick(&mut app).await;
    let s = screen(&mut app);
    has(&s, "FINISHED");
    has(&s, "finished");
    hasnt(&s, "Latest");
    assert!(app
        .scan()
        .unwrap()
        .events
        .iter()
        .any(|e| e.data == "new.example.org"));
}

#[tokio::test]
async fn deleting_asks_first() {
    let (mut be, mut app, id) = seeded().await;
    press(&mut be, &mut app, KeyCode::Char('d')).await;
    assert!(matches!(
        app.modal,
        Some(Modal::Confirm(Confirm::Delete { .. }))
    ));
    has(&screen(&mut app), "This cannot be undone");
    // Anything but y keeps it.
    press(&mut be, &mut app, KeyCode::Char('n')).await;
    assert!(app.modal.is_none());
    assert!(be.store.get_scan(id).await.unwrap().is_some());

    press(&mut be, &mut app, KeyCode::Char('d')).await;
    press(&mut be, &mut app, KeyCode::Char('y')).await;
    assert!(be.store.get_scan(id).await.unwrap().is_none());
    has(&screen(&mut app), "scan deleted");
    assert!(app.scans.is_empty());
}

#[tokio::test]
async fn a_server_is_read_only() {
    let (mut be, mut app, id) = seeded().await;
    app.read_only = true;
    for key in ['n', 'd'] {
        press(&mut be, &mut app, KeyCode::Char(key)).await;
        assert!(app.modal.is_none());
        has(&screen(&mut app), "not available with --server");
    }
    press(&mut be, &mut app, KeyCode::Enter).await;
    press(&mut be, &mut app, KeyCode::Char('3')).await;
    press(&mut be, &mut app, KeyCode::Right).await;
    press(&mut be, &mut app, KeyCode::Char('f')).await;
    has(&screen(&mut app), "not available with --server");
    let marked = be.store.all_events(id).await.unwrap();
    assert!(marked.iter().all(|e| !e.false_positive));
}

#[tokio::test]
async fn the_new_scan_dialog_checks_before_it_starts() {
    let store = Store::open_memory().await.unwrap();
    let scanner = Scanner::new(
        GlobalConfig::default(),
        store,
        spiderfootplus_modules::registry(),
    );
    let mut be = Backend::local(scanner);
    let mut app = App::new("test database".into(), false);
    be.prepare(&mut app);
    be.load_scans(&mut app).await.unwrap();
    assert_eq!(app.profiles[0].name, "standard");
    assert!(app.profiles.iter().all(|p| p.modules > 0));
    assert!(app.rule_help.contains_key("cert_expired"));

    press(&mut be, &mut app, KeyCode::Char('n')).await;
    let s = screen(&mut app);
    has(&s, "New scan");
    has(&s, "‹ standard ›");
    has(&s, "Scan only what you own or are authorised");

    press(&mut be, &mut app, KeyCode::Enter).await;
    has(&screen(&mut app), "type a target first");

    // q is a letter here, not "quit".
    type_text(&mut be, &mut app, "quite wrong !!").await;
    assert!(!app.quit);
    press(&mut be, &mut app, KeyCode::Tab).await;
    let Some(Modal::NewScan(form)) = &app.modal else {
        panic!("the dialog closed");
    };
    assert_eq!(form.profile, 1);
    assert_eq!(form.target, "quite wrong !!");

    // A target that cannot be read is refused in the dialog; nothing starts.
    press(&mut be, &mut app, KeyCode::Enter).await;
    let Some(Modal::NewScan(form)) = &app.modal else {
        panic!("the dialog closed on a bad target");
    };
    assert!(
        form.error
            .as_deref()
            .is_some_and(|e| e.contains("could not classify")),
        "{:?}",
        form.error
    );
    assert!(be.store.list_scans().await.unwrap().is_empty());
    press(&mut be, &mut app, KeyCode::Esc).await;
    assert!(app.modal.is_none());
}

/// A real scan, started the way the dialog starts one, with a module that
/// needs no network: followed while it runs, graded when it ends.
#[tokio::test]
async fn a_scan_started_here_is_followed_to_its_end() {
    let store = Store::open_memory().await.unwrap();
    let scanner = Scanner::new(
        GlobalConfig::default(),
        store,
        spiderfootplus_modules::registry(),
    );
    let mut be = Backend::local(scanner);
    let mut app = App::new("test database".into(), false);
    be.prepare(&mut app);

    let target = spiderfootplus_core::Target::parse("+14155552671").unwrap();
    let id = be
        .start_modules(target, vec!["phone_info".into()], false, Default::default())
        .await
        .unwrap();
    be.open(&mut app, id).await.unwrap();

    let mut ended = false;
    for _ in 0..200 {
        be.tick(&mut app).await;
        if !app.scan().unwrap().running() {
            ended = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(ended, "the scan did not end in 10s");
    let v = app.scan().unwrap();
    assert_eq!(v.rec.status, ScanStatus::Finished);
    assert!(
        v.counts.iter().any(|(t, _)| t == "COUNTRY_NAME"),
        "{:?}",
        v.counts
    );
    let s = screen(&mut app);
    has(&s, "FINISHED");
    has(&s, "grade");
    // It has ended: nothing is left to stop, and leaving does not ask.
    press(&mut be, &mut app, KeyCode::Char('s')).await;
    has(&screen(&mut app), "this scan has ended");
    be.load_scans(&mut app).await.unwrap();
    assert_eq!(app.running_here, 0);
    assert_eq!(app.scans.len(), 1);
}

/// Stopping asks first, then the scan closes and keeps what it found.
#[tokio::test]
async fn stopping_a_scan_started_here() {
    let store = Store::open_memory().await.unwrap();
    // A host that accepts the connection and never answers keeps the
    // module busy until the scan is stopped.
    let quiet = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", quiet.local_addr().unwrap().port());
    let _held = tokio::spawn(async move {
        let mut open = Vec::new();
        while let Ok((s, _)) = quiet.accept().await {
            open.push(s);
        }
    });
    let scanner = Scanner::new(
        GlobalConfig::default(),
        store,
        spiderfootplus_modules::registry(),
    );
    let mut be = Backend::local(scanner);
    let mut app = App::new("test database".into(), false);
    be.prepare(&mut app);
    let mut options = spiderfootplus_core::scan::ScanOptions::new();
    options.insert(
        "asn_map".into(),
        [("api_base".to_string(), base)].into_iter().collect(),
    );
    let target = spiderfootplus_core::Target::parse("1.1.1.1").unwrap();
    let id = be
        .start_modules(target, vec!["asn_map".into()], false, options)
        .await
        .unwrap();
    be.open(&mut app, id).await.unwrap();
    be.tick(&mut app).await;
    assert!(app.scan().unwrap().running());
    assert!(
        app.scan().unwrap().controllable,
        "a scan started here can be paused and stopped here"
    );
    be.load_scans(&mut app).await.unwrap();
    assert_eq!(app.running_here, 1);

    press(&mut be, &mut app, KeyCode::Char('p')).await;
    assert!(app.scan().unwrap().paused);
    has(&screen(&mut app), "PAUSED");
    press(&mut be, &mut app, KeyCode::Char('p')).await;
    assert!(!app.scan().unwrap().paused);

    press(&mut be, &mut app, KeyCode::Char('s')).await;
    assert!(matches!(app.modal, Some(Modal::Confirm(Confirm::Stop))));
    press(&mut be, &mut app, KeyCode::Char('y')).await;
    let mut ended = false;
    for _ in 0..200 {
        be.tick(&mut app).await;
        if !app.scan().unwrap().running() {
            ended = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(ended, "the scan did not stop in 10s");
    assert_eq!(app.scan().unwrap().rec.status, ScanStatus::Aborted);
    has(&screen(&mut app), "stopped:");
    // Leaving now has nothing to stop.
    be.shutdown().await;
}

#[tokio::test]
async fn quitting_with_a_scan_running_here_asks_first() {
    let (mut be, mut app, _) = seeded().await;
    app.running_here = 1;
    press(&mut be, &mut app, KeyCode::Char('q')).await;
    assert!(!app.quit);
    has(&screen(&mut app), "still running. Quit and stop it?");
    press(&mut be, &mut app, KeyCode::Esc).await;
    assert!(app.modal.is_none() && !app.quit);

    // Ctrl+C asks once, then leaves.
    let ctrl_c = KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL);
    assert!(app.on_key(ctrl_c).is_empty());
    assert!(!app.quit);
    app.on_key(ctrl_c);
    assert!(app.quit);

    let (mut be, mut app, _) = seeded().await;
    press(&mut be, &mut app, KeyCode::Char('q')).await;
    assert!(app.quit, "nothing is running: q leaves at once");
}

#[tokio::test]
async fn help_lists_the_keys() {
    let (mut be, mut app, _) = seeded().await;
    press(&mut be, &mut app, KeyCode::Char('?')).await;
    let s = screen(&mut app);
    has(&s, "Keys");
    has(&s, "false positive");
    press(&mut be, &mut app, KeyCode::Char('x')).await;
    assert!(app.modal.is_none());
}

#[tokio::test]
async fn a_small_window_says_so() {
    let (_be, mut app, _) = seeded().await;
    let s = screen_sized(&mut app, 50, 10);
    has(&s, "This window is 50×10");
    has(&s, "needs 64×14");
    // The smallest size that is drawn holds the list.
    let (mut be, mut app, _) = seeded().await;
    let s = screen_sized(&mut app, 64, 14);
    has(&s, "example.com");
    has(&s, "FINISHED");
    // And an event's data keeps its column there.
    press(&mut be, &mut app, KeyCode::Enter).await;
    press(&mut be, &mut app, KeyCode::Char('3')).await;
    has(&screen_sized(&mut app, 64, 14), "www.example");
}

#[tokio::test]
async fn no_color_draws_without_colours() {
    let (mut be, mut app, _) = seeded().await;
    app.color = false;
    for key in [KeyCode::Enter, KeyCode::Char('2'), KeyCode::Char('3')] {
        press(&mut be, &mut app, key).await;
        let mut t = Terminal::new(TestBackend::new(120, 34)).unwrap();
        t.draw(|f| view::draw(f, &mut app)).unwrap();
        let buf = t.backend().buffer();
        for y in 0..34 {
            for x in 0..120 {
                let c = &buf[(x, y)];
                assert_eq!(
                    (c.fg, c.bg),
                    (Color::Reset, Color::Reset),
                    "colour at {x},{y}: {:?}",
                    c.symbol()
                );
            }
        }
    }
}

#[tokio::test]
async fn long_and_hostile_text_stays_on_its_row() {
    let store = Store::open_memory().await.unwrap();
    let id = add_scan(
        &store,
        "example.com",
        Utc::now(),
        ScanStatus::Finished,
        &["www"],
        false,
    )
    .await;
    // An escape sequence and line breaks, as a page a module fetched may hold.
    let nasty = format!("first\nsecond\x1b[2J\tthird {}", "x".repeat(5000));
    let ev = Event::new(id, "RAW_RIR_DATA", nasty, "http_probe", None);
    store.insert_events(&[ev]).await.unwrap();
    let (mut be, mut app) = opened(store).await;
    press(&mut be, &mut app, KeyCode::Enter).await;
    press(&mut be, &mut app, KeyCode::Char('3')).await;
    let s = screen(&mut app);
    hasnt(&s, "\x1b");
    has(&s, "first second");
    assert_eq!(s.lines().count(), 34);
}

/// One colour of the terminal palette as the README's picture shows it.
fn hex(c: Color, default: &'static str) -> String {
    match c {
        Color::Reset => default.into(),
        Color::Black => "#0d1117".into(),
        Color::Red => "#f85149".into(),
        Color::Green => "#3fb950".into(),
        Color::Yellow => "#d29922".into(),
        Color::Blue => "#58a6ff".into(),
        Color::Magenta => "#bc8cff".into(),
        Color::Cyan => "#39c5cf".into(),
        Color::Gray => "#b1bac4".into(),
        Color::DarkGray => "#6e7681".into(),
        Color::LightRed => "#ff7b72".into(),
        Color::LightGreen => "#56d364".into(),
        Color::LightYellow => "#e3b341".into(),
        Color::LightBlue => "#79c0ff".into(),
        Color::LightMagenta => "#d2a8ff".into(),
        Color::LightCyan => "#56d4dd".into(),
        Color::White => "#f0f6fc".into(),
        Color::Rgb(r, g, b) => format!("#{r:02x}{g:02x}{b:02x}"),
        Color::Indexed(_) => default.into(),
    }
}

/// The frame as an SVG picture: one `<text>` for each run of cells that
/// share a style, on the grid a terminal would put them on.
fn svg(app: &mut App, w: u16, h: u16) -> String {
    use ratatui::style::Modifier;
    use std::fmt::Write;
    const CW: f32 = 8.4;
    const CH: f32 = 18.0;
    const PAD: f32 = 12.0;
    const FG: &str = "#c9d1d9";
    const BG: &str = "#0d1117";
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    t.draw(|f| view::draw(f, app)).unwrap();
    let buf = t.backend().buffer();
    let (width, height) = (f32::from(w) * CW + 2.0 * PAD, f32::from(h) * CH + 2.0 * PAD);
    let mut out = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width:.0} {height:.0}\" \
         font-family=\"ui-monospace, SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', monospace\" \
         font-size=\"14\" role=\"img\" aria-label=\"The spiderfootplus terminal interface\">\n\
         <rect width=\"100%\" height=\"100%\" rx=\"8\" fill=\"{BG}\"/>\n"
    );
    for y in 0..h {
        let mut x = 0;
        while x < w {
            let cell = &buf[(x, y)];
            let style = (cell.fg, cell.bg, cell.modifier);
            let mut text = String::new();
            let start = x;
            while x < w && (buf[(x, y)].fg, buf[(x, y)].bg, buf[(x, y)].modifier) == style {
                text.push_str(buf[(x, y)].symbol());
                x += 1;
            }
            let (mut fg, mut bg) = (hex(style.0, FG), hex(style.1, BG));
            if style.2.contains(Modifier::REVERSED) {
                std::mem::swap(&mut fg, &mut bg);
            }
            let cells = f32::from(x - start);
            let (px, py) = (PAD + f32::from(start) * CW, PAD + f32::from(y) * CH);
            if bg != BG {
                writeln!(
                    out,
                    "<rect x=\"{px:.1}\" y=\"{py:.1}\" width=\"{:.1}\" height=\"{CH}\" fill=\"{bg}\"/>",
                    cells * CW
                )
                .unwrap();
            }
            if text.trim().is_empty() {
                continue;
            }
            let escaped = text
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            let mut attrs = String::new();
            if style.2.contains(Modifier::BOLD) {
                attrs.push_str(" font-weight=\"bold\"");
            }
            if style.2.contains(Modifier::DIM) {
                attrs.push_str(" opacity=\"0.6\"");
            }
            writeln!(
                out,
                "<text x=\"{px:.1}\" y=\"{:.1}\" textLength=\"{:.1}\" lengthAdjust=\"spacingAndGlyphs\" \
                 xml:space=\"preserve\" fill=\"{fg}\"{attrs}>{escaped}</text>",
                py + 13.5,
                cells * CW
            )
            .unwrap();
        }
    }
    out.push_str("</svg>\n");
    out
}

/// Writes the picture of the interface the README shows. Run it after a
/// change to the layout:
/// `cargo test -p spiderfootplus tui::tests::the_readme_picture -- --ignored`
#[tokio::test]
#[ignore = "writes assets/screenshots/tui.svg"]
async fn the_readme_picture() {
    let store = Store::open_memory().await.unwrap();
    let day = Duration::days(1);
    // The newest scan ends as it is stored, so it "took" this long.
    let now = Utc::now() - Duration::seconds(52);
    add_scan(
        &store,
        "example.org",
        now - day * 9,
        ScanStatus::Finished,
        &["www", "mail"],
        false,
    )
    .await;
    add_scan(
        &store,
        "example.com",
        now - day * 7,
        ScanStatus::Finished,
        &["www", "api", "mail"],
        false,
    )
    .await;
    add_scan(
        &store,
        "example.com",
        now,
        ScanStatus::Finished,
        &["legacy", "www", "api", "mail", "vpn", "staging"],
        true,
    )
    .await;
    let (mut be, mut app) = opened(store).await;
    app.source = "~/.local/share/spiderfootplus/spiderfootplus.db".into();
    press(&mut be, &mut app, KeyCode::Enter).await;
    let picture = svg(&mut app, 110, 30);
    has(&picture, "example.com");
    has(&picture, "grade");
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../assets/screenshots/tui.svg");
    std::fs::write(&path, picture).unwrap();
}
