//! `spiderfootplus tui`: the stored scans, their findings and events, and a
//! scan as it runs, in a full-screen terminal interface.
//!
//! Three parts. `app` is the state and what each key does to it; `backend`
//! reads the store and runs scans; `view` draws. This file owns the terminal
//! and the loop that joins them.

mod app;
mod backend;
#[cfg(test)]
mod tests;
mod view;

pub use app::App;
pub use backend::Backend;

use ratatui::crossterm::event::{self, Event as TermEvent, KeyEventKind};
use std::io::IsTerminal;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The spinner's frame time. Data is read again every fourth frame.
const FRAME: Duration = Duration::from_millis(250);

/// Run the interface until the user leaves. `open` is a scan to start in
/// (`last`, a short id, a target).
pub async fn run(mut backend: Backend, mut app: App, open: Option<String>) -> anyhow::Result<()> {
    if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
        anyhow::bail!(
            "`tui` needs a terminal; in a script use `scans`, `show <scan>` and `events <scan>`"
        );
    }
    app.color = std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    backend.prepare(&mut app);
    // Read before the screen is taken over, so a database that cannot be
    // opened or a scan that does not exist is an ordinary error message.
    backend.load_scans(&mut app).await?;
    if let Some(reference) = open {
        backend.open_reference(&mut app, &reference).await?;
    }

    // Log lines would land in the middle of the screen: hold them until it
    // is given back. `ratatui::init` also restores the terminal on a panic.
    crate::ui::hold_logs(true);
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, &mut backend, &mut app).await;
    ratatui::restore();
    crate::ui::hold_logs(false);
    backend.shutdown().await;
    result
}

async fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    backend: &mut Backend,
    app: &mut App,
) -> anyhow::Result<()> {
    // Keys are read on a thread of their own: reading the terminal blocks.
    let (tx, mut keys) = tokio::sync::mpsc::unbounded_channel();
    let stop = Arc::new(AtomicBool::new(false));
    let reader_stop = stop.clone();
    std::thread::Builder::new()
        .name("tui-input".into())
        .spawn(move || {
            while !reader_stop.load(Ordering::Relaxed) {
                match event::poll(Duration::from_millis(100)) {
                    Ok(true) => match event::read() {
                        Ok(ev) => {
                            if tx.send(ev).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    },
                    Ok(false) => {}
                    Err(_) => break,
                }
            }
        })?;

    let mut ticker = tokio::time::interval(FRAME);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let result = loop {
        if let Err(e) = terminal.draw(|f| view::draw(f, app)) {
            break Err(anyhow::anyhow!("drawing to the terminal: {e}"));
        }
        tokio::select! {
            ev = keys.recv() => match ev {
                // Windows reports a key going down and coming up; act once.
                Some(TermEvent::Key(key)) if key.kind == KeyEventKind::Press => {
                    for fx in app.on_key(key) {
                        backend.apply(app, fx).await;
                    }
                }
                Some(_) => {} // a resize: the next draw fits the new size
                None => break Err(anyhow::anyhow!("the terminal stopped sending keys")),
            },
            _ = ticker.tick() => {
                app.frame = app.frame.wrapping_add(1);
                if app.frame.is_multiple_of(4) {
                    backend.tick(app).await;
                }
            }
        }
        if app.quit {
            break Ok(());
        }
    };
    stop.store(true, Ordering::Relaxed);
    result
}
