//! The work behind the TUI: reads scans from the store, starts and stops
//! scans, and writes the results into the [`App`] state.

use super::app::{
    App, Effect, EventDetail, Modal, ProfileChoice, ScanRow, ScanView, Screen, Tab, PAGE,
};
use crate::{client, profiles, scanref};
use spiderfootplus_core::scan::ScanRequest;
use spiderfootplus_core::{correlation, EventFilter, ScanStatus, Scanner, Store};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Scans whose grade the list works out. Older ones show none.
const GRADED: usize = 200;
/// How far up an event's chain of sources the detail view goes.
const LINEAGE: usize = 24;
/// The newest events shown on the overview of a running scan.
const RECENT: i64 = 8;

pub struct Backend {
    pub store: Store,
    /// Runs the scans started here. None when reading a server's scans.
    scanner: Option<Arc<Scanner>>,
    remote: Option<client::Remote>,
}

impl Backend {
    /// The scans in this machine's database, with a scanner to start more.
    pub fn local(scanner: Scanner) -> Self {
        Self {
            store: scanner.store.clone(),
            scanner: Some(Arc::new(scanner)),
            remote: None,
        }
    }

    /// A server's scans, read into `store`.
    pub fn remote(store: Store, remote: client::Remote) -> Self {
        Self {
            store,
            scanner: None,
            remote: Some(remote),
        }
    }

    /// A store and nothing to scan with, for tests.
    #[cfg(test)]
    pub fn reader(store: Store) -> Self {
        Self {
            store,
            scanner: None,
            remote: None,
        }
    }

    /// What the new-scan dialog offers and what the views explain: the
    /// profiles, and the description of every rule.
    pub fn prepare(&self, app: &mut App) {
        app.rule_help = correlation::bundled_rules()
            .into_iter()
            .map(|r| (r.id, r.meta.description.trim().replace('\n', " ")))
            .collect();
        let Some(scanner) = &self.scanner else {
            return;
        };
        app.proxy = scanner.cfg.proxy.clone();
        let reg = &scanner.registry;
        for p in profiles::all().unwrap_or_else(|_| profiles::builtins()) {
            let Ok((wanted, resolve)) = modules_of(reg, &p) else {
                continue;
            };
            // What the scan would really run on a domain, for the counts.
            let names = if resolve {
                reg.resolve(
                    &wanted,
                    spiderfootplus_core::TargetKind::Domain.event_type(),
                )
            } else {
                wanted
            };
            let direct = names
                .iter()
                .filter(|m| {
                    reg.get(m)
                        .is_some_and(|d| d.meta().flags.iter().any(|f| f == "rawtcp"))
                })
                .count();
            app.profiles.push(ProfileChoice {
                name: p.name,
                about: p.about,
                modules: names.len(),
                direct,
            });
        }
        // `standard` is what `scan` uses without -p.
        if let Some(i) = app.profiles.iter().position(|p| p.name == "standard") {
            app.profiles.swap(0, i);
        }
    }

    /// Do what a key press asked for. A failure becomes a line on screen.
    pub async fn apply(&mut self, app: &mut App, fx: Effect) {
        if let Err(e) = self.try_apply(app, fx).await {
            let text = format!("{e:#}").replace('\n', " ");
            // A failed start belongs in the dialog that asked for it.
            match app.modal.as_mut() {
                Some(Modal::NewScan(form)) => form.error = Some(text),
                _ => app.fail(text),
            }
        }
    }

    async fn try_apply(&mut self, app: &mut App, fx: Effect) -> anyhow::Result<()> {
        match fx {
            Effect::ReloadScans => {
                if let Some(remote) = &self.remote {
                    self.store = remote.mirror().await?;
                }
                self.load_scans(app).await?;
            }
            Effect::OpenScan(id) => self.open_scan(app, id).await?,
            Effect::Refresh => {
                let Some(id) = app.scan().map(|v| v.rec.id) else {
                    return Ok(());
                };
                if let Some(remote) = &self.remote {
                    remote.fetch_scan(&self.store, id).await?;
                }
                self.reload_scan(app).await?;
                self.load_events(app, false).await?;
                self.load_evidence(app).await?;
            }
            Effect::LoadEvents => self.load_events(app, false).await?,
            Effect::MoreEvents => self.load_events(app, true).await?,
            Effect::LoadEvidence => self.load_evidence(app).await?,
            Effect::ShowEvent(id) => {
                let Some(scan) = app.scan().map(|v| v.rec.id) else {
                    return Ok(());
                };
                let Some(event) = self.store.get_event(scan, id).await? else {
                    anyhow::bail!("that event is no longer in the scan");
                };
                let mut lineage = Vec::new();
                let mut next = event.source_id;
                while let Some(parent) = next {
                    if lineage.len() >= LINEAGE {
                        break;
                    }
                    let Some(p) = self.store.get_event(scan, parent).await? else {
                        break;
                    };
                    next = p.source_id;
                    lineage.push(p);
                }
                lineage.reverse();
                app.modal = Some(Modal::Event(Box::new(EventDetail {
                    event,
                    lineage,
                    scroll: 0,
                })));
            }
            Effect::SetFalsePositive { event, value } => {
                self.set_false_positive(app, event, value).await?
            }
            Effect::DeleteScan(id) => {
                if self
                    .scanner
                    .as_ref()
                    .is_some_and(|s| s.handle(id).is_some())
                {
                    anyhow::bail!(
                        "that scan is still running here; stop it first (open it, then s)"
                    );
                }
                self.store.delete_scan(id).await?;
                self.load_scans(app).await?;
                app.say("scan deleted");
            }
            Effect::StartScan { target, profile } => {
                let id = self.start_scan(&target, &profile).await?;
                app.modal = None;
                self.open_scan(app, id).await?;
                app.say(format!("scanning {target} with the {profile} profile"));
            }
            Effect::Pause(pause) => {
                let Some(handle) = self.handle_of(app) else {
                    anyhow::bail!("this scan is not running here");
                };
                if pause {
                    handle.pause();
                    app.say("paused; p continues");
                } else {
                    handle.resume();
                    app.say("continuing");
                }
                if let Some(v) = app.scan_mut() {
                    v.paused = pause;
                }
            }
            Effect::Stop => {
                let Some(handle) = self.handle_of(app) else {
                    anyhow::bail!("this scan is not running here");
                };
                handle.stop();
                app.say("stopping; what was found is kept, and `resume` continues the scan");
            }
        }
        Ok(())
    }

    fn handle_of(&self, app: &App) -> Option<spiderfootplus_core::ScanHandle> {
        let id = app.scan()?.rec.id;
        self.scanner.as_ref()?.handle(id)
    }

    fn running_here(&self) -> usize {
        self.scanner.as_ref().map_or(0, |s| s.running().len())
    }

    pub async fn load_scans(&mut self, app: &mut App) -> anyhow::Result<()> {
        let recs = self.store.list_scans().await?;
        let mut rows = Vec::with_capacity(recs.len());
        for (i, rec) in recs.into_iter().enumerate() {
            // With --server a scan's findings are fetched when it is opened.
            let posture = if i < GRADED && rec.status.is_terminal() && self.remote.is_none() {
                let found = self.store.correlations(rec.id).await.unwrap_or_default();
                Some((correlation::grade(&found).0, found.len()))
            } else {
                None
            };
            rows.push(ScanRow { rec, posture });
        }
        app.scans = rows;
        app.scans_sel = app.scans_sel.min(app.scans.len().saturating_sub(1));
        app.running_here = self.running_here();
        Ok(())
    }

    /// Open a scan by what the user typed for it (`last`, a short id, a target).
    pub async fn open_reference(&mut self, app: &mut App, reference: &str) -> anyhow::Result<()> {
        let id = scanref::resolve(&self.store, reference).await?;
        self.open_scan(app, id).await
    }

    async fn open_scan(&mut self, app: &mut App, id: Uuid) -> anyhow::Result<()> {
        if let Some(remote) = &self.remote {
            remote.fetch_scan(&self.store, id).await?;
        }
        let Some(rec) = self.store.get_scan(id).await? else {
            anyhow::bail!("no scan {}", scanref::short(id));
        };
        app.screen = Screen::Scan(Box::new(ScanView::new(rec)));
        self.reload_scan(app).await?;
        self.load_events(app, false).await?;
        self.load_evidence(app).await?;
        Ok(())
    }

    /// Read the open scan's record, counts, findings, module health and
    /// changes again, keeping where the user is.
    async fn reload_scan(&mut self, app: &mut App) -> anyhow::Result<()> {
        let Some(id) = app.scan().map(|v| v.rec.id) else {
            return Ok(());
        };
        let Some(rec) = self.store.get_scan(id).await? else {
            app.screen = Screen::Scans;
            anyhow::bail!("that scan was deleted");
        };
        let counts = self.store.summary(id).await?;
        let findings = self.store.correlations(id).await?;
        let health = self.store.module_health(id).await?;
        let logs = self.store.logs(id, 400).await.unwrap_or_default();
        let changes = match self.store.previous_scan(id).await? {
            Some(prev) if rec.status.is_terminal() => {
                spiderfootplus_core::diff::gather(&self.store, prev, id)
                    .await
                    .ok()
            }
            _ => None,
        };
        let recent = if rec.status.is_terminal() {
            Vec::new()
        } else {
            self.recent(id).await
        };
        let handle = self.scanner.as_ref().and_then(|s| s.handle(id));
        app.running_here = self.running_here();
        let Some(v) = app.scan_mut() else {
            return Ok(());
        };
        v.rec = rec;
        // The record is written a moment after the scan ends; the handle
        // knows first.
        if let Some(h) = &handle {
            if !v.rec.status.is_terminal() {
                v.rec.status = h.status();
            }
            v.paused = h.is_paused();
        }
        v.controllable = handle.is_some();
        v.counts = counts.into_iter().filter(|(t, _)| t != "ROOT").collect();
        v.findings = findings;
        v.health = health;
        v.logs = logs;
        v.changes = changes;
        v.recent = recent;
        v.clamp();
        Ok(())
    }

    async fn recent(&self, id: Uuid) -> Vec<spiderfootplus_core::Event> {
        let filter = EventFilter::default();
        let total = self.store.count_events(id, &filter).await.unwrap_or(0);
        self.store
            .find_events(id, &filter, RECENT, (total - RECENT).max(0))
            .await
            .unwrap_or_default()
    }

    async fn load_events(&mut self, app: &mut App, more: bool) -> anyhow::Result<()> {
        let Some(v) = app.scan_mut() else {
            return Ok(());
        };
        let types = v.selected_type().map(str::to_string);
        let search = v.search.clone();
        let filter = EventFilter {
            types: types.as_deref(),
            contains: (!search.is_empty()).then_some(search.as_str()),
            with_root: false,
        };
        let offset = if more { v.events.len() as i64 } else { 0 };
        let id = v.rec.id;
        let total = self.store.count_events(id, &filter).await?;
        let page = self.store.find_events(id, &filter, PAGE, offset).await?;
        if more {
            v.events.extend(page);
        } else {
            v.events = page;
            v.event_sel = 0;
            v.lists.events = Default::default();
        }
        v.events_total = total;
        v.clamp();
        Ok(())
    }

    async fn load_evidence(&mut self, app: &mut App) -> anyhow::Result<()> {
        let Some(v) = app.scan_mut() else {
            return Ok(());
        };
        let ids: Vec<Uuid> = v
            .findings
            .get(v.finding_sel)
            .map(|f| f.event_ids.iter().copied().take(PAGE as usize).collect())
            .unwrap_or_default();
        v.evidence = if ids.is_empty() {
            Vec::new()
        } else {
            self.store.events_by_ids(v.rec.id, &ids).await?
        };
        v.clamp();
        Ok(())
    }

    /// Mark an event, or clear the mark, and work the findings out again
    /// without it. A running scan does that itself when it ends.
    async fn set_false_positive(
        &mut self,
        app: &mut App,
        event: Uuid,
        value: bool,
    ) -> anyhow::Result<()> {
        if self.remote.is_some() {
            anyhow::bail!("marking a false positive is not available with --server");
        }
        let Some((id, before, ended)) = app
            .scan()
            .map(|v| (v.rec.id, v.findings.len(), v.rec.status.is_terminal()))
        else {
            return Ok(());
        };
        let changed = self.store.set_false_positive(id, &[event], value).await?;
        let here = self
            .scanner
            .as_ref()
            .is_some_and(|s| s.handle(id).is_some());
        if changed > 0 && ended && !here {
            let found = correlation::correlate_scan(&self.store, id).await?;
            self.store.replace_correlations(id, &found).await?;
        }
        // Keep the cursor where it was: only the mark changed.
        let (tab, in_detail, esel, vsel) = app
            .scan()
            .map(|v| (v.tab, v.in_detail, v.event_sel, v.evidence_sel))
            .unwrap_or((Tab::Events, false, 0, 0));
        self.reload_scan(app).await?;
        self.load_events(app, false).await?;
        self.load_evidence(app).await?;
        let after = app.scan().map_or(0, |v| v.findings.len());
        if let Some(v) = app.scan_mut() {
            v.tab = tab;
            v.event_sel = esel;
            v.evidence_sel = vsel;
            v.in_detail = in_detail;
            v.clamp();
        }
        let what = if value {
            "marked as a false positive"
        } else {
            "no longer a false positive"
        };
        if !ended {
            app.say(format!(
                "{what}; findings are worked out when the scan ends"
            ));
        } else if before == after {
            app.say(format!("{what}; findings unchanged ({after})"));
        } else {
            app.say(format!("{what}; findings {before} → {after}"));
        }
        Ok(())
    }

    async fn start_scan(&mut self, target: &str, profile: &str) -> anyhow::Result<Uuid> {
        let Some(scanner) = &self.scanner else {
            anyhow::bail!("starting a scan is not available with --server");
        };
        let target = crate::classify_target(target, None).map_err(|e| {
            // The command line's hint names flags; say it the dialog's way.
            let first = format!("{e:#}");
            anyhow::anyhow!(
                "{} (a username or a name: write username:jsmith or name:\"Jane Doe\")",
                first.lines().next().unwrap_or("could not read the target")
            )
        })?;
        let prof = profiles::find(profile)?;
        let (wanted, resolve_deps) = modules_of(&scanner.registry, &prof)?;
        profiles::validate(&scanner.registry, &wanted, &prof.options)?;
        self.start_modules(target, wanted, resolve_deps, prof.options.clone())
            .await
    }

    /// Start a scan of `target` with these modules and option overrides.
    pub(super) async fn start_modules(
        &mut self,
        target: spiderfootplus_core::Target,
        modules: Vec<String>,
        resolve_deps: bool,
        options: spiderfootplus_core::scan::ScanOptions,
    ) -> anyhow::Result<Uuid> {
        let Some(scanner) = &self.scanner else {
            anyhow::bail!("starting a scan is not available with --server");
        };
        // Fail here, in the dialog, if the scope rules cover the target.
        scanner.cfg.scope.compile(&target.value)?;
        let handle = scanner
            .start_with_options(
                ScanRequest {
                    name: None,
                    target,
                    modules,
                    resolve_deps,
                },
                options,
            )
            .await?;
        Ok(handle.id)
    }

    /// Open a scan by id, as Enter on its row does.
    #[cfg(test)]
    pub(super) async fn open(&mut self, app: &mut App, id: Uuid) -> anyhow::Result<()> {
        self.open_scan(app, id).await
    }

    /// Called about once a second: follow a scan that is running, wherever
    /// it runs, and keep the list's statuses current.
    pub async fn tick(&mut self, app: &mut App) {
        if self.remote.is_some() {
            return;
        }
        app.running_here = self.running_here();
        match &app.screen {
            Screen::Scan(v) if v.running() => {
                let was = v.rec.status;
                let id = v.rec.id;
                if self.reload_scan(app).await.is_err() {
                    return;
                }
                let Some(v) = app.scan() else { return };
                let now = v.rec.status;
                // Follow the event table while the user is not reading it.
                let follow = !v.in_detail && matches!(v.tab, Tab::Events | Tab::Overview);
                if follow || now.is_terminal() {
                    let _ = self.load_events(app, false).await;
                }
                if now.is_terminal() && !was.is_terminal() {
                    let _ = self.load_evidence(app).await;
                    let found = app.scan().map_or(0, |v| v.findings.len());
                    let word = match now {
                        ScanStatus::Finished => "finished",
                        ScanStatus::Failed => "failed",
                        _ => "stopped",
                    };
                    app.say(format!(
                        "scan {} {word}: {found} finding{}",
                        scanref::short(id),
                        if found == 1 { "" } else { "s" }
                    ));
                }
            }
            Screen::Scans if app.scans.iter().any(|r| !r.rec.status.is_terminal()) => {
                let _ = self.load_scans(app).await;
            }
            _ => {}
        }
    }

    /// Stop the scans started here and wait for them to close, so each ends
    /// with its findings worked out and can be resumed.
    pub async fn shutdown(&self) {
        let Some(scanner) = &self.scanner else {
            return;
        };
        let running = scanner.running();
        if running.is_empty() {
            return;
        }
        eprintln!(
            "stopping {} scan{} started here (`resume` continues a scan)…",
            running.len(),
            if running.len() == 1 { "" } else { "s" }
        );
        for h in &running {
            h.stop();
        }
        let wait = async {
            for h in &running {
                h.wait().await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(30), wait)
            .await
            .is_err()
        {
            eprintln!("some scans did not stop in 30s; they are closed the next time the database is opened");
        }
    }
}

/// The modules a profile runs, and whether what they need is added.
fn modules_of(
    reg: &spiderfootplus_core::ModuleRegistry,
    p: &profiles::Profile,
) -> anyhow::Result<(Vec<String>, bool)> {
    if !p.modules.is_empty() {
        return Ok((p.modules.clone(), false));
    }
    let uc = crate::uc_from_name(p.use_case.as_deref().unwrap_or("footprint"));
    Ok((crate::modules_for(reg, uc), true))
}
