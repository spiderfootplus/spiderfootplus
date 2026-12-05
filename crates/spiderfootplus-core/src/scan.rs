//! Scan orchestrator.
//!
//! One dispatcher task owns the event bus. Each selected module gets an
//! unbounded queue and one worker task that runs up to
//! [`Module::concurrency`](crate::module::Module::concurrency) handlers at
//! once, all under a global concurrency limit. Events are de-duplicated by
//! hash before dispatch, shared (not copied) between modules, and written to
//! storage in batches by the store's writer. The dispatcher never waits on a
//! module, so one slow module cannot stall the others; back-pressure applies
//! where modules emit into the bus. A scan ends when no events are queued
//! anywhere and no handler is running, or when it is stopped.

use crate::config::GlobalConfig;
use crate::event::Event;
use crate::http::HttpClient;
use crate::module::{DynModule, ModuleCtx};
use crate::registry::ModuleRegistry;
use crate::store::{ScanRecord, Store};
use crate::target::Target;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, watch, Notify, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ScanStatus {
    Created,
    Running,
    Paused,
    Stopping,
    Finished,
    Aborted,
    Failed,
}

impl ScanStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ScanStatus::Created => "CREATED",
            ScanStatus::Running => "RUNNING",
            ScanStatus::Paused => "PAUSED",
            ScanStatus::Stopping => "STOPPING",
            ScanStatus::Finished => "FINISHED",
            ScanStatus::Aborted => "ABORTED",
            ScanStatus::Failed => "FAILED",
        }
    }
    pub fn parse(s: &str) -> Self {
        match s {
            "RUNNING" => Self::Running,
            "PAUSED" => Self::Paused,
            "STOPPING" => Self::Stopping,
            "FINISHED" => Self::Finished,
            "ABORTED" => Self::Aborted,
            "FAILED" => Self::Failed,
            _ => Self::Created,
        }
    }
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Finished | Self::Aborted | Self::Failed)
    }
}

/// Live counters for one module in one scan.
#[derive(Default)]
pub(crate) struct ModuleCounters {
    handled: AtomicU64,
    errors: AtomicU64,
    busy_us: AtomicU64,
    slowest_us: AtomicU64,
}

impl ModuleCounters {
    fn record(&self, took: Duration, failed: bool) {
        let us = took.as_micros().min(u64::MAX as u128) as u64;
        self.handled.fetch_add(1, Ordering::Relaxed);
        self.busy_us.fetch_add(us, Ordering::Relaxed);
        self.slowest_us.fetch_max(us, Ordering::Relaxed);
        if failed {
            self.errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// How much work one module did in a scan, and how long it took.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleStat {
    pub module: String,
    /// Events handled.
    pub handled: u64,
    /// Handlers that returned an error.
    pub errors: u64,
    /// Total time spent in handlers, summed over concurrent handlers.
    pub busy_ms: u64,
    /// The slowest single handler.
    pub slowest_ms: u64,
}

type StatList = Arc<Mutex<Vec<(String, Arc<ModuleCounters>)>>>;

fn snapshot(stats: &StatList) -> Vec<ModuleStat> {
    let mut v: Vec<ModuleStat> = stats
        .lock()
        .unwrap()
        .iter()
        .map(|(m, c)| ModuleStat {
            module: m.clone(),
            handled: c.handled.load(Ordering::Relaxed),
            errors: c.errors.load(Ordering::Relaxed),
            busy_ms: c.busy_us.load(Ordering::Relaxed) / 1000,
            slowest_ms: c.slowest_us.load(Ordering::Relaxed) / 1000,
        })
        .collect();
    v.sort_by(|a, b| b.busy_ms.cmp(&a.busy_ms).then(a.module.cmp(&b.module)));
    v
}

/// Live handle to a running scan.
#[derive(Clone)]
pub struct ScanHandle {
    pub id: Uuid,
    pub target: Arc<Target>,
    cancel: CancellationToken,
    pause: watch::Sender<bool>,
    status: watch::Receiver<ScanStatus>,
    pub events_seen: Arc<AtomicU64>,
    pub events_stored: Arc<AtomicU64>,
    /// Hosts and addresses dropped because they were out of scope.
    pub out_of_scope: Arc<Mutex<BTreeSet<String>>>,
    live: broadcast::Sender<Arc<Event>>,
    stats: StatList,
    join: Arc<Mutex<Option<JoinHandle<()>>>>,
}

impl ScanHandle {
    pub fn status(&self) -> ScanStatus {
        *self.status.borrow()
    }
    pub fn stop(&self) {
        self.cancel.cancel();
    }
    pub fn pause(&self) {
        let _ = self.pause.send(true);
    }
    pub fn resume(&self) {
        let _ = self.pause.send(false);
    }
    pub fn is_paused(&self) -> bool {
        *self.pause.borrow()
    }
    /// Subscribe to events as they are accepted (post-dedup). A subscriber
    /// that falls more than a few thousand events behind gets
    /// `RecvError::Lagged` and should re-read the stored events.
    pub fn subscribe(&self) -> broadcast::Receiver<Arc<Event>> {
        self.live.subscribe()
    }
    /// Per-module work so far: events handled, errors, time spent. Busiest
    /// module first.
    pub fn module_stats(&self) -> Vec<ModuleStat> {
        snapshot(&self.stats)
    }
    /// Wait for the scan to finish. Returns the final status.
    pub async fn wait(&self) -> ScanStatus {
        let h = self.join.lock().unwrap().take();
        if let Some(h) = h {
            let _ = h.await;
        }
        let mut rx = self.status.clone();
        while !rx.borrow().is_terminal() {
            if rx.changed().await.is_err() {
                break;
            }
        }
        self.status()
    }
}

pub struct Scanner {
    pub cfg: Arc<GlobalConfig>,
    pub store: Store,
    pub registry: Arc<ModuleRegistry>,
    running: Arc<Mutex<HashMap<Uuid, ScanHandle>>>,
    /// API keys changed while the process runs (from the web UI): `Some` sets
    /// a module's key, `None` removes it. Applied to every scan started after.
    key_changes: Arc<Mutex<HashMap<String, Option<String>>>>,
}

pub struct ScanRequest {
    pub name: Option<String>,
    pub target: Target,
    /// Module names.
    pub modules: Vec<String>,
    /// Also enable every module needed to produce what the chosen modules
    /// consume (the legacy "by required data" behaviour). Off when the
    /// user named modules explicitly.
    pub resolve_deps: bool,
}

impl Scanner {
    pub fn new(cfg: GlobalConfig, store: Store, registry: ModuleRegistry) -> Self {
        Self {
            cfg: Arc::new(cfg),
            store,
            registry: Arc::new(registry),
            running: Arc::new(Mutex::new(HashMap::new())),
            key_changes: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Set (`Some`) or remove (`None`) a module's API key for scans started
    /// from now on. Persisting it is the caller's job (see `Keystore`).
    pub fn set_api_key(&self, module: &str, key: Option<String>) {
        self.key_changes
            .lock()
            .unwrap()
            .insert(module.to_lowercase(), key);
    }

    /// Whether a module has an API key for the next scan, counting changes
    /// made with [`Scanner::set_api_key`].
    pub fn has_api_key(&self, module: &str) -> bool {
        let module = module.to_lowercase();
        match self.key_changes.lock().unwrap().get(&module) {
            Some(change) => change.is_some(),
            None => self.cfg.api_keys.contains_key(&module),
        }
    }

    /// The configuration a new scan runs with: the startup configuration plus
    /// any key changes made since.
    fn scan_cfg(&self) -> Arc<GlobalConfig> {
        let changes = self.key_changes.lock().unwrap();
        if changes.is_empty() {
            return self.cfg.clone();
        }
        let mut cfg = (*self.cfg).clone();
        for (module, key) in changes.iter() {
            match key {
                Some(k) => {
                    cfg.api_keys.insert(module.clone(), k.clone());
                }
                None => {
                    cfg.api_keys.remove(module);
                }
            }
        }
        Arc::new(cfg)
    }

    pub fn running(&self) -> Vec<ScanHandle> {
        self.running.lock().unwrap().values().cloned().collect()
    }

    pub fn handle(&self, id: Uuid) -> Option<ScanHandle> {
        self.running.lock().unwrap().get(&id).cloned()
    }

    pub async fn start(&self, req: ScanRequest) -> anyhow::Result<ScanHandle> {
        let scan_id = Uuid::new_v4();
        let target = Arc::new(req.target);
        let root_type = target.event_type();
        let module_names = if req.resolve_deps {
            self.registry.resolve(&req.modules, root_type)
        } else {
            let mut v = req.modules.clone();
            v.sort();
            v.dedup();
            v
        };
        let modules = self.registry.select(&module_names);
        if modules.is_empty() {
            anyhow::bail!("no modules selected");
        }
        let scope = self.cfg.scope.compile(&target.value)?;
        let name = req.name.unwrap_or_else(|| target.value.clone());
        self.store
            .create_scan(&ScanRecord {
                id: scan_id,
                name,
                target: target.value.clone(),
                target_kind: format!("{:?}", target.kind).to_lowercase(),
                status: ScanStatus::Created,
                modules: module_names.clone(),
                created: Utc::now(),
                started: None,
                ended: None,
                event_count: 0,
            })
            .await?;
        Ok(self.launch(scan_id, target, modules, scope, false))
    }

    /// Continue a scan that was stopped (aborted, failed or paused). Its
    /// target, modules and scope come from the stored record; its already
    /// collected events are re-dispatched so modules that had not yet seen
    /// them run, and new results append to the same scan.
    pub async fn resume(&self, scan_id: Uuid) -> anyhow::Result<ScanHandle> {
        let rec = self
            .store
            .get_scan(scan_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("no scan {scan_id}"))?;
        match rec.status {
            ScanStatus::Finished => anyhow::bail!("scan already finished; run a fresh scan"),
            ScanStatus::Running => anyhow::bail!("scan is still running"),
            _ => {}
        }
        if self.handle(scan_id).is_some() {
            anyhow::bail!("scan is still running");
        }
        let target = Arc::new(
            Target::from_stored(&rec.target, &rec.target_kind)
                .ok_or_else(|| anyhow::anyhow!("cannot parse stored target {}", rec.target))?,
        );
        let modules = self.registry.select(&rec.modules);
        if modules.is_empty() {
            anyhow::bail!("none of the scan's modules are available");
        }
        let scope = self.cfg.scope.compile(&target.value)?;
        Ok(self.launch(scan_id, target, modules, scope, true))
    }

    /// Start the scan task for a scan record that already exists.
    fn launch(
        &self,
        scan_id: Uuid,
        target: Arc<Target>,
        modules: Vec<DynModule>,
        scope: crate::scope::ScopeRules,
        resume: bool,
    ) -> ScanHandle {
        let cancel = CancellationToken::new();
        let (pause_tx, pause_rx) = watch::channel(false);
        let (status_tx, status_rx) = watch::channel(ScanStatus::Created);
        let (live_tx, _) = broadcast::channel(4096);
        let handle = ScanHandle {
            id: scan_id,
            target: target.clone(),
            cancel: cancel.clone(),
            pause: pause_tx,
            status: status_rx,
            events_seen: Arc::new(AtomicU64::new(0)),
            events_stored: Arc::new(AtomicU64::new(0)),
            out_of_scope: Arc::new(Mutex::new(BTreeSet::new())),
            live: live_tx.clone(),
            stats: Arc::default(),
            join: Arc::new(Mutex::new(None)),
        };
        let run = Run {
            scan_id,
            cfg: self.scan_cfg(),
            store: self.store.clone(),
            target,
            modules,
            cancel,
            pause: pause_rx,
            status: status_tx,
            live: live_tx,
            seen: handle.events_seen.clone(),
            stored: handle.events_stored.clone(),
            scope,
            out_of_scope: handle.out_of_scope.clone(),
            stats: handle.stats.clone(),
            resume,
        };
        let running = self.running.clone();
        running.lock().unwrap().insert(scan_id, handle.clone());
        let join = tokio::spawn(async move {
            run.execute().await;
            running.lock().unwrap().remove(&scan_id);
        });
        *handle.join.lock().unwrap() = Some(join);
        handle
    }
}

struct Run {
    scan_id: Uuid,
    cfg: Arc<GlobalConfig>,
    store: Store,
    target: Arc<Target>,
    modules: Vec<DynModule>,
    cancel: CancellationToken,
    pause: watch::Receiver<bool>,
    status: watch::Sender<ScanStatus>,
    live: broadcast::Sender<Arc<Event>>,
    seen: Arc<AtomicU64>,
    stored: Arc<AtomicU64>,
    scope: crate::scope::ScopeRules,
    out_of_scope: Arc<Mutex<BTreeSet<String>>>,
    stats: StatList,
    /// Pick up a scan that was stopped: re-dispatch its stored events instead
    /// of seeding the target fresh, and append new results to the same scan.
    resume: bool,
}

/// Counts work that is queued or running. Each unit is one event waiting
/// for, or being handled by, one module; dropping the guard (handled,
/// skipped, or lost to a panic) releases it, and the last release wakes the
/// dispatcher to check whether the scan is done.
#[derive(Clone)]
struct Pending {
    n: Arc<AtomicUsize>,
    idle: Arc<Notify>,
}

impl Pending {
    fn new() -> Self {
        Self {
            n: Arc::new(AtomicUsize::new(0)),
            idle: Arc::new(Notify::new()),
        }
    }
    fn take(&self) -> PendingGuard {
        self.n.fetch_add(1, Ordering::AcqRel);
        PendingGuard(self.clone())
    }
    fn is_idle(&self) -> bool {
        self.n.load(Ordering::Acquire) == 0
    }
}

struct PendingGuard(Pending);

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if self.0.n.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_one();
        }
    }
}

type Work = (Arc<Event>, PendingGuard);

struct Worker {
    name: Arc<str>,
    tx: mpsc::UnboundedSender<Work>,
}

/// Which workers watch which event types, built once per scan.
struct Routes {
    workers: Vec<Worker>,
    by_type: HashMap<String, Vec<usize>>,
    all: Vec<usize>,
}

impl Routes {
    /// Queue `ev` for every module that watches its type, except the module
    /// that produced it (a module never sees its own events). Never waits.
    fn dispatch(&self, ev: &Arc<Event>, pending: &Pending) {
        let typed = self.by_type.get(&ev.event_type).map(Vec::as_slice);
        for &i in typed.unwrap_or(&[]).iter().chain(&self.all) {
            let w = &self.workers[i];
            if *w.name == *ev.module {
                continue;
            }
            // A closed queue drops the work item, and with it the guard.
            let _ = w.tx.send((ev.clone(), pending.take()));
        }
    }
}

impl Run {
    async fn execute(self) {
        let status = match self.run_inner().await {
            Ok(s) => s,
            Err(e) => {
                warn!(scan = %self.scan_id, "scan failed: {e:#}");
                let _ = self
                    .store
                    .log(self.scan_id, "spiderfootplus", "ERROR", &format!("{e:#}"))
                    .await;
                ScanStatus::Failed
            }
        };
        let stats = snapshot(&self.stats);
        if let Err(e) = self.store.save_module_stats(self.scan_id, &stats).await {
            warn!(scan = %self.scan_id, "saving module stats failed: {e:#}");
        }
        // Correlate whatever was collected, even for a stopped scan.
        match self.correlate().await {
            Ok(n) => info!(scan = %self.scan_id, "{n} correlations"),
            Err(e) => warn!(scan = %self.scan_id, "correlation failed: {e:#}"),
        }
        let _ = self.store.set_status(self.scan_id, status).await;
        let _ = self.status.send(status);
        info!(scan = %self.scan_id, status = status.as_str(), events = self.stored.load(Ordering::Relaxed), "scan ended");
    }

    async fn correlate(&self) -> anyhow::Result<usize> {
        let found = crate::correlation::correlate_scan(&self.store, self.scan_id).await?;
        self.store
            .replace_correlations(self.scan_id, &found)
            .await?;
        let lines: Vec<(String, String, String)> = found
            .iter()
            .map(|c| {
                (
                    "correlation".to_string(),
                    "INFO".to_string(),
                    format!("[{}] {}", c.risk, c.title),
                )
            })
            .collect();
        let _ = self.store.log_many(self.scan_id, &lines).await;
        Ok(found.len())
    }

    /// Set up each module and start its worker. Modules whose setup fails
    /// opt out of the scan.
    async fn start_workers(
        &self,
        http: &HttpClient,
        bus_tx: &mpsc::Sender<Event>,
    ) -> (Routes, Vec<JoinHandle<()>>) {
        let limit = Arc::new(Semaphore::new(self.cfg.max_concurrency.max(1)));
        let scope = Arc::new(self.scope.clone());
        let mut routes = Routes {
            workers: Vec::new(),
            by_type: HashMap::new(),
            all: Vec::new(),
        };
        let mut tasks: Vec<JoinHandle<()>> = Vec::new();
        for m in &self.modules {
            let meta = m.meta();
            let opts = Arc::new(self.cfg.options_for(&meta.name, &meta.default_options()));
            let ctx = Arc::new(ModuleCtx {
                scan_id: self.scan_id,
                target: self.target.clone(),
                opts: opts.clone(),
                http: http.clone(),
                scope: scope.clone(),
                out: bus_tx.clone(),
                cancel: self.cancel.clone(),
                module_name: Arc::from(meta.name.as_str()),
                local: Arc::default(),
            });
            let _ = self
                .store
                .save_config(self.scan_id, &meta.name, &opts)
                .await;
            if let Err(e) = m.setup(&ctx).await {
                let msg = format!("module {} skipped: {e:#}", meta.name);
                warn!(scan = %self.scan_id, "{msg}");
                let _ = self.store.log(self.scan_id, &meta.name, "WARN", &msg).await;
                continue;
            }
            let (tx, rx) = mpsc::unbounded_channel::<Work>();
            let idx = routes.workers.len();
            routes.workers.push(Worker {
                name: ctx.module_name.clone(),
                tx,
            });
            if meta.watched.iter().any(|w| w == "*") {
                routes.all.push(idx);
            } else {
                let mut types: Vec<&String> = meta.watched.iter().collect();
                types.dedup();
                for t in types {
                    routes.by_type.entry(t.clone()).or_default().push(idx);
                }
            }
            let counters = Arc::new(ModuleCounters::default());
            self.stats
                .lock()
                .unwrap()
                .push((meta.name.clone(), counters.clone()));
            let width = m.concurrency().min(self.cfg.module_concurrency).max(1);
            tasks.push(tokio::spawn(worker_loop(WorkerLoop {
                module: m.clone(),
                ctx,
                rx,
                slots: Arc::new(Semaphore::new(width)),
                limit: limit.clone(),
                pause: self.pause.clone(),
                cancel: self.cancel.clone(),
                store: self.store.clone(),
                counters,
            })));
        }
        (routes, tasks)
    }

    async fn run_inner(&self) -> anyhow::Result<ScanStatus> {
        let http = HttpClient::scoped(&self.cfg, self.scope.clone(), self.out_of_scope.clone())?;
        let (bus_tx, mut bus_rx) = mpsc::channel::<Event>(self.cfg.queue_depth.max(1));
        let pending = Pending::new();

        self.store
            .set_status(self.scan_id, ScanStatus::Running)
            .await?;
        let _ = self.status.send(ScanStatus::Running);
        self.store
            .log(
                self.scan_id,
                "spiderfootplus",
                "INFO",
                &format!(
                    "scan started against {} ({:?})",
                    self.target.value, self.target.kind
                ),
            )
            .await?;

        if !self.cfg.scope.is_empty() {
            let mut kv = crate::config::ModuleOptions::new();
            if !self.cfg.scope.skip.is_empty() {
                kv.insert("skip".into(), self.cfg.scope.skip.join(","));
            }
            if !self.cfg.scope.only.is_empty() {
                kv.insert("only".into(), self.cfg.scope.only.join(","));
            }
            let _ = self.store.save_config(self.scan_id, "scope", &kv).await;
        }

        let (routes, tasks) = self.start_workers(&http, &bus_tx).await;
        drop(bus_tx);
        if routes.workers.is_empty() {
            anyhow::bail!("every module opted out of the scan");
        }
        let _ = self
            .store
            .log(
                self.scan_id,
                "spiderfootplus",
                "INFO",
                &format!("{} modules active", routes.workers.len()),
            )
            .await;

        let mut seen_hashes: HashSet<String> = HashSet::new();
        if self.resume {
            // Resume: re-dispatch everything collected so far. Known hashes are
            // pre-loaded so nothing is stored twice; modules that already ran
            // on an event re-run but emit only deduplicated (so new) results.
            let prior = self.store.all_events(self.scan_id).await?;
            for ev in &prior {
                seen_hashes.insert(ev.hash.clone());
            }
            self.stored.store(prior.len() as u64, Ordering::Relaxed);
            let _ = self
                .store
                .log(
                    self.scan_id,
                    "spiderfootplus",
                    "INFO",
                    &format!("resuming: re-dispatching {} stored events", prior.len()),
                )
                .await;
            // Dispatch never waits, so seeding inline cannot deadlock.
            for ev in prior.into_iter().filter(|e| !e.is_root()) {
                routes.dispatch(&Arc::new(ev), &pending);
            }
        } else {
            // Seed: ROOT, then the target as its real event type.
            let root = Event::root(self.scan_id, &self.target.value);
            let first = Event::new(
                self.scan_id,
                self.target.event_type(),
                &self.target.value,
                "spiderfootplus",
                Some(&root),
            );
            self.store
                .insert_events(&[root.clone(), first.clone()])
                .await?;
            self.stored.fetch_add(2, Ordering::Relaxed);
            seen_hashes.insert(root.hash.clone());
            seen_hashes.insert(first.hash.clone());
            let first = Arc::new(first);
            let _ = self.live.send(first.clone());
            routes.dispatch(&first, &pending);
        }

        // Dispatcher loop.
        let mut batch: Vec<Arc<Event>> = Vec::with_capacity(512);
        let mut flush = tokio::time::interval(Duration::from_millis(500));
        flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // A stop wins over "done": the handlers it cancels release their work,
        // which can make the scan look idle at the same moment.
        let done = |cancel: &CancellationToken| {
            if cancel.is_cancelled() {
                ScanStatus::Aborted
            } else {
                ScanStatus::Finished
            }
        };
        let final_status = loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    let _ = self.status.send(ScanStatus::Stopping);
                    break ScanStatus::Aborted;
                }
                maybe = bus_rx.recv() => {
                    match maybe {
                        Some(ev) => {
                            self.seen.fetch_add(1, Ordering::Relaxed);
                            if let Some(ev) = self.accept(ev, &mut seen_hashes) {
                                let _ = self.live.send(ev.clone());
                                routes.dispatch(&ev, &pending);
                                batch.push(ev);
                                if batch.len() >= 512 {
                                    self.flush(&mut batch).await;
                                }
                            }
                            // The last event may go to no module at all, so
                            // no handler finishing will signal the end.
                            if pending.is_idle() && bus_rx.is_empty() {
                                break done(&self.cancel);
                            }
                        }
                        None => break done(&self.cancel),
                    }
                }
                _ = pending.idle.notified() => {
                    if pending.is_idle() && bus_rx.is_empty() {
                        break done(&self.cancel);
                    }
                }
                _ = flush.tick() => {
                    self.flush(&mut batch).await;
                    if pending.is_idle() && bus_rx.is_empty() {
                        break done(&self.cancel);
                    }
                }
            }
        };
        self.flush(&mut batch).await;
        // Close worker queues and wait for in-flight handlers.
        drop(routes);
        for t in tasks {
            let _ = tokio::time::timeout(Duration::from_secs(30), t).await;
        }
        // Drain anything emitted during shutdown so it is not lost.
        while let Ok(ev) = bus_rx.try_recv() {
            if let Some(ev) = self.accept(ev, &mut seen_hashes) {
                batch.push(ev);
            }
        }
        self.flush(&mut batch).await;
        self.log_out_of_scope().await;
        Ok(final_status)
    }

    /// The event, shared, if it is in scope and new to this scan.
    fn accept(&self, ev: Event, seen_hashes: &mut HashSet<String>) -> Option<Arc<Event>> {
        if !crate::types::EventTypes::global().contains(&ev.event_type) {
            debug!(module = %ev.module, "unknown event type {}", ev.event_type);
        }
        if !self.in_scope(&ev) || seen_hashes.contains(&ev.hash) {
            return None;
        }
        seen_hashes.insert(ev.hash.clone());
        Some(Arc::new(ev))
    }

    /// False (and remembered) for an event about an out-of-scope host or
    /// address; such events are neither stored nor dispatched.
    fn in_scope(&self, ev: &Event) -> bool {
        match self.scope.excluded(&ev.event_type, &ev.data) {
            None => true,
            Some(s) => {
                self.out_of_scope.lock().unwrap().insert(s.to_string());
                false
            }
        }
    }

    async fn log_out_of_scope(&self) {
        let left: Vec<String> = self.out_of_scope.lock().unwrap().iter().cloned().collect();
        if left.is_empty() {
            return;
        }
        let shown: Vec<&str> = left.iter().take(50).map(String::as_str).collect();
        let more = left.len().saturating_sub(shown.len());
        let msg = format!(
            "out of scope, not scanned ({}): {}{}",
            left.len(),
            shown.join(", "),
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            }
        );
        let _ = self
            .store
            .log(self.scan_id, "spiderfootplus", "INFO", &msg)
            .await;
    }

    async fn flush(&self, batch: &mut Vec<Arc<Event>>) {
        if batch.is_empty() {
            return;
        }
        match self.store.insert_events(batch).await {
            Ok(n) => {
                self.stored.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e) => warn!(scan = %self.scan_id, "storage error: {e:#}"),
        }
        batch.clear();
    }
}

struct WorkerLoop {
    module: DynModule,
    ctx: Arc<ModuleCtx>,
    rx: mpsc::UnboundedReceiver<Work>,
    /// This module's handler slots.
    slots: Arc<Semaphore>,
    /// The scan-wide handler limit.
    limit: Arc<Semaphore>,
    pause: watch::Receiver<bool>,
    cancel: CancellationToken,
    store: Store,
    counters: Arc<ModuleCounters>,
}

/// One module's worker: takes events off its queue and runs handlers, up to
/// the module's width at once.
async fn worker_loop(mut w: WorkerLoop) {
    let name: Arc<str> = w.ctx.module_name.clone();
    let mut running: JoinSet<()> = JoinSet::new();
    while let Some((ev, guard)) = w.rx.recv().await {
        if w.cancel.is_cancelled() {
            continue; // dropping the guard releases the work
        }
        // Honour pause between events.
        while *w.pause.borrow() {
            if w.pause.changed().await.is_err() || w.cancel.is_cancelled() {
                break;
            }
        }
        let slot = tokio::select! {
            s = w.slots.clone().acquire_owned() => s,
            _ = w.cancel.cancelled() => continue,
        };
        let Ok(slot) = slot else { continue };
        let (module, ctx, limit, cancel, store, counters) = (
            w.module.clone(),
            w.ctx.clone(),
            w.limit.clone(),
            w.cancel.clone(),
            w.store.clone(),
            w.counters.clone(),
        );
        running.spawn(async move {
            let _guard = guard;
            let _slot = slot;
            let _permit = tokio::select! {
                p = limit.acquire_owned() => p,
                _ = cancel.cancelled() => return,
            };
            let started = Instant::now();
            let res = tokio::select! {
                r = module.handle(&ev, &ctx) => r,
                _ = cancel.cancelled() => Ok(()),
            };
            // Refusing an out-of-scope connection is not a failure.
            let res = res.or_else(|e| {
                if crate::scope::is_out_of_scope(&e) {
                    debug!(module = %ctx.module_name, "{e:#}");
                    Ok(())
                } else {
                    Err(e)
                }
            });
            counters.record(started.elapsed(), res.is_err());
            if let Err(e) = res {
                debug!(module = %ctx.module_name, "handler error: {e:#}");
                let _ = store
                    .log(
                        ctx.scan_id,
                        &ctx.module_name,
                        "ERROR",
                        &format!("{} on {}: {e:#}", ev.event_type, truncate(&ev.data, 120)),
                    )
                    .await;
            }
        });
        // Reap finished handlers so the set stays small; report panics.
        while let Some(done) = running.try_join_next() {
            report_panic(&w, &name, done).await;
        }
    }
    while let Some(done) = running.join_next().await {
        report_panic(&w, &name, done).await;
    }
}

async fn report_panic(w: &WorkerLoop, name: &str, done: Result<(), tokio::task::JoinError>) {
    if let Err(e) = done {
        if e.is_panic() {
            warn!(module = %name, "handler panicked");
            w.counters.errors.fetch_add(1, Ordering::Relaxed);
            let _ = w
                .store
                .log(w.ctx.scan_id, name, "ERROR", "handler panicked")
                .await;
        }
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::module::{Module, ModuleMeta, UseCase};
    use async_trait::async_trait;

    /// Emits two fake IPs for every INTERNET_NAME it sees.
    struct FakeResolver;
    #[async_trait]
    impl Module for FakeResolver {
        fn meta(&self) -> &ModuleMeta {
            static META: once_cell::sync::Lazy<ModuleMeta> =
                once_cell::sync::Lazy::new(|| ModuleMeta {
                    name: "fake_resolve".into(),
                    summary: "test".into(),
                    categories: vec![],
                    use_cases: vec![UseCase::Footprint],
                    flags: vec![],
                    watched: vec!["INTERNET_NAME".into()],
                    produced: vec!["IP_ADDRESS".into()],
                    options: vec![],
                    source: None,
                });
            &META
        }
        async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
            ctx.emit("IP_ADDRESS", "192.0.2.1", event).await;
            ctx.emit("IP_ADDRESS", "192.0.2.2", event).await;
            ctx.emit("IP_ADDRESS", "192.0.2.1", event).await; // duplicate, must be dropped
            Ok(())
        }
    }

    /// Emits a sub-domain for every IP, which feeds back into FakeResolver.
    struct FakeReverse;
    #[async_trait]
    impl Module for FakeReverse {
        fn meta(&self) -> &ModuleMeta {
            static META: once_cell::sync::Lazy<ModuleMeta> =
                once_cell::sync::Lazy::new(|| ModuleMeta {
                    name: "fake_reverse".into(),
                    summary: "test".into(),
                    categories: vec![],
                    use_cases: vec![UseCase::Footprint],
                    flags: vec![],
                    watched: vec!["IP_ADDRESS".into()],
                    produced: vec!["INTERNET_NAME".into()],
                    options: vec![],
                    source: None,
                });
            &META
        }
        async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
            ctx.emit(
                "INTERNET_NAME",
                format!("host-{}.example.com", event.data.replace('.', "-")),
                event,
            )
            .await;
            Ok(())
        }
    }

    fn meta_for(name: &str, watched: &str, produced: &str) -> ModuleMeta {
        ModuleMeta {
            name: name.into(),
            summary: "test".into(),
            categories: vec![],
            use_cases: vec![],
            flags: vec![],
            watched: vec![watched.into()],
            produced: vec![produced.into()],
            options: vec![],
            source: None,
        }
    }

    /// Emits `n` hostnames for the target.
    struct Fanout(ModuleMeta, usize);
    #[async_trait]
    impl Module for Fanout {
        fn meta(&self) -> &ModuleMeta {
            &self.0
        }
        async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
            if event.data == "example.com" {
                for i in 0..self.1 {
                    ctx.emit("INTERNET_NAME", format!("h{i}.example.com"), event)
                        .await;
                }
            }
            Ok(())
        }
    }

    /// Takes 100ms per hostname and emits one IP for each, the first time
    /// it sees the host in a scan.
    struct SlowLookup(ModuleMeta, usize);
    #[async_trait]
    impl Module for SlowLookup {
        fn meta(&self) -> &ModuleMeta {
            &self.0
        }
        fn concurrency(&self) -> usize {
            self.1
        }
        async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
            if !event.data.starts_with('h') || !ctx.first_time(event.data.clone()) {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            // h7.example.com -> 192.0.2.7
            let n = event
                .data
                .trim_start_matches('h')
                .split('.')
                .next()
                .unwrap_or("0");
            ctx.emit("IP_ADDRESS", format!("192.0.2.{n}"), event).await;
            Ok(())
        }
    }

    async fn run_two(
        cfg: GlobalConfig,
        hosts: usize,
        width: usize,
    ) -> (Scanner, ScanHandle, Duration) {
        let store = Store::open_memory().await.unwrap();
        let mut reg = ModuleRegistry::new();
        reg.register(Arc::new(Fanout(
            meta_for("fanout", "INTERNET_NAME", "INTERNET_NAME"),
            hosts,
        )));
        reg.register(Arc::new(SlowLookup(
            meta_for("slow_lookup", "INTERNET_NAME", "IP_ADDRESS"),
            width,
        )));
        let scanner = Scanner::new(cfg, store, reg);
        let started = Instant::now();
        let h = scanner
            .start(ScanRequest {
                name: None,
                target: Target::parse("example.com").unwrap(),
                modules: vec!["fanout".into(), "slow_lookup".into()],
                resolve_deps: false,
            })
            .await
            .unwrap();
        let status = tokio::time::timeout(Duration::from_secs(20), h.wait())
            .await
            .unwrap();
        assert_eq!(status, ScanStatus::Finished);
        (scanner, h, started.elapsed())
    }

    #[tokio::test]
    async fn a_module_handles_events_in_parallel() {
        // 16 hosts at 100ms each: about 1.6s one at a time, 0.2s eight at once.
        let (scanner, h, took) = run_two(GlobalConfig::default(), 16, 8).await;
        assert!(took < Duration::from_millis(1200), "took {took:?}");
        let ips = scanner.store.summary(h.id).await.unwrap();
        let n = ips.iter().find(|(t, _)| t == "IP_ADDRESS").map(|x| x.1);
        assert_eq!(n, Some(16));
        let stats = h.module_stats();
        let slow = stats.iter().find(|s| s.module == "slow_lookup").unwrap();
        // The 16 hosts plus the target itself.
        assert_eq!(slow.handled, 17);
        assert!(slow.busy_ms >= 1500, "{slow:?}");
        // Stored when the scan ends.
        let saved = scanner.store.module_stats(h.id).await.unwrap();
        assert_eq!(
            saved
                .iter()
                .find(|s| s.module == "slow_lookup")
                .unwrap()
                .handled,
            17
        );
    }

    #[tokio::test]
    async fn module_concurrency_setting_caps_every_module() {
        let cfg = GlobalConfig {
            module_concurrency: 1,
            ..Default::default()
        };
        let (_, _, took) = run_two(cfg, 6, 8).await;
        assert!(took >= Duration::from_millis(600), "took {took:?}");
    }

    #[tokio::test]
    async fn module_state_is_per_scan() {
        // One registry, two scans: the second must not inherit the first's
        // de-duplication state.
        let store = Store::open_memory().await.unwrap();
        let mut reg = ModuleRegistry::new();
        reg.register(Arc::new(Fanout(
            meta_for("fanout", "INTERNET_NAME", "INTERNET_NAME"),
            3,
        )));
        reg.register(Arc::new(SlowLookup(
            meta_for("slow_lookup", "INTERNET_NAME", "IP_ADDRESS"),
            2,
        )));
        let scanner = Scanner::new(GlobalConfig::default(), store.clone(), reg);
        for _ in 0..2 {
            let h = scanner
                .start(ScanRequest {
                    name: None,
                    target: Target::parse("example.com").unwrap(),
                    modules: vec!["fanout".into(), "slow_lookup".into()],
                    resolve_deps: false,
                })
                .await
                .unwrap();
            h.wait().await;
            let n = store
                .summary(h.id)
                .await
                .unwrap()
                .into_iter()
                .find(|(t, _)| t == "IP_ADDRESS")
                .map(|x| x.1);
            assert_eq!(n, Some(3));
        }
    }

    #[tokio::test]
    async fn a_panicking_handler_does_not_hang_the_scan() {
        struct Boom(ModuleMeta);
        #[async_trait]
        impl Module for Boom {
            fn meta(&self) -> &ModuleMeta {
                &self.0
            }
            async fn handle(&self, _e: &Event, _c: &ModuleCtx) -> anyhow::Result<()> {
                panic!("boom");
            }
        }
        let store = Store::open_memory().await.unwrap();
        let mut reg = ModuleRegistry::new();
        reg.register(Arc::new(Boom(meta_for(
            "boom",
            "INTERNET_NAME",
            "IP_ADDRESS",
        ))));
        let scanner = Scanner::new(GlobalConfig::default(), store.clone(), reg);
        let h = scanner
            .start(ScanRequest {
                name: None,
                target: Target::parse("example.com").unwrap(),
                modules: vec!["boom".into()],
                resolve_deps: false,
            })
            .await
            .unwrap();
        let status = tokio::time::timeout(Duration::from_secs(5), h.wait())
            .await
            .unwrap();
        assert_eq!(status, ScanStatus::Finished);
        let logs = store.logs(h.id, 50).await.unwrap();
        assert!(logs
            .iter()
            .any(|l| l.module == "boom" && l.level == "ERROR"));
        let health = store.module_health(h.id).await.unwrap();
        assert_eq!(
            health.iter().find(|m| m.module == "boom").unwrap().errors,
            1
        );
    }

    #[tokio::test]
    async fn a_small_scan_ends_without_waiting_for_the_flush_tick() {
        let (_, _, took) = run_two(GlobalConfig::default(), 1, 1).await;
        // One 100ms lookup; the old engine only noticed it was done on a
        // 500ms tick.
        assert!(took < Duration::from_millis(450), "took {took:?}");
    }

    #[tokio::test]
    async fn scan_runs_to_completion_and_dedups() {
        let store = Store::open_memory().await.unwrap();
        let mut reg = ModuleRegistry::new();
        reg.register(Arc::new(FakeResolver));
        reg.register(Arc::new(FakeReverse));
        let scanner = Scanner::new(GlobalConfig::default(), store.clone(), reg);
        let h = scanner
            .start(ScanRequest {
                name: None,
                target: Target::parse("example.com").unwrap(),
                modules: vec!["fake_resolve".into(), "fake_reverse".into()],
                resolve_deps: false,
            })
            .await
            .unwrap();
        let status = tokio::time::timeout(Duration::from_secs(10), h.wait())
            .await
            .unwrap();
        assert_eq!(status, ScanStatus::Finished);
        let summary = store.summary(h.id).await.unwrap();
        let ips = summary
            .iter()
            .find(|(t, _)| t == "IP_ADDRESS")
            .map(|(_, n)| *n)
            .unwrap_or(0);
        // The two fake IPs are emitted for every hostname but only stored once each.
        assert_eq!(ips, 2);
        let names = summary
            .iter()
            .find(|(t, _)| t == "INTERNET_NAME")
            .map(|(_, n)| *n)
            .unwrap_or(0);
        assert_eq!(names, 3); // target + one per IP
        assert!(scanner.running().is_empty());
    }

    #[tokio::test]
    async fn out_of_scope_events_are_dropped_before_dispatch() {
        let store = Store::open_memory().await.unwrap();
        let mut reg = ModuleRegistry::new();
        reg.register(Arc::new(FakeResolver));
        reg.register(Arc::new(FakeReverse));
        let mut cfg = GlobalConfig::default();
        // Skip one address: no hostname may be derived from it.
        cfg.scope.skip = vec!["192.0.2.2".into()];
        let scanner = Scanner::new(cfg, store.clone(), reg);
        let h = scanner
            .start(ScanRequest {
                name: None,
                target: Target::parse("example.com").unwrap(),
                modules: vec!["fake_resolve".into(), "fake_reverse".into()],
                resolve_deps: false,
            })
            .await
            .unwrap();
        let status = tokio::time::timeout(Duration::from_secs(10), h.wait())
            .await
            .unwrap();
        assert_eq!(status, ScanStatus::Finished);
        let events = store.all_events(h.id).await.unwrap();
        let data: Vec<&str> = events.iter().map(|e| e.data.as_str()).collect();
        assert!(data.contains(&"192.0.2.1"));
        assert!(data.contains(&"host-192-0-2-1.example.com"));
        assert!(!data.contains(&"192.0.2.2"), "{data:?}");
        assert!(!data.contains(&"host-192-0-2-2.example.com"), "{data:?}");
        assert_eq!(
            h.out_of_scope
                .lock()
                .unwrap()
                .iter()
                .cloned()
                .collect::<Vec<_>>(),
            ["192.0.2.2"]
        );
        let saved = store.scan_config(h.id, "scope").await.unwrap();
        assert_eq!(saved.get("skip").map(String::as_str), Some("192.0.2.2"));
        let logs = store.logs(h.id, 50).await.unwrap();
        assert!(logs
            .iter()
            .any(|l| l.message == "out of scope, not scanned (1): 192.0.2.2"));
    }

    #[tokio::test]
    async fn skipping_the_target_fails_before_the_scan() {
        let store = Store::open_memory().await.unwrap();
        let mut reg = ModuleRegistry::new();
        reg.register(Arc::new(FakeResolver));
        let mut cfg = GlobalConfig::default();
        cfg.scope.skip = vec!["example.com".into()];
        let scanner = Scanner::new(cfg, store.clone(), reg);
        let err = scanner
            .start(ScanRequest {
                name: None,
                target: Target::parse("example.com").unwrap(),
                modules: vec!["fake_resolve".into()],
                resolve_deps: false,
            })
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("would skip the target"), "{err}");
        assert!(store.list_scans().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn scan_can_be_stopped() {
        struct Slow;
        #[async_trait]
        impl Module for Slow {
            fn meta(&self) -> &ModuleMeta {
                static META: once_cell::sync::Lazy<ModuleMeta> =
                    once_cell::sync::Lazy::new(|| ModuleMeta {
                        name: "slow".into(),
                        summary: "test".into(),
                        categories: vec![],
                        use_cases: vec![],
                        flags: vec![],
                        watched: vec!["INTERNET_NAME".into()],
                        produced: vec!["IP_ADDRESS".into()],
                        options: vec![],
                        source: None,
                    });
                &META
            }
            async fn handle(&self, _e: &Event, _c: &ModuleCtx) -> anyhow::Result<()> {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(())
            }
        }
        let store = Store::open_memory().await.unwrap();
        let mut reg = ModuleRegistry::new();
        reg.register(Arc::new(Slow));
        let scanner = Scanner::new(GlobalConfig::default(), store, reg);
        let h = scanner
            .start(ScanRequest {
                name: None,
                target: Target::parse("example.com").unwrap(),
                modules: vec!["slow".into()],
                resolve_deps: false,
            })
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        h.stop();
        let status = tokio::time::timeout(Duration::from_secs(5), h.wait())
            .await
            .unwrap();
        assert_eq!(status, ScanStatus::Aborted);
    }
}
