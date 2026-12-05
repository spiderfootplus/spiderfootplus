//! The module contract. Deliberately a superset of the legacy plugin
//! interface so legacy modules can be adapted mechanically.

use crate::config::ModuleOptions;
use crate::event::Event;
use crate::http::HttpClient;
use crate::scope::ScopeRules;
use crate::target::Target;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::any::{Any, TypeId};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UseCase {
    /// Everything that doesn't touch the target directly.
    Passive,
    /// Map the attack surface: DNS, certs, ports, web.
    Footprint,
    /// Dig into a known-bad target: threat intel, breaches.
    Investigate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OptionSpec {
    pub key: String,
    pub default: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleMeta {
    /// Stable identifier, e.g. `dns_resolve` or legacy `sfp_dnsresolve`.
    pub name: String,
    pub summary: String,
    pub categories: Vec<String>,
    pub use_cases: Vec<UseCase>,
    /// Free-form flags: "apikey", "slow", "invasive", "tool", "errorprone", "legacy".
    pub flags: Vec<String>,
    pub watched: Vec<String>,
    pub produced: Vec<String>,
    pub options: Vec<OptionSpec>,
    /// Data source description shown in the UI.
    pub source: Option<String>,
}

impl ModuleMeta {
    pub fn needs_api_key(&self) -> bool {
        self.flags.iter().any(|f| f == "apikey")
    }
    pub fn default_options(&self) -> ModuleOptions {
        self.options
            .iter()
            .map(|o| (o.key.clone(), o.default.clone()))
            .collect()
    }
}

/// How many events one module handles at once by default. A module that
/// fans out internally (port sweeps, brute force) asks for less with
/// [`Module::concurrency`]; the scan's `module_concurrency` caps it.
pub const DEFAULT_MODULE_CONCURRENCY: usize = 8;

/// Scratch state one module keeps for one scan: de-duplication sets, fetch
/// budgets and any typed state of its own. It lives as long as the scan, so
/// two scans in one process (the server, monitors) never share it.
#[derive(Default)]
pub(crate) struct ScanLocal {
    seen: Mutex<HashMap<&'static str, HashSet<String>>>,
    budgets: Mutex<HashMap<&'static str, usize>>,
    typed: Mutex<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

/// Everything a running module needs. Cheap to clone.
#[derive(Clone)]
pub struct ModuleCtx {
    pub scan_id: Uuid,
    pub target: Arc<Target>,
    pub opts: Arc<ModuleOptions>,
    pub http: HttpClient,
    /// The scan's scope, so a module that fetches URLs of its own choosing
    /// (rather than acting on dispatched events) can skip out-of-scope ones.
    pub scope: Arc<ScopeRules>,
    pub(crate) out: mpsc::Sender<Event>,
    pub(crate) cancel: tokio_util::sync::CancellationToken,
    pub module_name: Arc<str>,
    pub(crate) local: Arc<ScanLocal>,
}

impl ModuleCtx {
    /// A context that is not attached to a scan. Emitted events arrive on
    /// the returned receiver. Used by tests and by the `spiderfootplus try` command
    /// to run one module in isolation.
    pub fn standalone(
        target: Target,
        module: &str,
        opts: ModuleOptions,
        http: HttpClient,
    ) -> (Self, mpsc::Receiver<Event>) {
        let (tx, rx) = mpsc::channel(4096);
        (
            Self {
                scan_id: Uuid::new_v4(),
                target: Arc::new(target),
                opts: Arc::new(opts),
                http,
                scope: Arc::new(ScopeRules::default()),
                out: tx,
                cancel: tokio_util::sync::CancellationToken::new(),
                module_name: Arc::from(module),
                local: Arc::default(),
            },
            rx,
        )
    }

    /// Emit a new event derived from `source`.
    pub async fn emit(&self, event_type: &str, data: impl Into<String>, source: &Event) -> Event {
        let ev = Event::new(
            self.scan_id,
            event_type,
            data,
            self.module_name.as_ref(),
            Some(source),
        );
        self.emit_event(ev.clone()).await;
        ev
    }

    pub async fn emit_event(&self, ev: Event) {
        if self.cancel.is_cancelled() {
            return;
        }
        let _ = self.out.send(ev).await;
    }

    /// True the first time `key` is passed for this module in this scan,
    /// false after. Concurrent callers with the same key get one `true`.
    pub fn first_time(&self, key: impl Into<String>) -> bool {
        self.first_in("", key)
    }

    /// [`ModuleCtx::first_time`] within a named set, for a module that
    /// de-duplicates several kinds of things.
    pub fn first_in(&self, set: &'static str, key: impl Into<String>) -> bool {
        self.local
            .seen
            .lock()
            .unwrap()
            .entry(set)
            .or_default()
            .insert(key.into())
    }

    /// Like [`ModuleCtx::first_in`], but refuses (returns false) once `max`
    /// distinct keys have been taken from the set. A key taken before is
    /// also refused.
    pub fn first_in_capped(&self, set: &'static str, key: impl Into<String>, max: usize) -> bool {
        let key = key.into();
        let mut seen = self.local.seen.lock().unwrap();
        let s = seen.entry(set).or_default();
        if s.len() >= max || s.contains(&key) {
            return false;
        }
        s.insert(key)
    }

    /// Whether `key` was already taken from a set, without taking it.
    pub fn was_seen(&self, set: &'static str, key: &str) -> bool {
        self.local
            .seen
            .lock()
            .unwrap()
            .get(set)
            .is_some_and(|s| s.contains(key))
    }

    /// How many distinct keys a set holds.
    pub fn seen_count(&self, set: &'static str) -> usize {
        self.local
            .seen
            .lock()
            .unwrap()
            .get(set)
            .map_or(0, |s| s.len())
    }

    /// Spend one unit of a named per-scan budget of `max` (a fetch cap, say).
    /// False, and nothing spent, once the budget is used up.
    pub fn take_budget(&self, name: &'static str, max: usize) -> bool {
        let mut b = self.local.budgets.lock().unwrap();
        let used = b.entry(name).or_insert(0);
        if *used >= max {
            return false;
        }
        *used += 1;
        true
    }

    /// How much of a budget has been spent.
    pub fn budget_used(&self, name: &'static str) -> usize {
        self.local
            .budgets
            .lock()
            .unwrap()
            .get(name)
            .copied()
            .unwrap_or(0)
    }

    /// Typed state for this module and scan, created with `Default` on first
    /// use. For anything [`ModuleCtx::first_time`] and budgets don't cover.
    pub fn state<T: Default + Send + Sync + 'static>(&self) -> Arc<T> {
        let any = self
            .local
            .typed
            .lock()
            .unwrap()
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Arc::new(T::default()))
            .clone();
        any.downcast::<T>()
            .unwrap_or_else(|_| unreachable!("state is keyed by its TypeId"))
    }

    pub fn opt(&self, key: &str) -> Option<&str> {
        self.opts.get(key).map(|s| s.as_str())
    }

    pub fn opt_bool(&self, key: &str) -> bool {
        matches!(self.opt(key), Some("true" | "True" | "1" | "yes"))
    }

    pub fn opt_usize(&self, key: &str, default: usize) -> usize {
        self.opt(key)
            .and_then(|v| v.parse().ok())
            .unwrap_or(default)
    }

    /// Clone of the scan's cancellation token, for spawning helper tasks that
    /// must stop when the scan does.
    pub fn cancel_token(&self) -> tokio_util::sync::CancellationToken {
        self.cancel.clone()
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// True if `url` is in the scan's scope (its host is not skipped, and,
    /// under `only`, is allowed). For modules that choose their own URLs to
    /// fetch; event-driven work is already scope-filtered before dispatch.
    pub fn url_in_scope(&self, url: &str) -> bool {
        self.scope.excluded("LINKED_URL_INTERNAL", url).is_none()
    }

    /// True if `name` is the target or a sub-domain of it.
    pub fn is_on_target_host(&self, name: &str) -> bool {
        let t = self.target.value.as_str();
        let n = name.trim_end_matches('.').to_lowercase();
        n == t || n.ends_with(&format!(".{t}"))
    }
}

#[async_trait]
pub trait Module: Send + Sync {
    fn meta(&self) -> &ModuleMeta;

    /// Called once per scan before any events arrive. Return Err to opt out
    /// of the scan (e.g. missing API key) without failing the whole scan.
    async fn setup(&self, _ctx: &ModuleCtx) -> anyhow::Result<()> {
        Ok(())
    }

    /// How many events this module may handle at once. Handlers share the
    /// module instance, so per-scan state belongs in [`ModuleCtx::state`] (or
    /// `first_time` and budgets), never in `self`. Modules that already fan
    /// out inside one handler, or that must see events in order, ask for less.
    fn concurrency(&self) -> usize {
        DEFAULT_MODULE_CONCURRENCY
    }

    /// Handle one event. Must not block the thread; use `ctx.http` and
    /// tokio for IO. Errors are logged and the scan continues.
    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()>;
}

pub type DynModule = Arc<dyn Module>;
