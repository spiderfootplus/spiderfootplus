//! Spiderfootplus core.
//!
//! The design keeps the classic event-bus idea intact: modules never call
//! each other, they only react to typed events. A scan starts from a ROOT
//! event, every module declares what it watches and what it produces, and
//! the orchestrator fans events out until nothing is left to do.
//!
//! What is different from the original design: everything is async on a bounded
//! tokio pool instead of one OS thread per module, events are deduplicated
//! before dispatch, scans can be stopped, paused and resumed, and storage
//! writes go through a single writer task instead of 200 contending threads.

pub mod alert;
pub mod cloud;
pub mod config;
pub mod correlation;
pub mod diff;
pub mod event;
pub mod export;
pub mod health;
pub mod http;
pub mod keystore;
pub mod module;
pub mod monitor;
pub mod providers;
pub mod registry;
pub mod scan;
pub mod scope;
pub mod spiderfoot_db;
pub mod store;
pub mod target;
pub mod types;
pub mod xlsx;
pub mod yaml;

pub use config::{GlobalConfig, ModuleOptions};
pub use correlation::{Correlation, Rule};
pub use event::{Event, EventId};
pub use export::Format as ExportFormat;
pub use keystore::Keystore;
pub use module::{Module, ModuleCtx, ModuleMeta, UseCase};
pub use providers::Provider;
pub use registry::ModuleRegistry;
pub use scan::{ScanHandle, ScanStatus, Scanner};
pub use scope::Scope;
pub use store::{EventFilter, ModuleHealth, Store};
pub use target::{Target, TargetKind};
pub use types::{EventKind, EventType, EventTypes};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
