//! Storage: a SQLite file by default, or a PostgreSQL server when the
//! database setting is a `postgres://` URL. Schema mirrors the legacy tables
//! closely enough that exports and correlation rules translate.
//!
//! SQLite runs in WAL mode with one writer connection (writes queue in
//! order instead of retrying against SQLite's lock) and a pool of read-only
//! connections that never wait on it. PostgreSQL uses one pool for both.
//! Events are inserted in multi-row batches, and each scan keeps its event
//! count so listing scans does not count rows.

use crate::event::Event;
use crate::scan::ScanStatus;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{PgPool, SqlitePool};
use std::borrow::Borrow;
use std::path::Path;
use std::str::FromStr;
use uuid::Uuid;

mod admin;
pub(crate) mod db;
pub use admin::{ApiToken, MonitorRun, TokenRole};

/// The time type the store's records and queries use.
pub type Timestamp = DateTime<Utc>;

/// The time `days` days before now, for crates that do not use chrono.
pub fn days_ago(days: i64) -> Timestamp {
    Utc::now() - chrono::Duration::days(days)
}

/// A time as RFC 3339 (UTC), for crates that do not use chrono themselves.
pub fn rfc3339(t: std::time::SystemTime) -> String {
    DateTime::<Utc>::from(t).to_rfc3339()
}

#[derive(Clone)]
pub struct Store {
    /// SQLite: the single writer connection (also used for reads that must
    /// see the latest write, and for every query on an in-memory database).
    /// PostgreSQL: the pool.
    pub(crate) pool: db::Pool,
    /// SQLite: read-only connections. PostgreSQL: the same pool.
    pub(crate) read: db::Pool,
}

/// Whether the database setting names a PostgreSQL server, not a file.
pub fn is_postgres_url(database: &str) -> bool {
    database.starts_with("postgres://") || database.starts_with("postgresql://")
}

/// The database setting as it may be shown: a PostgreSQL URL without its
/// password.
pub fn database_label(database: &Path) -> String {
    let text = database.to_string_lossy();
    if !is_postgres_url(&text) {
        return database.display().to_string();
    }
    let (scheme, rest) = text.split_once("://").unwrap_or(("postgres", ""));
    // user:password@host:port/name?options
    let (auth, host) = match rest.rsplit_once('@') {
        Some((auth, host)) => (Some(auth), host),
        None => (None, rest),
    };
    let host = host.split('?').next().unwrap_or(host);
    match auth.map(|a| a.split(':').next().unwrap_or(a)) {
        Some(user) if !user.is_empty() => format!("{scheme}://{user}:***@{host}"),
        _ => format!("{scheme}://{host}"),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    pub id: Uuid,
    pub name: String,
    pub target: String,
    pub target_kind: String,
    pub status: ScanStatus,
    pub modules: Vec<String>,
    pub created: DateTime<Utc>,
    pub started: Option<DateTime<Utc>>,
    pub ended: Option<DateTime<Utc>>,
    pub event_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogLine {
    pub scan_id: Uuid,
    pub at: DateTime<Utc>,
    pub module: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct ModuleHealth {
    pub module: String,
    pub events: i64,
    pub errors: i64,
    pub skipped: bool,
    /// Events the module handled (0 for scans from before this was kept).
    pub handled: u64,
    /// Time spent in the module's handlers, summed over concurrent handlers.
    pub busy_ms: u64,
}

impl ModuleHealth {
    fn new(module: &str) -> Self {
        Self {
            module: module.to_string(),
            events: 0,
            errors: 0,
            skipped: false,
            handled: 0,
            busy_ms: 0,
        }
    }
    /// A module is "clean" when it ran and logged no errors.
    pub fn ok(&self) -> bool {
        !self.skipped && self.errors == 0
    }
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS scan (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    target TEXT NOT NULL,
    target_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    modules TEXT NOT NULL,
    created TEXT NOT NULL,
    started TEXT,
    ended TEXT
);
CREATE TABLE IF NOT EXISTS event (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    data TEXT NOT NULL,
    module TEXT NOT NULL,
    source_id TEXT,
    confidence INTEGER NOT NULL,
    visibility INTEGER NOT NULL,
    risk INTEGER NOT NULL,
    generated TEXT NOT NULL,
    hash TEXT NOT NULL,
    on_target INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS event_scan_type ON event(scan_id, type);
CREATE UNIQUE INDEX IF NOT EXISTS event_scan_hash ON event(scan_id, hash);
CREATE TABLE IF NOT EXISTS scan_log (
    scan_id TEXT NOT NULL,
    at TEXT NOT NULL,
    module TEXT NOT NULL,
    level TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scan_log_scan ON scan_log(scan_id);
CREATE TABLE IF NOT EXISTS correlation (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    risk TEXT NOT NULL,
    title TEXT NOT NULL,
    event_ids TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS correlation_scan ON correlation(scan_id);
CREATE TABLE IF NOT EXISTS monitor (
    id TEXT PRIMARY KEY,
    target TEXT NOT NULL,
    name TEXT NOT NULL,
    use_case TEXT NOT NULL,
    modules TEXT NOT NULL,
    every_secs INTEGER NOT NULL,
    webhook TEXT,
    webhook_secret TEXT,
    alert_on TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created TEXT NOT NULL,
    next_run TEXT NOT NULL,
    last_run TEXT,
    last_scan TEXT,
    last_summary TEXT,
    last_error TEXT
);
CREATE TABLE IF NOT EXISTS scan_config (
    scan_id TEXT NOT NULL,
    module TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    PRIMARY KEY (scan_id, module, key)
);
"#;

/// Schema changes after the base schema, applied in order. The database's
/// `user_version` records how many have run.
const MIGRATIONS: &[&str] = &[
    // 1: per-scan event counts, module timings, and indexes for the queries
    // the UI and diffs run. `event(scan_id)` is covered by the two composite
    // indexes that start with scan_id.
    r#"
    ALTER TABLE scan ADD COLUMN event_count INTEGER NOT NULL DEFAULT 0;
    UPDATE scan SET event_count = (SELECT COUNT(*) FROM event e WHERE e.scan_id = scan.id);
    DROP INDEX IF EXISTS event_scan;
    CREATE INDEX IF NOT EXISTS event_scan_generated ON event(scan_id, generated);
    CREATE INDEX IF NOT EXISTS scan_log_scan_level ON scan_log(scan_id, level);
    CREATE INDEX IF NOT EXISTS scan_target_created ON scan(target, created);
    CREATE TABLE IF NOT EXISTS module_stat (
        scan_id TEXT NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
        module TEXT NOT NULL,
        handled INTEGER NOT NULL,
        errors INTEGER NOT NULL,
        busy_ms INTEGER NOT NULL,
        slowest_ms INTEGER NOT NULL,
        PRIMARY KEY (scan_id, module)
    );
    "#,
    // 2: what `serve` keeps for its administrators: each monitor run, the
    // data-source health checks, and named (optionally read-only) API tokens.
    r#"
    CREATE TABLE IF NOT EXISTS monitor_run (
        monitor_id TEXT NOT NULL REFERENCES monitor(id) ON DELETE CASCADE,
        scan_id TEXT,
        started TEXT NOT NULL,
        ended TEXT,
        status TEXT NOT NULL,
        summary TEXT,
        alerted INTEGER NOT NULL DEFAULT 0,
        error TEXT
    );
    CREATE INDEX IF NOT EXISTS monitor_run_monitor ON monitor_run(monitor_id, started);
    CREATE TABLE IF NOT EXISTS health_check (
        at TEXT NOT NULL,
        report TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS api_token (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        hash TEXT NOT NULL UNIQUE,
        prefix TEXT NOT NULL,
        read_only INTEGER NOT NULL DEFAULT 1,
        created TEXT NOT NULL,
        last_used TEXT
    );
    "#,
    // 3: a running scan writes the time here every few seconds, so a scan
    // whose process died can be told from one that is still running.
    r#"
    ALTER TABLE scan ADD COLUMN heartbeat TEXT;
    "#,
    // 4: deleting a scan used to leave its log lines and stored options
    // behind (those tables have no foreign key). Remove what is orphaned.
    r#"
    DELETE FROM scan_log WHERE scan_id NOT IN (SELECT id FROM scan);
    DELETE FROM scan_config WHERE scan_id NOT IN (SELECT id FROM scan);
    "#,
    // 5: an event a person marked as a false positive.
    r#"
    ALTER TABLE event ADD COLUMN false_positive INTEGER NOT NULL DEFAULT 0;
    "#,
    // 6: what a named API token may do. Empty for a token made before
    // roles: its `read_only` flag says.
    r#"
    ALTER TABLE api_token ADD COLUMN role TEXT;
    "#,
];

/// Which events of a scan a query returns.
#[derive(Debug, Clone, Copy, Default)]
pub struct EventFilter<'a> {
    /// Event types, comma-separated; every type when `None` or empty.
    pub types: Option<&'a str>,
    /// Text the event's data must contain (ASCII letters in either case).
    pub contains: Option<&'a str>,
    /// Include the scan's `ROOT` event.
    pub with_root: bool,
}

/// How often a running scan writes its heartbeat.
pub const HEARTBEAT_EVERY: std::time::Duration = std::time::Duration::from_secs(5);
/// A scan that is not finished and has not written a heartbeat for this long
/// has lost its process.
pub const HEARTBEAT_STALE: std::time::Duration = std::time::Duration::from_secs(90);

/// Rows per multi-row INSERT (12 values each, well under SQLite's limit).
const INSERT_CHUNK: usize = 400;

/// The schema as PostgreSQL takes it. Integers are 64-bit, as SQLite's are.
/// Text is compared byte by byte (`COLLATE "C"`), as SQLite compares it:
/// times are stored as RFC 3339 text and ordered as text, and a database's
/// own language rules would order them differently.
fn for_postgres(sql: &str) -> String {
    sql.replace("TEXT", "TEXT COLLATE \"C\"")
        .replace("INTEGER", "BIGINT")
}

/// Create the base schema, then run the migrations this database lacks.
/// PostgreSQL has no `user_version`; a one-row table holds the number. One
/// transaction with a lock, so two processes that start together do not
/// both run a step.
async fn migrate_postgres(pool: &PgPool) -> anyhow::Result<()> {
    // The usual case, in one round trip to a server that may be far away:
    // the schema is there and current.
    let current: Result<i64, _> = sqlx::query_scalar("SELECT version FROM schema_version")
        .fetch_one(pool)
        .await;
    if matches!(current, Ok(v) if v == MIGRATIONS.len() as i64) {
        return Ok(());
    }
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(7318245011)")
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(&for_postgres(SCHEMA))
        .execute(&mut *tx)
        .await?;
    sqlx::raw_sql(
        "CREATE TABLE IF NOT EXISTS schema_version (version BIGINT NOT NULL); \
         INSERT INTO schema_version (version) SELECT 0 WHERE NOT EXISTS (SELECT 1 FROM schema_version);",
    )
    .execute(&mut *tx)
    .await?;
    let version: i64 = sqlx::query_scalar("SELECT version FROM schema_version")
        .fetch_one(&mut *tx)
        .await?;
    for (i, step) in MIGRATIONS.iter().enumerate().skip(version.max(0) as usize) {
        sqlx::raw_sql(&for_postgres(step)).execute(&mut *tx).await?;
        sqlx::query("UPDATE schema_version SET version = $1")
            .bind(i as i64 + 1)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Create the base schema, then run the migrations this database lacks.
async fn migrate(pool: &SqlitePool) -> anyhow::Result<()> {
    sqlx::raw_sql(SCHEMA).execute(pool).await?;
    let version: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(pool)
        .await?;
    for (i, step) in MIGRATIONS.iter().enumerate().skip(version.max(0) as usize) {
        let mut tx = pool.begin().await?;
        sqlx::raw_sql(step).execute(&mut *tx).await?;
        sqlx::raw_sql(&format!("PRAGMA user_version = {}", i + 1))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok(())
}

impl Store {
    /// Open the database the setting names: a file, `:memory:`, or a
    /// `postgres://user:password@host:port/name` URL.
    pub async fn open(path: &Path) -> anyhow::Result<Self> {
        if is_postgres_url(&path.to_string_lossy()) {
            return Self::open_postgres(&path.to_string_lossy()).await;
        }
        let url = if path.to_string_lossy() == ":memory:" {
            "sqlite::memory:".to_string()
        } else {
            // The default database lives in the per-user data folder, which may
            // not exist yet.
            if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
                use anyhow::Context as _;
                std::fs::create_dir_all(dir)
                    .with_context(|| format!("creating {}", dir.display()))?;
            }
            format!("sqlite://{}", path.display())
        };
        if url == "sqlite::memory:" {
            return Self::open_memory().await;
        }
        let opts = SqliteConnectOptions::from_str(&url)?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal)
            .busy_timeout(std::time::Duration::from_secs(10))
            .foreign_keys(true)
            .pragma("cache_size", "-16000")
            .pragma("temp_store", "memory")
            .pragma("mmap_size", "268435456");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts.clone())
            .await?;
        migrate(&pool).await?;
        let _ = sqlx::raw_sql("PRAGMA optimize").execute(&pool).await;
        let read = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(opts.create_if_missing(false).read_only(true))
            .await?;
        let store = Self {
            pool: db::Pool::Sqlite(pool),
            read: db::Pool::Sqlite(read),
        };
        // A scan left unfinished by a process that has gone is closed here,
        // so every command sees it as stopped and `resume` can continue it.
        if let Err(e) = store.recover_interrupted().await {
            tracing::warn!("checking for interrupted scans failed: {e:#}");
        }
        Ok(store)
    }

    pub async fn open_memory() -> anyhow::Result<Self> {
        // A pool over :memory: would give each connection its own DB; use a
        // single-connection pool so tests see one database.
        let opts = SqliteConnectOptions::from_str("sqlite::memory:")?.foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await?;
        migrate(&pool).await?;
        let pool = db::Pool::Sqlite(pool);
        Ok(Self {
            read: pool.clone(),
            pool,
        })
    }

    /// For tests: a new, empty database. In memory; or, when
    /// `SPIDERFOOTPLUS_TEST_POSTGRES` holds a PostgreSQL URL, a new schema
    /// on that server, so the same tests run on both databases.
    #[doc(hidden)]
    pub async fn open_for_tests() -> anyhow::Result<Self> {
        match std::env::var("SPIDERFOOTPLUS_TEST_POSTGRES") {
            Ok(url) if is_postgres_url(&url) => {
                let label = database_label(Path::new(&url));
                let schema = format!("sfp_test_{}", Uuid::new_v4().simple());
                let opts = PgConnectOptions::from_str(&url)
                    .map_err(|_| anyhow::anyhow!("{label} is not a PostgreSQL URL"))?;
                let setup = PgPoolOptions::new()
                    .max_connections(1)
                    .connect_with(opts.clone())
                    .await
                    .map_err(|e| anyhow::anyhow!("connecting to {label}: {e}"))?;
                sqlx::raw_sql(&format!("CREATE SCHEMA {schema}"))
                    .execute(&setup)
                    .await?;
                setup.close().await;
                Self::open_postgres_with(opts.options([("search_path", schema.as_str())]), &label)
                    .await
            }
            _ => Self::open_memory().await,
        }
    }

    /// Open a PostgreSQL database. An error never repeats the URL, which
    /// holds the password.
    async fn open_postgres(url: &str) -> anyhow::Result<Self> {
        let label = database_label(Path::new(url));
        let opts = PgConnectOptions::from_str(url)
            .map_err(|_| anyhow::anyhow!("{label} is not a PostgreSQL URL the driver can read"))?;
        Self::open_postgres_with(opts, &label).await
    }

    async fn open_postgres_with(opts: PgConnectOptions, label: &str) -> anyhow::Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .acquire_timeout(std::time::Duration::from_secs(30))
            // A new connection to a distant server takes seconds (TLS, then
            // signing in); that is not worth a warning each time.
            .acquire_slow_threshold(std::time::Duration::from_secs(15))
            // Do not ask "are you there?" before every query: it doubles
            // the trips to the server. A dead connection fails its query,
            // and the scan's writes are retried.
            .test_before_acquire(false)
            .connect_with(opts)
            .await
            .map_err(|e| anyhow::anyhow!("connecting to {label}: {e}"))?;
        migrate_postgres(&pool)
            .await
            .map_err(|e| anyhow::anyhow!("setting up {label}: {e}"))?;
        let pool = db::Pool::Postgres(pool);
        let store = Self {
            read: pool.clone(),
            pool,
        };
        if let Err(e) = store.recover_interrupted().await {
            tracing::warn!("checking for interrupted scans failed: {e:#}");
        }
        Ok(store)
    }

    /// `LIKE` that ignores the case of ASCII letters, as SQLite's does.
    fn like(&self) -> &'static str {
        if self.pool.is_postgres() {
            "ILIKE"
        } else {
            "LIKE"
        }
    }

    pub async fn create_scan(&self, rec: &ScanRecord) -> anyhow::Result<()> {
        db::query(
            "INSERT INTO scan (id,name,target,target_kind,status,modules,created,started,ended) VALUES (?,?,?,?,?,?,?,?,?)",
        )
        .bind(rec.id.to_string())
        .bind(&rec.name)
        .bind(&rec.target)
        .bind(&rec.target_kind)
        .bind(rec.status.as_str())
        .bind(serde_json::to_string(&rec.modules)?)
        .bind(rec.created.to_rfc3339())
        .bind(rec.started.map(|d| d.to_rfc3339()))
        .bind(rec.ended.map(|d| d.to_rfc3339()))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Set a scan's event count, for a copy of a scan whose events are not
    /// (yet) all in this store, such as the CLI's view of a server's scans.
    pub async fn set_event_count(&self, id: Uuid, count: i64) -> anyhow::Result<()> {
        db::query("UPDATE scan SET event_count = ? WHERE id = ?")
            .bind(count)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Set the modules recorded for a scan, for one whose modules are known
    /// only once its events are in, such as an imported scan.
    pub async fn set_modules(&self, id: Uuid, modules: &[String]) -> anyhow::Result<()> {
        db::query("UPDATE scan SET modules = ? WHERE id = ?")
            .bind(serde_json::to_string(modules)?)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Record that the scan's process is alive. See [`HEARTBEAT_EVERY`].
    pub async fn heartbeat(&self, id: Uuid) -> anyhow::Result<()> {
        db::query("UPDATE scan SET heartbeat = ? WHERE id = ?")
            .bind(Utc::now().to_rfc3339())
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Mark every unfinished scan whose process has gone (no heartbeat for
    /// `stale`) as aborted, ending when it was last heard from. Returns the
    /// scans closed this way. Their events stay, so `resume` continues them.
    pub async fn close_interrupted(&self, stale: std::time::Duration) -> anyhow::Result<Vec<Uuid>> {
        let cutoff = (Utc::now()
            - chrono::Duration::from_std(stale).unwrap_or(chrono::Duration::zero()))
        .to_rfc3339();
        let rows = db::query(
            "SELECT id, COALESCE(heartbeat, started, created) AS last FROM scan \
             WHERE status IN ('CREATED','RUNNING','PAUSED','STOPPING') \
             AND COALESCE(heartbeat, started, created) < ?",
        )
        .bind(&cutoff)
        .fetch_all(&self.pool)
        .await?;
        let mut closed = Vec::new();
        for r in rows {
            let sid: String = r.get("id");
            let last: String = r.get("last");
            let Ok(id) = Uuid::parse_str(&sid) else {
                continue;
            };
            // Only if it is still unfinished: its process may have ended it
            // between the two statements.
            let done = db::query(
                "UPDATE scan SET status='ABORTED', ended=? WHERE id=? \
                 AND status IN ('CREATED','RUNNING','PAUSED','STOPPING')",
            )
            .bind(&last)
            .bind(&sid)
            .execute(&self.pool)
            .await?;
            if done == 0 {
                continue;
            }
            let _ = self
                .log(
                    id,
                    "spiderfootplus",
                    "ERROR",
                    "the process running this scan ended before the scan did; \
                     what it had found is kept, and `resume` continues it",
                )
                .await;
            closed.push(id);
        }
        Ok(closed)
    }

    /// Close scans whose process has gone ([`Store::close_interrupted`]) and
    /// run the correlation rules over what each had collected, as a scan
    /// that is stopped by hand gets.
    pub async fn recover_interrupted(&self) -> anyhow::Result<Vec<Uuid>> {
        let closed = self.close_interrupted(HEARTBEAT_STALE).await?;
        for id in &closed {
            match crate::correlation::correlate_scan(self, *id).await {
                Ok(found) => {
                    let _ = self.replace_correlations(*id, &found).await;
                }
                Err(e) => {
                    tracing::warn!(scan = %id, "correlating an interrupted scan failed: {e:#}")
                }
            }
        }
        Ok(closed)
    }

    pub async fn set_status(&self, id: Uuid, status: ScanStatus) -> anyhow::Result<()> {
        let now = Utc::now().to_rfc3339();
        let q = match status {
            ScanStatus::Running => {
                "UPDATE scan SET status=?, started=COALESCE(started, ?) WHERE id=?"
            }
            ScanStatus::Finished | ScanStatus::Aborted | ScanStatus::Failed => {
                "UPDATE scan SET status=?, ended=? WHERE id=?"
            }
            _ => "UPDATE scan SET status=?, started=started WHERE id=?",
        };
        let mut query = db::query(q).bind(status.as_str());
        if !matches!(
            status,
            ScanStatus::Created | ScanStatus::Paused | ScanStatus::Stopping
        ) {
            query = query.bind(now);
        }
        query.bind(id.to_string()).execute(&self.pool).await?;
        Ok(())
    }

    /// Store events (duplicates by hash are ignored) and add the new ones to
    /// each scan's event count, in one transaction. Returns how many were new.
    pub async fn insert_events<E: Borrow<Event>>(&self, events: &[E]) -> anyhow::Result<usize> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        let mut total = 0;
        // Batches almost always hold one scan; group to keep counts right.
        let mut scans: Vec<Uuid> = events.iter().map(|e| e.borrow().scan_id).collect();
        scans.sort();
        scans.dedup();
        for scan in scans {
            let mine: Vec<&Event> = events
                .iter()
                .map(Borrow::borrow)
                .filter(|e| e.scan_id == scan)
                .collect();
            let mut n = 0u64;
            for chunk in mine.chunks(INSERT_CHUNK) {
                let mut q = db::query(format!(
                    "INSERT INTO event (id,scan_id,type,data,module,source_id,confidence,visibility,risk,generated,hash,on_target) \
                     VALUES {} ON CONFLICT DO NOTHING",
                    db::values(12, chunk.len())
                ));
                for e in chunk {
                    q = q
                        .bind(e.id.to_string())
                        .bind(e.scan_id.to_string())
                        .bind(e.event_type.as_str())
                        .bind(e.data.as_str())
                        .bind(e.module.as_str())
                        .bind(e.source_id.map(|s| s.to_string()))
                        .bind(e.confidence as i64)
                        .bind(e.visibility as i64)
                        .bind(e.risk as i64)
                        .bind(e.generated.to_rfc3339())
                        .bind(e.hash.as_str())
                        .bind(e.on_target as i64);
                }
                n += q.execute_in(&mut tx).await?;
            }
            if n > 0 {
                db::query("UPDATE scan SET event_count = event_count + ? WHERE id = ?")
                    .bind(n as i64)
                    .bind(scan.to_string())
                    .execute_in(&mut tx)
                    .await?;
            }
            total += n as usize;
        }
        tx.commit().await?;
        Ok(total)
    }

    /// Several log lines `(module, level, message)` in one transaction.
    pub async fn log_many(
        &self,
        scan_id: Uuid,
        lines: &[(String, String, String)],
    ) -> anyhow::Result<()> {
        if lines.is_empty() {
            return Ok(());
        }
        let at = Utc::now().to_rfc3339();
        let sid = scan_id.to_string();
        let mut tx = self.pool.begin().await?;
        for chunk in lines.chunks(INSERT_CHUNK) {
            let mut q = db::query(format!(
                "INSERT INTO scan_log (scan_id,at,module,level,message) VALUES {}",
                db::values(5, chunk.len())
            ));
            for (module, level, message) in chunk {
                q = q
                    .bind(sid.as_str())
                    .bind(at.as_str())
                    .bind(module.as_str())
                    .bind(level.as_str())
                    .bind(message.as_str());
            }
            q.execute_in(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Record how much work each module did in a scan, adding to any earlier
    /// record (a resumed scan writes again).
    pub async fn save_module_stats(
        &self,
        scan_id: Uuid,
        stats: &[crate::scan::ModuleStat],
    ) -> anyhow::Result<()> {
        if stats.is_empty() {
            return Ok(());
        }
        let sid = scan_id.to_string();
        // The larger of two values is MAX(a, b) in SQLite, GREATEST there.
        let larger = if self.pool.is_postgres() {
            "GREATEST"
        } else {
            "MAX"
        };
        let sql = format!(
            "INSERT INTO module_stat (scan_id,module,handled,errors,busy_ms,slowest_ms) VALUES (?,?,?,?,?,?) \
             ON CONFLICT(scan_id,module) DO UPDATE SET handled=module_stat.handled+excluded.handled, \
             errors=module_stat.errors+excluded.errors, busy_ms=module_stat.busy_ms+excluded.busy_ms, \
             slowest_ms={larger}(module_stat.slowest_ms, excluded.slowest_ms)"
        );
        let mut tx = self.pool.begin().await?;
        for s in stats {
            db::query(sql.as_str())
                .bind(&sid)
                .bind(&s.module)
                .bind(s.handled as i64)
                .bind(s.errors as i64)
                .bind(s.busy_ms as i64)
                .bind(s.slowest_ms as i64)
                .execute_in(&mut tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Per-module work recorded for a scan, busiest first.
    pub async fn module_stats(
        &self,
        scan_id: Uuid,
    ) -> anyhow::Result<Vec<crate::scan::ModuleStat>> {
        let rows = db::query(
            "SELECT module, handled, errors, busy_ms, slowest_ms FROM module_stat WHERE scan_id=? ORDER BY busy_ms DESC, module",
        )
        .bind(scan_id.to_string())
        .fetch_all(&self.read)
        .await?;
        Ok(rows
            .iter()
            .map(|r| crate::scan::ModuleStat {
                module: r.get("module"),
                handled: r.get::<i64, _>("handled").max(0) as u64,
                errors: r.get::<i64, _>("errors").max(0) as u64,
                busy_ms: r.get::<i64, _>("busy_ms").max(0) as u64,
                slowest_ms: r.get::<i64, _>("slowest_ms").max(0) as u64,
            })
            .collect())
    }

    pub async fn log(
        &self,
        scan_id: Uuid,
        module: &str,
        level: &str,
        message: &str,
    ) -> anyhow::Result<()> {
        db::query("INSERT INTO scan_log (scan_id,at,module,level,message) VALUES (?,?,?,?,?)")
            .bind(scan_id.to_string())
            .bind(Utc::now().to_rfc3339())
            .bind(module)
            .bind(level)
            .bind(message)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn save_config(
        &self,
        scan_id: Uuid,
        module: &str,
        opts: &crate::ModuleOptions,
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        for (k, v) in opts {
            let v = if k.contains("api_key") || k.contains("password") {
                "***"
            } else {
                v.as_str()
            };
            db::query(
                "INSERT INTO scan_config (scan_id,module,key,value) VALUES (?,?,?,?) \
                 ON CONFLICT(scan_id,module,key) DO UPDATE SET value=excluded.value",
            )
            .bind(scan_id.to_string())
            .bind(module)
            .bind(k.as_str())
            .bind(v)
            .execute_in(&mut tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Options saved for one module (or the `scope` pseudo-module) of a scan.
    pub async fn scan_config(
        &self,
        scan_id: Uuid,
        module: &str,
    ) -> anyhow::Result<crate::ModuleOptions> {
        let rows = db::query("SELECT key, value FROM scan_config WHERE scan_id=? AND module=?")
            .bind(scan_id.to_string())
            .bind(module)
            .fetch_all(&self.read)
            .await?;
        Ok(rows
            .iter()
            .map(|r| (r.get::<String, _>("key"), r.get::<String, _>("value")))
            .collect())
    }

    pub async fn list_scans(&self) -> anyhow::Result<Vec<ScanRecord>> {
        let rows = db::query("SELECT * FROM scan ORDER BY created DESC, id")
            .fetch_all(&self.read)
            .await?;
        rows.iter().map(Self::row_to_scan).collect()
    }

    /// One page of scans, newest first.
    pub async fn list_scans_page(
        &self,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<ScanRecord>> {
        let rows = db::query("SELECT * FROM scan ORDER BY created DESC, id LIMIT ? OFFSET ?")
            .bind(limit.max(0))
            .bind(offset.max(0))
            .fetch_all(&self.read)
            .await?;
        rows.iter().map(Self::row_to_scan).collect()
    }

    /// How many scans are stored.
    pub async fn count_scans(&self) -> anyhow::Result<i64> {
        db::query("SELECT COUNT(*) FROM scan")
            .fetch_one(&self.read)
            .await?
            .first()
    }

    pub async fn get_scan(&self, id: Uuid) -> anyhow::Result<Option<ScanRecord>> {
        let row = db::query("SELECT * FROM scan WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&self.read)
            .await?;
        row.as_ref().map(Self::row_to_scan).transpose()
    }

    /// The most recent scan of the same target created before `id`.
    pub async fn previous_scan(&self, id: Uuid) -> anyhow::Result<Option<Uuid>> {
        let prev = db::query(
            "SELECT p.id FROM scan s JOIN scan p ON p.target = s.target AND p.created < s.created \
             WHERE s.id = ? AND p.id != s.id ORDER BY p.created DESC LIMIT 1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.read)
        .await?;
        let prev: Option<String> = prev.map(|r| r.first()).transpose()?;
        Ok(prev.and_then(|s| Uuid::parse_str(&s).ok()))
    }

    fn row_to_scan(r: &db::Row) -> anyhow::Result<ScanRecord> {
        let parse = |s: Option<String>| {
            s.and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
                .map(|d| d.with_timezone(&Utc))
        };
        Ok(ScanRecord {
            id: Uuid::parse_str(&r.get::<String, _>("id"))?,
            name: r.get("name"),
            target: r.get("target"),
            target_kind: r.get("target_kind"),
            status: ScanStatus::parse(&r.get::<String, _>("status")),
            modules: serde_json::from_str(&r.get::<String, _>("modules")).unwrap_or_default(),
            created: parse(Some(r.get("created"))).unwrap_or_else(Utc::now),
            started: parse(r.get("started")),
            ended: parse(r.get("ended")),
            event_count: r.get("event_count"),
        })
    }

    pub async fn events(
        &self,
        scan_id: Uuid,
        event_type: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<Event>> {
        let filter = EventFilter {
            types: event_type,
            contains: None,
            with_root: true,
        };
        self.find_events(scan_id, &filter, limit, offset).await
    }

    /// The `WHERE` clause (after `scan_id=?`) and its values for a filter.
    fn event_where(&self, filter: &EventFilter<'_>) -> (String, Vec<String>) {
        let mut sql = String::new();
        let mut binds = Vec::new();
        // `types` may name several types, comma-separated ("A,B,C").
        let types: Vec<String> = filter
            .types
            .unwrap_or("")
            .split(',')
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect();
        if !types.is_empty() {
            sql.push_str(&format!(
                " AND type IN ({})",
                vec!["?"; types.len()].join(",")
            ));
            binds.extend(types);
        }
        if !filter.with_root {
            sql.push_str(" AND type != 'ROOT'");
        }
        if let Some(text) = filter.contains.filter(|t| !t.is_empty()) {
            // LIKE with its wildcards escaped: the text is matched as typed.
            let escaped = text
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            sql.push_str(&format!(" AND data {} ? ESCAPE '\\'", self.like()));
            binds.push(format!("%{escaped}%"));
        }
        (sql, binds)
    }

    /// Events of a scan that pass `filter`, oldest first, one page at a time.
    pub async fn find_events(
        &self,
        scan_id: Uuid,
        filter: &EventFilter<'_>,
        limit: i64,
        offset: i64,
    ) -> anyhow::Result<Vec<Event>> {
        let (cond, binds) = self.event_where(filter);
        let sql = format!(
            "SELECT * FROM event WHERE scan_id=?{cond} ORDER BY generated, id LIMIT ? OFFSET ?"
        );
        let mut q = db::query(sql.as_str()).bind(scan_id.to_string());
        for b in &binds {
            q = q.bind(b);
        }
        let rows = q
            .bind(limit.max(0))
            .bind(offset.max(0))
            .fetch_all(&self.read)
            .await?;
        rows.iter().map(Self::row_to_event).collect()
    }

    /// How many events of a scan pass `filter`.
    pub async fn count_events(
        &self,
        scan_id: Uuid,
        filter: &EventFilter<'_>,
    ) -> anyhow::Result<i64> {
        let (cond, binds) = self.event_where(filter);
        let sql = format!("SELECT COUNT(*) FROM event WHERE scan_id=?{cond}");
        let mut q = db::query(sql).bind(scan_id.to_string());
        for b in &binds {
            q = q.bind(b);
        }
        q.fetch_one(&self.read).await?.first()
    }

    /// The page of events that follows the event `after` (the first page
    /// when `None`), oldest first. Unlike an offset, the cost of a page does
    /// not grow with how far into the scan it is, and events stored while
    /// paging are not skipped or repeated.
    pub async fn events_after(
        &self,
        scan_id: Uuid,
        filter: &EventFilter<'_>,
        after: Option<Uuid>,
        limit: i64,
    ) -> anyhow::Result<Vec<Event>> {
        let (cond, binds) = self.event_where(filter);
        let from: Option<(String, String)> = match after {
            None => None,
            Some(id) => {
                let at = db::query("SELECT generated FROM event WHERE id=? AND scan_id=?")
                    .bind(id.to_string())
                    .bind(scan_id.to_string())
                    .fetch_optional(&self.read)
                    .await?;
                let at: String = at
                    .ok_or_else(|| anyhow::anyhow!("no event {id} in this scan"))?
                    .first()?;
                Some((at, id.to_string()))
            }
        };
        let cursor = if from.is_some() {
            " AND (generated > ? OR (generated = ? AND id > ?))"
        } else {
            ""
        };
        let sql = format!(
            "SELECT * FROM event WHERE scan_id=?{cond}{cursor} ORDER BY generated, id LIMIT ?"
        );
        let mut q = db::query(sql.as_str()).bind(scan_id.to_string());
        for b in &binds {
            q = q.bind(b);
        }
        if let Some((at, id)) = &from {
            q = q.bind(at).bind(at).bind(id);
        }
        let rows = q.bind(limit.max(0)).fetch_all(&self.read).await?;
        rows.iter().map(Self::row_to_event).collect()
    }

    /// The named events of a scan (those that exist), in no set order.
    pub async fn events_by_ids(&self, scan_id: Uuid, ids: &[Uuid]) -> anyhow::Result<Vec<Event>> {
        let mut out = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(INSERT_CHUNK) {
            let sql = format!(
                "SELECT * FROM event WHERE scan_id=? AND id IN ({})",
                vec!["?"; chunk.len()].join(",")
            );
            let mut q = db::query(sql.as_str()).bind(scan_id.to_string());
            for id in chunk {
                q = q.bind(id.to_string());
            }
            for r in q.fetch_all(&self.read).await? {
                out.push(Self::row_to_event(&r)?);
            }
        }
        Ok(out)
    }

    /// Counts per event type for a scan, for the summary view.
    /// Per-module outcome for a finished (or running) scan: how many events it
    /// produced, how many handler errors it logged, and whether it opted out at
    /// setup. Lets the CLI show that a module failed instead of a bare "finished".
    pub async fn module_health(&self, scan_id: Uuid) -> anyhow::Result<Vec<ModuleHealth>> {
        let sid = scan_id.to_string();
        let events =
            db::query("SELECT module, COUNT(*) AS n FROM event WHERE scan_id=? GROUP BY module")
                .bind(&sid)
                .fetch_all(&self.read)
                .await?;
        let errors = db::query(
            "SELECT module, COUNT(*) AS n FROM scan_log WHERE scan_id=? AND level='ERROR' GROUP BY module",
        )
        .bind(&sid)
        .fetch_all(&self.read)
        .await?;
        let skipped = db::query(
            "SELECT DISTINCT module FROM scan_log WHERE scan_id=? AND level='WARN' AND message LIKE '%skipped%'",
        )
        .bind(&sid)
        .fetch_all(&self.read)
        .await?;

        use std::collections::BTreeMap;
        let mut map: BTreeMap<String, ModuleHealth> = BTreeMap::new();
        for r in &events {
            let m: String = r.get("module");
            map.entry(m.clone())
                .or_insert_with(|| ModuleHealth::new(&m))
                .events = r.get::<i64, _>("n");
        }
        for r in &errors {
            let m: String = r.get("module");
            map.entry(m.clone())
                .or_insert_with(|| ModuleHealth::new(&m))
                .errors = r.get::<i64, _>("n");
        }
        for r in &skipped {
            let m: String = r.get("module");
            map.entry(m.clone())
                .or_insert_with(|| ModuleHealth::new(&m))
                .skipped = true;
        }
        for s in self.module_stats(scan_id).await? {
            let h = map
                .entry(s.module.clone())
                .or_insert_with(|| ModuleHealth::new(&s.module));
            h.handled = s.handled;
            h.busy_ms = s.busy_ms;
        }
        // "spiderfootplus" is the seeder, not a module; drop it from the health view.
        map.remove("spiderfootplus");
        Ok(map.into_values().collect())
    }

    pub async fn summary(&self, scan_id: Uuid) -> anyhow::Result<Vec<(String, i64)>> {
        let rows = db::query(
            "SELECT type, COUNT(*) AS n FROM event WHERE scan_id=? GROUP BY type ORDER BY n DESC",
        )
        .bind(scan_id.to_string())
        .fetch_all(&self.read)
        .await?;
        Ok(rows.iter().map(|r| (r.get("type"), r.get("n"))).collect())
    }

    pub async fn logs(&self, scan_id: Uuid, limit: i64) -> anyhow::Result<Vec<LogLine>> {
        let rows = db::query("SELECT * FROM scan_log WHERE scan_id=? ORDER BY at DESC LIMIT ?")
            .bind(scan_id.to_string())
            .bind(limit)
            .fetch_all(&self.read)
            .await?;
        Ok(rows
            .iter()
            .map(|r| LogLine {
                scan_id,
                at: DateTime::parse_from_rfc3339(&r.get::<String, _>("at"))
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now()),
                module: r.get("module"),
                level: r.get("level"),
                message: r.get("message"),
            })
            .collect())
    }

    /// Mark events of a scan as false positives, or clear the mark. Returns
    /// how many events changed. Ids that are not in the scan are ignored.
    pub async fn set_false_positive(
        &self,
        scan_id: Uuid,
        ids: &[Uuid],
        value: bool,
    ) -> anyhow::Result<u64> {
        let mut tx = self.pool.begin().await?;
        let mut changed = 0;
        for chunk in ids.chunks(INSERT_CHUNK) {
            let sql = format!(
                "UPDATE event SET false_positive=? WHERE scan_id=? AND type != 'ROOT'                  AND false_positive != ? AND id IN ({})",
                vec!["?"; chunk.len()].join(",")
            );
            let mut q = db::query(sql.as_str())
                .bind(value as i64)
                .bind(scan_id.to_string())
                .bind(value as i64);
            for id in chunk {
                q = q.bind(id.to_string());
            }
            changed += q.execute_in(&mut tx).await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    /// One stored event of a scan.
    pub async fn get_event(&self, scan_id: Uuid, id: Uuid) -> anyhow::Result<Option<Event>> {
        // The writer connection: the event may have been stored a moment ago.
        let row = db::query("SELECT * FROM event WHERE id=? AND scan_id=?")
            .bind(id.to_string())
            .bind(scan_id.to_string())
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(Self::row_to_event).transpose()
    }

    /// What routing an event needs, for every event of a scan, without the
    /// event data: `(id, type, module, hash)`.
    pub async fn event_index(
        &self,
        scan_id: Uuid,
    ) -> anyhow::Result<Vec<(Uuid, String, String, String)>> {
        let mut out = Vec::new();
        db::query("SELECT id, type, module, hash FROM event WHERE scan_id=?")
            .bind(scan_id.to_string())
            .fetch_each(&self.read, |r| {
                out.push((
                    Uuid::parse_str(&r.get::<String, _>("id"))?,
                    r.get("type"),
                    r.get("module"),
                    r.get("hash"),
                ));
                Ok(())
            })
            .await?;
        Ok(out)
    }

    /// Every event of a scan, for the correlation engine.
    pub async fn all_events(&self, scan_id: Uuid) -> anyhow::Result<Vec<Event>> {
        let sid = scan_id.to_string();
        let mut out = Vec::new();
        db::query("SELECT * FROM event WHERE scan_id=?")
            .bind(&sid)
            .fetch_each(&self.read, |r| {
                out.push(Self::row_to_event(&r)?);
                Ok(())
            })
            .await?;
        Ok(out)
    }

    pub async fn replace_correlations(
        &self,
        scan_id: Uuid,
        items: &[crate::correlation::Correlation],
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        db::query("DELETE FROM correlation WHERE scan_id=?")
            .bind(scan_id.to_string())
            .execute_in(&mut tx)
            .await?;
        for c in items {
            db::query("INSERT INTO correlation (id,scan_id,rule_id,rule_name,risk,title,event_ids) VALUES (?,?,?,?,?,?,?)")
                .bind(c.id.to_string())
                .bind(scan_id.to_string())
                .bind(&c.rule_id)
                .bind(&c.rule_name)
                .bind(&c.risk)
                .bind(&c.title)
                .bind(serde_json::to_string(&c.event_ids)?)
                .execute_in(&mut tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn correlations(
        &self,
        scan_id: Uuid,
    ) -> anyhow::Result<Vec<crate::correlation::Correlation>> {
        let rows = db::query(
            "SELECT * FROM correlation WHERE scan_id=? ORDER BY CASE risk WHEN 'HIGH' THEN 0 WHEN 'MEDIUM' THEN 1 WHEN 'LOW' THEN 2 ELSE 3 END, title",
        )
        .bind(scan_id.to_string())
        .fetch_all(&self.read)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(crate::correlation::Correlation {
                    id: Uuid::parse_str(&r.get::<String, _>("id"))?,
                    scan_id,
                    rule_id: r.get("rule_id"),
                    rule_name: r.get("rule_name"),
                    risk: r.get("risk"),
                    title: r.get("title"),
                    event_ids: serde_json::from_str(&r.get::<String, _>("event_ids"))
                        .unwrap_or_default(),
                })
            })
            .collect()
    }

    /// Render a whole scan (record + events + correlations) in one format.
    pub async fn export(
        &self,
        scan_id: Uuid,
        fmt: crate::export::Format,
    ) -> anyhow::Result<String> {
        let mut pieces = self.export_stream(scan_id, fmt);
        let mut out = String::new();
        while let Some(piece) = pieces.recv().await {
            out.push_str(&piece?);
        }
        Ok(out)
    }

    /// Render a whole scan in one format, a piece at a time: the scan is read
    /// from the database in pages and never held in memory whole. The pieces,
    /// joined, are the export. An error ends the stream.
    pub fn export_stream(
        &self,
        scan_id: Uuid,
        fmt: crate::export::Format,
    ) -> tokio::sync::mpsc::Receiver<anyhow::Result<String>> {
        crate::export::stream(self, scan_id, fmt)
    }

    /// Delete a scan and everything stored for it: its events, findings and
    /// module timings (by foreign key), and its log and options.
    pub async fn delete_scan(&self, id: Uuid) -> anyhow::Result<()> {
        let sid = id.to_string();
        let mut tx = self.pool.begin().await?;
        for table in ["scan_log", "scan_config"] {
            db::query(format!("DELETE FROM {table} WHERE scan_id=?"))
                .bind(&sid)
                .execute_in(&mut tx)
                .await?;
        }
        db::query("DELETE FROM scan WHERE id=?")
            .bind(&sid)
            .execute_in(&mut tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The ended scans created before `before` that retention would remove,
    /// oldest first. The newest `keep_per_target` scans of each target are
    /// never among them (whatever their age), so a target always keeps a
    /// scan to compare the next one with; nor is a scan that has not ended.
    pub async fn prunable(
        &self,
        before: DateTime<Utc>,
        keep_per_target: usize,
    ) -> anyhow::Result<Vec<ScanRecord>> {
        let rows = db::query(
            "SELECT * FROM (\
                SELECT s.*, ROW_NUMBER() OVER (PARTITION BY target ORDER BY created DESC, id) AS nth \
                FROM scan s\
             ) ranked WHERE nth > ? AND created < ? AND status IN ('FINISHED','ABORTED','FAILED') \
             ORDER BY created, id",
        )
        .bind(keep_per_target as i64)
        .bind(before.to_rfc3339())
        .fetch_all(&self.read)
        .await?;
        rows.iter().map(Self::row_to_scan).collect()
    }

    /// Delete what [`Store::prunable`] lists. Returns the scans removed.
    pub async fn prune(
        &self,
        before: DateTime<Utc>,
        keep_per_target: usize,
    ) -> anyhow::Result<Vec<ScanRecord>> {
        let gone = self.prunable(before, keep_per_target).await?;
        for rec in &gone {
            self.delete_scan(rec.id).await?;
        }
        Ok(gone)
    }

    /// The size of the database, in bytes (SQLite: its pages, the
    /// write-ahead log is not counted; PostgreSQL: the whole database).
    pub async fn size_bytes(&self) -> anyhow::Result<u64> {
        if self.pool.is_postgres() {
            let bytes: i64 = db::query("SELECT pg_database_size(current_database())")
                .fetch_one(&self.pool)
                .await?
                .first()?;
            return Ok(bytes.max(0) as u64);
        }
        let pages: i64 = db::query("PRAGMA page_count")
            .fetch_one(&self.pool)
            .await?
            .first()?;
        let page: i64 = db::query("PRAGMA page_size")
            .fetch_one(&self.pool)
            .await?
            .first()?;
        Ok((pages.max(0) as u64) * (page.max(0) as u64))
    }

    /// Give the space of deleted scans back to the disk. SQLite keeps freed
    /// pages for reuse otherwise, so the file never shrinks on its own. Needs
    /// free disk space of about the database's size, and fails while another
    /// process is writing to the database.
    ///
    /// On PostgreSQL the space is marked for reuse, which is what its own
    /// housekeeping does; the server decides when files shrink.
    pub async fn vacuum(&self) -> anyhow::Result<()> {
        self.pool.run("VACUUM").await?;
        if !self.pool.is_postgres() {
            let _ = self.pool.run("PRAGMA wal_checkpoint(TRUNCATE)").await;
        }
        Ok(())
    }

    fn row_to_event(r: &db::Row) -> anyhow::Result<Event> {
        Ok(Event {
            id: Uuid::parse_str(&r.get::<String, _>("id"))?,
            scan_id: Uuid::parse_str(&r.get::<String, _>("scan_id"))?,
            event_type: r.get("type"),
            data: r.get("data"),
            module: r.get("module"),
            source_id: r
                .get::<Option<String>, _>("source_id")
                .and_then(|s| Uuid::parse_str(&s).ok()),
            confidence: r.get::<i64, _>("confidence") as u8,
            visibility: r.get::<i64, _>("visibility") as u8,
            risk: r.get::<i64, _>("risk") as u8,
            generated: DateTime::parse_from_rfc3339(&r.get::<String, _>("generated"))
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now()),
            hash: r.get("hash"),
            on_target: r.get::<i64, _>("on_target") != 0,
            false_positive: r.get::<i64, _>("false_positive") != 0,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::ScanStatus;
    use crate::Event;

    async fn seed() -> (Store, Uuid) {
        let store = Store::open_for_tests().await.unwrap();
        let scan_id = Uuid::new_v4();
        store
            .create_scan(&ScanRecord {
                id: scan_id,
                name: "t".into(),
                target: "example.com".into(),
                target_kind: "domain".into(),
                status: ScanStatus::Running,
                modules: vec!["dns_resolve".into(), "crtsh".into(), "port_scan".into()],
                created: Utc::now(),
                started: None,
                ended: None,
                event_count: 0,
            })
            .await
            .unwrap();
        (store, scan_id)
    }

    /// Housekeeping, not a test: remove the schemas `open_for_tests` left on
    /// the PostgreSQL server named by `SPIDERFOOTPLUS_TEST_POSTGRES`.
    /// `cargo test -p spiderfootplus-core drop_test_schemas -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn drop_test_schemas() {
        let url = std::env::var("SPIDERFOOTPLUS_TEST_POSTGRES").expect("the server's URL");
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(PgConnectOptions::from_str(&url).unwrap())
            .await
            .unwrap();
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT schema_name::text FROM information_schema.schemata WHERE schema_name LIKE 'sfp\\_test\\_%'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        for name in &names {
            sqlx::raw_sql(&format!("DROP SCHEMA \"{name}\" CASCADE"))
                .execute(&pool)
                .await
                .unwrap();
        }
        println!("dropped {} schemas", names.len());
    }

    fn temp_db(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("sfp-store-{name}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("t.db")
    }

    #[tokio::test]
    async fn an_old_database_is_migrated_and_keeps_its_counts() {
        let path = temp_db("migrate");
        // A database as the previous release left it: no event_count column,
        // no user_version.
        {
            let opts = SqliteConnectOptions::from_str(&format!("sqlite://{}", path.display()))
                .unwrap()
                .create_if_missing(true);
            let pool = SqlitePoolOptions::new().connect_with(opts).await.unwrap();
            sqlx::raw_sql(SCHEMA).execute(&pool).await.unwrap();
            sqlx::raw_sql("CREATE INDEX event_scan ON event(scan_id)")
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO scan (id,name,target,target_kind,status,modules,created) VALUES \
                 ('11111111-1111-1111-1111-111111111111','t','example.com','domain','FINISHED','[]','2026-01-01T00:00:00+00:00')",
            )
            .execute(&pool)
            .await
            .unwrap();
            for i in 0..3 {
                sqlx::query(
                    "INSERT INTO event (id,scan_id,type,data,module,confidence,visibility,risk,generated,hash) VALUES \
                     (?, '11111111-1111-1111-1111-111111111111','IP_ADDRESS',?,'m',100,100,0,'2026-01-01T00:00:00+00:00',?)",
                )
                .bind(Uuid::new_v4().to_string())
                .bind(format!("192.0.2.{i}"))
                .bind(format!("h{i}"))
                .execute(&pool)
                .await
                .unwrap();
            }
            pool.close().await;
        }
        let store = Store::open(&path).await.unwrap();
        let scans = store.list_scans().await.unwrap();
        assert_eq!(scans.len(), 1);
        assert_eq!(scans[0].event_count, 3);
        let version: i64 = db::query("PRAGMA user_version")
            .fetch_one(&store.pool)
            .await
            .unwrap()
            .first()
            .unwrap();
        assert_eq!(version, MIGRATIONS.len() as i64);
        let old_index =
            db::query("SELECT name FROM sqlite_master WHERE type='index' AND name='event_scan'")
                .fetch_optional(&store.pool)
                .await
                .unwrap();
        assert!(old_index.is_none());
        drop(store);
        // Opening again runs nothing twice.
        let store = Store::open(&path).await.unwrap();
        assert_eq!(store.list_scans().await.unwrap()[0].event_count, 3);
    }

    #[tokio::test]
    async fn a_scan_whose_process_died_is_closed_and_a_live_one_is_left_alone() {
        let (store, dead) = seed().await;
        let root = Event::root(dead, "example.com");
        store.insert_events(&[root]).await.unwrap();
        // Last heard from ten minutes ago.
        let then = (Utc::now() - chrono::Duration::minutes(10)).to_rfc3339();
        db::query("UPDATE scan SET heartbeat = ? WHERE id = ?")
            .bind(&then)
            .bind(dead.to_string())
            .execute(&store.pool)
            .await
            .unwrap();
        // A second scan that is running now.
        let live = Uuid::new_v4();
        store
            .create_scan(&ScanRecord {
                id: live,
                name: "live".into(),
                target: "example.org".into(),
                target_kind: "domain".into(),
                status: ScanStatus::Running,
                modules: vec![],
                created: Utc::now() - chrono::Duration::hours(3),
                started: None,
                ended: None,
                event_count: 0,
            })
            .await
            .unwrap();
        store.heartbeat(live).await.unwrap();

        let closed = store.recover_interrupted().await.unwrap();
        assert_eq!(closed, vec![dead]);
        let rec = store.get_scan(dead).await.unwrap().unwrap();
        assert_eq!(rec.status, ScanStatus::Aborted);
        // It ended when it was last heard from, not now.
        assert_eq!(rec.ended.map(|d| d.to_rfc3339()), Some(then));
        let logs = store.logs(dead, 10).await.unwrap();
        assert!(logs.iter().any(|l| l.message.contains("resume")));
        assert_eq!(
            store.get_scan(live).await.unwrap().unwrap().status,
            ScanStatus::Running
        );
        // Nothing left to close.
        assert!(store.recover_interrupted().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn events_page_by_cursor_and_filter_by_text() {
        let (store, scan) = seed().await;
        let root = Event::root(scan, "example.com");
        let mut evs = vec![root.clone()];
        for i in 0..25 {
            let ip = format!("10.0.0.{i}");
            evs.push(Event::new(scan, "IP_ADDRESS", ip, "m", Some(&root)));
        }
        for h in ["a", "b", "c"] {
            let name = format!("{h}.example.com");
            evs.push(Event::new(scan, "INTERNET_NAME", name, "m", Some(&root)));
        }
        store.insert_events(&evs).await.unwrap();

        // Paging by cursor visits every event once.
        let all = EventFilter {
            with_root: true,
            ..Default::default()
        };
        let (mut after, mut seen) = (None, Vec::new());
        loop {
            let page = store.events_after(scan, &all, after, 10).await.unwrap();
            let Some(last) = page.last() else { break };
            after = Some(last.id);
            seen.extend(page.iter().map(|e| e.id));
        }
        assert_eq!(seen.len(), 29);
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), 29);
        // A cursor from another scan is an error, not an empty page.
        assert!(store
            .events_after(scan, &all, Some(Uuid::new_v4()), 10)
            .await
            .is_err());

        // Text is matched as typed, in either case; ROOT is left out by default.
        let names = EventFilter {
            types: Some("internet_name"),
            contains: Some("EXAMPLE"),
            with_root: false,
        };
        assert_eq!(store.count_events(scan, &names).await.unwrap(), 3);
        assert_eq!(
            store.find_events(scan, &names, 2, 2).await.unwrap().len(),
            1
        );
        let wildcard = EventFilter {
            contains: Some("10.0.0._"),
            ..Default::default()
        };
        assert_eq!(store.count_events(scan, &wildcard).await.unwrap(), 0);
        assert_eq!(
            store
                .count_events(scan, &EventFilter::default())
                .await
                .unwrap(),
            28
        );

        let picked = [evs[1].id, evs[27].id, Uuid::new_v4()];
        assert_eq!(store.events_by_ids(scan, &picked).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn deleting_a_scan_removes_its_log_and_options() {
        let (store, scan) = seed().await;
        store.log(scan, "m", "INFO", "hello").await.unwrap();
        let mut opts = crate::config::ModuleOptions::new();
        opts.insert("k".into(), "v".into());
        store.save_config(scan, "m", &opts).await.unwrap();
        store.delete_scan(scan).await.unwrap();
        for table in ["scan_log", "scan_config", "event", "scan"] {
            let left: i64 = db::query(format!("SELECT COUNT(*) FROM {table}"))
                .fetch_one(&store.pool)
                .await
                .unwrap()
                .first()
                .unwrap();
            assert_eq!(left, 0, "{table}");
        }
    }

    #[tokio::test]
    async fn prune_keeps_the_newest_scan_of_each_target_and_unfinished_ones() {
        let store = Store::open_for_tests().await.unwrap();
        let mk = |target: &str, days: i64, status: ScanStatus| ScanRecord {
            id: Uuid::new_v4(),
            name: "t".into(),
            target: target.into(),
            target_kind: "domain".into(),
            status,
            modules: vec![],
            created: Utc::now() - chrono::Duration::days(days),
            started: None,
            ended: None,
            event_count: 0,
        };
        let old = mk("example.com", 90, ScanStatus::Finished);
        let older = mk("example.com", 120, ScanStatus::Aborted);
        let recent = mk("example.com", 2, ScanStatus::Finished);
        // The only scan of its target, however old.
        let only = mk("example.org", 400, ScanStatus::Finished);
        // Old but not ended (its process may still be writing to it).
        let unfinished = mk("example.net", 50, ScanStatus::Running);
        let second = mk("example.net", 60, ScanStatus::Finished);
        for r in [&old, &older, &recent, &only, &unfinished, &second] {
            store.create_scan(r).await.unwrap();
        }
        let cutoff = Utc::now() - chrono::Duration::days(30);
        let listed = store.prunable(cutoff, 1).await.unwrap();
        let ids: Vec<Uuid> = listed.iter().map(|r| r.id).collect();
        // Oldest first.
        assert_eq!(ids, vec![older.id, old.id, second.id]);
        assert_eq!(store.count_scans().await.unwrap(), 6);
        let gone = store.prune(cutoff, 1).await.unwrap();
        assert_eq!(gone.len(), 3);
        assert_eq!(store.count_scans().await.unwrap(), 3);
        let page = store.list_scans_page(2, 0).await.unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].id, recent.id);
        assert!(store.size_bytes().await.unwrap() > 0);
        // Keeping nothing per target still spares what has not ended.
        let gone = store.prune(Utc::now(), 0).await.unwrap();
        assert_eq!(gone.len(), 2);
        assert_eq!(store.list_scans().await.unwrap()[0].id, unfinished.id);
    }

    #[tokio::test]
    async fn event_counts_follow_inserts_and_ignore_duplicates() {
        let (store, scan) = seed().await;
        let root = Event::root(scan, "example.com");
        let evs: Vec<Event> = (0..900)
            .map(|i| {
                Event::new(
                    scan,
                    "IP_ADDRESS",
                    format!("10.0.{}.{}", i / 256, i % 256),
                    "m",
                    Some(&root),
                )
            })
            .collect();
        assert_eq!(store.insert_events(&evs).await.unwrap(), 900);
        // Same hashes again: nothing new.
        assert_eq!(store.insert_events(&evs[..10]).await.unwrap(), 0);
        let rec = store.get_scan(scan).await.unwrap().unwrap();
        assert_eq!(rec.event_count, 900);
        assert_eq!(store.all_events(scan).await.unwrap().len(), 900);
    }

    #[tokio::test]
    async fn previous_scan_is_the_latest_earlier_scan_of_the_target() {
        let store = Store::open_for_tests().await.unwrap();
        let mk = |target: &str, mins: i64| ScanRecord {
            id: Uuid::new_v4(),
            name: "t".into(),
            target: target.into(),
            target_kind: "domain".into(),
            status: ScanStatus::Finished,
            modules: vec![],
            created: Utc::now() - chrono::Duration::minutes(mins),
            started: None,
            ended: None,
            event_count: 0,
        };
        let (a, b, other, c) = (
            mk("example.com", 30),
            mk("example.com", 20),
            mk("example.org", 15),
            mk("example.com", 10),
        );
        for r in [&a, &b, &other, &c] {
            store.create_scan(r).await.unwrap();
        }
        assert_eq!(store.previous_scan(c.id).await.unwrap(), Some(b.id));
        assert_eq!(store.previous_scan(b.id).await.unwrap(), Some(a.id));
        assert_eq!(store.previous_scan(a.id).await.unwrap(), None);
    }

    #[tokio::test]
    async fn module_health_counts_events_errors_and_skips() {
        let (store, scan) = seed().await;
        let root = Event::root(scan, "example.com");
        let a = Event::new(scan, "IP_ADDRESS", "1.1.1.1", "dns_resolve", Some(&root));
        let b = Event::new(scan, "IP_ADDRESS", "1.1.1.2", "dns_resolve", Some(&root));
        store.insert_events(&[root, a, b]).await.unwrap();
        store
            .log(scan, "dns_resolve", "ERROR", "boom on 1.1.1.2")
            .await
            .unwrap();
        store
            .log(scan, "crtsh", "WARN", "module crtsh skipped: no api key")
            .await
            .unwrap();

        let health = store.module_health(scan).await.unwrap();
        // spiderfootplus seeder is excluded.
        assert!(health.iter().all(|h| h.module != "spiderfootplus"));
        let dns = health.iter().find(|h| h.module == "dns_resolve").unwrap();
        assert_eq!(dns.events, 2);
        assert_eq!(dns.errors, 1);
        assert!(!dns.ok());
        let crt = health.iter().find(|h| h.module == "crtsh").unwrap();
        assert!(crt.skipped);
        assert!(!crt.ok());
    }
}
