//! SQLite storage. Schema mirrors the legacy tables closely enough that
//! exports and correlation rules translate. The database runs in WAL mode
//! with one writer connection (writes queue in order instead of retrying
//! against SQLite's lock) and a pool of read-only connections that never
//! wait on it. Events are inserted in multi-row batches, and each scan keeps
//! its event count so listing scans does not count rows.

use crate::event::Event;
use crate::scan::ScanStatus;
use chrono::{DateTime, Utc};
use futures::TryStreamExt;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool};
use std::borrow::Borrow;
use std::path::Path;
use std::str::FromStr;
use uuid::Uuid;

mod admin;
pub use admin::{ApiToken, MonitorRun};

/// A time as RFC 3339 (UTC), for crates that do not use chrono themselves.
pub fn rfc3339(t: std::time::SystemTime) -> String {
    DateTime::<Utc>::from(t).to_rfc3339()
}

#[derive(Clone)]
pub struct Store {
    /// The single writer connection (also used for reads that must see the
    /// latest write, and for every query on an in-memory database).
    pub(crate) pool: SqlitePool,
    /// Read-only connections.
    pub(crate) read: SqlitePool,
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
];

/// Rows per multi-row INSERT (12 values each, well under SQLite's limit).
const INSERT_CHUNK: usize = 400;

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
    pub async fn open(path: &Path) -> anyhow::Result<Self> {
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
        Ok(Self { pool, read })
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
        Ok(Self {
            read: pool.clone(),
            pool,
        })
    }

    pub async fn create_scan(&self, rec: &ScanRecord) -> anyhow::Result<()> {
        sqlx::query(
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
        sqlx::query("UPDATE scan SET event_count = ? WHERE id = ?")
            .bind(count)
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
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
        let mut query = sqlx::query(q).bind(status.as_str());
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
                let mut q: QueryBuilder<Sqlite> = QueryBuilder::new(
                    "INSERT OR IGNORE INTO event (id,scan_id,type,data,module,source_id,confidence,visibility,risk,generated,hash,on_target) ",
                );
                q.push_values(chunk, |mut b, e| {
                    b.push_bind(e.id.to_string())
                        .push_bind(e.scan_id.to_string())
                        .push_bind(e.event_type.as_str())
                        .push_bind(e.data.as_str())
                        .push_bind(e.module.as_str())
                        .push_bind(e.source_id.map(|s| s.to_string()))
                        .push_bind(e.confidence as i64)
                        .push_bind(e.visibility as i64)
                        .push_bind(e.risk as i64)
                        .push_bind(e.generated.to_rfc3339())
                        .push_bind(e.hash.as_str())
                        .push_bind(e.on_target as i64);
                });
                n += q.build().execute(&mut *tx).await?.rows_affected();
            }
            if n > 0 {
                sqlx::query("UPDATE scan SET event_count = event_count + ? WHERE id = ?")
                    .bind(n as i64)
                    .bind(scan.to_string())
                    .execute(&mut *tx)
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
            let mut q: QueryBuilder<Sqlite> =
                QueryBuilder::new("INSERT INTO scan_log (scan_id,at,module,level,message) ");
            q.push_values(chunk, |mut b, (module, level, message)| {
                b.push_bind(sid.as_str())
                    .push_bind(at.as_str())
                    .push_bind(module.as_str())
                    .push_bind(level.as_str())
                    .push_bind(message.as_str());
            });
            q.build().execute(&mut *tx).await?;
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
        let mut tx = self.pool.begin().await?;
        for s in stats {
            sqlx::query(
                "INSERT INTO module_stat (scan_id,module,handled,errors,busy_ms,slowest_ms) VALUES (?,?,?,?,?,?) \
                 ON CONFLICT(scan_id,module) DO UPDATE SET handled=handled+excluded.handled, errors=errors+excluded.errors, \
                 busy_ms=busy_ms+excluded.busy_ms, slowest_ms=MAX(slowest_ms, excluded.slowest_ms)",
            )
            .bind(&sid)
            .bind(&s.module)
            .bind(s.handled as i64)
            .bind(s.errors as i64)
            .bind(s.busy_ms as i64)
            .bind(s.slowest_ms as i64)
            .execute(&mut *tx)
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
        let rows = sqlx::query(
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
        sqlx::query("INSERT INTO scan_log (scan_id,at,module,level,message) VALUES (?,?,?,?,?)")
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
            sqlx::query(
                "INSERT OR REPLACE INTO scan_config (scan_id,module,key,value) VALUES (?,?,?,?)",
            )
            .bind(scan_id.to_string())
            .bind(module)
            .bind(k)
            .bind(v)
            .execute(&mut *tx)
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
        let rows = sqlx::query("SELECT key, value FROM scan_config WHERE scan_id=? AND module=?")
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
        let rows = sqlx::query("SELECT * FROM scan ORDER BY created DESC")
            .fetch_all(&self.read)
            .await?;
        rows.iter().map(Self::row_to_scan).collect()
    }

    pub async fn get_scan(&self, id: Uuid) -> anyhow::Result<Option<ScanRecord>> {
        let row = sqlx::query("SELECT * FROM scan WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&self.read)
            .await?;
        row.as_ref().map(Self::row_to_scan).transpose()
    }

    /// The most recent scan of the same target created before `id`.
    pub async fn previous_scan(&self, id: Uuid) -> anyhow::Result<Option<Uuid>> {
        let prev: Option<String> = sqlx::query_scalar(
            "SELECT p.id FROM scan s JOIN scan p ON p.target = s.target AND p.created < s.created \
             WHERE s.id = ? AND p.id != s.id ORDER BY p.created DESC LIMIT 1",
        )
        .bind(id.to_string())
        .fetch_optional(&self.read)
        .await?;
        Ok(prev.and_then(|s| Uuid::parse_str(&s).ok()))
    }

    fn row_to_scan(r: &sqlx::sqlite::SqliteRow) -> anyhow::Result<ScanRecord> {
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
        // `event_type` may name several types, comma-separated ("A,B,C").
        let types: Vec<String> = event_type
            .unwrap_or("")
            .split(',')
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect();
        let rows = if types.is_empty() {
            sqlx::query("SELECT * FROM event WHERE scan_id=? ORDER BY generated LIMIT ? OFFSET ?")
                .bind(scan_id.to_string())
                .bind(limit)
                .bind(offset)
                .fetch_all(&self.read)
                .await?
        } else {
            let placeholders = vec!["?"; types.len()].join(",");
            let sql = format!(
                "SELECT * FROM event WHERE scan_id=? AND type IN ({placeholders}) ORDER BY generated LIMIT ? OFFSET ?"
            );
            let mut q = sqlx::query(&sql).bind(scan_id.to_string());
            for ty in &types {
                q = q.bind(ty);
            }
            q.bind(limit).bind(offset).fetch_all(&self.read).await?
        };
        rows.iter().map(Self::row_to_event).collect()
    }

    /// Counts per event type for a scan, for the summary view.
    /// Per-module outcome for a finished (or running) scan: how many events it
    /// produced, how many handler errors it logged, and whether it opted out at
    /// setup. Lets the CLI show that a module failed instead of a bare "finished".
    pub async fn module_health(&self, scan_id: Uuid) -> anyhow::Result<Vec<ModuleHealth>> {
        let sid = scan_id.to_string();
        let events =
            sqlx::query("SELECT module, COUNT(*) AS n FROM event WHERE scan_id=? GROUP BY module")
                .bind(&sid)
                .fetch_all(&self.read)
                .await?;
        let errors = sqlx::query(
            "SELECT module, COUNT(*) AS n FROM scan_log WHERE scan_id=? AND level='ERROR' GROUP BY module",
        )
        .bind(&sid)
        .fetch_all(&self.read)
        .await?;
        let skipped = sqlx::query(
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
        let rows = sqlx::query(
            "SELECT type, COUNT(*) AS n FROM event WHERE scan_id=? GROUP BY type ORDER BY n DESC",
        )
        .bind(scan_id.to_string())
        .fetch_all(&self.read)
        .await?;
        Ok(rows.iter().map(|r| (r.get("type"), r.get("n"))).collect())
    }

    pub async fn logs(&self, scan_id: Uuid, limit: i64) -> anyhow::Result<Vec<LogLine>> {
        let rows = sqlx::query("SELECT * FROM scan_log WHERE scan_id=? ORDER BY at DESC LIMIT ?")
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

    /// Every event of a scan, for the correlation engine.
    pub async fn all_events(&self, scan_id: Uuid) -> anyhow::Result<Vec<Event>> {
        let sid = scan_id.to_string();
        let mut rows = sqlx::query("SELECT * FROM event WHERE scan_id=?")
            .bind(&sid)
            .fetch(&self.read);
        let mut out = Vec::new();
        while let Some(r) = rows.try_next().await? {
            out.push(Self::row_to_event(&r)?);
        }
        Ok(out)
    }

    pub async fn replace_correlations(
        &self,
        scan_id: Uuid,
        items: &[crate::correlation::Correlation],
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM correlation WHERE scan_id=?")
            .bind(scan_id.to_string())
            .execute(&mut *tx)
            .await?;
        for c in items {
            sqlx::query("INSERT INTO correlation (id,scan_id,rule_id,rule_name,risk,title,event_ids) VALUES (?,?,?,?,?,?,?)")
                .bind(c.id.to_string())
                .bind(scan_id.to_string())
                .bind(&c.rule_id)
                .bind(&c.rule_name)
                .bind(&c.risk)
                .bind(&c.title)
                .bind(serde_json::to_string(&c.event_ids)?)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn correlations(
        &self,
        scan_id: Uuid,
    ) -> anyhow::Result<Vec<crate::correlation::Correlation>> {
        let rows = sqlx::query(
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
        let rec = self
            .get_scan(scan_id)
            .await?
            .ok_or_else(|| anyhow::anyhow!("no such scan"))?;
        let events = self.all_events(scan_id).await?;
        let correlations = self.correlations(scan_id).await?;
        Ok(crate::export::render(fmt, &rec, &events, &correlations))
    }

    pub async fn delete_scan(&self, id: Uuid) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM scan WHERE id=?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    fn row_to_event(r: &sqlx::sqlite::SqliteRow) -> anyhow::Result<Event> {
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
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::ScanStatus;
    use crate::Event;

    async fn seed() -> (Store, Uuid) {
        let store = Store::open_memory().await.unwrap();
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
        let version: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert_eq!(version, MIGRATIONS.len() as i64);
        let old_index: Option<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_master WHERE type='index' AND name='event_scan'",
        )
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
        let store = Store::open_memory().await.unwrap();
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
