//! Read a SpiderFoot database (`spiderfoot.db`) and copy its scans and saved
//! API keys into this project's store and key store.
//!
//! The file is SpiderFoot's own SQLite database and is only ever read. It is
//! not this project's store, so its queries are plain SQLite and do not go
//! through `store/db.rs`.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use chrono::{DateTime, TimeZone, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool, SqlitePoolOptions, SqliteRow};
use sqlx::Row;
use uuid::Uuid;

use crate::store::ScanRecord;
use crate::{Event, Keystore, ScanStatus, Store, Target};

/// Events are read from the file and written to the store this many at a time.
const PAGE: usize = 2000;

/// An open SpiderFoot database.
pub struct SpiderfootDb {
    pool: SqlitePool,
}

/// One scan as SpiderFoot recorded it.
#[derive(Debug, Clone, Serialize)]
pub struct SourceScan {
    /// SpiderFoot's scan ID (`A1B2C3D4`).
    pub guid: String,
    pub name: String,
    pub target: String,
    /// SpiderFoot's own status word: `FINISHED`, `ABORTED`, `ERROR-FAILED`, ...
    pub status: String,
    pub created: Option<DateTime<Utc>>,
    pub started: Option<DateTime<Utc>>,
    pub ended: Option<DateTime<Utc>>,
    /// Rows SpiderFoot stored for the scan, its ROOT row included.
    pub events: i64,
    #[serde(skip)]
    created_ms: i64,
}

impl SourceScan {
    /// The ID the scan has (or will have) in this store. It is worked out from
    /// SpiderFoot's ID and creation time, so importing a file twice finds the
    /// first copy instead of making a second.
    pub fn scan_id(&self) -> Uuid {
        let mut h = Sha256::new();
        h.update(b"spiderfoot-scan\x1f");
        h.update(self.guid.as_bytes());
        h.update(b"\x1f");
        h.update(self.created_ms.to_string().as_bytes());
        let digest = h.finalize();
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        uuid::Builder::from_random_bytes(bytes).into_uuid()
    }
}

/// What importing one scan did.
#[derive(Debug, Clone, Serialize)]
pub struct Imported {
    pub scan_id: Uuid,
    /// Events now stored for the scan, its ROOT event included.
    pub events: usize,
    /// Rows that repeated an event already taken (same type and data) and
    /// were merged into it. SpiderFoot keeps one row per module that found a
    /// thing; this store keeps the thing once.
    pub merged: usize,
    pub false_positives: usize,
    /// Findings this project's correlation rules made of the events.
    pub findings: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum Outcome {
    Imported(Imported),
    /// The scan was imported before; nothing was changed.
    AlreadyImported {
        scan_id: Uuid,
    },
}

/// API keys saved in SpiderFoot's settings.
#[derive(Debug, Clone, Default)]
pub struct SavedKeys {
    /// `(module without sfp_, key)` for every module with a non-empty `api_key`.
    pub keys: Vec<(String, String)>,
    /// `module:option` of other key-like settings (`censys_api_key_uid`, ...)
    /// that have no single-key equivalent here. Names only.
    pub other: Vec<String>,
}

/// What [`store_keys`] did, by key name. Never the keys.
#[derive(Debug, Clone, Default, Serialize)]
pub struct KeyReport {
    pub stored: Vec<String>,
    /// Already had a key here; left as it was.
    pub kept: Vec<String>,
    /// Not copied: a multi-part credential, or a name the key store reserves.
    pub not_imported: Vec<String>,
}

struct Link {
    id: Uuid,
    on_target: bool,
}

struct SourceRow {
    hash: String,
    event_type: String,
    module: String,
    data: String,
    source: String,
    generated: Option<DateTime<Utc>>,
    confidence: u8,
    visibility: u8,
    risk: u8,
    false_positive: bool,
}

impl SpiderfootDb {
    /// Where SpiderFoot 4 keeps its database: `~/.spiderfoot/spiderfoot.db`.
    pub fn default_path() -> Option<PathBuf> {
        directories::UserDirs::new().map(|d| d.home_dir().join(".spiderfoot").join("spiderfoot.db"))
    }

    /// Open `path` read-only and check it is a SpiderFoot database.
    pub async fn open(path: &Path) -> anyhow::Result<Self> {
        if !path.is_file() {
            bail!("{} is not a file", path.display());
        }
        // SpiderFoot keeps its database in WAL mode, and an ordinary open of
        // one, even read-only, leaves `-shm` and `-wal` files beside it. Read
        // as an immutable file, nothing is created. Only when SpiderFoot left
        // a write-ahead log with rows in it (it is running, or was killed) is
        // the log read too, through the side files that are already there.
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        let pending = std::fs::metadata(&wal)
            .map(|m| m.len() > 0)
            .unwrap_or(false);
        let opts = SqliteConnectOptions::new()
            .filename(path)
            .read_only(true)
            .immutable(!pending);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(opts)
            .await
            .with_context(|| format!("could not open {} as an SQLite database", path.display()))?;
        let found = sqlx::query(
            "SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' \
             AND name IN ('tbl_scan_instance','tbl_scan_results')",
        )
        .fetch_one(&pool)
        .await
        .with_context(|| format!("could not read {}", path.display()))?
        .try_get::<i64, _>("n")?;
        if found != 2 {
            bail!(
                "{} is not a SpiderFoot database (it has no tbl_scan_instance and tbl_scan_results tables)",
                path.display()
            );
        }
        Ok(Self { pool })
    }

    /// Every scan in the file, oldest first.
    pub async fn scans(&self) -> anyhow::Result<Vec<SourceScan>> {
        // SpiderFoot writes Python floats into these INT columns, so each is
        // cast before it is read.
        let rows = sqlx::query(
            "SELECT CAST(i.guid AS TEXT) AS guid, CAST(i.name AS TEXT) AS name, \
                    CAST(i.seed_target AS TEXT) AS target, CAST(i.status AS TEXT) AS status, \
                    COALESCE(CAST(i.created AS INTEGER), 0) AS created, \
                    COALESCE(CAST(i.started AS INTEGER), 0) AS started, \
                    COALESCE(CAST(i.ended AS INTEGER), 0) AS ended, \
                    (SELECT COUNT(*) FROM tbl_scan_results r WHERE r.scan_instance_id = i.guid) AS events \
             FROM tbl_scan_instance i ORDER BY i.created, i.guid",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                let created_ms: i64 = r.try_get("created")?;
                Ok(SourceScan {
                    guid: text(r, "guid")?,
                    name: text(r, "name")?,
                    target: text(r, "target")?,
                    status: text(r, "status")?,
                    created: from_millis(created_ms),
                    started: from_millis(r.try_get("started")?),
                    ended: from_millis(r.try_get("ended")?),
                    events: r.try_get("events")?,
                    created_ms,
                })
            })
            .collect()
    }

    /// Copy one scan into `store`: the scan record, its events with their
    /// links back to the target, and the false-positive marks. Findings are
    /// then worked out by this project's correlation rules; SpiderFoot's own
    /// correlation results are not copied.
    pub async fn import_scan(&self, scan: &SourceScan, store: &Store) -> anyhow::Result<Outcome> {
        let scan_id = scan.scan_id();
        if store.get_scan(scan_id).await?.is_some() {
            return Ok(Outcome::AlreadyImported { scan_id });
        }
        match self.copy_scan(scan, scan_id, store).await {
            Ok(done) => Ok(Outcome::Imported(done)),
            Err(e) => {
                // Leave no half-copied scan behind: a later import would take
                // it for the whole thing.
                let _ = store.delete_scan(scan_id).await;
                Err(e.context(format!("importing SpiderFoot scan {}", scan.guid)))
            }
        }
    }

    async fn copy_scan(
        &self,
        scan: &SourceScan,
        scan_id: Uuid,
        store: &Store,
    ) -> anyhow::Result<Imported> {
        // The target as a scan here would store it: read by kind, without the
        // quotes SpiderFoot wants round a name. One that cannot be read as
        // any kind is kept as written.
        let (target, target_kind) =
            match Target::parse(&scan.target).or_else(|| Target::suggest(&scan.target)) {
                Some(t) => (t.value, format!("{:?}", t.kind).to_lowercase()),
                None => (scan.target.trim().to_string(), "domain".to_string()),
            };
        let created = scan.created.or(scan.started).unwrap_or_else(Utc::now);
        let status = match scan.status.as_str() {
            "FINISHED" => ScanStatus::Finished,
            "ERROR-FAILED" => ScanStatus::Failed,
            // ABORTED, ABORT-REQUESTED, or a scan that was still running when
            // SpiderFoot last wrote the file: it is not running here.
            _ => ScanStatus::Aborted,
        };
        store
            .create_scan(&ScanRecord {
                id: scan_id,
                name: if scan.name.trim().is_empty() {
                    target.clone()
                } else {
                    scan.name.clone()
                },
                target: target.clone(),
                target_kind,
                status,
                // Known once the events are in: see below.
                modules: Vec::new(),
                created,
                started: scan.started,
                ended: scan.ended.or(scan.started).or(Some(created)),
                event_count: 0,
            })
            .await?;

        let mut root = Event::root(scan_id, &target);
        root.generated = scan.started.unwrap_or(created);
        // SpiderFoot's hash of each row -> the event it became here.
        let mut links: HashMap<String, Link> = HashMap::new();
        links.insert(
            "ROOT".into(),
            Link {
                id: root.id,
                on_target: root.on_target,
            },
        );
        // This store's hash -> the event that holds it, to merge repeats.
        let mut taken: HashMap<String, Uuid> = HashMap::new();
        taken.insert(root.hash.clone(), root.id);

        // The modules whose rows became events. SpiderFoot also saves the
        // list it enabled, some two hundred names for a use case, most of
        // which find nothing without a key; a scan here lists what took part.
        // The seed rows carry "SpiderFoot UI", which is not a module.
        let mut modules: BTreeSet<String> = BTreeSet::new();
        let mut took_part = |e: &Event| {
            if e.module.starts_with("sfp_") && !e.module.starts_with("sfp__") {
                modules.insert(e.module.clone());
            }
        };

        let mut batch: Vec<Event> = vec![root];
        let mut waiting: Vec<SourceRow> = Vec::new();
        let mut false_positives: Vec<Uuid> = Vec::new();
        let (mut stored, mut merged) = (0usize, 0usize);
        let mut after = 0i64;
        loop {
            let rows = sqlx::query(
                "SELECT rowid AS rid, CAST(hash AS TEXT) AS hash, CAST(type AS TEXT) AS type, \
                        CAST(module AS TEXT) AS module, CAST(data AS TEXT) AS data, \
                        CAST(source_event_hash AS TEXT) AS source, \
                        CAST(generated * 1000 AS INTEGER) AS generated, \
                        CAST(confidence AS INTEGER) AS confidence, \
                        CAST(visibility AS INTEGER) AS visibility, \
                        CAST(risk AS INTEGER) AS risk, \
                        CAST(false_positive AS INTEGER) AS false_positive \
                 FROM tbl_scan_results WHERE scan_instance_id = ? AND rowid > ? \
                 ORDER BY rowid LIMIT ?",
            )
            .bind(&scan.guid)
            .bind(after)
            .bind(PAGE as i64)
            .fetch_all(&self.pool)
            .await?;
            if rows.is_empty() {
                break;
            }
            for r in &rows {
                after = r.try_get("rid")?;
                let row = source_row(r)?;
                if row.event_type == "ROOT" {
                    continue;
                }
                match place(row, scan_id, &mut links, &mut taken) {
                    Placed::New(e, fp) => {
                        if fp {
                            false_positives.push(e.id);
                        }
                        took_part(&e);
                        batch.push(e);
                    }
                    Placed::Repeat(id, fp) => {
                        merged += 1;
                        if fp {
                            false_positives.push(id);
                        }
                    }
                    Placed::NoParentYet(row) => waiting.push(row),
                }
            }
            if batch.len() >= PAGE {
                stored += store.insert_events(&batch).await?;
                batch.clear();
            }
        }
        // Rows stored before the row they came from, then rows whose source
        // is not in the file at all: those hang off the target.
        loop {
            let before = waiting.len();
            let mut still = Vec::new();
            for row in waiting {
                match place(row, scan_id, &mut links, &mut taken) {
                    Placed::New(e, fp) => {
                        if fp {
                            false_positives.push(e.id);
                        }
                        took_part(&e);
                        batch.push(e);
                    }
                    Placed::Repeat(id, fp) => {
                        merged += 1;
                        if fp {
                            false_positives.push(id);
                        }
                    }
                    Placed::NoParentYet(row) => still.push(row),
                }
            }
            waiting = still;
            if waiting.is_empty() {
                break;
            }
            if waiting.len() == before {
                for row in &mut waiting {
                    row.source = "ROOT".into();
                }
            }
        }
        stored += store.insert_events(&batch).await?;
        store
            .set_modules(scan_id, &modules.into_iter().collect::<Vec<_>>())
            .await?;

        false_positives.sort();
        false_positives.dedup();
        let marked = store
            .set_false_positive(scan_id, &false_positives, true)
            .await? as usize;

        let found = crate::correlation::correlate_scan(store, scan_id).await?;
        store.replace_correlations(scan_id, &found).await?;
        Ok(Imported {
            scan_id,
            events: stored,
            merged,
            false_positives: marked,
            findings: found.len(),
        })
    }

    /// The API keys saved in SpiderFoot's settings. A file from before
    /// SpiderFoot kept settings in the database has none.
    pub async fn saved_keys(&self) -> anyhow::Result<SavedKeys> {
        // Only a missing table means "no settings"; any other error (a locked
        // or damaged file) is reported, not taken for an empty key list.
        let has_config: i64 = sqlx::query(
            "SELECT COUNT(*) AS n FROM sqlite_master WHERE type='table' AND name='tbl_config'",
        )
        .fetch_one(&self.pool)
        .await?
        .try_get("n")?;
        if has_config == 0 {
            return Ok(SavedKeys::default());
        }
        let rows = sqlx::query(
            "SELECT CAST(scope AS TEXT) AS scope, CAST(opt AS TEXT) AS opt, CAST(val AS TEXT) AS val \
             FROM tbl_config WHERE opt LIKE '%api_key%' AND val IS NOT NULL AND val != '' \
             ORDER BY scope, opt",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = SavedKeys::default();
        for r in &rows {
            let (scope, opt, val) = (text(r, "scope")?, text(r, "opt")?, text(r, "val")?);
            if val.trim().is_empty() {
                continue;
            }
            if opt == "api_key" {
                let module = scope.strip_prefix("sfp_").unwrap_or(&scope).to_lowercase();
                out.keys.push((module, val.trim().to_string()));
            } else {
                out.other.push(format!("{scope}:{opt}"));
            }
        }
        Ok(out)
    }
}

/// Put SpiderFoot's saved keys in the key store. A module that already has a
/// key here keeps it.
pub fn store_keys(keystore: &mut Keystore, saved: &SavedKeys) -> anyhow::Result<KeyReport> {
    let mut report = KeyReport {
        not_imported: saved.other.clone(),
        ..KeyReport::default()
    };
    for (module, key) in &saved.keys {
        if crate::keystore::is_reserved(module) {
            report.not_imported.push(module.clone());
        } else if keystore.contains(module) {
            report.kept.push(module.clone());
        } else {
            keystore.set(module, key)?;
            report.stored.push(module.clone());
        }
    }
    Ok(report)
}

enum Placed {
    /// A new event, and whether SpiderFoot had it marked a false positive.
    New(Event, bool),
    /// The row repeats an event already taken: that event's ID.
    Repeat(Uuid, bool),
    /// The row it came from has not been seen yet.
    NoParentYet(SourceRow),
}

/// Turn one SpiderFoot row into an event under the event its source became.
fn place(
    row: SourceRow,
    scan_id: Uuid,
    links: &mut HashMap<String, Link>,
    taken: &mut HashMap<String, Uuid>,
) -> Placed {
    let Some(parent) = links.get(&row.source) else {
        return Placed::NoParentYet(row);
    };
    // `Event::new` reads only the source's ID and `on_target`.
    let source = Event {
        id: parent.id,
        scan_id,
        event_type: String::new(),
        data: String::new(),
        module: String::new(),
        source_id: None,
        confidence: 100,
        visibility: 100,
        risk: 0,
        generated: Utc::now(),
        hash: String::new(),
        on_target: parent.on_target,
        false_positive: false,
    };
    let mut e = Event::new(scan_id, row.event_type, row.data, row.module, Some(&source))
        .with_confidence(row.confidence)
        .with_visibility(row.visibility)
        .with_risk(row.risk);
    if let Some(at) = row.generated {
        e.generated = at;
    }
    if let Some(&id) = taken.get(&e.hash) {
        links.insert(
            row.hash,
            Link {
                id,
                on_target: e.on_target,
            },
        );
        return Placed::Repeat(id, row.false_positive);
    }
    taken.insert(e.hash.clone(), e.id);
    links.insert(
        row.hash,
        Link {
            id: e.id,
            on_target: e.on_target,
        },
    );
    Placed::New(e, row.false_positive)
}

fn source_row(r: &SqliteRow) -> anyhow::Result<SourceRow> {
    // Event times are seconds in SpiderFoot 4; a file that holds
    // milliseconds comes out a thousand times too large and is scaled back.
    let mut at_ms: i64 = r.try_get::<Option<i64>, _>("generated")?.unwrap_or(0);
    if at_ms > 100_000_000_000_000 {
        at_ms /= 1000;
    }
    let source = text(r, "source")?;
    Ok(SourceRow {
        hash: text(r, "hash")?,
        event_type: text(r, "type")?,
        module: text(r, "module")?,
        data: text(r, "data")?,
        source: if source.is_empty() {
            "ROOT".into()
        } else {
            source
        },
        generated: from_millis(at_ms),
        confidence: percent(r, "confidence", 100)?,
        visibility: percent(r, "visibility", 100)?,
        risk: percent(r, "risk", 0)?,
        false_positive: r.try_get::<Option<i64>, _>("false_positive")?.unwrap_or(0) != 0,
    })
}

fn text(r: &SqliteRow, column: &str) -> anyhow::Result<String> {
    Ok(r.try_get::<Option<String>, _>(column)?.unwrap_or_default())
}

fn percent(r: &SqliteRow, column: &str, default: i64) -> anyhow::Result<u8> {
    Ok(r.try_get::<Option<i64>, _>(column)?
        .unwrap_or(default)
        .clamp(0, 100) as u8)
}

fn from_millis(ms: i64) -> Option<DateTime<Utc>> {
    if ms <= 0 {
        return None;
    }
    Utc.timestamp_millis_opt(ms).single()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file with the tables SpiderFoot 4.0 creates (the definitions are
    /// from its `spiderfoot/db.py`) and the values it writes into them:
    /// floats in the INT time columns, milliseconds for a scan and seconds
    /// for an event, an empty module on the ROOT row.
    async fn spiderfoot_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("sfp-import-{name}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("spiderfoot.db");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&path)
                    .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        for sql in [
            "CREATE TABLE tbl_config (scope VARCHAR NOT NULL, opt VARCHAR NOT NULL, \
             val VARCHAR NOT NULL, PRIMARY KEY (scope, opt))",
            "CREATE TABLE tbl_scan_instance (guid VARCHAR NOT NULL PRIMARY KEY, \
             name VARCHAR NOT NULL, seed_target VARCHAR NOT NULL, created INT DEFAULT 0, \
             started INT DEFAULT 0, ended INT DEFAULT 0, status VARCHAR NOT NULL)",
            "CREATE TABLE tbl_scan_config (scan_instance_id VARCHAR NOT NULL, \
             component VARCHAR NOT NULL, opt VARCHAR NOT NULL, val VARCHAR NOT NULL)",
            "CREATE TABLE tbl_scan_results (scan_instance_id VARCHAR NOT NULL, \
             hash VARCHAR NOT NULL, type VARCHAR NOT NULL, generated INT NOT NULL, \
             confidence INT NOT NULL DEFAULT 100, visibility INT NOT NULL DEFAULT 100, \
             risk INT NOT NULL DEFAULT 0, module VARCHAR NOT NULL, data VARCHAR, \
             false_positive INT NOT NULL DEFAULT 0, source_event_hash VARCHAR DEFAULT 'ROOT')",
            "INSERT INTO tbl_scan_instance VALUES \
             ('A1B2C3D4','first look','example.com',1796238480396.1575,1796238481773.903,1796238492683.6223,'FINISHED'), \
             ('0F0F0F0F','','example.org',1796238917213.541,1796238917900.8567,0,'STARTING'), \
             ('C0C0C0C0','','\"Jane Example\"',1796239000000.5,1796239000100.5,1796239000900.5,'ERROR-FAILED')",
            "INSERT INTO tbl_scan_results (scan_instance_id,hash,type,generated,module,data) VALUES \
             ('C0C0C0C0','ROOT','ROOT',1796239000.2,'','Jane Example')",
            "INSERT INTO tbl_scan_config VALUES \
             ('A1B2C3D4','GLOBAL','_modulesenabled','sfp_dnsresolve,sfp_geo,sfp_quiet,sfp__stor_db')",
            // In the order SpiderFoot could have written them: `geo-of-twin`
            // comes before the row it was derived from.
            "INSERT INTO tbl_scan_results \
             (scan_instance_id,hash,type,generated,confidence,visibility,risk,module,data,false_positive,source_event_hash) VALUES \
             ('A1B2C3D4','ROOT','ROOT',1796238481.846863,100,100,0,'','example.com',0,'ROOT'), \
             ('A1B2C3D4','name','INTERNET_NAME',1796238481.9,100,100,0,'SpiderFoot UI','example.com',0,'ROOT'), \
             ('A1B2C3D4','geo-of-twin','GEOINFO',1796238483.5,90,100,0,'sfp_geo','Somewhere',0,'ip-twin'), \
             ('A1B2C3D4','ip','IP_ADDRESS',1796238482.25,100,100,0,'sfp_dnsresolve','192.0.2.7',0,'name'), \
             ('A1B2C3D4','ip-twin','IP_ADDRESS',1796238482.5,100,100,0,'sfp_other','192.0.2.7',1,'name'), \
             ('A1B2C3D4','lost','EMAILADDR',1796238484.0,100,100,0,'sfp_email','a@example.com',0,'not-in-the-file')",
            "INSERT INTO tbl_config VALUES \
             ('sfp_shodan','api_key','shodan-key'), ('sfp_hunter','api_key',''), \
             ('sfp_censys','censys_api_key_uid','uid'), ('GLOBAL','_useragent','x')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool.close().await;
        path
    }

    #[tokio::test]
    async fn a_spiderfoot_scan_is_copied_with_its_links_times_and_marks() {
        let file = spiderfoot_file("scan").await;
        let db = SpiderfootDb::open(&file).await.unwrap();
        let scans = db.scans().await.unwrap();
        assert_eq!(scans.len(), 3);
        let first = &scans[0];
        assert_eq!(
            (first.guid.as_str(), first.status.as_str(), first.events),
            ("A1B2C3D4", "FINISHED", 6)
        );

        let store = Store::open_for_tests().await.unwrap();
        let Outcome::Imported(done) = db.import_scan(first, &store).await.unwrap() else {
            panic!("the first import copies the scan");
        };
        // ROOT, the name, one address (its twin merged), the place, the e-mail.
        assert_eq!((done.events, done.merged, done.false_positives), (5, 1, 1));
        assert_eq!(done.scan_id, first.scan_id());

        let rec = store.get_scan(done.scan_id).await.unwrap().unwrap();
        assert_eq!(rec.name, "first look");
        assert_eq!(rec.target_kind, "domain");
        assert_eq!(rec.status, ScanStatus::Finished);
        assert_eq!(rec.event_count, 5);
        // The modules whose rows became events: not the list SpiderFoot
        // enabled, and not the module whose only row was a repeat.
        assert_eq!(rec.modules, ["sfp_dnsresolve", "sfp_email", "sfp_geo"]);
        assert_eq!(rec.created.timestamp_millis(), 1_796_238_480_396);
        assert_eq!(rec.ended.unwrap().timestamp_millis(), 1_796_238_492_683);

        let events = store.all_events(done.scan_id).await.unwrap();
        let of = |t: &str| events.iter().find(|e| e.event_type == t).unwrap();
        let (root, name, ip) = (of("ROOT"), of("INTERNET_NAME"), of("IP_ADDRESS"));
        assert_eq!(name.source_id, Some(root.id));
        assert_eq!(ip.source_id, Some(name.id));
        assert_eq!(ip.module, "sfp_dnsresolve");
        assert_eq!(ip.generated.timestamp_millis(), 1_796_238_482_250);
        // The twin was a false positive in SpiderFoot, so the address is one here.
        assert!(ip.false_positive);
        // Derived from the twin, stored before it: it hangs off the kept address.
        let geo = of("GEOINFO");
        assert_eq!(
            (geo.source_id, geo.confidence, geo.module.as_str()),
            (Some(ip.id), 90, "sfp_geo")
        );
        // Its source is not in the file: it hangs off the target.
        assert_eq!(of("EMAILADDR").source_id, Some(root.id));

        // The file was only read: no write-ahead files appeared beside it.
        drop(db);
        let beside: Vec<_> = std::fs::read_dir(file.parent().unwrap())
            .unwrap()
            .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(beside, ["spiderfoot.db"]);
        let db = SpiderfootDb::open(&file).await.unwrap();

        // A second import changes nothing.
        match db.import_scan(first, &store).await.unwrap() {
            Outcome::AlreadyImported { scan_id } => assert_eq!(scan_id, done.scan_id),
            Outcome::Imported(_) => panic!("the scan was imported twice"),
        }
        assert_eq!(store.count_scans().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn a_scan_that_never_finished_is_not_left_running() {
        let file = spiderfoot_file("unfinished").await;
        let db = SpiderfootDb::open(&file).await.unwrap();
        let scans = db.scans().await.unwrap();
        let store = Store::open_for_tests().await.unwrap();
        let Outcome::Imported(done) = db.import_scan(&scans[1], &store).await.unwrap() else {
            panic!("copied");
        };
        let rec = store.get_scan(done.scan_id).await.unwrap().unwrap();
        // No rows at all in the file: only the target itself.
        assert_eq!((done.events, rec.event_count), (1, 1));
        assert_eq!(rec.status, ScanStatus::Aborted);
        assert_eq!(rec.name, "example.org");
        assert!(rec.ended.is_some());
        assert!(rec.modules.is_empty());
    }

    #[tokio::test]
    async fn a_name_is_stored_as_a_scan_here_stores_it() {
        let file = spiderfoot_file("name").await;
        let db = SpiderfootDb::open(&file).await.unwrap();
        let scans = db.scans().await.unwrap();
        let store = Store::open_for_tests().await.unwrap();
        let Outcome::Imported(done) = db.import_scan(&scans[2], &store).await.unwrap() else {
            panic!("copied");
        };
        let rec = store.get_scan(done.scan_id).await.unwrap().unwrap();
        // Without SpiderFoot's quotes, and with the kind that reads it back.
        assert_eq!(
            (
                rec.target.as_str(),
                rec.target_kind.as_str(),
                rec.name.as_str()
            ),
            ("Jane Example", "humanname", "Jane Example")
        );
        assert_eq!(rec.status, ScanStatus::Failed);
        assert!(Target::from_stored(&rec.target, &rec.target_kind).is_some());
        let events = store.all_events(done.scan_id).await.unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "Jane Example");
    }

    #[tokio::test]
    async fn saved_keys_are_stored_once_and_never_over_a_key_already_here() {
        let file = spiderfoot_file("keys").await;
        let db = SpiderfootDb::open(&file).await.unwrap();
        let saved = db.saved_keys().await.unwrap();
        assert_eq!(
            saved.keys,
            [("shodan".to_string(), "shodan-key".to_string())]
        );
        assert_eq!(saved.other, ["sfp_censys:censys_api_key_uid"]);

        let dir = file.parent().unwrap().join("keys");
        let mut keystore = Keystore::open_at(&dir).unwrap();
        let report = store_keys(&mut keystore, &saved).unwrap();
        assert_eq!(report.stored, ["shodan"]);
        assert_eq!(report.not_imported, ["sfp_censys:censys_api_key_uid"]);
        assert_eq!(keystore.get("shodan"), Some("shodan-key"));

        keystore.set("shodan", "mine").unwrap();
        let again = store_keys(&mut keystore, &saved).unwrap();
        assert!(again.stored.is_empty());
        assert_eq!(again.kept, ["shodan"]);
        assert_eq!(keystore.get("shodan"), Some("mine"));
    }

    /// An older file: no settings table, and event times in milliseconds.
    #[tokio::test]
    async fn an_old_file_has_no_keys_and_its_millisecond_times_are_read() {
        let dir = std::env::temp_dir().join(format!("sfp-import-old-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("spiderfoot.db");
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        for sql in [
            "CREATE TABLE tbl_scan_instance (guid VARCHAR, name VARCHAR, seed_target VARCHAR, \
             created INT, started INT, ended INT, status VARCHAR)",
            "CREATE TABLE tbl_scan_results (scan_instance_id VARCHAR, hash VARCHAR, type VARCHAR, \
             generated INT, confidence INT, visibility INT, risk INT, module VARCHAR, data VARCHAR, \
             false_positive INT, source_event_hash VARCHAR)",
            "INSERT INTO tbl_scan_instance VALUES ('OLD1','old','example.net',1796238480000,1796238480000,1796238490000,'FINISHED')",
            "INSERT INTO tbl_scan_results VALUES \
             ('OLD1','n','INTERNET_NAME',1796238482250,100,100,0,'sfp_dnsresolve','www.example.net',0,'ROOT')",
        ] {
            sqlx::query(sql).execute(&pool).await.unwrap();
        }
        pool.close().await;

        let db = SpiderfootDb::open(&path).await.unwrap();
        let saved = db.saved_keys().await.unwrap();
        assert!(saved.keys.is_empty() && saved.other.is_empty());
        let scans = db.scans().await.unwrap();
        let store = Store::open_for_tests().await.unwrap();
        let Outcome::Imported(done) = db.import_scan(&scans[0], &store).await.unwrap() else {
            panic!("copied");
        };
        let events = store.all_events(done.scan_id).await.unwrap();
        let name = events
            .iter()
            .find(|e| e.event_type == "INTERNET_NAME")
            .unwrap();
        assert_eq!(name.generated.timestamp_millis(), 1_796_238_482_250);
    }

    #[tokio::test]
    async fn a_file_that_is_not_spiderfoots_is_refused() {
        let dir = std::env::temp_dir().join(format!("sfp-import-other-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("other.db");
        let pool = SqlitePoolOptions::new()
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(&path)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::query("CREATE TABLE t (x INT)")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        let err = SpiderfootDb::open(&path).await.err().unwrap().to_string();
        assert!(err.contains("not a SpiderFoot database"), "{err}");
        assert!(SpiderfootDb::open(&dir.join("missing.db")).await.is_err());
    }
}
