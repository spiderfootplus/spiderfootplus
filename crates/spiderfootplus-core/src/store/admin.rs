//! What `serve` keeps for its administrators: monitor run history, the
//! latest data-source health checks, and named API tokens.

use super::{db, Store};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// One run of a monitor, for its history.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorRun {
    pub monitor_id: Uuid,
    pub scan_id: Option<Uuid>,
    pub started: DateTime<Utc>,
    pub ended: Option<DateTime<Utc>>,
    /// The scan's end state (finished, aborted, failed), or `error` when it
    /// could not start.
    pub status: String,
    pub summary: Option<String>,
    /// Whether an alert went out (and was delivered).
    pub alerted: bool,
    pub error: Option<String>,
}

/// What a named API token may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenRole {
    /// Look at scans, findings, events and exports.
    ReadOnly,
    /// Also run scans: start, pause, stop and delete them, and mark false
    /// positives. Not the server's settings: API keys, monitors, health
    /// checks, pushing a scan elsewhere.
    Operator,
    /// Everything but managing tokens.
    Full,
}

impl TokenRole {
    pub fn as_str(self) -> &'static str {
        match self {
            TokenRole::ReadOnly => "read_only",
            TokenRole::Operator => "operator",
            TokenRole::Full => "full",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "read_only" => Some(TokenRole::ReadOnly),
            "operator" => Some(TokenRole::Operator),
            "full" => Some(TokenRole::Full),
            _ => None,
        }
    }
}

/// A named API token for `serve`. Only a SHA-256 of the token is kept; the
/// token itself is shown once, when it is made.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiToken {
    pub id: Uuid,
    pub name: String,
    /// The first characters, so a person can tell tokens apart.
    pub prefix: String,
    /// What the token may do.
    pub role: TokenRole,
    /// Whether the role is `read_only`: such a token may only read (GET).
    /// Kept beside `role` for clients written before there were roles.
    pub read_only: bool,
    pub created: DateTime<Utc>,
    pub last_used: Option<DateTime<Utc>>,
}

/// Monitor runs kept per monitor; older ones are dropped.
const MONITOR_RUNS_KEPT: i64 = 100;
/// Health checks kept; only the latest is shown, the rest are for reference.
const HEALTH_KEPT: i64 = 20;

fn parse_time(s: Option<String>) -> Option<DateTime<Utc>> {
    s.and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
        .map(|d| d.with_timezone(&Utc))
}

impl Store {
    fn row_address(&self) -> &'static str {
        if self.pool.is_postgres() {
            "ctid"
        } else {
            "rowid"
        }
    }

    /// Record one monitor run, keeping the newest runs of that monitor.
    pub async fn add_monitor_run(&self, run: &MonitorRun) -> anyhow::Result<()> {
        let mid = run.monitor_id.to_string();
        let mut tx = self.pool.begin().await?;
        db::query(
            "INSERT INTO monitor_run (monitor_id,scan_id,started,ended,status,summary,alerted,error) VALUES (?,?,?,?,?,?,?,?)",
        )
        .bind(&mid)
        .bind(run.scan_id.map(|u| u.to_string()))
        .bind(run.started.to_rfc3339())
        .bind(run.ended.map(|d| d.to_rfc3339()))
        .bind(&run.status)
        .bind(&run.summary)
        .bind(run.alerted)
        .bind(&run.error)
        .execute_in(&mut tx)
        .await?;
        // The row's own address: `rowid` in SQLite, `ctid` in PostgreSQL.
        let row = self.row_address();
        db::query(format!(
            "DELETE FROM monitor_run WHERE monitor_id = ? AND {row} NOT IN \
             (SELECT {row} FROM monitor_run WHERE monitor_id = ? ORDER BY started DESC LIMIT ?)"
        ))
        .bind(&mid)
        .bind(&mid)
        .bind(MONITOR_RUNS_KEPT)
        .execute_in(&mut tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// A monitor's runs, newest first.
    pub async fn monitor_runs(
        &self,
        monitor_id: Uuid,
        limit: i64,
    ) -> anyhow::Result<Vec<MonitorRun>> {
        let rows = db::query(
            "SELECT * FROM monitor_run WHERE monitor_id = ? ORDER BY started DESC LIMIT ?",
        )
        .bind(monitor_id.to_string())
        .bind(limit)
        .fetch_all(&self.read)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(MonitorRun {
                    monitor_id,
                    scan_id: r
                        .get::<Option<String>, _>("scan_id")
                        .and_then(|s| s.parse().ok()),
                    started: parse_time(Some(r.get("started"))).unwrap_or_else(Utc::now),
                    ended: parse_time(r.get("ended")),
                    status: r.get("status"),
                    summary: r.get("summary"),
                    alerted: r.get::<i64, _>("alerted") != 0,
                    error: r.get("error"),
                })
            })
            .collect()
    }

    /// Keep a data-source health report (as JSON), dropping old ones.
    pub async fn save_health(
        &self,
        at: DateTime<Utc>,
        report: &serde_json::Value,
    ) -> anyhow::Result<()> {
        let mut tx = self.pool.begin().await?;
        db::query("INSERT INTO health_check (at, report) VALUES (?, ?)")
            .bind(at.to_rfc3339())
            .bind(serde_json::to_string(report)?)
            .execute_in(&mut tx)
            .await?;
        let row = self.row_address();
        db::query(format!(
            "DELETE FROM health_check WHERE {row} NOT IN (SELECT {row} FROM health_check ORDER BY at DESC LIMIT ?)"
        ))
        .bind(HEALTH_KEPT)
        .execute_in(&mut tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The latest health report and when it was made.
    pub async fn last_health(&self) -> anyhow::Result<Option<(DateTime<Utc>, serde_json::Value)>> {
        let row = db::query("SELECT at, report FROM health_check ORDER BY at DESC LIMIT 1")
            .fetch_optional(&self.read)
            .await?;
        Ok(match row {
            Some(r) => {
                let at = parse_time(Some(r.get("at"))).unwrap_or_else(Utc::now);
                Some((at, serde_json::from_str(&r.get::<String, _>("report"))?))
            }
            None => None,
        })
    }

    /// Make a named API token. Returns the token (shown once) and its record.
    pub async fn create_api_token(
        &self,
        name: &str,
        role: TokenRole,
    ) -> anyhow::Result<(String, ApiToken)> {
        let token = format!(
            "sfpt_{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        );
        let rec = ApiToken {
            id: Uuid::new_v4(),
            name: name.to_string(),
            prefix: token[..9].to_string(),
            role,
            read_only: role == TokenRole::ReadOnly,
            created: Utc::now(),
            last_used: None,
        };
        db::query(
            "INSERT INTO api_token (id,name,hash,prefix,read_only,role,created) VALUES (?,?,?,?,?,?,?)",
        )
        .bind(rec.id.to_string())
        .bind(&rec.name)
        .bind(token_hash(&token))
        .bind(&rec.prefix)
        .bind(rec.read_only)
        .bind(rec.role.as_str())
        .bind(rec.created.to_rfc3339())
        .execute(&self.pool)
        .await?;
        Ok((token, rec))
    }

    pub async fn api_tokens(&self) -> anyhow::Result<Vec<ApiToken>> {
        let rows = db::query("SELECT * FROM api_token ORDER BY created")
            .fetch_all(&self.read)
            .await?;
        Ok(rows.iter().map(row_to_token).collect())
    }

    /// The token record a presented token belongs to, if any. Marks it used.
    pub async fn find_api_token(&self, token: &str) -> anyhow::Result<Option<ApiToken>> {
        let hash = token_hash(token);
        let row = db::query("SELECT * FROM api_token WHERE hash = ?")
            .bind(&hash)
            .fetch_optional(&self.read)
            .await?;
        let Some(row) = row else { return Ok(None) };
        let rec = row_to_token(&row);
        // At most one write a minute per token.
        let stale = rec
            .last_used
            .is_none_or(|t| Utc::now() - t > chrono::Duration::seconds(60));
        if stale {
            db::query("UPDATE api_token SET last_used = ? WHERE hash = ?")
                .bind(Utc::now().to_rfc3339())
                .bind(&hash)
                .execute(&self.pool)
                .await?;
        }
        Ok(Some(rec))
    }

    pub async fn delete_api_token(&self, id: Uuid) -> anyhow::Result<bool> {
        let r = db::query("DELETE FROM api_token WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(r > 0)
    }
}

fn token_hash(token: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn row_to_token(r: &db::Row) -> ApiToken {
    let read_only = r.get::<i64, _>("read_only") != 0;
    // A token made before there were roles has none stored: it is what its
    // `read_only` flag says. A role this build does not know reads as the
    // least one.
    let role = match r.get::<Option<String>, _>("role") {
        Some(s) => TokenRole::parse(&s).unwrap_or(TokenRole::ReadOnly),
        None if read_only => TokenRole::ReadOnly,
        None => TokenRole::Full,
    };
    ApiToken {
        id: r
            .get::<String, _>("id")
            .parse()
            .unwrap_or_else(|_| Uuid::nil()),
        name: r.get("name"),
        prefix: r.get("prefix"),
        role,
        read_only: role == TokenRole::ReadOnly,
        created: parse_time(Some(r.get("created"))).unwrap_or_else(Utc::now),
        last_used: parse_time(r.get("last_used")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitor::{Monitor, MonitorSpec};

    #[tokio::test]
    async fn tokens_are_kept_as_hashes_and_found_by_value() {
        let store = Store::open_for_tests().await.unwrap();
        let (token, rec) = store
            .create_api_token("viewer", TokenRole::ReadOnly)
            .await
            .unwrap();
        assert!(token.starts_with("sfpt_") && token.len() > 60);
        assert!(token.starts_with(&rec.prefix));
        let found = store.find_api_token(&token).await.unwrap().unwrap();
        assert_eq!(found.id, rec.id);
        assert!(found.read_only);
        assert_eq!(found.role, TokenRole::ReadOnly);
        assert!(store.find_api_token("sfpt_wrong").await.unwrap().is_none());
        assert!(store.api_tokens().await.unwrap()[0].last_used.is_some());
        assert!(store.delete_api_token(rec.id).await.unwrap());
        assert!(store.find_api_token(&token).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_token_keeps_its_role_and_an_older_one_reads_by_its_flag() {
        let store = Store::open_for_tests().await.unwrap();
        for role in [TokenRole::ReadOnly, TokenRole::Operator, TokenRole::Full] {
            let (token, _) = store.create_api_token(role.as_str(), role).await.unwrap();
            let found = store.find_api_token(&token).await.unwrap().unwrap();
            assert_eq!(found.role, role);
            assert_eq!(found.read_only, role == TokenRole::ReadOnly);
            assert_eq!(TokenRole::parse(role.as_str()), Some(role));
        }
        assert_eq!(TokenRole::parse("admin"), None);
        // Rows written before the column existed have no role.
        db::query("UPDATE api_token SET role = NULL")
            .execute(&store.pool)
            .await
            .unwrap();
        let by_name: std::collections::HashMap<String, TokenRole> = store
            .api_tokens()
            .await
            .unwrap()
            .into_iter()
            .map(|t| (t.name, t.role))
            .collect();
        assert_eq!(by_name["read_only"], TokenRole::ReadOnly);
        assert_eq!(by_name["operator"], TokenRole::Full);
        assert_eq!(by_name["full"], TokenRole::Full);
    }

    #[tokio::test]
    async fn the_latest_health_check_is_kept() {
        let store = Store::open_for_tests().await.unwrap();
        assert!(store.last_health().await.unwrap().is_none());
        let early = Utc::now() - chrono::Duration::hours(1);
        store
            .save_health(early, &serde_json::json!({"n": 1}))
            .await
            .unwrap();
        store
            .save_health(Utc::now(), &serde_json::json!({"n": 2}))
            .await
            .unwrap();
        let (_, report) = store.last_health().await.unwrap().unwrap();
        assert_eq!(report["n"], 2);
    }

    #[tokio::test]
    async fn monitor_runs_are_listed_newest_first_and_go_with_the_monitor() {
        let store = Store::open_for_tests().await.unwrap();
        let m = Monitor::create(MonitorSpec {
            target: Some("example.com".into()),
            every_secs: Some(3600),
            ..Default::default()
        })
        .unwrap();
        store.save_monitor(&m).await.unwrap();
        for i in 0..3 {
            store
                .add_monitor_run(&MonitorRun {
                    monitor_id: m.id,
                    scan_id: None,
                    started: Utc::now() + chrono::Duration::seconds(i),
                    ended: None,
                    status: "finished".into(),
                    summary: Some(format!("run {i}")),
                    alerted: i == 2,
                    error: None,
                })
                .await
                .unwrap();
        }
        let runs = store.monitor_runs(m.id, 10).await.unwrap();
        assert_eq!(runs.len(), 3);
        assert_eq!(runs[0].summary.as_deref(), Some("run 2"));
        assert!(runs[0].alerted);
        // Every run and every edit saves the monitor again; that keeps its history.
        let mut edited = m.clone();
        edited.name = "renamed".into();
        store.save_monitor(&edited).await.unwrap();
        assert_eq!(store.monitor_runs(m.id, 10).await.unwrap().len(), 3);
        assert_eq!(store.monitor(m.id).await.unwrap().unwrap().name, "renamed");
        store.delete_monitor(m.id).await.unwrap();
        assert!(store.monitor_runs(m.id, 10).await.unwrap().is_empty());
    }
}
