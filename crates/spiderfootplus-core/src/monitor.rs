//! Monitors: targets the server re-scans on a schedule. After each scan the
//! result is compared with the previous scan of the target, a one-line
//! summary is kept, and a webhook alert goes out when the change matches the
//! monitor's alert policy. `spiderfootplus serve` runs the scheduler.

use crate::alert::{self, AlertOn};
use crate::scan::ScanRequest;
use crate::store::MonitorRun;
use crate::{Scanner, Store, Target, UseCase};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

/// Shortest allowed interval between two scans of one monitor.
pub const MIN_EVERY_SECS: i64 = 15 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Monitor {
    pub id: Uuid,
    pub target: String,
    pub name: String,
    /// passive | footprint | investigate | all; used when `modules` is empty.
    pub use_case: String,
    pub modules: Vec<String>,
    pub every_secs: i64,
    pub webhook: Option<String>,
    /// Never sent to clients; `has_secret` says whether one is set.
    #[serde(skip_serializing, default)]
    pub webhook_secret: Option<String>,
    #[serde(default)]
    pub has_secret: bool,
    pub alert_on: AlertOn,
    pub enabled: bool,
    pub created: DateTime<Utc>,
    pub next_run: DateTime<Utc>,
    pub last_run: Option<DateTime<Utc>>,
    pub last_scan: Option<Uuid>,
    pub last_summary: Option<String>,
    pub last_error: Option<String>,
}

/// What a client sends to create or change a monitor.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct MonitorSpec {
    pub target: Option<String>,
    pub name: Option<String>,
    pub use_case: Option<String>,
    pub modules: Option<Vec<String>>,
    pub every_secs: Option<i64>,
    /// Empty string clears it.
    pub webhook: Option<String>,
    /// Empty string clears it.
    pub webhook_secret: Option<String>,
    pub alert_on: Option<String>,
    pub enabled: Option<bool>,
}

fn parse_use_case(s: &str) -> Option<&'static str> {
    match s.trim().to_ascii_lowercase().as_str() {
        "passive" => Some("passive"),
        "footprint" | "" => Some("footprint"),
        "investigate" => Some("investigate"),
        "all" => Some("all"),
        _ => None,
    }
}

fn check_webhook(url: &str) -> anyhow::Result<()> {
    let u = url::Url::parse(url).map_err(|_| anyhow::anyhow!("webhook must be a URL"))?;
    if u.scheme() != "https" && u.scheme() != "http" {
        anyhow::bail!("webhook must be an http(s) URL");
    }
    Ok(())
}

impl Monitor {
    /// A new monitor from a client's spec, first run due now.
    pub fn create(spec: MonitorSpec) -> anyhow::Result<Self> {
        let raw = spec.target.as_deref().map(str::trim).unwrap_or("");
        let target = Target::parse(raw).ok_or_else(|| match Target::hint(raw) {
            Some(h) => anyhow::anyhow!("could not classify target {raw:?}; {h}"),
            None => anyhow::anyhow!("could not classify target {raw:?}"),
        })?;
        let now = Utc::now();
        let mut m = Monitor {
            id: Uuid::new_v4(),
            name: target.value.clone(),
            // `username:jsmith`, not `jsmith`, so the next run can read it back.
            target: target.spec(),
            use_case: "footprint".into(),
            modules: Vec::new(),
            every_secs: 86_400,
            webhook: None,
            webhook_secret: None,
            has_secret: false,
            alert_on: AlertOn::Any,
            enabled: true,
            created: now,
            next_run: now,
            last_run: None,
            last_scan: None,
            last_summary: None,
            last_error: None,
        };
        m.apply(MonitorSpec {
            target: None,
            ..spec
        })?;
        Ok(m)
    }

    /// Apply a client's changes (the target cannot change).
    pub fn apply(&mut self, spec: MonitorSpec) -> anyhow::Result<()> {
        if let Some(n) = spec
            .name
            .map(|n| n.trim().to_string())
            .filter(|n| !n.is_empty())
        {
            self.name = n.chars().take(200).collect();
        }
        if let Some(u) = spec.use_case {
            self.use_case = parse_use_case(&u)
                .ok_or_else(|| {
                    anyhow::anyhow!("use_case must be passive, footprint, investigate or all")
                })?
                .into();
        }
        if let Some(m) = spec.modules {
            self.modules = m
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        if let Some(e) = spec.every_secs {
            if e < MIN_EVERY_SECS {
                anyhow::bail!("every_secs must be at least {MIN_EVERY_SECS} (15 minutes)");
            }
            if let Some(last) = self.last_run.filter(|_| e != self.every_secs) {
                self.next_run = last + ChronoDuration::seconds(e);
            }
            self.every_secs = e;
        }
        if let Some(w) = spec.webhook {
            let w = w.trim().to_string();
            if w.is_empty() {
                self.webhook = None;
            } else {
                check_webhook(&w)?;
                self.webhook = Some(w);
            }
        }
        if let Some(s) = spec.webhook_secret {
            self.webhook_secret = Some(s).filter(|s| !s.is_empty());
        }
        self.has_secret = self.webhook_secret.is_some();
        if let Some(a) = spec.alert_on {
            self.alert_on = AlertOn::parse(&a).ok_or_else(|| {
                anyhow::anyhow!("alert_on must be any, findings, critical, high, medium or low")
            })?;
        }
        if let Some(e) = spec.enabled {
            if e && !self.enabled && self.next_run < Utc::now() {
                self.next_run = Utc::now();
            }
            self.enabled = e;
        }
        Ok(())
    }
}

// ---- storage ------------------------------------------------------------------

fn row_to_monitor(r: &crate::store::db::Row) -> anyhow::Result<Monitor> {
    let ts = |k: &str| -> anyhow::Result<Option<DateTime<Utc>>> {
        let v: Option<String> = r.try_get(k)?;
        Ok(v.and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|d| d.with_timezone(&Utc)))
    };
    let uuid = |k: &str| -> anyhow::Result<Option<Uuid>> {
        let v: Option<String> = r.try_get(k)?;
        Ok(v.and_then(|s| Uuid::parse_str(&s).ok()))
    };
    let secret: Option<String> = r.try_get("webhook_secret")?;
    let enabled: i64 = r.try_get("enabled")?;
    let alert_on: String = r.try_get("alert_on")?;
    let modules: String = r.try_get("modules")?;
    Ok(Monitor {
        id: uuid("id")?.ok_or_else(|| anyhow::anyhow!("bad monitor id"))?,
        target: r.try_get("target")?,
        name: r.try_get("name")?,
        use_case: r.try_get("use_case")?,
        modules: serde_json::from_str(&modules).unwrap_or_default(),
        every_secs: r.try_get("every_secs")?,
        webhook: r.try_get("webhook")?,
        has_secret: secret.is_some(),
        webhook_secret: secret,
        alert_on: AlertOn::parse(&alert_on).unwrap_or_default(),
        enabled: enabled != 0,
        created: ts("created")?.unwrap_or_else(Utc::now),
        next_run: ts("next_run")?.unwrap_or_else(Utc::now),
        last_run: ts("last_run")?,
        last_scan: uuid("last_scan")?,
        last_summary: r.try_get("last_summary")?,
        last_error: r.try_get("last_error")?,
    })
}

impl Store {
    /// Insert a monitor, or update it in place. Not `INSERT OR REPLACE`: that
    /// deletes the old row first, and the delete cascades to its run history.
    pub async fn save_monitor(&self, m: &Monitor) -> anyhow::Result<()> {
        crate::store::db::query(
            "INSERT INTO monitor (id, target, name, use_case, modules, every_secs, webhook, \
             webhook_secret, alert_on, enabled, created, next_run, last_run, last_scan, last_summary, last_error) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(id) DO UPDATE SET target = excluded.target, name = excluded.name, \
             use_case = excluded.use_case, modules = excluded.modules, every_secs = excluded.every_secs, \
             webhook = excluded.webhook, webhook_secret = excluded.webhook_secret, \
             alert_on = excluded.alert_on, enabled = excluded.enabled, created = excluded.created, \
             next_run = excluded.next_run, last_run = excluded.last_run, last_scan = excluded.last_scan, \
             last_summary = excluded.last_summary, last_error = excluded.last_error",
        )
        .bind(m.id.to_string())
        .bind(&m.target)
        .bind(&m.name)
        .bind(&m.use_case)
        .bind(serde_json::to_string(&m.modules)?)
        .bind(m.every_secs)
        .bind(&m.webhook)
        .bind(&m.webhook_secret)
        .bind(m.alert_on.as_str())
        .bind(m.enabled as i64)
        .bind(m.created.to_rfc3339())
        .bind(m.next_run.to_rfc3339())
        .bind(m.last_run.map(|d| d.to_rfc3339()))
        .bind(m.last_scan.map(|u| u.to_string()))
        .bind(&m.last_summary)
        .bind(&m.last_error)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn monitors(&self) -> anyhow::Result<Vec<Monitor>> {
        let rows = crate::store::db::query("SELECT * FROM monitor ORDER BY created DESC")
            .fetch_all(&self.read)
            .await?;
        rows.iter().map(row_to_monitor).collect()
    }

    pub async fn monitor(&self, id: Uuid) -> anyhow::Result<Option<Monitor>> {
        let row = crate::store::db::query("SELECT * FROM monitor WHERE id = ?")
            .bind(id.to_string())
            .fetch_optional(&self.read)
            .await?;
        row.as_ref().map(row_to_monitor).transpose()
    }

    pub async fn delete_monitor(&self, id: Uuid) -> anyhow::Result<bool> {
        let r = crate::store::db::query("DELETE FROM monitor WHERE id = ?")
            .bind(id.to_string())
            .execute(&self.pool)
            .await?;
        Ok(r > 0)
    }
}

// ---- running ---------------------------------------------------------------------

/// Runs monitors when they are due. One run per monitor at a time.
pub struct Scheduler {
    scanner: Arc<Scanner>,
    running: Mutex<HashSet<Uuid>>,
    /// Base URL of the web UI, used to link alerts to the scan.
    link_base: Option<String>,
}

impl Scheduler {
    pub fn new(scanner: Arc<Scanner>, link_base: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            scanner,
            running: Mutex::new(HashSet::new()),
            link_base,
        })
    }

    /// Check for due monitors every `tick` until the process ends.
    pub async fn run(self: Arc<Self>, tick: std::time::Duration) {
        loop {
            match self.scanner.store.monitors().await {
                Ok(list) => {
                    let now = Utc::now();
                    for m in list.into_iter().filter(|m| m.enabled && m.next_run <= now) {
                        self.clone().spawn(m.id);
                    }
                }
                Err(e) => tracing::warn!("monitors: {e:#}"),
            }
            tokio::time::sleep(tick).await;
        }
    }

    /// Start a run of monitor `id` in the background unless one is going.
    /// Returns false when it is already running.
    pub fn spawn(self: Arc<Self>, id: Uuid) -> bool {
        if !self.running.lock().unwrap().insert(id) {
            return false;
        }
        tokio::spawn(async move {
            if let Err(e) = self.run_once(id).await {
                tracing::warn!(monitor = %id, "monitor run failed: {e:#}");
                let store = &self.scanner.store;
                if let Ok(Some(mut m)) = store.monitor(id).await {
                    let now = Utc::now();
                    m.last_error = Some(format!("{e:#}"));
                    // Try again at the next interval, not on every tick.
                    if m.next_run <= now {
                        m.next_run = now + ChronoDuration::seconds(m.every_secs);
                    }
                    let _ = store.save_monitor(&m).await;
                    let _ = store
                        .add_monitor_run(&MonitorRun {
                            monitor_id: id,
                            scan_id: None,
                            started: now,
                            ended: Some(now),
                            status: "error".into(),
                            summary: None,
                            alerted: false,
                            error: m.last_error.clone(),
                        })
                        .await;
                }
            }
            self.running.lock().unwrap().remove(&id);
        });
        true
    }

    pub fn is_running(&self, id: Uuid) -> bool {
        self.running.lock().unwrap().contains(&id)
    }

    async fn run_once(&self, id: Uuid) -> anyhow::Result<()> {
        let store = &self.scanner.store;
        let Some(mut m) = store.monitor(id).await? else {
            return Ok(());
        };
        let target = Target::parse(&m.target)
            .ok_or_else(|| anyhow::anyhow!("could not classify {}", m.target))?;
        let modules = if m.modules.is_empty() {
            let reg = &self.scanner.registry;
            match m.use_case.as_str() {
                "passive" => reg.for_use_case(UseCase::Passive),
                "investigate" => reg.for_use_case(UseCase::Investigate),
                "all" => reg.names().cloned().collect(),
                _ => reg.for_use_case(UseCase::Footprint),
            }
        } else {
            m.modules.clone()
        };
        let handle = self
            .scanner
            .start(ScanRequest {
                name: Some(format!("monitor: {}", m.name)),
                target,
                modules,
                resolve_deps: m.modules.is_empty(),
            })
            .await?;
        // Book the next run now, so a long scan is not started twice.
        let started = Utc::now();
        m.last_run = Some(started);
        m.last_scan = Some(handle.id);
        m.next_run = started + ChronoDuration::seconds(m.every_secs);
        m.last_error = None;
        store.save_monitor(&m).await?;

        let status = handle.wait().await;
        let mut m = store.monitor(id).await?.unwrap_or(m);
        let mut alerted = false;
        let record = |m: &Monitor, alerted: bool| MonitorRun {
            monitor_id: id,
            scan_id: Some(handle.id),
            started,
            ended: Some(Utc::now()),
            status: status.as_str().to_lowercase(),
            summary: m.last_summary.clone(),
            alerted,
            error: m.last_error.clone(),
        };
        if !matches!(status, crate::ScanStatus::Finished) {
            m.last_summary = Some(format!("scan ended {}", status.as_str().to_lowercase()));
            store.save_monitor(&m).await?;
            store.add_monitor_run(&record(&m, false)).await?;
            return Ok(());
        }
        match crate::diff::previous(store, handle.id).await? {
            None => m.last_summary = Some("baseline: the next run reports what changed".into()),
            Some((prev, _)) => {
                let d = crate::diff::gather(store, prev, handle.id).await?;
                m.last_summary = Some(alert::headline(&d));
                if let Some(url) = m.webhook.clone().filter(|_| m.alert_on.wants(&d)) {
                    let link = self.link_base.as_ref().map(|b| {
                        format!("{}/#/scan/{}/changes", b.trim_end_matches('/'), handle.id)
                    });
                    let a = alert::Alert {
                        target: &m.target,
                        diff: &d,
                        scan_id: handle.id,
                        previous_scan_id: prev,
                        link,
                    };
                    match alert::send(&url, &a, m.webhook_secret.as_deref()).await {
                        Ok(()) => alerted = true,
                        Err(e) => m.last_error = Some(format!("alert not delivered: {e:#}")),
                    }
                }
            }
        }
        store.save_monitor(&m).await?;
        store.add_monitor_run(&record(&m, alerted)).await?;
        Ok(())
    }
}

/// Send a sample alert to a monitor's webhook, signed like a real one, so its
/// owner can check it arrives and verifies.
pub async fn test_alert(m: &Monitor, link: Option<String>) -> anyhow::Result<()> {
    let url = m
        .webhook
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("this monitor has no webhook to test"))?;
    let d = crate::diff::Diff {
        old_target: m.target.clone(),
        new_target: m.target.clone(),
        old_id: Uuid::nil(),
        new_id: Uuid::nil(),
        deltas: Vec::new(),
        findings_new: vec![
            "[INFO] Test alert: this webhook receives Spiderfootplus alerts".to_string(),
        ],
        findings_gone: Vec::new(),
    };
    let a = alert::Alert {
        target: &m.target,
        diff: &d,
        scan_id: Uuid::nil(),
        previous_scan_id: Uuid::nil(),
        link,
    };
    alert::send(url, &a, m.webhook_secret.as_deref()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn store_round_trip_hides_the_secret() {
        let store = Store::open_for_tests().await.unwrap();
        let m = Monitor::create(MonitorSpec {
            target: Some("example.com".into()),
            every_secs: Some(3600),
            webhook: Some("https://hooks.slack.com/services/x".into()),
            webhook_secret: Some("s3cret".into()),
            alert_on: Some("high".into()),
            ..Default::default()
        })
        .unwrap();
        store.save_monitor(&m).await.unwrap();
        let back = store.monitor(m.id).await.unwrap().unwrap();
        assert_eq!(back.target, "example.com");
        assert_eq!(back.alert_on, AlertOn::High);
        assert_eq!(back.webhook_secret.as_deref(), Some("s3cret"));
        let json = serde_json::to_value(&back).unwrap();
        assert!(json.get("webhook_secret").is_none());
        assert_eq!(json["has_secret"], true);
        assert!(store.delete_monitor(m.id).await.unwrap());
        assert!(store.monitors().await.unwrap().is_empty());
    }

    #[test]
    fn validation() {
        let base = || MonitorSpec {
            target: Some("example.com".into()),
            ..Default::default()
        };
        assert!(Monitor::create(MonitorSpec {
            every_secs: Some(60),
            ..base()
        })
        .is_err());
        assert!(Monitor::create(MonitorSpec {
            webhook: Some("ftp://x".into()),
            ..base()
        })
        .is_err());
        assert!(Monitor::create(MonitorSpec {
            alert_on: Some("loud".into()),
            ..base()
        })
        .is_err());
        assert!(Monitor::create(MonitorSpec {
            target: Some("".into()),
            ..Default::default()
        })
        .is_err());
        let m = Monitor::create(MonitorSpec {
            use_case: Some("passive".into()),
            ..base()
        })
        .unwrap();
        assert_eq!(m.use_case, "passive");
        assert!(m.enabled && m.next_run <= Utc::now());
    }
}
