//! Remote mode: the CLI talks to a running `spiderfootplus serve` over the same
//! REST API the web UI uses. `--server http://host:5001 --token ...`.

use anyhow::Context;
use futures::StreamExt;
use serde_json::Value;
use spiderfootplus_core::scan::ModuleStat;
use spiderfootplus_core::store::{LogLine, ScanRecord};
use spiderfootplus_core::{Correlation, Event, Store};

pub struct Remote {
    base: String,
    http: reqwest::Client,
    token: Option<String>,
}

impl Remote {
    pub fn new(base: &str, token: Option<String>) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder().build()?;
        Ok(Self {
            base: base.trim_end_matches('/').to_string(),
            http,
            token,
        })
    }

    fn req(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut r = self.http.request(method, format!("{}{}", self.base, path));
        if let Some(t) = &self.token {
            r = r.bearer_auth(t);
        }
        r
    }

    async fn json<T: serde::de::DeserializeOwned>(
        &self,
        r: reqwest::RequestBuilder,
    ) -> anyhow::Result<T> {
        let resp = r.send().await.context("server unreachable")?;
        let status = resp.status();
        let body = resp.text().await?;
        if !status.is_success() {
            let msg = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
                .unwrap_or(body);
            anyhow::bail!("{status}: {msg}");
        }
        Ok(serde_json::from_str(&body)?)
    }

    pub async fn modules(&self) -> anyhow::Result<Vec<spiderfootplus_core::ModuleMeta>> {
        self.json(self.req(reqwest::Method::GET, "/api/modules"))
            .await
    }

    pub async fn start_scan(
        &self,
        target: &str,
        modules: &[String],
        use_case: &str,
    ) -> anyhow::Result<uuid::Uuid> {
        let body =
            serde_json::json!({ "target": target, "modules": modules, "use_case": use_case });
        let v: Value = self
            .json(self.req(reqwest::Method::POST, "/api/scans").json(&body))
            .await?;
        Ok(v["id"].as_str().context("no id in response")?.parse()?)
    }

    /// Follow the SSE stream, calling `on_event` for each event until the
    /// server closes it (scan ended).
    pub async fn stream(
        &self,
        id: uuid::Uuid,
        mut on_event: impl FnMut(Event),
    ) -> anyhow::Result<()> {
        let resp = self
            .req(reqwest::Method::GET, &format!("/api/scans/{id}/stream"))
            .send()
            .await?
            .error_for_status()?;
        let mut body = resp.bytes_stream();
        let mut buf = String::new();
        while let Some(chunk) = body.next().await {
            let chunk = chunk?;
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(pos) = buf.find("\n\n") {
                let frame = buf[..pos].to_string();
                buf.drain(..pos + 2);
                for line in frame.lines() {
                    if let Some(data) = line.strip_prefix("data:") {
                        if let Ok(ev) = serde_json::from_str::<Event>(data.trim()) {
                            on_event(ev);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn scan_status(&self, id: uuid::Uuid) -> anyhow::Result<String> {
        let v: Value = self
            .json(self.req(reqwest::Method::GET, &format!("/api/scans/{id}")))
            .await?;
        Ok(v["status"].as_str().unwrap_or("?").to_string())
    }

    pub async fn correlations(&self, id: uuid::Uuid) -> anyhow::Result<Vec<Correlation>> {
        self.json(self.req(
            reqwest::Method::GET,
            &format!("/api/scans/{id}/correlations"),
        ))
        .await
    }

    async fn send(&self, r: reqwest::RequestBuilder) -> anyhow::Result<()> {
        let resp = r.send().await.context("server unreachable")?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            let msg = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(String::from))
                .unwrap_or(body);
            anyhow::bail!("{status}: {msg}");
        }
        Ok(())
    }

    /// The server's scans, newest first.
    pub async fn scans(&self) -> anyhow::Result<Vec<ScanRecord>> {
        self.json(self.req(reqwest::Method::GET, "/api/scans"))
            .await
    }

    pub async fn delete_scan(&self, id: uuid::Uuid) -> anyhow::Result<()> {
        self.send(self.req(reqwest::Method::DELETE, &format!("/api/scans/{id}")))
            .await
    }

    pub async fn resume_scan(&self, id: uuid::Uuid) -> anyhow::Result<()> {
        self.send(self.req(reqwest::Method::POST, &format!("/api/scans/{id}/resume")))
            .await
    }

    /// The server's data-source keys: module, whether one is set, and where
    /// from. Values never leave the server; `hint` is masked.
    pub async fn keys(&self) -> anyhow::Result<Vec<Value>> {
        self.json(self.req(reqwest::Method::GET, "/api/keys")).await
    }

    pub async fn set_key(&self, module: &str, key: &str) -> anyhow::Result<()> {
        let body = serde_json::json!({ "key": key });
        self.send(
            self.req(reqwest::Method::PUT, &format!("/api/keys/{module}"))
                .json(&body),
        )
        .await
    }

    pub async fn delete_key(&self, module: &str) -> anyhow::Result<()> {
        self.send(self.req(reqwest::Method::DELETE, &format!("/api/keys/{module}")))
            .await
    }

    /// A throwaway in-memory store holding the server's scan list, so the
    /// commands that read scans (`scans`, `show`, `report`, …) run unchanged
    /// against a server. Events come later, per scan, from [`Self::fetch_scan`].
    pub async fn mirror(&self) -> anyhow::Result<Store> {
        let store = Store::open_memory().await?;
        for rec in self.scans().await? {
            store.create_scan(&rec).await?;
            store.set_event_count(rec.id, rec.event_count).await?;
        }
        Ok(store)
    }

    /// Copy one scan's events, findings, logs and module statistics from the
    /// server into a store made by [`Self::mirror`].
    pub async fn fetch_scan(&self, store: &Store, id: uuid::Uuid) -> anyhow::Result<()> {
        const PAGE: i64 = 5000;
        // The count comes back as the events go in.
        store.set_event_count(id, 0).await?;
        let mut offset = 0;
        loop {
            let page: Vec<Event> = self
                .json(self.req(
                    reqwest::Method::GET,
                    &format!("/api/scans/{id}/events?limit={PAGE}&offset={offset}"),
                ))
                .await
                .context("reading the scan's events from the server")?;
            let n = page.len() as i64;
            store.insert_events(&page).await?;
            if n < PAGE {
                break;
            }
            offset += n;
        }
        store
            .replace_correlations(id, &self.correlations(id).await?)
            .await?;
        // Module health comes from the logs and statistics; both are optional
        // extras, so an older server without them still gives a report.
        if let Ok(logs) = self
            .json::<Vec<LogLine>>(self.req(reqwest::Method::GET, &format!("/api/scans/{id}/logs")))
            .await
        {
            let lines: Vec<(String, String, String)> = logs
                .into_iter()
                .map(|l| (l.module, l.level, l.message))
                .collect();
            store.log_many(id, &lines).await?;
        }
        if let Ok(stats) = self
            .json::<Vec<ModuleStat>>(
                self.req(reqwest::Method::GET, &format!("/api/scans/{id}/stats")),
            )
            .await
        {
            store.save_module_stats(id, &stats).await?;
        }
        Ok(())
    }
}
