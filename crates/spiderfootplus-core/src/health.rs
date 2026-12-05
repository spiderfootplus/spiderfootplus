//! Data-source health: check that every module's outside data source still
//! answers. Each probe feeds one known-good input to one module, the same way
//! `spiderfootplus try` does, and grades the result. Used by
//! `spiderfootplus health`, the nightly workflow and the server's
//! `/api/health`.

use crate::{http::HttpClient, Event, GlobalConfig, ModuleCtx, ModuleRegistry, Target};
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

const PROBES: &str = include_str!("../health_probes.yaml");

#[derive(Debug, Clone, Deserialize)]
pub struct Probe {
    pub module: String,
    pub event_type: String,
    pub data: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default = "yes")]
    pub expect: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// The source answered (and emitted data when data was expected).
    Ok,
    /// The module ran but said its source was unavailable or rate-limited.
    Degraded,
    /// Data was expected and nothing came back.
    Empty,
    /// The module returned an error.
    Error,
    /// No answer within the time limit.
    Timeout,
    /// The module opted out, usually because it needs a key you have not set.
    Skipped,
}

impl Status {
    pub fn failed(self) -> bool {
        matches!(self, Status::Empty | Status::Error | Status::Timeout)
    }
    pub fn label(self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::Degraded => "degraded",
            Status::Empty => "empty",
            Status::Error => "error",
            Status::Timeout => "timeout",
            Status::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ProbeResult {
    pub module: String,
    pub input: String,
    pub status: Status,
    pub events: usize,
    pub millis: u128,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub version: &'static str,
    pub checked_at: String,
    pub results: Vec<ProbeResult>,
}

impl Report {
    pub fn failed(&self) -> usize {
        self.results.iter().filter(|r| r.status.failed()).count()
    }
}

pub fn probes() -> anyhow::Result<Vec<Probe>> {
    crate::yaml::from_str(PROBES).map_err(anyhow::Error::msg)
}

/// Words a module uses in a note when its source is down but it carried on.
fn sounds_degraded(data: &str) -> bool {
    let d = data.to_ascii_lowercase();
    [
        "unavailable",
        "rate limit",
        "rate-limit",
        "ratelimit",
        "overloaded",
        "http 429",
    ]
    .iter()
    .any(|w| d.contains(w))
}

/// Grade one probe from what the module did. Pure, so it is unit-tested.
pub fn grade(
    expect: bool,
    events: &[(String, String)],
    error: Option<&str>,
) -> (Status, Option<String>) {
    if let Some(e) = error {
        return (Status::Error, Some(e.to_string()));
    }
    if let Some((_, d)) = events.iter().find(|(_, d)| sounds_degraded(d)) {
        return (Status::Degraded, Some(d.clone()));
    }
    if expect && events.is_empty() {
        return (
            Status::Empty,
            Some("no events from a known-good input".into()),
        );
    }
    (Status::Ok, None)
}

async fn run_probe(
    reg: &ModuleRegistry,
    cfg: &GlobalConfig,
    http: HttpClient,
    p: Probe,
    limit: Duration,
) -> ProbeResult {
    let input = format!("{} {}", p.event_type, p.data);
    let started = Instant::now();
    let done = |status, events, detail| ProbeResult {
        module: p.module.clone(),
        input: input.clone(),
        status,
        events,
        millis: started.elapsed().as_millis(),
        detail,
    };
    let Some(m) = reg.get(&p.module).cloned() else {
        return done(Status::Error, 0, Some("no such module".into()));
    };
    let raw = p.target.as_deref().unwrap_or(&p.data);
    let tgt = Target::parse(raw).unwrap_or(Target {
        value: raw.to_string(),
        kind: crate::TargetKind::Domain,
    });
    let opts = cfg.options_for(&p.module, &m.meta().default_options());
    let (ctx, mut rx) = ModuleCtx::standalone(tgt.clone(), &p.module, opts, http);
    if let Err(e) = m.setup(&ctx).await {
        return done(Status::Skipped, 0, Some(format!("{e:#}")));
    }
    let root = Event::root(ctx.scan_id, &tgt.value);
    let ev = Event::new(
        ctx.scan_id,
        &p.event_type,
        p.data.clone(),
        "spiderfootplus",
        Some(&root),
    );
    // Collect concurrently so a chatty module never blocks on a full channel.
    let collector = tokio::spawn(async move {
        let mut got = Vec::new();
        while let Some(e) = rx.recv().await {
            got.push((e.event_type, e.data));
        }
        got
    });
    let outcome = tokio::time::timeout(limit, m.handle(&ev, &ctx)).await;
    drop(ctx);
    let events = collector.await.unwrap_or_default();
    match outcome {
        Err(_) => done(
            Status::Timeout,
            events.len(),
            Some(format!("no answer in {}s", limit.as_secs())),
        ),
        Ok(res) => {
            let err = res.err().map(|e| format!("{e:#}"));
            let (status, detail) = grade(p.expect, &events, err.as_deref());
            done(status, events.len(), detail)
        }
    }
}

pub async fn run(
    reg: &ModuleRegistry,
    cfg: &GlobalConfig,
    only: &[String],
    timeout: Duration,
    jobs: usize,
) -> anyhow::Result<Report> {
    let http = HttpClient::new(cfg)?;
    let mut list = probes()?;
    if !only.is_empty() {
        list.retain(|p| only.iter().any(|m| m == &p.module));
        if list.is_empty() {
            anyhow::bail!("no health probe for {}", only.join(", "));
        }
    }
    let mut results: Vec<ProbeResult> = futures::stream::iter(list)
        .map(|p| run_probe(reg, cfg, http.clone(), p, timeout))
        .buffer_unordered(jobs.max(1))
        .collect()
        .await;
    results.sort_by(|a, b| a.module.cmp(&b.module));
    Ok(Report {
        version: env!("CARGO_PKG_VERSION"),
        checked_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        results,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(t: &str, d: &str) -> (String, String) {
        (t.to_string(), d.to_string())
    }

    #[test]
    fn probes_parse() {
        assert!(probes().unwrap().len() > 20);
    }
    #[test]
    fn grading() {
        assert_eq!(grade(true, &[], Some("boom")).0, Status::Error);
        assert_eq!(grade(true, &[], None).0, Status::Empty);
        assert_eq!(grade(false, &[], None).0, Status::Ok);
        assert_eq!(
            grade(true, &[ev("DOMAIN_NAME", "a.example.com")], None).0,
            Status::Ok
        );
        assert_eq!(
            grade(
                true,
                &[ev("RAW_RIR_DATA", "crt.sh unavailable for x")],
                None
            )
            .0,
            Status::Degraded
        );
        assert!(
            Status::Timeout.failed() && !Status::Skipped.failed() && !Status::Degraded.failed()
        );
    }
}
