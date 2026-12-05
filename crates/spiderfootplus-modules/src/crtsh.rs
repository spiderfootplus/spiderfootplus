//! Certificate transparency via crt.sh. Replaces `sfp_crt`. Free, no key,
//! and still one of the best passive subdomain sources.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde::Deserialize;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::BTreeSet;

pub struct CrtSh;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "crtsh",
        summary: "Find hostnames and certificates in Certificate Transparency logs via crt.sh",
        categories: ["Search Engines"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: [],
        watched: ["DOMAIN_NAME"],
        produced: ["INTERNET_NAME", "AFFILIATE_INTERNET_NAME", "INTERNET_NAME_UNRESOLVED", "RAW_RIR_DATA"],
        options: [
            ("verify", "true", "Only report names under the target domain"),
            ("maxresults", "5000", "Stop after this many certificate rows"),
            ("retries", "3", "Retry this many times when crt.sh is overloaded (HTTP 5xx or timeout)"),
            ("exclude_expired", "true", "Skip expired certificates — a much smaller, faster response that crt.sh is far less likely to reject with a 502"),
            ("api_base", "https://crt.sh", "Service base URL")
        ],
        source: "https://crt.sh"
    }
});

#[derive(Deserialize)]
struct Row {
    name_value: String,
}

/// Waits between attempts when crt.sh is overloaded.
const BACKOFF_SECS: [u64; 3] = [3, 8, 15];

/// GET crt.sh's JSON, retrying on overload (5xx, timeouts, connection
/// errors). A 4xx or an unreadable body is a real error and fails at once.
/// Being overloaded or unreachable after every attempt returns `Ok(None)` — an
/// outage, not a bug: crt.sh is notoriously flaky and Certificate Transparency
/// is also covered by certspotter, so the caller treats it as "unavailable"
/// rather than failing the whole module.
async fn fetch_with_retries(
    ctx: &ModuleCtx,
    url: &str,
    domain: &str,
) -> anyhow::Result<Option<Vec<Row>>> {
    let retries = ctx.opt_usize("retries", 3).min(BACKOFF_SECS.len());
    let mut last = String::new();
    for attempt in 0..=retries {
        if attempt > 0 {
            if ctx.is_cancelled() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(BACKOFF_SECS[attempt - 1])).await;
        }
        match ctx.http.get(url).await {
            Ok(r) if r.status == 200 => {
                let rows = serde_json::from_str(&r.body).map_err(|e| {
                    anyhow::anyhow!("crt.sh returned an unreadable response for {domain}: {e}")
                })?;
                return Ok(Some(rows));
            }
            Ok(r) if r.status >= 500 || r.status == 429 => {
                last = format!("HTTP {}", r.status);
            }
            Ok(r) => anyhow::bail!("crt.sh lookup for {domain} failed: HTTP {}", r.status),
            Err(e) => last = e.to_string(),
        }
    }
    tracing::debug!("crt.sh unavailable for {domain} after retries: {last}");
    Ok(None)
}

#[async_trait]
impl Module for CrtSh {
    /// Crt.sh is slow and easily overloaded.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        // Queried once per registered domain (DOMAIN_NAME is emitted for the
        // apex too), so crt.sh isn't hit once per subdomain.
        let domain = event.data.trim_end_matches('.').to_lowercase();
        let base = ctx
            .opt("api_base")
            .filter(|s| !s.is_empty())
            .unwrap_or("https://crt.sh")
            .trim_end_matches('/');
        // Expired certs balloon the response for long-lived domains, which is
        // exactly when crt.sh starts returning 502. Excluding them keeps the
        // query light and reliable; current infrastructure is still covered
        // here and by certspotter.
        let exclude = if ctx.opt_bool("exclude_expired") {
            "&exclude=expired"
        } else {
            ""
        };
        let url = format!("{base}/?q=%25.{domain}&output=json{exclude}");
        let rows = match fetch_with_retries(ctx, &url, &domain).await? {
            Some(rows) => rows,
            None => {
                // crt.sh is overloaded or unreachable. Certificate Transparency
                // is still covered by certspotter, so leave a note and finish
                // cleanly instead of marking the module failed.
                ctx.emit(
                    "RAW_RIR_DATA",
                    format!(
                        "crt.sh unavailable for {domain} (service overloaded); \
                         certificate transparency still covered by certspotter"
                    ),
                    event,
                )
                .await;
                tracing::warn!(scan = %ctx.scan_id, "crt.sh unavailable for {domain}");
                return Ok(());
            }
        };
        let max = ctx.opt_usize("maxresults", 5000);
        let mut names = BTreeSet::new();
        for r in rows.iter().take(max) {
            for n in r.name_value.lines() {
                let n = n.trim().trim_start_matches("*.").to_lowercase();
                if n.is_empty() || n.contains(' ') || n.contains('@') {
                    continue;
                }
                names.insert(n);
            }
        }
        ctx.emit(
            "RAW_RIR_DATA",
            format!("crt.sh: {} unique names for {domain}", names.len()),
            event,
        )
        .await;
        for n in names {
            if n == domain {
                continue;
            }
            if ctx.is_on_target_host(&n) {
                ctx.emit("INTERNET_NAME", n, event).await;
            } else if !ctx.opt_bool("verify") {
                ctx.emit("AFFILIATE_INTERNET_NAME", n, event).await;
            }
        }
        Ok(())
    }
}
