//! Certificate transparency via Cert Spotter's issuance search: a second,
//! independent view of the CT logs, so subdomain discovery doesn't depend
//! on crt.sh alone (which is often overloaded). Works without a key in
//! small volumes; `spiderfootplus keys set certspotter <key>` raises the limits.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde::Deserialize;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::BTreeSet;

pub struct CertSpotter;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "certspotter",
        summary: "Find hostnames in Certificate Transparency logs via Cert Spotter (second CT source)",
        categories: ["Search Engines"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: [],
        watched: ["DOMAIN_NAME"],
        produced: ["INTERNET_NAME", "RAW_RIR_DATA"],
        options: [
            ("api_key", "", "Optional API key (raises rate limits); set with `spiderfootplus keys set certspotter`"),
            ("maxpages", "5", "Stop after this many result pages"),
            ("api_base", "https://api.certspotter.com", "API base URL")
        ],
        source: "https://api.certspotter.com"
    }
});

#[derive(Deserialize)]
pub struct Issuance {
    pub id: String,
    #[serde(default)]
    pub dns_names: Vec<String>,
}

/// Hostnames from a page of issuances, cleaned like crt.sh's: wildcard
/// prefix dropped, lower-cased, junk skipped.
pub fn names(page: &[Issuance]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for i in page {
        for n in &i.dns_names {
            let n = n.trim().trim_start_matches("*.").to_lowercase();
            if n.is_empty() || n.contains(' ') || n.contains('@') {
                continue;
            }
            out.insert(n);
        }
    }
    out
}

#[async_trait]
impl Module for CertSpotter {
    /// The free Cert Spotter API is tightly rate-limited.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim_end_matches('.').to_lowercase();
        let base = ctx
            .opt("api_base")
            .filter(|s| !s.is_empty())
            .unwrap_or("https://api.certspotter.com")
            .trim_end_matches('/')
            .to_string();
        let key = ctx
            .opt("api_key")
            .filter(|k| !k.is_empty())
            .map(str::to_string);
        let max_pages = ctx.opt_usize("maxpages", 5).max(1);

        let mut all = BTreeSet::new();
        let mut after: Option<String> = None;
        for _ in 0..max_pages {
            if ctx.is_cancelled() {
                break;
            }
            let mut url = format!(
                "{base}/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
            );
            if let Some(a) = &after {
                url.push_str(&format!("&after={a}"));
            }
            let mut req = ctx.http.raw().get(&url);
            if let Some(k) = &key {
                req = req.bearer_auth(k);
            }
            let resp = ctx
                .http
                .send(req)
                .await
                .map_err(|e| anyhow::anyhow!("Cert Spotter lookup for {domain} failed: {e}"))?;
            if resp.status == 429 {
                // Keep what earlier pages found, but say the view is partial.
                emit_names(ctx, event, &domain, &all).await;
                anyhow::bail!(
                    "Cert Spotter rate limit reached for {domain} (an API key raises it: spiderfootplus keys set certspotter)"
                );
            }
            if resp.status >= 400 {
                anyhow::bail!("Cert Spotter returned HTTP {} for {domain}", resp.status);
            }
            let page: Vec<Issuance> = serde_json::from_str(&resp.body).map_err(|e| {
                anyhow::anyhow!("Cert Spotter returned an unreadable response: {e}")
            })?;
            let Some(last) = page.last().map(|i| i.id.clone()) else {
                break; // empty page: no more results
            };
            all.extend(names(&page));
            after = Some(last);
        }
        emit_names(ctx, event, &domain, &all).await;
        Ok(())
    }
}

async fn emit_names(ctx: &ModuleCtx, event: &Event, domain: &str, names: &BTreeSet<String>) {
    ctx.emit(
        "RAW_RIR_DATA",
        format!("Cert Spotter: {} unique names for {domain}", names.len()),
        event,
    )
    .await;
    for n in names {
        if n == domain {
            continue;
        }
        if ctx.is_on_target_host(n) {
            ctx.emit("INTERNET_NAME", n, event).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_issuances_and_cleans_names() {
        let body = r#"[
            {"id":"1","tbs_sha256":"x","dns_names":["example.com","*.example.com","WWW.Example.com"]},
            {"id":"2","dns_names":["api.example.com","bad name","mail@example.com"]},
            {"id":"3"}
        ]"#;
        let page: Vec<Issuance> = serde_json::from_str(body).unwrap();
        assert_eq!(page.last().unwrap().id, "3");
        let n: Vec<String> = names(&page).into_iter().collect();
        assert_eq!(n, ["api.example.com", "example.com", "www.example.com"]);
    }
}
