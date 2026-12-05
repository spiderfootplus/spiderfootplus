//! Host names from urlscan.io, which keeps a public record of every page
//! people submit to it for scanning. Pages on the target's domain name hosts
//! that certificate logs and DNS datasets can miss: a login page on an
//! unlisted subdomain is there because someone once pasted its link.
//!
//! Only the host names are taken. The page URLs are left alone: people
//! submit links that carry session tokens and reset codes, and a scan has no
//! business fetching those.
//!
//! Passive: the query goes to urlscan.io, never to the target. Works without
//! a key; the operator's own key raises the search quota.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

const SOURCE: &str = "urlscan.io";

/// The page host of each result in a `/api/v1/search/` answer.
pub fn parse(v: &Value) -> Vec<String> {
    v.get("results")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|r| r.pointer("/page/domain").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Default)]
pub struct UrlScan;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "urlscan",
        summary: "Host names on the target's domain from pages submitted to urlscan.io",
        categories: ["Search Engines"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["DOMAIN_NAME"],
        produced: ["INTERNET_NAME", "AFFILIATE_INTERNET_NAME"],
        options: [
            ("api_key", "", "urlscan.io API key, optional: raises the search quota (spiderfootplus keys set urlscan)"),
            ("api_base", "https://urlscan.io", "urlscan.io base URL"),
            ("size", "100", "Results to ask for (1-10000; above 100 needs a key)"),
            ("max_results", "1000", "Stop after this many names per scan")
        ],
        source: "urlscan.io"
    }
});

#[async_trait]
impl Module for UrlScan {
    /// The search API has a small per-minute quota.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(domain) = keyed::domain_of(event) else {
            return Ok(());
        };
        if !ctx.first_time(domain.clone()) {
            return Ok(());
        }
        // Pages on the domain itself or on any name under it.
        let url = format!(
            "{}/api/v1/search/?q=page.apexDomain%3A{domain}%20OR%20page.domain%3A{domain}&size={}",
            keyed::base(ctx, "https://urlscan.io"),
            ctx.opt_usize("size", 100).clamp(1, 10_000)
        );
        let Some(v) = keyed::ask(ctx, SOURCE, &url, &[("API-Key", keyed::key(ctx))]).await? else {
            return Ok(());
        };
        let cap = ctx.opt_usize("max_results", 1000);
        keyed::emit_subdomains(ctx, event, &domain, parse(&v), cap).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_page_host_of_each_result() {
        let v = serde_json::from_str(
            r#"{"results":[
                {"task":{"domain":"example.com","url":"http://example.com/"},
                 "page":{"domain":"www.example.com","ip":"93.184.216.34","url":"https://www.example.com/"}},
                {"task":{"domain":"login.example.com"},"page":{"domain":"login.example.com"}},
                {"task":{"domain":"example.com"},"page":{}},
                {"page":{"domain":"cdn.other.test"}}],
               "total":4,"took":12,"has_more":false}"#,
        )
        .unwrap();
        assert_eq!(
            parse(&v),
            vec!["www.example.com", "login.example.com", "cdn.other.test"]
        );
    }

    #[test]
    fn an_error_answer_holds_no_names() {
        let v = serde_json::from_str(r#"{"message":"Rate limit exceeded","status":429}"#).unwrap();
        assert!(parse(&v).is_empty());
    }
}
