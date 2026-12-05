//! Subdomains from LeakIX, which indexes services and leaks it finds by
//! scanning the internet. Only its subdomain list is read: one request per
//! domain, names only.
//!
//! Passive: the query goes to LeakIX, never to the target. Needs the
//! operator's own key, which is free with an account.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

const SOURCE: &str = "LeakIX";

/// The names in an `/api/subdomains/<domain>` answer: a list of
/// `{subdomain, distinct_ips, last_seen}`, or `null` when there are none.
pub fn parse(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r.get("subdomain").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Default)]
pub struct LeakIx;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "leakix",
        summary: "Subdomains seen by LeakIX's internet-wide scans",
        categories: ["Passive DNS and Reputation"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["DOMAIN_NAME"],
        produced: ["INTERNET_NAME", "AFFILIATE_INTERNET_NAME"],
        options: [
            ("api_key", "", "LeakIX API key (spiderfootplus keys set leakix)"),
            ("api_base", "https://leakix.net", "LeakIX base URL"),
            ("max_results", "2000", "Stop after this many names per scan")
        ],
        source: "LeakIX"
    }
});

#[async_trait]
impl Module for LeakIx {
    /// LeakIX allows about one request a second per key.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        keyed::require_key(ctx, SOURCE, "leakix")
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(domain) = keyed::domain_of(event) else {
            return Ok(());
        };
        if !ctx.first_time(domain.clone()) {
            return Ok(());
        }
        let url = format!(
            "{}/api/subdomains/{domain}",
            keyed::base(ctx, "https://leakix.net")
        );
        let Some(v) = keyed::ask(ctx, SOURCE, &url, &[("api-key", keyed::key(ctx))]).await? else {
            return Ok(());
        };
        let cap = ctx.opt_usize("max_results", 2000);
        keyed::emit_subdomains(ctx, event, &domain, parse(&v), cap).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_subdomain_of_each_row() {
        let v: Value = serde_json::from_str(
            r#"[{"subdomain":"www.example.com","distinct_ips":2,"last_seen":"2026-11-30T10:11:12.000Z"},
                {"subdomain":"vpn.example.com","distinct_ips":1,"last_seen":"2026-10-02T00:00:00.000Z"},
                {"distinct_ips":1}]"#,
        )
        .unwrap();
        assert_eq!(parse(&v), vec!["www.example.com", "vpn.example.com"]);
    }

    #[test]
    fn null_and_messages_hold_no_names() {
        for body in ["null", r#""Incorrect API Key""#, "{}"] {
            let v: Value = serde_json::from_str(body).unwrap();
            assert!(parse(&v).is_empty(), "{body}");
        }
    }
}
