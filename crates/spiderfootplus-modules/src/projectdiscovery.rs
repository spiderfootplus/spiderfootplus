//! Subdomains from ProjectDiscovery Chaos, a dataset of names collected from
//! internet-wide DNS and certificate data. One request per domain.
//!
//! Passive: the query goes to Chaos, never to the target. Needs the
//! operator's own key, which is free with an account.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

const SOURCE: &str = "ProjectDiscovery Chaos";

/// The names in a `/dns/<domain>/subdomains` answer, which lists labels
/// (`www`, `*.dev`) rather than whole names.
pub fn parse(domain: &str, v: &Value) -> Vec<String> {
    v.get("subdomains")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter_map(|l| keyed::under(domain, l))
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Default)]
pub struct ProjectDiscovery;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "projectdiscovery",
        summary: "Subdomains from the ProjectDiscovery Chaos dataset",
        categories: ["Passive DNS and Reputation"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["DOMAIN_NAME"],
        produced: ["INTERNET_NAME", "AFFILIATE_INTERNET_NAME"],
        options: [
            ("api_key", "", "ProjectDiscovery API key (spiderfootplus keys set projectdiscovery)"),
            ("api_base", "https://dns.projectdiscovery.io", "Chaos API base URL"),
            ("max_results", "5000", "Stop after this many names per scan")
        ],
        source: "ProjectDiscovery Chaos"
    }
});

#[async_trait]
impl Module for ProjectDiscovery {
    /// One key.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        keyed::require_key(ctx, SOURCE, "projectdiscovery")
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(domain) = keyed::domain_of(event) else {
            return Ok(());
        };
        if !ctx.first_time(domain.clone()) {
            return Ok(());
        }
        let url = format!(
            "{}/dns/{domain}/subdomains",
            keyed::base(ctx, "https://dns.projectdiscovery.io")
        );
        let Some(v) = keyed::ask(ctx, SOURCE, &url, &[("Authorization", keyed::key(ctx))]).await?
        else {
            return Ok(());
        };
        let cap = ctx.opt_usize("max_results", 5000);
        keyed::emit_subdomains(ctx, event, &domain, parse(&domain, &v), cap).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_become_whole_names() {
        let v: Value = serde_json::from_str(
            r#"{"domain":"example.com","subdomains":["www","*.dev","api.staging","*"],"count":4}"#,
        )
        .unwrap();
        assert_eq!(
            parse("example.com", &v),
            vec![
                "www.example.com",
                "dev.example.com",
                "api.staging.example.com"
            ]
        );
    }

    #[test]
    fn a_refusal_holds_no_names() {
        let v: Value =
            serde_json::from_str(r#"{"valid":false,"message":"invalid pdcp_api_token"}"#).unwrap();
        assert!(parse("example.com", &v).is_empty());
    }
}
