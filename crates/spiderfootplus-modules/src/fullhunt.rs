//! Subdomains from FullHunt, an attack-surface database built from
//! internet-wide discovery. One request per domain, names only.
//!
//! Passive: the query goes to FullHunt, never to the target. Needs the
//! operator's own key; the free plan has a monthly quota.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

const SOURCE: &str = "FullHunt";

/// The names in an `/api/v1/domain/<domain>/subdomains` answer, whose
/// `hosts` is a list of whole names.
pub fn parse(v: &Value) -> Vec<String> {
    v.get("hosts")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Default)]
pub struct FullHunt;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "fullhunt",
        summary: "Subdomains from the FullHunt attack-surface database",
        categories: ["Passive DNS and Reputation"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["DOMAIN_NAME"],
        produced: ["INTERNET_NAME", "AFFILIATE_INTERNET_NAME"],
        options: [
            ("api_key", "", "FullHunt API key (spiderfootplus keys set fullhunt)"),
            ("api_base", "https://fullhunt.io", "FullHunt base URL"),
            ("max_results", "2000", "Stop after this many names per scan")
        ],
        source: "FullHunt"
    }
});

#[async_trait]
impl Module for FullHunt {
    /// One key, a monthly quota.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        keyed::require_key(ctx, SOURCE, "fullhunt")
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(domain) = keyed::domain_of(event) else {
            return Ok(());
        };
        if !ctx.first_time(domain.clone()) {
            return Ok(());
        }
        let url = format!(
            "{}/api/v1/domain/{domain}/subdomains",
            keyed::base(ctx, "https://fullhunt.io")
        );
        let Some(v) = keyed::ask(ctx, SOURCE, &url, &[("X-API-KEY", keyed::key(ctx))]).await?
        else {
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
    fn reads_the_host_list() {
        let v: Value = serde_json::from_str(
            r#"{"domain":"example.com","hosts":["www.example.com","api.example.com"],
                "message":"","metadata":{"all_results_count":2,"user_tier":"free"},"status":200}"#,
        )
        .unwrap();
        assert_eq!(parse(&v), vec!["www.example.com", "api.example.com"]);
    }

    #[test]
    fn a_refusal_holds_no_names() {
        let v: Value =
            serde_json::from_str(r#"{"message":"Unauthorized access","success":false}"#).unwrap();
        assert!(parse(&v).is_empty());
    }
}
