//! Subdomains from SecurityTrails, which keeps current and historic DNS data
//! for most registered domains. One request per domain: the free plan allows
//! only a few dozen a month, so nothing else is asked.
//!
//! Passive: the query goes to SecurityTrails, never to the target. Needs the
//! operator's own key.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

const SOURCE: &str = "SecurityTrails";

/// The names in a `/v1/domain/<domain>/subdomains` answer, which lists
/// labels (`www`, `a.b`) rather than whole names.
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
pub struct SecurityTrails;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "securitytrails",
        summary: "Subdomains from SecurityTrails' current and historic DNS data",
        categories: ["Passive DNS and Reputation"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["DOMAIN_NAME"],
        produced: ["INTERNET_NAME", "AFFILIATE_INTERNET_NAME"],
        options: [
            ("api_key", "", "SecurityTrails API key (spiderfootplus keys set securitytrails)"),
            ("api_base", "https://api.securitytrails.com", "SecurityTrails API base URL"),
            ("include_inactive", "true", "Also list names that no longer resolve"),
            ("max_results", "2000", "Stop after this many names per scan")
        ],
        source: "SecurityTrails"
    }
});

#[async_trait]
impl Module for SecurityTrails {
    /// One key, a small monthly quota.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        keyed::require_key(ctx, SOURCE, "securitytrails")
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(domain) = keyed::domain_of(event) else {
            return Ok(());
        };
        if !ctx.first_time(domain.clone()) {
            return Ok(());
        }
        let url = format!(
            "{}/v1/domain/{domain}/subdomains?children_only=false&include_inactive={}",
            keyed::base(ctx, "https://api.securitytrails.com"),
            ctx.opt_bool("include_inactive")
        );
        let Some(v) = keyed::ask(ctx, SOURCE, &url, &[("APIKEY", keyed::key(ctx))]).await? else {
            return Ok(());
        };
        let cap = ctx.opt_usize("max_results", 2000);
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
            r#"{"endpoint":"/v1/domain/example.com/subdomains","meta":{"limit_reached":false},
                "subdomain_count":4,"subdomains":["www","mail.eu","*.dev",""]}"#,
        )
        .unwrap();
        assert_eq!(
            parse("example.com", &v),
            vec!["www.example.com", "mail.eu.example.com", "dev.example.com"]
        );
    }

    #[test]
    fn an_answer_without_names_is_empty() {
        for body in [
            r#"{"message":"x"}"#,
            r#"{"subdomains":null}"#,
            "[]",
            r#"{"subdomains":[1,2]}"#,
        ] {
            let v: Value = serde_json::from_str(body).unwrap();
            assert!(parse("example.com", &v).is_empty(), "{body}");
        }
    }
}
