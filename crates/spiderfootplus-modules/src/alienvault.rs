//! AlienVault OTX (Open Threat Exchange): passive DNS for the target's
//! domain and the threat score OTX gives each of its addresses.
//!
//! - A domain is looked up in OTX passive DNS, which lists every name OTX has
//!   seen resolve under it, current or not.
//! - An address is looked up in OTX's reputation data. An address with a
//!   threat score has been seen attacking, scanning or hosting malware.
//!
//! Passive: the queries go to OTX, never to the target. Needs the operator's
//! own key, which is free with an account.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;
use std::net::IpAddr;

const SOURCE: &str = "AlienVault OTX";

/// The host names in a `/indicators/domain/<domain>/passive_dns` answer.
pub fn parse_passive_dns(v: &Value) -> Vec<String> {
    v.get("passive_dns")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|r| r.get("hostname").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The threat score and what it is for (`Malicious Host`, `Scanning Host`,
/// ...) in a `/reputation` answer. `None` when OTX has no reputation record,
/// which it writes as `{"reputation": null}`.
pub fn parse_reputation(v: &Value) -> Option<(u64, Vec<String>)> {
    let rep = v.get("reputation").filter(|r| r.is_object())?;
    let score = rep.get("threat_score").and_then(Value::as_u64)?;
    let mut kinds: Vec<String> = rep
        .get("counts")
        .and_then(Value::as_object)
        .map(|c| c.keys().cloned().collect())
        .unwrap_or_default();
    kinds.sort();
    Some((score, kinds))
}

#[derive(Default)]
pub struct AlienVault;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "alienvault",
        summary: "Passive DNS names and address threat scores from AlienVault OTX",
        categories: ["Threat Intelligence"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["DOMAIN_NAME", "IP_ADDRESS", "IPV6_ADDRESS"],
        produced: ["INTERNET_NAME", "AFFILIATE_INTERNET_NAME", "MALICIOUS_IPADDR"],
        options: [
            ("api_key", "", "AlienVault OTX API key (spiderfootplus keys set alienvault)"),
            ("api_base", "https://otx.alienvault.com", "OTX base URL"),
            ("passive_dns", "true", "Look up the domain in OTX passive DNS"),
            ("reputation", "true", "Look up each address in OTX reputation data"),
            ("min_threat_score", "2", "Report an address at or above this OTX threat score (1-7)"),
            ("max_results", "2000", "Stop after this many names per scan"),
            ("max_ips", "200", "Stop after checking this many addresses"),
            ("skip_cdn", "true", "Skip CDN edge addresses: their reputation is about other tenants")
        ],
        source: "AlienVault OTX"
    }
});

impl AlienVault {
    async fn domain(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(domain) = keyed::domain_of(event) else {
            return Ok(());
        };
        if !ctx.opt_bool("passive_dns") || !ctx.first_in("domain", domain.clone()) {
            return Ok(());
        }
        let url = format!(
            "{}/api/v1/indicators/domain/{domain}/passive_dns",
            keyed::base(ctx, "https://otx.alienvault.com")
        );
        let Some(v) = keyed::ask(ctx, SOURCE, &url, &[("X-OTX-API-KEY", keyed::key(ctx))]).await?
        else {
            return Ok(());
        };
        let cap = ctx.opt_usize("max_results", 2000);
        keyed::emit_subdomains(ctx, event, &domain, parse_passive_dns(&v), cap).await;
        Ok(())
    }

    async fn address(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(ip) = keyed::public_ip(&event.data) else {
            return Ok(());
        };
        if !ctx.opt_bool("reputation")
            || (ctx.opt_bool("skip_cdn") && crate::cdn::edge_provider(ip).is_some())
        {
            return Ok(());
        }
        let ip_str = ip.to_string();
        if !ctx.first_in_capped("ip", ip_str.clone(), ctx.opt_usize("max_ips", 200)) {
            return Ok(());
        }
        let kind = match ip {
            IpAddr::V4(_) => "IPv4",
            IpAddr::V6(_) => "IPv6",
        };
        let url = format!(
            "{}/api/v1/indicators/{kind}/{ip_str}/reputation",
            keyed::base(ctx, "https://otx.alienvault.com")
        );
        let Some(v) = keyed::ask(ctx, SOURCE, &url, &[("X-OTX-API-KEY", keyed::key(ctx))]).await?
        else {
            return Ok(());
        };
        let Some((score, kinds)) = parse_reputation(&v) else {
            return Ok(());
        };
        if score < (ctx.opt_usize("min_threat_score", 2) as u64).max(1) {
            return Ok(());
        }
        let why = if kinds.is_empty() {
            String::new()
        } else {
            format!(" ({})", kinds.join(", "))
        };
        let sev = if score >= 4 {
            Severity::High
        } else {
            Severity::Medium
        };
        let ev = Event::new(
            ctx.scan_id,
            "MALICIOUS_IPADDR",
            format!("[alienvault] {ip_str} has OTX threat score {score} of 7{why}"),
            "alienvault",
            Some(event),
        )
        .with_risk(sev.risk());
        ctx.emit_event(ev).await;
        Ok(())
    }
}

#[async_trait]
impl Module for AlienVault {
    /// One key.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        keyed::require_key(ctx, SOURCE, "alienvault")
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        match event.event_type.as_str() {
            "DOMAIN_NAME" => self.domain(event, ctx).await,
            _ => self.address(event, ctx).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_passive_dns_host_names() {
        let v = serde_json::from_str(
            r#"{"passive_dns":[
                {"address":"93.184.216.34","first":"2023-01-02T03:04:05","last":"2026-11-01T00:00:00",
                 "hostname":"www.example.com","record_type":"A","asset_type":"hostname","asn":"AS15133 edgecast"},
                {"address":"mail.example.com","hostname":"example.com","record_type":"MX"},
                {"address":"2606:2800:220:1::1","hostname":"old.example.com","record_type":"AAAA"},
                {"address":"1.2.3.4"}],"count":4}"#,
        )
        .unwrap();
        assert_eq!(
            parse_passive_dns(&v),
            vec!["www.example.com", "example.com", "old.example.com"]
        );
        assert!(
            parse_passive_dns(&serde_json::json!({"detail": "Authentication required"})).is_empty()
        );
    }

    #[test]
    fn reads_a_threat_score() {
        let v = serde_json::from_str(
            r#"{"reputation":{"threat_score":3,"counts":{"Scanning Host":14,"Malicious Host":2},
                "first_seen":"2026-01-02T00:00:00","last_seen":"2026-11-30T00:00:00",
                "activities":[{"name":"Scanning Host","first_date":"2026-01-02T00:00:00","last_date":"2026-11-30T00:00:00"}]}}"#,
        )
        .unwrap();
        assert_eq!(
            parse_reputation(&v),
            Some((
                3,
                vec!["Malicious Host".to_string(), "Scanning Host".to_string()]
            ))
        );
    }

    #[test]
    fn no_record_is_not_a_score() {
        // What OTX answers for an address it has no reputation data on.
        assert_eq!(
            parse_reputation(&serde_json::json!({"reputation": null})),
            None
        );
        assert_eq!(parse_reputation(&serde_json::json!({})), None);
        assert_eq!(
            parse_reputation(&serde_json::json!({"reputation": {}})),
            None
        );
    }
}
