//! Autonomous-system mapping. `ip_owner` tells you the registered network and its
//! owner from RDAP; this adds the routing view: the BGP origin AS an address is
//! announced from, the exact announced prefix, and the AS holder — and, optionally,
//! every other prefix that AS announces, which expands a self-hosting organisation
//! from one IP to its whole netblock footprint.
//!
//! Fully passive — all data comes from the keyless RIPEstat API, nothing is sent to
//! the target. Expansion to an AS's other prefixes is opt-in and capped, because a
//! cloud/CDN AS announces thousands of prefixes that do not belong to the target.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::net::IpAddr;

/// Public, routable addresses only.
fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
                || v4.octets()[0] >= 224)
        }
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified()),
    }
}

/// (prefix, [asn]) from a RIPEstat network-info response. ASNs arrive as strings
/// or numbers depending on the field, so accept both.
pub fn parse_network_info(body: &str) -> (Option<String>, Vec<String>) {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return (None, Vec::new());
    };
    let data = v.get("data");
    let prefix = data
        .and_then(|d| d.get("prefix"))
        .and_then(Value::as_str)
        .filter(|p| !p.is_empty())
        .map(str::to_string);
    let asns = data
        .and_then(|d| d.get("asns"))
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| {
                    x.as_str()
                        .map(str::to_string)
                        .or_else(|| x.as_u64().map(|n| n.to_string()))
                })
                .collect()
        })
        .unwrap_or_default();
    (prefix, asns)
}

/// AS holder name from a RIPEstat as-overview response.
pub fn parse_as_holder(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body)
        .ok()?
        .get("data")?
        .get("holder")?
        .as_str()
        .filter(|h| !h.is_empty())
        .map(str::to_string)
}

/// Announced prefixes from a RIPEstat announced-prefixes response.
pub fn parse_announced(body: &str) -> Vec<String> {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("data")
                .and_then(|d| d.get("prefixes"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|p| p.get("prefix").and_then(Value::as_str).map(str::to_string))
                        .collect()
                })
        })
        .unwrap_or_default()
}

#[derive(Default)]
pub struct AsnMap;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "asn_map",
        summary: "BGP autonomous system, announced prefix and AS holder for each IP, with optional expansion to the whole AS netblock (RIPEstat, no key)",
        categories: ["Passive DNS and Reputation"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["IP_ADDRESS", "IPV6_ADDRESS"],
        produced: ["BGP_AS_MEMBER", "BGP_AS_OWNER", "NETBLOCK_MEMBER"],
        options: [
            ("api_base", "https://stat.ripe.net", "RIPEstat Data API base URL (no key required)"),
            ("max_ips", "64", "Stop after this many distinct IPs"),
            ("delay_ms", "300", "Pause between IP lookups to stay friendly to the API"),
            ("expand_prefixes", "false", "Also emit every other prefix the AS announces (the org's full netblock)"),
            ("max_prefixes", "128", "When expanding, cap prefixes per AS (a cloud AS announces thousands)")
        ],
        source: "RIPEstat"
    }
});

impl AsnMap {
    async fn emit_unique(&self, ty: &str, data: String, ctx: &ModuleCtx, src: &Event) {
        if !ctx.first_in("emitted", format!("{ty}|{data}")) {
            return;
        }
        ctx.emit(ty, data, src).await;
    }

    /// RIPEstat's answer; `Ok(None)` when it has no record, an error when
    /// it cannot be reached or fails.
    async fn get_json(&self, ctx: &ModuleCtx, url: &str) -> anyhow::Result<Option<String>> {
        Ok(crate::source_answer("RIPEstat", ctx.http.get_cached(url).await)?.map(|r| r.body))
    }
}

#[async_trait]
impl Module for AsnMap {
    /// One third-party API (RIPEstat).
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let ip_str = event.data.trim().to_string();
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            return Ok(());
        };
        if !is_public(&ip) {
            return Ok(());
        }
        if !ctx.first_in_capped("ip", ip_str.as_str(), ctx.opt_usize("max_ips", 64)) {
            return Ok(());
        }

        let delay = ctx.opt_usize("delay_ms", 300);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay as u64)).await;
        }

        let base = ctx
            .opt("api_base")
            .unwrap_or("https://stat.ripe.net")
            .trim_end_matches('/');

        let ni = match self
            .get_json(
                ctx,
                &format!("{base}/data/network-info/data.json?resource={ip_str}"),
            )
            .await?
        {
            Some(b) => b,
            None => return Ok(()),
        };
        let (prefix, asns) = parse_network_info(&ni);

        // The announced prefix this IP falls in (BGP view, complements RDAP).
        if let Some(p) = &prefix {
            self.emit_unique("NETBLOCK_MEMBER", p.clone(), ctx, event)
                .await;
        }

        let expand = ctx.opt_bool("expand_prefixes");
        let max_prefixes = ctx.opt_usize("max_prefixes", 128);

        for asn in asns {
            self.emit_unique("BGP_AS_MEMBER", format!("AS{asn}"), ctx, event)
                .await;

            // Holder + (optional) expansion are per-AS work — do each AS once.
            if !ctx.first_in("asn", asn.clone()) {
                continue;
            }

            if let Some(body) = self
                .get_json(
                    ctx,
                    &format!("{base}/data/as-overview/data.json?resource=AS{asn}"),
                )
                .await
                .ok()
                .flatten()
            {
                if let Some(holder) = parse_as_holder(&body) {
                    self.emit_unique("BGP_AS_OWNER", format!("AS{asn} {holder}"), ctx, event)
                        .await;
                }
            }

            if expand {
                if let Some(body) = self
                    .get_json(
                        ctx,
                        &format!("{base}/data/announced-prefixes/data.json?resource=AS{asn}"),
                    )
                    .await
                    .ok()
                    .flatten()
                {
                    for p in parse_announced(&body).into_iter().take(max_prefixes) {
                        self.emit_unique("NETBLOCK_MEMBER", p, ctx, event).await;
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public() {
        assert!(is_public(&"8.8.8.8".parse().unwrap()));
        assert!(!is_public(&"192.168.0.1".parse().unwrap()));
        assert!(!is_public(&"127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn parses_network_info() {
        let (p, asns) = parse_network_info(r#"{"data":{"prefix":"8.8.8.0/24","asns":["15169"]}}"#);
        assert_eq!(p.as_deref(), Some("8.8.8.0/24"));
        assert_eq!(asns, vec!["15169"]);
        // numeric asns are accepted too
        let (_, asns) = parse_network_info(r#"{"data":{"prefix":"1.1.1.0/24","asns":[13335]}}"#);
        assert_eq!(asns, vec!["13335"]);
        // empty / malformed → nothing
        assert_eq!(parse_network_info("nope"), (None, Vec::new()));
    }

    #[test]
    fn parses_holder_and_announced() {
        assert_eq!(
            parse_as_holder(r#"{"data":{"holder":"GOOGLE, US"}}"#).as_deref(),
            Some("GOOGLE, US")
        );
        let pfx = parse_announced(
            r#"{"data":{"prefixes":[{"prefix":"8.8.8.0/24"},{"prefix":"8.8.4.0/24"}]}}"#,
        );
        assert_eq!(pfx, vec!["8.8.8.0/24", "8.8.4.0/24"]);
    }
}
