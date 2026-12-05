//! Cloud-hosting attribution from the providers' own published IP-range feeds.
//! `cdn.rs` already tags CDN edges (Cloudflare/Fastly) from a bundled list; this
//! covers the cloud *hosting* providers — AWS and Google Cloud — using their live,
//! keyless range JSONs, so an address is labelled with its provider and region
//! ("AWS (eu-west-1)"). Knowing an IP is shared cloud space, not the org's own
//! server, keeps netblock/takeover logic honest.
//!
//! Fully passive: the range feeds are fetched once per scan and cached; membership
//! is then a local lookup, so there is no per-IP network cost. Feed URLs are
//! options, so Azure or others can be pointed in without a code change.

use crate::module_meta;
use async_trait::async_trait;
use ipnet::IpNet;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::OnceCell;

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

/// One attributed range: which provider, which region/scope, which network.
type Range = (String, String, IpNet);

/// Parse the AWS `ip-ranges.json` shape. Only the "AMAZON" service entries are
/// kept — it is the superset that covers every region without the per-service
/// duplication (EC2/S3/CLOUDFRONT all repeat the same prefixes).
pub fn parse_aws(body: &str, out: &mut Vec<Range>) {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return;
    };
    for (key, field) in [("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")] {
        if let Some(arr) = v.get(key).and_then(Value::as_array) {
            for e in arr {
                if e.get("service").and_then(Value::as_str) != Some("AMAZON") {
                    continue;
                }
                let (Some(cidr), region) = (
                    e.get(field).and_then(Value::as_str),
                    e.get("region").and_then(Value::as_str).unwrap_or("").trim(),
                ) else {
                    continue;
                };
                if let Ok(net) = cidr.parse::<IpNet>() {
                    out.push(("AWS".into(), region.to_string(), net));
                }
            }
        }
    }
}

/// Parse the Google Cloud `cloud.json` shape (`prefixes[].{ipv4Prefix|ipv6Prefix,
/// scope}`).
pub fn parse_gcp(body: &str, out: &mut Vec<Range>) {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return;
    };
    let Some(arr) = v.get("prefixes").and_then(Value::as_array) else {
        return;
    };
    for e in arr {
        let cidr = e
            .get("ipv4Prefix")
            .or_else(|| e.get("ipv6Prefix"))
            .and_then(Value::as_str);
        let scope = e.get("scope").and_then(Value::as_str).unwrap_or("").trim();
        if let Some(c) = cidr {
            if let Ok(net) = c.parse::<IpNet>() {
                out.push(("GCP".into(), scope.to_string(), net));
            }
        }
    }
}

async fn fetch_once(ctx: &ModuleCtx, url: Option<&str>, maxbytes: usize) -> Option<String> {
    let url = url.filter(|u| !u.is_empty())?;
    match ctx.http.get_cached(url).await {
        Ok(r) if r.status == 200 => Some(r.body.chars().take(maxbytes).collect()),
        _ => None,
    }
}

#[derive(Default)]
pub struct CloudRanges {
    ranges: Arc<OnceCell<Vec<Range>>>,
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "cloud_ranges",
        summary: "Attribute each IP to a cloud-hosting provider and region from AWS/GCP published range feeds (no key)",
        categories: ["Passive DNS and Reputation"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["IP_ADDRESS", "IPV6_ADDRESS"],
        produced: ["PROVIDER_HOSTING"],
        options: [
            ("aws_url", "https://ip-ranges.amazonaws.com/ip-ranges.json", "AWS published IP ranges JSON (empty to skip)"),
            ("gcp_url", "https://www.gstatic.com/ipranges/cloud.json", "Google Cloud published IP ranges JSON (empty to skip)"),
            ("maxbytes", "16777216", "Maximum bytes to read from each range feed")
        ],
        source: "AWS and Google Cloud published IP ranges"
    }
});

impl CloudRanges {
    async fn ranges(&self, ctx: &ModuleCtx) -> &Vec<Range> {
        self.ranges
            .get_or_init(|| async {
                let max = ctx.opt_usize("maxbytes", 16_777_216);
                let mut out = Vec::new();
                if let Some(b) = fetch_once(ctx, ctx.opt("aws_url"), max).await {
                    parse_aws(&b, &mut out);
                }
                if let Some(b) = fetch_once(ctx, ctx.opt("gcp_url"), max).await {
                    parse_gcp(&b, &mut out);
                }
                out
            })
            .await
    }
}

#[async_trait]
impl Module for CloudRanges {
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
        if !ctx.first_time(ip_str.clone()) {
            return Ok(());
        }

        let ranges = self.ranges(ctx).await;
        if let Some((provider, region, _)) = ranges.iter().find(|(_, _, net)| net.contains(&ip)) {
            let label = if region.is_empty() {
                provider.clone()
            } else {
                format!("{provider} ({region})")
            };
            ctx.emit("PROVIDER_HOSTING", label, event).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_aws_amazon_only() {
        let body = r#"{"prefixes":[
          {"ip_prefix":"3.5.140.0/22","region":"ap-northeast-2","service":"AMAZON"},
          {"ip_prefix":"3.5.140.0/22","region":"ap-northeast-2","service":"S3"},
          {"ip_prefix":"52.95.0.0/16","region":"us-east-1","service":"EC2"}
        ],"ipv6_prefixes":[{"ipv6_prefix":"2600:1f00::/40","region":"us-east-1","service":"AMAZON"}]}"#;
        let mut out = Vec::new();
        parse_aws(body, &mut out);
        // the S3 and EC2 duplicates are dropped; AMAZON v4 + v6 kept
        assert_eq!(out.len(), 2);
        assert!(out
            .iter()
            .any(|(p, r, _)| p == "AWS" && r == "ap-northeast-2"));
        assert!(out
            .iter()
            .any(|(_, r, n)| r == "us-east-1" && n.to_string().contains(':')));
    }

    #[test]
    fn parses_gcp() {
        let body = r#"{"prefixes":[
          {"ipv4Prefix":"34.1.0.0/16","scope":"us-central1"},
          {"ipv6Prefix":"2600:1900::/28","scope":"europe-west1"}
        ]}"#;
        let mut out = Vec::new();
        parse_gcp(body, &mut out);
        assert_eq!(out.len(), 2);
        assert!(out.iter().any(|(p, r, _)| p == "GCP" && r == "us-central1"));
    }

    #[test]
    fn membership_matches() {
        let mut ranges = Vec::new();
        parse_aws(
            r#"{"prefixes":[{"ip_prefix":"52.95.0.0/16","region":"us-east-1","service":"AMAZON"}]}"#,
            &mut ranges,
        );
        let hit: IpAddr = "52.95.1.1".parse().unwrap();
        let miss: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(ranges.iter().any(|(_, _, n)| n.contains(&hit)));
        assert!(!ranges.iter().any(|(_, _, n)| n.contains(&miss)));
    }
}
