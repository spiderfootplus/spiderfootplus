//! Related-domain discovery by shared hosting. Once a scan knows the target's IPs, a
//! reverse-IP lookup names the *other* domains served from the same address — sibling
//! sites, staging and marketing properties, internal tools, and co-located org
//! infrastructure that forward discovery (CT logs, DNS brute) never links back to the
//! target. Each one is emitted like any other host, so the scan fans out across the
//! org's wider footprint.
//!
//! Signal control matters here: a shared-hosting or CDN address answers with hundreds
//! of unrelated domains, which is noise, not intel. So an address whose reverse-IP set
//! is larger than `max_shared` is treated as shared/CDN and skipped; only addresses
//! with a small, plausibly-dedicated set are expanded. Fully passive — a public
//! reverse-IP dataset, never a request to the target. Keyless (the source URL is an
//! option so a keyed provider can be pointed in without a code change).

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::net::IpAddr;

/// A hostname: has a dot, label characters only, no spaces.
fn looks_like_host(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    s.len() >= 4
        && s.contains('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Parse a reverse-IP body (one hostname per line). Quota/error sentences and blanks
/// are dropped because they are not host-shaped.
pub fn parse_reverse_ip(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in body.lines() {
        let h = line.trim().trim_end_matches('.').to_lowercase();
        if looks_like_host(&h) {
            out.push(h);
        }
    }
    out.sort();
    out.dedup();
    out
}

fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast())
        }
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()),
    }
}

#[derive(Default)]
pub struct RelatedDomains;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "related_domains",
        summary: "Other domains co-located on the target's IPs (reverse-IP shared-hosting pivot, CDN-noise filtered)",
        categories: ["Passive DNS and Reputation"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["IP_ADDRESS"],
        produced: ["INTERNET_NAME", "AFFILIATE_INTERNET_NAME"],
        options: [
            ("reverseip_url", "https://api.hackertarget.com/reverseiplookup/", "Reverse-IP endpoint (empty to skip)"),
            ("max_shared", "40", "Skip an IP whose reverse-IP set is larger than this (shared hosting / CDN noise)"),
            ("max_ips", "20", "Stop after querying this many IPs"),
            ("max_results", "1000", "Stop after emitting this many distinct hosts")
        ],
        source: "HackerTarget reverse IP"
    }
});

impl RelatedDomains {
    async fn emit_host(&self, host: &str, ctx: &ModuleCtx, src: &Event, cap: usize) -> bool {
        if !looks_like_host(host) {
            return true;
        }
        if !ctx.first_in_capped("host", host, cap) {
            return ctx.seen_count("host") < cap;
        }
        let ty = if ctx.is_on_target_host(host) {
            "INTERNET_NAME"
        } else {
            "AFFILIATE_INTERNET_NAME"
        };
        ctx.emit(ty, host.to_string(), src).await;
        true
    }
}

#[async_trait]
impl Module for RelatedDomains {
    /// HackerTarget allows few free queries.
    fn concurrency(&self) -> usize {
        1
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
        let endpoint = ctx.opt("reverseip_url").unwrap_or("");
        if endpoint.is_empty() {
            return Ok(());
        }
        let max_ips = ctx.opt_usize("max_ips", 20);
        if !ctx.first_in_capped("ip", ip_str.as_str(), max_ips) {
            return Ok(());
        }

        let url = format!("{}?q={ip_str}", endpoint.trim_end_matches('?'));
        let Some(resp) = crate::source_answer("HackerTarget reverse IP", ctx.http.get(&url).await)?
        else {
            return Ok(());
        };
        if crate::passive_dns::hackertarget_refused(&resp.body) {
            anyhow::bail!(
                "HackerTarget reverse IP refused the query: {}",
                resp.body.trim()
            );
        }
        let hosts = parse_reverse_ip(&resp.body);

        // A large set means shared hosting / CDN — noise, not related infra.
        let max_shared = ctx.opt_usize("max_shared", 40);
        if hosts.len() > max_shared {
            return Ok(());
        }

        let cap = ctx.opt_usize("max_results", 1000);
        for host in hosts {
            if !self.emit_host(&host, ctx, event, cap).await {
                return Ok(());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reverse_ip() {
        let body = "example.com\nwww.example.com\nblog.example.com\nAPI count exceeded - Increase Quota with Membership";
        let got = parse_reverse_ip(body);
        assert_eq!(
            got,
            vec!["blog.example.com", "example.com", "www.example.com"]
        );
        // the quota sentence (spaces, no host shape) is dropped
        assert!(!got.iter().any(|h| h.contains("count")));
    }

    #[test]
    fn public_filter() {
        assert!(is_public(&"93.184.216.34".parse().unwrap()));
        assert!(!is_public(&"10.0.0.1".parse().unwrap()));
        assert!(!is_public(&"127.0.0.1".parse().unwrap()));
    }
}
