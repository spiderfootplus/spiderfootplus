//! Passive DNS — historical resolution records from public aggregators. The
//! native resolver and certificate-log modules only see what a name resolves to
//! *now*; passive DNS surfaces subdomains and addresses that appeared at any point
//! in the past, including ones long since taken down. Each discovered host and IP
//! is emitted like any other, so the rest of the scan (resolve, probe, per-IP
//! intel) fans out over them automatically.
//!
//! Fully passive — queries public datasets, never the target. Sources are keyless
//! (HackerTarget host search, Mnemonic PassiveDNS) and each URL is an option so a
//! keyed source can be pointed in without a code change.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::net::IpAddr;

/// A hostname is something with a dot, made of label characters, no spaces.
fn looks_like_host(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    s.len() >= 4
        && s.contains('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// HackerTarget answers a refused query (quota used up, bad input) with
/// HTTP 200 and a one-line message instead of results.
pub fn hackertarget_refused(body: &str) -> bool {
    let b = body.trim_start().to_ascii_lowercase();
    b.starts_with("api count exceeded") || b.starts_with("error") || b.starts_with("api key")
}

/// Parse HackerTarget host search ("hostname,ip" per line). Error/quota bodies
/// (plain sentences, no comma host rows) yield nothing.
pub fn parse_hackertarget(body: &str) -> Vec<(String, Option<String>)> {
    let mut out = Vec::new();
    for line in body.lines() {
        let line = line.trim();
        let (host, ip) = match line.split_once(',') {
            Some((h, i)) => (h.trim(), Some(i.trim())),
            None => continue,
        };
        if !looks_like_host(host) {
            continue;
        }
        let ip = ip
            .filter(|i| i.parse::<IpAddr>().is_ok())
            .map(str::to_string);
        out.push((host.to_lowercase(), ip));
    }
    out
}

/// Parse Mnemonic PassiveDNS v3 JSON (`data[]` of COF-ish records). Field names
/// vary across pDNS services, so accept `rrname`/`query` for the name and
/// `rdata`/`answer` for the value.
pub fn parse_mnemonic(body: &str) -> Vec<(String, String, String)> {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    let Some(rows) = v.get("data").and_then(Value::as_array) else {
        return Vec::new();
    };
    let pick = |r: &Value, keys: &[&str]| -> String {
        for k in keys {
            if let Some(s) = r.get(*k).and_then(Value::as_str) {
                if !s.is_empty() {
                    return s.to_string();
                }
            }
        }
        String::new()
    };
    rows.iter()
        .map(|r| {
            (
                pick(r, &["rrname", "query"])
                    .trim_end_matches('.')
                    .to_lowercase(),
                pick(r, &["rrtype"]).to_uppercase(),
                pick(r, &["rdata", "answer"])
                    .trim_end_matches('.')
                    .to_lowercase(),
            )
        })
        .collect()
}

#[derive(Default)]
pub struct PassiveDns;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "passive_dns",
        summary: "Historical subdomains and addresses for the domain from public passive-DNS aggregators (no key)",
        categories: ["Passive DNS and Reputation"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["DOMAIN_NAME"],
        produced: ["INTERNET_NAME", "AFFILIATE_INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS", "RAW_RIR_DATA"],
        options: [
            ("hackertarget_url", "https://api.hackertarget.com/hostsearch/", "HackerTarget host-search endpoint (empty to skip)"),
            ("mnemonic_url", "https://api.mnemonic.no/pdns/v3", "Mnemonic PassiveDNS v3 base URL (empty to skip)"),
            ("max_results", "1000", "Stop after emitting this many distinct hosts/IPs")
        ],
        source: "HackerTarget, Mnemonic PassiveDNS"
    }
});

impl PassiveDns {
    /// Emit a host or IP once, respecting the overall cap. Returns false once the
    /// cap is reached so the caller can stop.
    async fn emit_host(&self, host: &str, ctx: &ModuleCtx, src: &Event, cap: usize) -> bool {
        if host.is_empty() || !looks_like_host(host) {
            return true;
        }
        if !ctx.first_in_capped("", format!("h:{host}"), cap) {
            return ctx.seen_count("") < cap;
        }
        let ty = if ctx.is_on_target_host(host) {
            "INTERNET_NAME"
        } else {
            "AFFILIATE_INTERNET_NAME"
        };
        ctx.emit(ty, host.to_string(), src).await;
        true
    }

    async fn emit_ip(&self, ip: &str, ctx: &ModuleCtx, src: &Event, cap: usize) -> bool {
        let parsed = match ip.parse::<IpAddr>() {
            Ok(p) => p,
            Err(_) => return true,
        };
        if !ctx.first_in_capped("", format!("i:{ip}"), cap) {
            return ctx.seen_count("") < cap;
        }
        let ty = if parsed.is_ipv6() {
            "IPV6_ADDRESS"
        } else {
            "IP_ADDRESS"
        };
        ctx.emit(ty, ip.to_string(), src).await;
        true
    }
}

#[async_trait]
impl Module for PassiveDns {
    /// HackerTarget and Mnemonic allow few free queries.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim().trim_end_matches('.').to_lowercase();
        if domain.is_empty() {
            return Ok(());
        }
        let cap = ctx.opt_usize("max_results", 1000);

        // Each source that fails is noted; the module fails only when all do.
        let mut tried = 0;
        let mut failed: Vec<String> = Vec::new();

        // HackerTarget host search.
        let ht = ctx.opt("hackertarget_url").unwrap_or("");
        if !ht.is_empty() {
            tried += 1;
            let url = format!("{}?q={domain}", ht.trim_end_matches('?'));
            match crate::source_answer("HackerTarget", ctx.http.get(&url).await) {
                Err(e) => failed.push(format!("{e:#}")),
                Ok(Some(r)) if hackertarget_refused(&r.body) => {
                    failed.push(format!("HackerTarget refused the query: {}", r.body.trim()))
                }
                Ok(None) => {}
                Ok(Some(r)) => {
                    for (host, ip) in parse_hackertarget(&r.body) {
                        if !self.emit_host(&host, ctx, event, cap).await {
                            return Ok(());
                        }
                        if let Some(ip) = ip {
                            if !self.emit_ip(&ip, ctx, event, cap).await {
                                return Ok(());
                            }
                        }
                    }
                }
            }
        }

        // Mnemonic PassiveDNS.
        let mn = ctx.opt("mnemonic_url").unwrap_or("");
        if !mn.is_empty() {
            tried += 1;
            let url = format!("{}/{domain}", mn.trim_end_matches('/'));
            match crate::source_answer("Mnemonic", ctx.http.get(&url).await) {
                Err(e) => failed.push(format!("{e:#}")),
                Ok(None) => {}
                Ok(Some(r)) => {
                    for (name, rrtype, rdata) in parse_mnemonic(&r.body) {
                        if !self.emit_host(&name, ctx, event, cap).await {
                            return Ok(());
                        }
                        let ok = match rrtype.as_str() {
                            "A" | "AAAA" => self.emit_ip(&rdata, ctx, event, cap).await,
                            "CNAME" | "NS" | "MX" | "PTR" => {
                                self.emit_host(&rdata, ctx, event, cap).await
                            }
                            _ => true,
                        };
                        if !ok {
                            return Ok(());
                        }
                    }
                }
            }
        }

        if !failed.is_empty() {
            if failed.len() == tried {
                anyhow::bail!("{}", failed.join("; "));
            }
            ctx.emit(
                "RAW_RIR_DATA",
                format!(
                    "passive DNS source unavailable for {domain}: {}",
                    failed.join("; ")
                ),
                event,
            )
            .await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_shape() {
        assert!(looks_like_host("a.example.com"));
        assert!(!looks_like_host("not a host"));
        assert!(!looks_like_host("localhost"));
    }

    #[test]
    fn parses_hackertarget() {
        let body = "www.example.com,93.184.216.34\nmail.example.com,93.184.216.35\nAPI count exceeded - Increase Quota with Membership";
        let got = parse_hackertarget(body);
        assert_eq!(got.len(), 2);
        assert_eq!(
            got[0],
            ("www.example.com".into(), Some("93.184.216.34".into()))
        );
        // the quota sentence is dropped (no comma-host row)
        assert!(!got.iter().any(|(h, _)| h.contains("count")));
    }

    #[test]
    fn parses_mnemonic_variants() {
        let body = r#"{"data":[
          {"query":"old.example.com","rrtype":"A","answer":"1.2.3.4"},
          {"rrname":"cdn.example.com.","rrtype":"CNAME","rdata":"edge.fastly.net."}
        ]}"#;
        let got = parse_mnemonic(body);
        assert_eq!(got.len(), 2);
        assert_eq!(
            got[0],
            ("old.example.com".into(), "A".into(), "1.2.3.4".into())
        );
        assert_eq!(got[1].0, "cdn.example.com");
        assert_eq!(got[1].2, "edge.fastly.net");
    }
}
