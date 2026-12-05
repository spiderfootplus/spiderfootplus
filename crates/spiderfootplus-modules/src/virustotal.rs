//! VirusTotal (API v3): the subdomains it knows for the target's domain, and
//! how many of its antivirus and blocklist engines flag each of the target's
//! hosts and addresses as malicious.
//!
//! A target host on that many blocklists is either compromised, serving
//! something it should not, or about to have its mail and links blocked.
//!
//! Passive: the queries go to VirusTotal, never to the target. Needs the
//! operator's own key. The free public API allows four requests a minute and
//! 500 a day, so requests are spaced out (`delay_ms`) and capped
//! (`max_lookups`); a premium key can set `delay_ms` to 0.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;

const SOURCE: &str = "VirusTotal";

/// The names on one page of a `/domains/<domain>/subdomains` answer, and the
/// cursor for the next page when there is one.
pub fn parse_subdomains(v: &Value) -> (Vec<String>, Option<String>) {
    let names = v
        .get("data")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|r| r.get("id").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let cursor = v
        .pointer("/meta/cursor")
        .and_then(Value::as_str)
        .filter(|c| !c.is_empty())
        .map(str::to_string);
    (names, cursor)
}

/// How the engines voted in a domain or address report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verdict {
    pub malicious: u64,
    pub suspicious: u64,
    /// Engines that gave any verdict.
    pub engines: u64,
}

pub fn parse_verdict(v: &Value) -> Option<Verdict> {
    let stats = v
        .pointer("/data/attributes/last_analysis_stats")?
        .as_object()?;
    let n = |k: &str| stats.get(k).and_then(Value::as_u64).unwrap_or(0);
    Some(Verdict {
        malicious: n("malicious"),
        suspicious: n("suspicious"),
        engines: n("malicious") + n("suspicious") + n("harmless") + n("undetected"),
    })
}

#[derive(Default)]
pub struct VirusTotal;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "virustotal",
        summary: "Subdomains known to VirusTotal, and hosts and addresses its engines flag as malicious",
        categories: ["Threat Intelligence"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey", "slow"],
        watched: ["DOMAIN_NAME", "INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS"],
        produced: ["INTERNET_NAME", "AFFILIATE_INTERNET_NAME", "MALICIOUS_INTERNET_NAME", "MALICIOUS_IPADDR"],
        options: [
            ("api_key", "", "VirusTotal API key (spiderfootplus keys set virustotal)"),
            ("api_base", "https://www.virustotal.com", "VirusTotal base URL"),
            ("delay_ms", "15500", "Pause before each request; the free API allows four a minute. 0 with a premium key"),
            ("max_lookups", "40", "Stop after this many requests per scan (the free API allows 500 a day)"),
            ("subdomains", "true", "List the subdomains VirusTotal knows for the domain"),
            ("subdomain_pages", "3", "Pages of 40 subdomains to read per domain (one request each)"),
            ("verdicts", "true", "Ask how many engines flag each host and address"),
            ("min_engines", "3", "Report a host or address flagged malicious by at least this many engines"),
            ("max_results", "2000", "Stop after this many names per scan")
        ],
        source: "VirusTotal"
    }
});

impl VirusTotal {
    /// One rate-limited request, counted against `max_lookups`. `Ok(None)`
    /// when the allowance is spent or VirusTotal has no record.
    async fn get(&self, ctx: &ModuleCtx, path: &str) -> anyhow::Result<Option<Value>> {
        if ctx.is_cancelled() || !ctx.take_budget("lookups", ctx.opt_usize("max_lookups", 40)) {
            return Ok(None);
        }
        keyed::pause(ctx, 15_500).await;
        let url = format!(
            "{}/api/v3/{path}",
            keyed::base(ctx, "https://www.virustotal.com")
        );
        keyed::ask(ctx, SOURCE, &url, &[("x-apikey", keyed::key(ctx))]).await
    }

    async fn subdomains(&self, domain: &str, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let cap = ctx.opt_usize("max_results", 2000);
        let mut cursor: Option<String> = None;
        for _ in 0..ctx.opt_usize("subdomain_pages", 3) {
            let mut path = format!("domains/{domain}/subdomains?limit=40");
            if let Some(c) = &cursor {
                let c: String = url::form_urlencoded::byte_serialize(c.as_bytes()).collect();
                path.push_str(&format!("&cursor={c}"));
            }
            let Some(v) = self.get(ctx, &path).await? else {
                break;
            };
            let (names, next) = parse_subdomains(&v);
            keyed::emit_subdomains(ctx, event, domain, names, cap).await;
            cursor = next;
            if cursor.is_none() {
                break;
            }
        }
        Ok(())
    }

    /// Ask for the engines' verdict on a host or address and report it when
    /// enough of them call it malicious.
    async fn verdict(
        &self,
        path: &str,
        subject: &str,
        event_type: &str,
        event: &Event,
        ctx: &ModuleCtx,
    ) -> anyhow::Result<()> {
        if !ctx.opt_bool("verdicts") || !ctx.first_in("verdict", subject.to_string()) {
            return Ok(());
        }
        let Some(v) = self.get(ctx, path).await? else {
            return Ok(());
        };
        let Some(verdict) = parse_verdict(&v) else {
            return Ok(());
        };
        let min = (ctx.opt_usize("min_engines", 3) as u64).max(1);
        if verdict.malicious < min {
            return Ok(());
        }
        let sev = if verdict.malicious >= 10 {
            Severity::High
        } else {
            Severity::Medium
        };
        let ev = Event::new(
            ctx.scan_id,
            event_type,
            format!(
                "[virustotal] {subject} is flagged malicious by {} of {} engines",
                verdict.malicious, verdict.engines
            ),
            "virustotal",
            Some(event),
        )
        .with_risk(sev.risk());
        ctx.emit_event(ev).await;
        Ok(())
    }
}

#[async_trait]
impl Module for VirusTotal {
    /// One key with a per-minute quota: requests go out one at a time.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        keyed::require_key(ctx, SOURCE, "virustotal")
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        match event.event_type.as_str() {
            "DOMAIN_NAME" | "INTERNET_NAME" => {
                let Some(host) = keyed::domain_of(event) else {
                    return Ok(());
                };
                if event.event_type == "DOMAIN_NAME"
                    && ctx.opt_bool("subdomains")
                    && ctx.first_in("domain", host.clone())
                {
                    self.subdomains(&host, event, ctx).await?;
                }
                self.verdict(
                    &format!("domains/{host}"),
                    &host,
                    "MALICIOUS_INTERNET_NAME",
                    event,
                    ctx,
                )
                .await
            }
            _ => {
                let Some(ip) = keyed::public_ip(&event.data) else {
                    return Ok(());
                };
                let ip = ip.to_string();
                self.verdict(
                    &format!("ip_addresses/{ip}"),
                    &ip,
                    "MALICIOUS_IPADDR",
                    event,
                    ctx,
                )
                .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_page_of_subdomains_and_its_cursor() {
        let v = serde_json::from_str(
            r#"{"data":[
                {"id":"www.example.com","type":"domain","attributes":{"last_dns_records":[{"type":"A","value":"93.184.216.34"}]}},
                {"id":"mail.example.com","type":"domain","attributes":{}},
                {"type":"domain"}],
               "links":{"self":"https://www.virustotal.com/api/v3/domains/example.com/subdomains?limit=40",
                        "next":"https://www.virustotal.com/api/v3/domains/example.com/subdomains?limit=40&cursor=eyJsaW1pdCI6IDQwfQ%3D%3D"},
               "meta":{"count":97,"cursor":"eyJsaW1pdCI6IDQwfQ=="}}"#,
        )
        .unwrap();
        let (names, cursor) = parse_subdomains(&v);
        assert_eq!(names, vec!["www.example.com", "mail.example.com"]);
        assert_eq!(cursor.as_deref(), Some("eyJsaW1pdCI6IDQwfQ=="));
    }

    #[test]
    fn the_last_page_has_no_cursor() {
        let v = serde_json::from_str(r#"{"data":[{"id":"a.example.com"}],"meta":{"count":1}}"#)
            .unwrap();
        assert_eq!(
            parse_subdomains(&v),
            (vec!["a.example.com".to_string()], None)
        );
        let err = serde_json::from_str(
            r#"{"error":{"code":"WrongCredentialsError","message":"Wrong API key"}}"#,
        )
        .unwrap();
        assert_eq!(parse_subdomains(&err), (Vec::new(), None));
    }

    #[test]
    fn counts_the_engines() {
        let v = serde_json::from_str(
            r#"{"data":{"id":"bad.example.com","type":"domain","attributes":{
                "last_analysis_stats":{"harmless":60,"malicious":7,"suspicious":2,"undetected":24,"timeout":1},
                "reputation":-12}}}"#,
        )
        .unwrap();
        assert_eq!(
            parse_verdict(&v),
            Some(Verdict {
                malicious: 7,
                suspicious: 2,
                engines: 93
            })
        );
        assert_eq!(
            parse_verdict(&serde_json::json!({"data": {"attributes": {}}})),
            None
        );
        assert_eq!(
            parse_verdict(&serde_json::json!({"error": {"code": "NotFoundError"}})),
            None
        );
    }
}
