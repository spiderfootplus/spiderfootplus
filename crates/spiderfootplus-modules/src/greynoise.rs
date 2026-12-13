//! What GreyNoise's sensors saw an address do, from the full IP lookup.
//!
//! GreyNoise runs sensors across the internet and records every address
//! that scans them. One of the target's own addresses turning up there as
//! malicious means it is out attacking others: a compromised host, or an
//! abused one. The lookup also says when an address belongs to a known
//! business service, which is why it is talking to everybody.
//!
//! `ip_noise` asks the free community lookup, which answers with a
//! classification and a name. This module asks the full lookup with a paid
//! key and adds what the address was seen doing: the tags (the tools and
//! exploits its traffic matched), the CVEs it tried, the actor, and when
//! it was last seen.
//!
//! Passive: the query goes to GreyNoise, never to the target. Needs the
//! operator's own key.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;

const SOURCE: &str = "GreyNoise";

/// How many tags and CVEs a finding names before it says "and N more".
const LISTED: usize = 8;

/// What a `/v3/ip/{ip}` answer says about one address.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seen {
    /// Seen scanning by the sensors.
    pub scanning: bool,
    /// `malicious`, `suspicious`, `benign` or `unknown`; lower case.
    pub classification: String,
    pub actor: Option<String>,
    /// The day it was last seen (`YYYY-MM-DD`).
    pub last_seen: Option<String>,
    pub tags: Vec<String>,
    pub cves: Vec<String>,
    /// The known business service the address belongs to.
    pub service: Option<String>,
}

fn text(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?.trim();
    (!s.is_empty() && !s.eq_ignore_ascii_case("unknown")).then(|| s.to_string())
}

pub fn parse(v: &Value) -> Seen {
    let found =
        |o: Option<&Value>| o.and_then(|o| o.get("found")).and_then(Value::as_bool) == Some(true);
    let scan = v.get("internet_scanner_intelligence");
    let biz = v.get("business_service_intelligence");
    let mut seen = Seen {
        service: biz.filter(|_| found(biz)).and_then(|b| text(b.get("name"))),
        ..Default::default()
    };
    let Some(s) = scan.filter(|_| found(scan)) else {
        return seen;
    };
    seen.scanning = true;
    seen.classification = s
        .get("classification")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .trim()
        .to_ascii_lowercase();
    seen.actor = text(s.get("actor"));
    seen.last_seen = text(s.get("last_seen")).and_then(|d| d.get(..10).map(str::to_string));
    // A tag is an object with a name; older answers list bare names.
    seen.tags = s
        .get("tags")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|t| text(t.get("name")).or_else(|| text(Some(t))))
                .collect()
        })
        .unwrap_or_default();
    seen.tags.sort();
    seen.tags.dedup();
    seen.cves = s
        .get("cves")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|c| text(Some(c)))
                .map(|c| c.to_ascii_uppercase())
                .filter(|c| c.starts_with("CVE-"))
                .collect()
        })
        .unwrap_or_default();
    seen.cves.sort();
    seen.cves.dedup();
    seen
}

fn listed(label: &str, items: &[String]) -> Option<String> {
    if items.is_empty() {
        return None;
    }
    let more = match items.len().saturating_sub(LISTED) {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    let shown: Vec<&str> = items.iter().take(LISTED).map(String::as_str).collect();
    Some(format!("{label}: {}{more}", shown.join(", ")))
}

/// What the address was seen doing, for the end of a finding or a note.
fn detail(s: &Seen) -> String {
    let parts: Vec<String> = [
        s.actor.as_ref().map(|a| format!("actor: {a}")),
        s.last_seen.as_ref().map(|d| format!("last seen {d}")),
        listed("tags", &s.tags),
        listed("tried", &s.cves),
    ]
    .into_iter()
    .flatten()
    .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join("; "))
    }
}

#[derive(Default)]
pub struct GreyNoise;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "greynoise",
        summary: "What GreyNoise's sensors saw each address do: classification, tags, CVEs tried",
        categories: ["Reputation Systems"],
        use_cases: [UseCase::Passive, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["IP_ADDRESS"],
        produced: ["MALICIOUS_IPADDR", "IP_NOISE_CONTEXT"],
        options: [
            ("api_key", "", "GreyNoise API key (spiderfootplus keys set greynoise)"),
            ("api_base", "https://api.greynoise.io", "GreyNoise API base URL"),
            ("max_ips", "200", "Stop after looking up this many addresses"),
            ("skip_cdn", "true", "Skip CDN edge addresses: what they are seen doing is other tenants' traffic")
        ],
        source: "GreyNoise"
    }
});

#[async_trait]
impl Module for GreyNoise {
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        keyed::require_key(ctx, SOURCE, "greynoise")
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(ip) = keyed::public_ip(&event.data) else {
            return Ok(());
        };
        if ctx.opt_bool("skip_cdn") && crate::cdn::edge_provider(ip).is_some() {
            return Ok(());
        }
        let ip_str = ip.to_string();
        if !ctx.first_in_capped("ip", ip_str.clone(), ctx.opt_usize("max_ips", 200)) {
            return Ok(());
        }
        let url = format!(
            "{}/v3/ip/{ip_str}",
            keyed::base(ctx, "https://api.greynoise.io")
        );
        let Some(v) = keyed::ask(ctx, SOURCE, &url, &[("key", keyed::key(ctx))]).await? else {
            return Ok(());
        };
        let seen = parse(&v);
        if let Some(service) = &seen.service {
            ctx.emit(
                "IP_NOISE_CONTEXT",
                format!("{ip_str} — known business service ({service})"),
                event,
            )
            .await;
        }
        if !seen.scanning {
            return Ok(());
        }
        let detail = detail(&seen);
        match seen.classification.as_str() {
            "malicious" | "suspicious" => {
                let sev = if seen.classification == "malicious" {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let ev = Event::new(
                    ctx.scan_id,
                    "MALICIOUS_IPADDR",
                    format!(
                        "[greynoise] {ip_str} was seen scanning the internet and is classified {}{detail}",
                        seen.classification
                    ),
                    "greynoise",
                    Some(event),
                )
                .with_risk(sev.risk());
                ctx.emit_event(ev).await;
            }
            "benign" => {
                ctx.emit(
                    "IP_NOISE_CONTEXT",
                    format!("{ip_str} — known benign scanner{detail}"),
                    event,
                )
                .await;
            }
            _ => {
                ctx.emit(
                    "IP_NOISE_CONTEXT",
                    format!("{ip_str} — seen scanning the internet, unclassified{detail}"),
                    event,
                )
                .await;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_a_malicious_scanner() {
        let v = json!({
            "ip": "192.88.99.1",
            "business_service_intelligence": {"found": false},
            "internet_scanner_intelligence": {
                "found": true, "classification": "malicious", "actor": "unknown",
                "first_seen": "2026-08-02", "last_seen": "2026-12-01",
                "cves": ["CVE-2023-1389", "cve-2017-17215", "CVE-2023-1389"],
                "tags": [
                    {"id": "a", "slug": "mirai", "name": "Mirai", "intention": "malicious"},
                    {"id": "b", "slug": "telnet-bruteforcer", "name": "Telnet Bruteforcer"}
                ],
                "metadata": {"asn": "AS64500", "organization": "Example Net"}
            }
        });
        let s = parse(&v);
        assert!(s.scanning);
        assert_eq!(s.classification, "malicious");
        assert_eq!(s.actor, None);
        assert_eq!(s.tags, ["Mirai", "Telnet Bruteforcer"]);
        assert_eq!(s.cves, ["CVE-2017-17215", "CVE-2023-1389"]);
        assert_eq!(
            detail(&s),
            " (last seen 2026-12-01; tags: Mirai, Telnet Bruteforcer; tried: CVE-2017-17215, CVE-2023-1389)"
        );
    }

    #[test]
    fn an_address_never_seen_scanning_says_only_what_service_it_is() {
        let v = json!({
            "ip": "8.8.8.8",
            "business_service_intelligence":
                {"found": true, "name": "Google Public DNS", "category": "public_dns", "trust_level": "1"},
            "internet_scanner_intelligence": {"found": false, "classification": ""}
        });
        let s = parse(&v);
        assert!(!s.scanning);
        assert_eq!(s.service.as_deref(), Some("Google Public DNS"));
        assert_eq!(parse(&json!({"message": "Unauthorized"})), Seen::default());
    }

    #[test]
    fn a_long_list_is_cut() {
        let tags: Vec<String> = (0..11).map(|n| format!("t{n:02}")).collect();
        assert_eq!(
            listed("tags", &tags).unwrap(),
            "tags: t00, t01, t02, t03, t04, t05, t06, t07 and 3 more"
        );
        assert_eq!(listed("tags", &[]), None);
    }
}
