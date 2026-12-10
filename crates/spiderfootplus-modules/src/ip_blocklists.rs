//! Is an address on a blocklist? Checks each of the target's addresses (and
//! those of its affiliates, reported under their own types)
//! against public lists of attacking hosts (downloaded once per process) and
//! against DNS blocklists that mail servers use (one DNS question each).
//!
//! An address on a CDN's shared edge is skipped: a listing there is about
//! some other customer of the CDN, not about the target.

use crate::dns::{Dns, RecordType, Setup};
use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::OnceCell;

/// (option holding the URL, what a listing means).
const FEEDS: &[(&str, &str)] = &[
    (
        "blocklist_de",
        "blocklist.de (reported for attacks on servers)",
    ),
    ("cins", "CINS Army (poor reputation across sensors)"),
    ("emerging_threats", "Emerging Threats compromised hosts"),
    ("greensnow", "GreenSnow (seen attacking)"),
];

/// (zone, name) of DNS blocklists that answer questions from public resolvers.
const DNSBLS: &[(&str, &str)] = &[
    ("bl.spamcop.net", "SpamCop"),
    ("dnsbl.dronebl.org", "DroneBL"),
    ("dnsbl-1.uceprotect.net", "UCEPROTECT level 1"),
    ("b.barracudacentral.org", "Barracuda"),
    ("psbl.surriel.com", "PSBL"),
];

/// A downloaded list: what a listing on it means, and its addresses.
type Feed = (&'static str, HashSet<IpAddr>);

pub struct IpBlocklists {
    feeds: Arc<OnceCell<Vec<Feed>>>,
    resolver: Arc<OnceCell<Dns>>,
}

impl Default for IpBlocklists {
    fn default() -> Self {
        Self {
            feeds: Arc::new(OnceCell::new()),
            resolver: Arc::new(OnceCell::new()),
        }
    }
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "ip_blocklists",
        summary: "Check the target's addresses against public attacker blocklists (blocklist.de, CINS, Emerging Threats, GreenSnow) and DNS blocklists (SpamCop, DroneBL, UCEPROTECT, Barracuda, PSBL)",
        categories: ["Reputation Systems"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["IP_ADDRESS", "AFFILIATE_IPADDR"],
        produced: ["BLACKLISTED_IPADDR", "MALICIOUS_IPADDR", "BLACKLISTED_AFFILIATE_IPADDR", "MALICIOUS_AFFILIATE_IPADDR", "VULNERABILITY_CVE_MEDIUM"],
        options: [
            ("blocklist_de", "https://lists.blocklist.de/lists/all.txt", "blocklist.de list URL (empty to skip)"),
            ("cins", "https://cinsscore.com/list/ci-badguys.txt", "CINS Army list URL (empty to skip)"),
            ("emerging_threats", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "Emerging Threats compromised-hosts list URL (empty to skip)"),
            ("greensnow", "https://blocklist.greensnow.co/greensnow.txt", "GreenSnow list URL (empty to skip)"),
            ("dnsbl", "true", "Also ask the DNS blocklists"),
            ("max_ips", "256", "Stop after this many addresses")
        ],
        source: "Public blocklists"
    }
});

/// The name to ask a DNS blocklist about an IPv4 address: its octets
/// reversed, under the list's zone.
pub fn dnsbl_name(ip: std::net::Ipv4Addr, zone: &str) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.{zone}")
}

/// A listing is an answer in 127.0.0.0/8. Lists answer 127.255.255.x to say
/// "you may not ask from this resolver", which is not a listing.
pub fn is_listing(answer: &str) -> bool {
    matches!(
        answer.trim().parse::<std::net::Ipv4Addr>().map(|a| a.octets()),
        Ok([127, b, _, _]) if b != 255
    )
}

#[async_trait]
impl Module for IpBlocklists {
    fn concurrency(&self) -> usize {
        4
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(ip) = crate::net::public_ip(&event.data) else {
            return Ok(());
        };
        if crate::cdn::edge_provider(ip).is_some()
            || !ctx.first_in_capped("ip", ip.to_string(), ctx.opt_usize("max_ips", 256))
        {
            return Ok(());
        }
        // An affiliate's address is reported under its own types and is not
        // a finding against the target.
        let affiliate = event.event_type == "AFFILIATE_IPADDR";
        let (malicious, blacklisted) = if affiliate {
            ("MALICIOUS_AFFILIATE_IPADDR", "BLACKLISTED_AFFILIATE_IPADDR")
        } else {
            ("MALICIOUS_IPADDR", "BLACKLISTED_IPADDR")
        };
        let feeds = self
            .feeds
            .get_or_init(|| async {
                let mut out = Vec::new();
                for (opt, label) in FEEDS {
                    let Some(url) = ctx.opt(opt).map(str::trim).filter(|u| !u.is_empty()) else {
                        continue;
                    };
                    if let Ok(r) = ctx.http.get(url).await {
                        if r.status == 200 {
                            out.push((*label, crate::ip_anonymity::parse_addresses(&r.body)));
                        }
                    }
                }
                out
            })
            .await;
        let mut listed: Vec<String> = feeds
            .iter()
            .filter(|(_, set)| set.contains(&ip))
            .map(|(label, _)| label.to_string())
            .collect();
        if !listed.is_empty() {
            ctx.emit(
                malicious,
                format!("{ip} is listed by {}", listed.join("; ")),
                event,
            )
            .await;
        }

        if let (true, IpAddr::V4(v4)) = (ctx.opt_bool("dnsbl"), ip) {
            let dns = self
                .resolver
                .get_or_init(|| async {
                    Dns::new(
                        Setup::new(crate::dns::public_servers())
                            .timeout(std::time::Duration::from_secs(3))
                            .attempts(1),
                    )
                })
                .await;
            let mut on: Vec<&str> = Vec::new();
            for (zone, name) in DNSBLS {
                if ctx.is_cancelled() {
                    break;
                }
                if let Ok(answers) = dns.records(&dnsbl_name(v4, zone), RecordType::A).await {
                    if answers.iter().any(|a| is_listing(a)) {
                        on.push(name);
                    }
                }
            }
            if !on.is_empty() {
                ctx.emit(
                    blacklisted,
                    format!("{ip} is on the DNS blocklist(s) {}", on.join(", ")),
                    event,
                )
                .await;
                listed.extend(on.iter().map(|s| s.to_string()));
            }
        }

        if !listed.is_empty() && !affiliate {
            let sev = Severity::Medium;
            let msg = format!("[ip_blocklists] {ip} is listed by {}", listed.join("; "));
            let ev = spiderfootplus_core::Event::new(
                ctx.scan_id,
                sev.event_type(),
                msg,
                "ip_blocklists",
                Some(event),
            )
            .with_risk(sev.risk());
            ctx.emit_event(ev).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_dnsbl_names() {
        assert_eq!(
            dnsbl_name("192.0.2.5".parse().unwrap(), "bl.spamcop.net"),
            "5.2.0.192.bl.spamcop.net"
        );
    }

    #[test]
    fn a_refusal_is_not_a_listing() {
        assert!(is_listing("127.0.0.2"));
        assert!(is_listing("127.0.0.10"));
        assert!(!is_listing("127.255.255.254"));
        assert!(!is_listing("93.184.216.34"));
        assert!(!is_listing("nonsense"));
    }
}
