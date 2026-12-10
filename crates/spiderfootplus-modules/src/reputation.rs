//! Reputation / threat-intel: checks the target's domain, subdomains and IPs
//! against public blocklists and threat feeds (malware, phishing, spam/hijacked
//! netblocks). A listing is high-signal domain intel — it answers "is this domain
//! or host known-bad" for due-diligence and investigation.
//!
//! Feeds are fetched once per scan and cached. Each feed URL is configurable, so a
//! feed that is down or moved can be swapped without a code change, and a feed that
//! fails simply degrades (the others still apply). Nothing is sent to the target.

use crate::module_meta;
use async_trait::async_trait;
use ipnet::IpNet;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::OnceCell;

/// Parse `1.2.3.0/24` or `2001:db8::/32` into a netblock, for membership
/// tests. A block written with host bits set is read as the block it is in.
fn parse_cidr(s: &str) -> Option<IpNet> {
    s.trim().parse::<IpNet>().ok().map(|net| net.trunc())
}

/// The netblocks a feed lists: one per line, `;` or `#` starting a comment.
fn netblocks(body: &str) -> Vec<IpNet> {
    body.lines()
        .filter(|l| !l.trim_start().starts_with(['#', ';']))
        .filter_map(|l| parse_cidr(l.split(';').next().unwrap_or(l)))
        .collect()
}

/// An address as feeds and events write it. An IPv4 address written as IPv6
/// (`::ffff:1.2.3.4`) is the IPv4 address.
fn parse_ip(s: &str) -> Option<IpAddr> {
    let ip = s.trim().parse::<IpAddr>().ok()?;
    Some(match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    })
}

/// Fetch a feed body (first `maxbytes`), or None if the URL is empty/unset or the
/// request fails — a missing feed just means that source doesn't apply.
async fn fetch_feed(ctx: &ModuleCtx, url: Option<&str>, maxbytes: usize) -> Option<String> {
    let url = url.filter(|u| !u.is_empty())?;
    match ctx.http.get_cached(url).await {
        Ok(r) if r.status < 400 => Some(r.body.chars().take(maxbytes).collect()),
        _ => None,
    }
}

/// Pull the host out of a feed line that may be a full URL, a `host:port`, or a
/// bare host. Comment and empty lines return None.
fn host_of(line: &str) -> Option<String> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let host = if line.contains("://") {
        url::Url::parse(line).ok()?.host_str()?.to_string()
    } else {
        // "host/path" or "host:port" or bare host
        line.split(['/', ':', '?'])
            .next()
            .unwrap_or(line)
            .to_string()
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || !host.contains('.') {
        None
    } else {
        Some(host)
    }
}

#[derive(Default)]
struct Feeds {
    malware_hosts: HashSet<String>,
    phishing_hosts: HashSet<String>,
    malware_ips: HashSet<IpAddr>,
    spam_netblocks: Vec<IpNet>,
    /// AS number -> the name the feed gives it.
    bad_asns: HashMap<u32, String>,
}

/// The networks a Spamhaus ASN-DROP feed lists: one JSON object per line,
/// `{"asn":64500,"asname":"..."}`. The last line is metadata without an `asn`.
fn listed_asns(body: &str) -> HashMap<u32, String> {
    body.lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l.trim()).ok())
        .filter_map(|v| {
            let asn = u32::try_from(v.get("asn")?.as_u64()?).ok()?;
            let name = v.get("asname").and_then(|n| n.as_str()).unwrap_or("");
            Some((asn, name.trim().to_string()))
        })
        .collect()
}

/// The AS number an event names: `AS64500` or `AS64500 Example Networks`.
fn asn_of(data: &str) -> Option<u32> {
    let rest = data
        .trim()
        .strip_prefix("AS")
        .or(data.trim().strip_prefix("as"))?;
    rest.split_whitespace().next()?.parse().ok()
}

pub struct Reputation {
    feeds: Arc<OnceCell<Feeds>>,
}

impl Default for Reputation {
    fn default() -> Self {
        Self {
            feeds: Arc::new(OnceCell::new()),
        }
    }
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "reputation",
        summary: "Check the domain, its hosts and IPs against public malware, phishing and spam blocklists",
        categories: ["Reputation Systems"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: ["slow"],
        watched: ["DOMAIN_NAME", "INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS", "AFFILIATE_INTERNET_NAME", "CO_HOSTED_SITE", "AFFILIATE_IPADDR", "NETBLOCK_OWNER", "NETBLOCKV6_OWNER", "NETBLOCK_MEMBER", "NETBLOCKV6_MEMBER", "BGP_AS_OWNER", "BGP_AS_MEMBER"],
        produced: ["MALICIOUS_INTERNET_NAME", "MALICIOUS_IPADDR", "BLACKLISTED_IPADDR", "MALICIOUS_AFFILIATE_INTERNET_NAME", "MALICIOUS_COHOST", "MALICIOUS_AFFILIATE_IPADDR", "BLACKLISTED_AFFILIATE_IPADDR", "MALICIOUS_NETBLOCK", "BLACKLISTED_NETBLOCK", "MALICIOUS_SUBNET", "BLACKLISTED_SUBNET", "MALICIOUS_ASN", "VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM"],
        options: [
            ("malware_feed", "https://urlhaus.abuse.ch/downloads/text_online/", "Feed of known-malware URLs (hosts are extracted)"),
            ("phishing_feed", "https://openphish.com/feed.txt", "Feed of known-phishing URLs (hosts are extracted)"),
            ("malware_ip_feed", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "Feed of known-malware IP addresses"),
            ("spam_netblock_feed", "https://www.spamhaus.org/drop/drop.txt", "Feed of spam / hijacked netblocks (CIDR)"),
            ("spam_netblock_feed_v6", "https://www.spamhaus.org/drop/dropv6.txt", "Feed of spam / hijacked IPv6 netblocks (CIDR)"),
            ("asn_feed", "https://www.spamhaus.org/drop/asndrop.json", "Feed of networks (AS numbers) run by or for spammers and malware operators, one JSON object per line"),
            ("subnet_prefix", "22", "A netblock the target only sits in is searched for listed addresses when it is this small or smaller (prefix length; IPv6 uses /48)"),
            ("maxbytes", "16777216", "Maximum bytes to read from any one feed")
        ],
        source: "Public threat-intelligence feeds"
    }
});

impl Reputation {
    async fn load(&self, ctx: &ModuleCtx) -> &Feeds {
        self.feeds
            .get_or_init(|| async {
                let maxbytes = ctx.opt_usize("maxbytes", 16_777_216);
                let mut f = Feeds::default();

                if let Some(body) = fetch_feed(ctx, ctx.opt("malware_feed"), maxbytes).await {
                    f.malware_hosts = body.lines().filter_map(host_of).collect();
                }
                if let Some(body) = fetch_feed(ctx, ctx.opt("phishing_feed"), maxbytes).await {
                    f.phishing_hosts = body.lines().filter_map(host_of).collect();
                }
                if let Some(body) = fetch_feed(ctx, ctx.opt("malware_ip_feed"), maxbytes).await {
                    f.malware_ips = body
                        .lines()
                        .filter(|l| !l.trim_start().starts_with('#'))
                        .filter_map(parse_ip)
                        .collect();
                }
                for feed in ["spam_netblock_feed", "spam_netblock_feed_v6"] {
                    if let Some(body) = fetch_feed(ctx, ctx.opt(feed), maxbytes).await {
                        f.spam_netblocks.extend(netblocks(&body));
                    }
                }
                if let Some(body) = fetch_feed(ctx, ctx.opt("asn_feed"), maxbytes).await {
                    f.bad_asns = listed_asns(&body);
                }
                f
            })
            .await
    }

    /// The typed event alone. For what is near the target but not the
    /// target's (an affiliate, a neighbour on the same address, the wider
    /// network it sits in): worth knowing, not a mark against the target.
    async fn note(&self, ty: &str, data: String, ctx: &ModuleCtx, src: &Event) {
        if ctx.first_time(format!("{ty}|{data}")) {
            ctx.emit(ty, data, src).await;
        }
    }

    /// A netblock: is it, or part of it, on the spam / hijacked list, and
    /// does it hold addresses on the malware list. `owned` is a block the
    /// target owns; otherwise it is one the target only has an address in.
    async fn netblock(
        &self,
        feeds: &Feeds,
        block: IpNet,
        owned: bool,
        ctx: &ModuleCtx,
        src: &Event,
    ) {
        // A neighbour in a hosting provider's /12 says nothing about the
        // target, so a block the target only sits in must be small.
        let small = match block {
            IpNet::V4(n) => usize::from(n.prefix_len()) >= ctx.opt_usize("subnet_prefix", 22),
            IpNet::V6(n) => n.prefix_len() >= 48,
        };
        let within = owned || small;
        let listed = feeds
            .spam_netblocks
            .iter()
            .find(|l| l.contains(&block) || (within && block.contains(*l)));
        if let Some(l) = listed {
            let data = if l.contains(&block) {
                format!("{block} is inside the listed spam / hijacked netblock {l}")
            } else {
                format!("{block} contains the listed spam / hijacked netblock {l}")
            };
            if owned {
                self.finding("BLACKLISTED_NETBLOCK", data, Severity::Medium, ctx, src)
                    .await;
            } else {
                self.note("BLACKLISTED_SUBNET", data, ctx, src).await;
            }
        }
        if !within {
            return;
        }
        let mut bad: Vec<IpAddr> = feeds
            .malware_ips
            .iter()
            .filter(|ip| block.contains(*ip))
            .copied()
            .collect();
        if bad.is_empty() {
            return;
        }
        bad.sort();
        let shown: Vec<String> = bad.iter().take(5).map(|ip| ip.to_string()).collect();
        let more = match bad.len() - shown.len() {
            0 => String::new(),
            n => format!(" and {n} more"),
        };
        let data = format!(
            "{block} holds {} address(es) on a known-malware IP blocklist: {}{more}",
            bad.len(),
            shown.join(", ")
        );
        if owned {
            self.finding("MALICIOUS_NETBLOCK", data, Severity::Medium, ctx, src)
                .await;
        } else {
            self.note("MALICIOUS_SUBNET", data, ctx, src).await;
        }
    }

    async fn finding(&self, ty: &str, data: String, sev: Severity, ctx: &ModuleCtx, src: &Event) {
        if !ctx.first_time(format!("{ty}|{data}")) {
            return;
        }
        // The typed intel event…
        ctx.emit(ty, data.clone(), src).await;
        // …plus a finding so it lands in the report and affects the grade.
        let msg = format!("[reputation] {data}");
        let ev = Event::new(ctx.scan_id, sev.event_type(), msg, "reputation", Some(src))
            .with_risk(sev.risk());
        ctx.emit_event(ev).await;
    }
}

#[async_trait]
impl Module for Reputation {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let feeds = self.load(ctx).await;
        let val = event.data.trim().to_ascii_lowercase();

        let ty = event.event_type.as_str();
        if matches!(ty, "BGP_AS_OWNER" | "BGP_AS_MEMBER") {
            if let Some((asn, name)) =
                asn_of(&event.data).and_then(|a| Some((a, feeds.bad_asns.get(&a)?)))
            {
                let who = if name.is_empty() {
                    String::new()
                } else {
                    format!(" ({name})")
                };
                self.finding(
                    "MALICIOUS_ASN",
                    format!("AS{asn}{who} is on a list of networks run by or for spammers and malware operators"),
                    Severity::Medium,
                    ctx,
                    event,
                )
                .await;
            }
            return Ok(());
        }
        if ty.starts_with("NETBLOCK") {
            if let Some(block) = parse_cidr(&val) {
                self.netblock(feeds, block, ty.ends_with("_OWNER"), ctx, event)
                    .await;
            }
            return Ok(());
        }
        if ty == "AFFILIATE_IPADDR" {
            let Some(ip) = parse_ip(&val) else {
                return Ok(());
            };
            if feeds.malware_ips.contains(&ip) {
                let data = format!("{ip} is on a known-malware IP blocklist");
                self.note("MALICIOUS_AFFILIATE_IPADDR", data, ctx, event)
                    .await;
            }
            if feeds.spam_netblocks.iter().any(|net| net.contains(&ip)) {
                let data = format!("{ip} falls in a listed spam / hijacked netblock");
                self.note("BLACKLISTED_AFFILIATE_IPADDR", data, ctx, event)
                    .await;
            }
            return Ok(());
        }
        if matches!(ty, "IP_ADDRESS" | "IPV6_ADDRESS") {
            let Some(ip) = parse_ip(&val) else {
                return Ok(());
            };
            if feeds.malware_ips.contains(&ip) {
                self.finding(
                    "MALICIOUS_IPADDR",
                    format!("{ip} is on a known-malware IP blocklist"),
                    Severity::High,
                    ctx,
                    event,
                )
                .await;
            }
            if feeds.spam_netblocks.iter().any(|net| net.contains(&ip)) {
                self.finding(
                    "BLACKLISTED_IPADDR",
                    format!("{ip} falls in a listed spam / hijacked netblock"),
                    Severity::Medium,
                    ctx,
                    event,
                )
                .await;
            }
            return Ok(());
        }

        // DOMAIN_NAME / INTERNET_NAME → host reputation.
        let host = val.trim_end_matches('.').to_string();
        if host.is_empty() {
            return Ok(());
        }
        // An affiliate or a neighbour on the same address: reported, not
        // held against the target.
        let near = match ty {
            "AFFILIATE_INTERNET_NAME" => Some("MALICIOUS_AFFILIATE_INTERNET_NAME"),
            "CO_HOSTED_SITE" => Some("MALICIOUS_COHOST"),
            _ => None,
        };
        if let Some(near) = near {
            for (set, what) in [
                (&feeds.malware_hosts, "known-malware"),
                (&feeds.phishing_hosts, "known-phishing"),
            ] {
                if set.contains(&host) {
                    let data = format!("{host} is on a {what} host blocklist");
                    self.note(near, data, ctx, event).await;
                }
            }
            return Ok(());
        }
        if feeds.malware_hosts.contains(&host) {
            self.finding(
                "MALICIOUS_INTERNET_NAME",
                format!("{host} is on a known-malware host blocklist"),
                Severity::High,
                ctx,
                event,
            )
            .await;
        }
        if feeds.phishing_hosts.contains(&host) {
            self.finding(
                "MALICIOUS_INTERNET_NAME",
                format!("{host} is on a known-phishing host blocklist"),
                Severity::High,
                ctx,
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
    fn cidr_parse_and_match() {
        let ip = |s: &str| parse_ip(s).unwrap();
        let c = parse_cidr("192.168.1.0/24").unwrap();
        assert!(c.contains(&ip("192.168.1.55")));
        assert!(!c.contains(&ip("192.168.2.1")));
        let c2 = parse_cidr("10.0.0.0/8").unwrap();
        assert!(c2.contains(&ip("10.255.3.9")));
        // Host bits set: the block the address is in.
        assert!(parse_cidr("10.9.9.9/8").unwrap().contains(&ip("10.1.2.3")));
        assert!(parse_cidr("nonsense").is_none());
        assert!(parse_cidr("10.0.0.0/33").is_none());
        assert!(parse_cidr("10.0.0.0").is_none());
    }

    #[test]
    fn ipv6_netblocks_and_addresses() {
        let ip = |s: &str| parse_ip(s).unwrap();
        let c = parse_cidr("2001:db8:40::/44").unwrap();
        assert!(c.contains(&ip("2001:db8:4f::1")));
        assert!(!c.contains(&ip("2001:db8:50::1")));
        // A block of one family never holds an address of the other.
        assert!(!c.contains(&ip("192.168.1.55")));
        assert!(!parse_cidr("0.0.0.0/0")
            .unwrap()
            .contains(&ip("2001:db8::1")));
        // An IPv4 address written as IPv6 is looked up as IPv4.
        assert_eq!(ip("::ffff:192.0.2.9"), ip("192.0.2.9"));
        assert_eq!(ip(" 2001:DB8::9 "), ip("2001:db8::9"));
        assert!(parse_ip("192.0.2.9:80").is_none());

        // Both Spamhaus formats: `block ; SBLnnn`, comments with `;`.
        let feed = "; Spamhaus DROPv6\n2001:db8:40::/44 ; SBL1\n# note\n\n192.0.2.0/24 ; SBL2\nnot a block\n";
        let blocks = netblocks(feed);
        assert_eq!(blocks.len(), 2);
        assert!(blocks.iter().any(|n| n.contains(&ip("2001:db8:41::7"))));
        assert!(blocks.iter().any(|n| n.contains(&ip("192.0.2.200"))));
    }

    #[test]
    fn reads_the_asn_feed_and_asn_events() {
        let feed = "{\"asn\":64500,\"rir\":\"ripencc\",\"asname\":\"BAD-NET\"}\n{\"asn\":64501}\n{\"type\":\"metadata\",\"records\":2}\n";
        let m = listed_asns(feed);
        assert_eq!(m.len(), 2);
        assert_eq!(m[&64500], "BAD-NET");
        assert_eq!(asn_of("AS64500 Example Networks"), Some(64500));
        assert_eq!(asn_of("AS64501"), Some(64501));
        assert_eq!(asn_of("64501"), None);
    }

    #[test]
    fn host_extraction_from_feed_lines() {
        assert_eq!(
            host_of("http://bad.example.com/malware.exe"),
            Some("bad.example.com".into())
        );
        assert_eq!(host_of("evil.test:8080/x"), Some("evil.test".into()));
        assert_eq!(host_of("phish.test"), Some("phish.test".into()));
        assert_eq!(host_of("# comment"), None);
        assert_eq!(host_of(""), None);
        assert_eq!(host_of("localhost"), None); // no dot — not a real host
    }
}
