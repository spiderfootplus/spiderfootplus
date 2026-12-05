//! Who owns each address: the registered network, its owner organisation
//! and country, from the regional internet registries over RDAP (via the
//! rdap.org aggregator, which redirects to ARIN, RIPE, APNIC, LACNIC or
//! AFRINIC). Nothing is sent to the target.
//!
//! One lookup per network: later addresses inside a network already seen
//! in the same scan reuse the answer.

use crate::module_meta;
use async_trait::async_trait;
use ipnet::IpNet;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::net::IpAddr;
use std::sync::Mutex;

#[derive(Default)]
pub struct IpOwner;

/// Per-scan state: (network, summary) for networks already looked up.
#[derive(Default)]
struct ScanState {
    seen: Mutex<Vec<(IpNet, Owner)>>,
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "ip_owner",
        summary: "Network owner, network name and country for each address, from the internet registries (RDAP)",
        categories: ["Real World"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: [],
        watched: ["IP_ADDRESS", "IPV6_ADDRESS"],
        produced: ["NETBLOCK_MEMBER", "NETBLOCKV6_MEMBER", "NETBLOCK_WHOIS"],
        options: [("rdap_base", "https://rdap.org", "RDAP service base URL")],
        source: "RDAP"
    }
});

/// What we keep from an RDAP IP-network object.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Owner {
    pub org: Option<String>,
    pub network: Option<String>,
    pub country: Option<String>,
    /// CIDR ranges of the registered network.
    pub ranges: Vec<String>,
}

impl Owner {
    /// One-line text for the NETBLOCK_WHOIS event; the report reads it back.
    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(o) = &self.org {
            parts.push(format!("owner: {o}"));
        }
        if let Some(n) = &self.network {
            parts.push(format!("network: {n}"));
        }
        if let Some(c) = &self.country {
            parts.push(format!("country: {c}"));
        }
        if !self.ranges.is_empty() {
            parts.push(format!("range: {}", self.ranges.join(", ")));
        }
        parts.join("; ")
    }

    /// Parse a summary written by `summary()` (for reports).
    pub fn from_summary(s: &str) -> Owner {
        let mut o = Owner::default();
        for part in s.split("; ") {
            match part.split_once(": ") {
                Some(("owner", v)) => o.org = Some(v.to_string()),
                Some(("network", v)) => o.network = Some(v.to_string()),
                Some(("country", v)) => o.country = Some(v.to_string()),
                Some(("range", v)) => o.ranges = v.split(", ").map(str::to_string).collect(),
                _ => {}
            }
        }
        o
    }
}

/// Addresses no registry will answer for.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_unspecified()
                || v.is_documentation()
                || v.is_multicast()
                || (o[0] == 100 && (64..128).contains(&o[1])) // 100.64.0.0/10 shared
                || o[0] == 0
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || (s[0] == 0x2001 && s[1] == 0x0db8)) // documentation
        }
    }
}

fn vcard<'a>(entity: &'a Value, prop: &str) -> Option<&'a Value> {
    entity
        .get("vcardArray")?
        .as_array()?
        .get(1)?
        .as_array()?
        .iter()
        .find(|f| f.get(0).and_then(Value::as_str) == Some(prop))
}

fn has_role(entity: &Value, role: &str) -> bool {
    entity
        .get("roles")
        .and_then(Value::as_array)
        .is_some_and(|r| r.iter().any(|x| x.as_str() == Some(role)))
}

/// Find the registrant organisation anywhere in the entity tree.
fn registrant(v: &Value) -> Option<&Value> {
    let list = v.get("entities")?.as_array()?;
    list.iter()
        .find(|e| has_role(e, "registrant"))
        .or_else(|| list.iter().find_map(registrant))
}

pub fn parse(v: &Value) -> Owner {
    let mut o = Owner::default();
    let reg = registrant(v);
    o.org = reg
        .and_then(|e| vcard(e, "fn"))
        .and_then(|f| f.get(3))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    o.network = v
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    // Country: the network object's own field (RIPE, APNIC, LACNIC), else the
    // last line of the registrant's postal address label (ARIN).
    o.country = v
        .get("country")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| {
            reg.and_then(|e| vcard(e, "adr"))
                .and_then(|a| a.get(1))
                .and_then(|p| p.get("label"))
                .and_then(Value::as_str)
                .and_then(|l| l.lines().map(str::trim).rfind(|s| !s.is_empty()))
                .map(str::to_string)
        });
    if let Some(cidrs) = v.get("cidr0_cidrs").and_then(Value::as_array) {
        for c in cidrs {
            let prefix = c
                .get("v4prefix")
                .or_else(|| c.get("v6prefix"))
                .and_then(Value::as_str);
            let len = c.get("length").and_then(Value::as_u64);
            if let (Some(p), Some(l)) = (prefix, len) {
                o.ranges.push(format!("{p}/{l}"));
            }
        }
    }
    if o.ranges.is_empty() {
        if let (Some(a), Some(b)) = (
            v.get("startAddress").and_then(Value::as_str),
            v.get("endAddress").and_then(Value::as_str),
        ) {
            o.ranges.push(format!("{a} - {b}"));
        }
    }
    o
}

#[async_trait]
impl Module for IpOwner {
    /// RDAP servers rate-limit.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Ok(ip) = event.data.trim().parse::<IpAddr>() else {
            return Ok(());
        };
        if !is_public(ip) {
            return Ok(());
        }
        let state = ctx.state::<ScanState>();
        let cached = state
            .seen
            .lock()
            .unwrap()
            .iter()
            .find(|(net, _)| net.contains(&ip))
            .map(|(_, o)| o.clone());
        let owner = match cached {
            Some(o) => o,
            None => {
                let base = ctx
                    .opt("rdap_base")
                    .filter(|s| !s.is_empty())
                    .unwrap_or("https://rdap.org");
                let url = format!("{}/ip/{ip}", base.trim_end_matches('/'));
                let resp = ctx.http.get(&url).await?;
                if resp.status == 429 || resp.status >= 500 {
                    anyhow::bail!("RDAP returned HTTP {} for {ip}", resp.status);
                }
                if resp.status != 200 {
                    return Ok(()); // no registry record: not a failure
                }
                let v: Value = serde_json::from_str(&resp.body).map_err(|e| {
                    anyhow::anyhow!("RDAP returned an unreadable response for {ip}: {e}")
                })?;
                let o = parse(&v);
                let mut seen = state.seen.lock().unwrap();
                for r in &o.ranges {
                    if let Ok(net) = r.parse::<IpNet>() {
                        seen.push((net, o.clone()));
                    }
                }
                o
            }
        };
        if owner == Owner::default() {
            return Ok(());
        }
        let member = if ip.is_ipv4() {
            "NETBLOCK_MEMBER"
        } else {
            "NETBLOCKV6_MEMBER"
        };
        for r in owner.ranges.iter().filter(|r| r.contains('/')) {
            ctx.emit(member, r, event).await;
        }
        ctx.emit("NETBLOCK_WHOIS", owner.summary(), event).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Shaped like an ARIN answer for a Cloudflare address.
    fn arin() -> Value {
        json!({
            "objectClassName": "ip network",
            "handle": "NET-104-16-0-0-1",
            "startAddress": "104.16.0.0",
            "endAddress": "104.23.255.255",
            "name": "CLOUDFLARENET",
            "cidr0_cidrs": [{"v4prefix": "104.16.0.0", "length": 13}],
            "entities": [{
                "roles": ["registrant"],
                "vcardArray": ["vcard", [
                    ["version", {}, "text", "4.0"],
                    ["fn", {}, "text", "Cloudflare, Inc."],
                    ["adr", {"label": "101 Townsend Street\nSan Francisco\nCA\n94107\nUnited States"}, "text", ["", "", "", "", "", "", ""]]
                ]],
                "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"]]]}]
            }]
        })
    }

    /// RIPE style: country on the network, owner nested, IPv6 prefix.
    fn ripe() -> Value {
        json!({
            "objectClassName": "ip network",
            "startAddress": "2a01:4f8::",
            "endAddress": "2a01:4f8:ffff:ffff:ffff:ffff:ffff:ffff",
            "name": "DE-HETZNER-20090216",
            "country": "DE",
            "cidr0_cidrs": [{"v6prefix": "2a01:4f8::", "length": 32}],
            "entities": [
                {"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse desk"]]]},
                {"roles": ["administrative"], "entities": [
                    {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Hetzner Online GmbH"]]]}
                ]}
            ]
        })
    }

    #[test]
    fn parses_arin() {
        let o = parse(&arin());
        assert_eq!(o.org.as_deref(), Some("Cloudflare, Inc."));
        assert_eq!(o.network.as_deref(), Some("CLOUDFLARENET"));
        assert_eq!(o.country.as_deref(), Some("United States"));
        assert_eq!(o.ranges, vec!["104.16.0.0/13"]);
    }

    #[test]
    fn parses_ripe_nested_and_v6() {
        let o = parse(&ripe());
        assert_eq!(o.org.as_deref(), Some("Hetzner Online GmbH"));
        assert_eq!(o.country.as_deref(), Some("DE"));
        assert_eq!(o.ranges, vec!["2a01:4f8::/32"]);
    }

    #[test]
    fn range_falls_back_to_start_end() {
        let o = parse(&json!({"startAddress": "1.2.3.0", "endAddress": "1.2.3.255"}));
        assert_eq!(o.ranges, vec!["1.2.3.0 - 1.2.3.255"]);
    }

    #[test]
    fn summary_round_trips() {
        let o = parse(&arin());
        let s = o.summary();
        assert_eq!(
            s,
            "owner: Cloudflare, Inc.; network: CLOUDFLARENET; country: United States; range: 104.16.0.0/13"
        );
        assert_eq!(Owner::from_summary(&s), o);
    }

    #[test]
    fn private_and_special_addresses_are_skipped() {
        for a in [
            "10.1.2.3",
            "192.168.0.1",
            "127.0.0.1",
            "100.64.0.1",
            "169.254.1.1",
            "::1",
            "fd00::1",
            "fe80::1",
            "2001:db8::1",
        ] {
            assert!(!is_public(a.parse().unwrap()), "{a}");
        }
        for a in ["69.46.46.110", "104.21.1.199", "2a01:4f8::1"] {
            assert!(is_public(a.parse().unwrap()), "{a}");
        }
    }
}
