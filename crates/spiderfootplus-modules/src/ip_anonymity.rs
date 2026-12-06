//! Is an address an anonymising service? A Tor exit, a commercial VPN range
//! or a listed open proxy among a target's addresses means traffic "from" that address is not from
//! one identifiable party, which changes how every other result about it
//! should be read.
//!
//! The lists are public and fetched once per process; nothing is sent to
//! the target.

use crate::module_meta;
use async_trait::async_trait;
use ipnet::IpNet;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::OnceCell;

#[derive(Default)]
struct Lists {
    tor: HashSet<IpAddr>,
    vpn: Vec<IpNet>,
    /// Address to the port it is listed with.
    proxy: std::collections::HashMap<IpAddr, u16>,
    /// Lists that could not be fetched, so a miss is not read as "clean".
    failed: Vec<&'static str>,
}

pub struct IpAnonymity {
    lists: Arc<OnceCell<Lists>>,
}

impl Default for IpAnonymity {
    fn default() -> Self {
        Self {
            lists: Arc::new(OnceCell::new()),
        }
    }
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "ip_anonymity",
        summary: "Flags addresses that are Tor exit nodes, belong to known commercial VPN ranges or are on a public list of open proxies",
        categories: ["Reputation Systems"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["IP_ADDRESS", "IPV6_ADDRESS", "AFFILIATE_IPADDR"],
        produced: ["TOR_EXIT_NODE", "VPN_HOST", "PROXY_HOST"],
        options: [
            ("tor_list", "https://check.torproject.org/torbulkexitlist", "List of Tor exit addresses, one per line (empty to skip)"),
            ("vpn_list", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt", "List of VPN provider ranges in CIDR form, one per line (empty to skip)"),
            ("proxy_list", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt", "List of open proxies as address:port, one per line (empty to skip)")
        ],
        source: "Tor Project, X4BNet VPN list, TheSpeedX proxy list"
    }
});

/// Addresses in a one-per-line list; comments and junk are skipped.
pub fn parse_addresses(body: &str) -> HashSet<IpAddr> {
    body.lines()
        .filter_map(|l| l.trim().parse::<IpAddr>().ok())
        .collect()
}

/// Netblocks in a one-per-line list; comments and junk are skipped.
pub fn parse_ranges(body: &str) -> Vec<IpNet> {
    body.lines()
        .filter_map(|l| l.trim().parse::<IpNet>().ok())
        .collect()
}

/// `address:port` lines of an open-proxy list.
pub fn parse_proxies(body: &str) -> std::collections::HashMap<IpAddr, u16> {
    body.lines()
        .filter_map(|l| l.trim().parse::<std::net::SocketAddr>().ok())
        .map(|a| (a.ip(), a.port()))
        .collect()
}

async fn fetch(ctx: &ModuleCtx, opt: &str) -> Result<Option<String>, ()> {
    let Some(url) = ctx.opt(opt).map(str::trim).filter(|u| !u.is_empty()) else {
        return Ok(None);
    };
    match ctx.http.get(url).await {
        Ok(r) if r.status == 200 => Ok(Some(r.body)),
        _ => Err(()),
    }
}

#[async_trait]
impl Module for IpAnonymity {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Ok(ip) = event.data.trim().parse::<IpAddr>() else {
            return Ok(());
        };
        let lists = self
            .lists
            .get_or_init(|| async {
                let mut l = Lists::default();
                match fetch(ctx, "tor_list").await {
                    Ok(Some(b)) => l.tor = parse_addresses(&b),
                    Ok(None) => {}
                    Err(()) => l.failed.push("the Tor exit list"),
                }
                match fetch(ctx, "vpn_list").await {
                    Ok(Some(b)) => l.vpn = parse_ranges(&b),
                    Ok(None) => {}
                    Err(()) => l.failed.push("the VPN range list"),
                }
                match fetch(ctx, "proxy_list").await {
                    Ok(Some(b)) => l.proxy = parse_proxies(&b),
                    Ok(None) => {}
                    Err(()) => l.failed.push("the open-proxy list"),
                }
                l
            })
            .await;
        if lists.tor.contains(&ip) {
            ctx.emit("TOR_EXIT_NODE", ip.to_string(), event).await;
        }
        if let Some(net) = lists.vpn.iter().find(|n| n.contains(&ip)) {
            ctx.emit(
                "VPN_HOST",
                format!("{ip} (in the VPN provider range {net})"),
                event,
            )
            .await;
        }
        if let Some(port) = lists.proxy.get(&ip) {
            // The list is collected by scanning and is not re-checked here.
            ctx.emit(
                "PROXY_HOST",
                format!("{ip} (listed as an open proxy on port {port})"),
                event,
            )
            .await;
        }
        if !lists.failed.is_empty() && ctx.first_time("failed") {
            anyhow::bail!("could not fetch {}", lists.failed.join(" or "));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_lists() {
        let tor = parse_addresses("# exits\n171.25.193.25\n\nnot-an-ip\n2001:db8::1\n");
        assert_eq!(tor.len(), 2);
        let vpn = parse_ranges("2.26.8.0/22\n# c\n2.56.16.0/22\nx\n");
        assert_eq!(vpn.len(), 2);
        assert!(vpn[0].contains(&"2.26.9.1".parse::<IpAddr>().unwrap()));
        let proxies = parse_proxies("192.0.2.7:8080\nnot-a-proxy\n192.0.2.8\n");
        assert_eq!(proxies.len(), 1);
        assert_eq!(proxies[&"192.0.2.7".parse::<IpAddr>().unwrap()], 8080);
    }
}
