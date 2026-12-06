//! Turns a netblock or ASN target into addresses the rest of the scan can
//! work on. Without it, a scan seeded with `192.0.2.0/24` or `AS64496` has
//! one event and nothing to do: every other module starts from a host name
//! or an address.
//!
//! * An ASN target is asked of RIPEstat for the prefixes it announces; each
//!   becomes a netblock.
//! * A small IPv4 netblock is listed address by address. A larger one is
//!   swept with reverse DNS and only the addresses that have a name are
//!   listed, so a /16 does not put 65,000 addresses through every module.
//!
//! It acts only on the scan's own target. An AS or netblock found along the
//! way (a CDN's, a hosting provider's) is never expanded: those addresses are
//! not the target's.
//!
//! Passive: RIPEstat and public reverse DNS only.

use crate::dns::{Dns, Setup};
use crate::module_meta;
use async_trait::async_trait;
use futures::stream::{self, StreamExt};
use ipnet::IpNet;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, TargetKind, UseCase};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::OnceCell;

pub struct NetblockHosts {
    resolver: Arc<OnceCell<Dns>>,
}

impl Default for NetblockHosts {
    fn default() -> Self {
        Self {
            resolver: Arc::new(OnceCell::new()),
        }
    }
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "netblock_hosts",
        summary: "Expand a netblock or ASN target into its addresses: an AS into the prefixes it announces, a netblock into its hosts (all of a small block, the reverse-DNS-named ones of a large block)",
        categories: ["DNS"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["NETBLOCK_OWNER", "NETBLOCKV6_OWNER", "BGP_AS_OWNER"],
        produced: ["NETBLOCK_OWNER", "NETBLOCKV6_OWNER", "IP_ADDRESS"],
        options: [
            ("api_base", "https://stat.ripe.net", "RIPEstat Data API base URL (no key required)"),
            ("max_prefixes", "64", "Most prefixes to take from one AS"),
            ("max_hosts", "256", "List every address of an IPv4 netblock up to this size"),
            ("max_addresses", "2048", "Most addresses to list in one scan, over all blocks"),
            ("max_sweep_total", "4096", "Most addresses to reverse-DNS sweep in one scan, over all blocks"),
            ("max_sweep", "1024", "Reverse-DNS sweep a larger IPv4 netblock up to this size, listing only addresses that have a name; bigger blocks are refused"),
            ("concurrency", "64", "Parallel reverse lookups during a sweep")
        ],
        source: "RIPEstat"
    }
});

/// The AS number in `AS64496`, `64496` or `AS64496 Example Org`.
pub fn asn_digits(s: &str) -> Option<String> {
    let s = s.trim();
    let s = s
        .strip_prefix("AS")
        .or_else(|| s.strip_prefix("as"))
        .unwrap_or(s);
    let d: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    (!d.is_empty()).then_some(d)
}

/// How many addresses an IPv4 block of this prefix length holds.
fn block_size(prefix_len: u8) -> u64 {
    1u64 << (32 - u32::from(prefix_len.min(32)))
}

impl NetblockHosts {
    async fn resolver(&self) -> &Dns {
        self.resolver
            .get_or_init(|| async {
                Dns::new(
                    Setup::new(crate::dns::public_servers())
                        .timeout(std::time::Duration::from_secs(2))
                        .attempts(1)
                        .cache_size(8192),
                )
            })
            .await
    }

    async fn expand_as(&self, asn: &str, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let base = ctx
            .opt("api_base")
            .unwrap_or("https://stat.ripe.net")
            .trim_end_matches('/');
        let url = format!("{base}/data/announced-prefixes/data.json?resource=AS{asn}");
        let Some(r) = crate::source_answer("RIPEstat", ctx.http.get_cached(&url).await)? else {
            return Ok(());
        };
        let max = ctx.opt_usize("max_prefixes", 64);
        // A block that cannot be expanded must not stop the others.
        let mut skipped: Vec<String> = Vec::new();
        for p in crate::asn_map::parse_announced(&r.body)
            .into_iter()
            .take(max)
        {
            let Ok(net) = p.parse::<IpNet>() else {
                continue;
            };
            let ty = match net {
                IpNet::V4(_) => "NETBLOCK_OWNER",
                IpNet::V6(_) => "NETBLOCKV6_OWNER",
            };
            if ctx.first_in("prefix", net.to_string()) {
                let ev = ctx.emit(ty, net.to_string(), event).await;
                // The engine does not hand a module its own events back.
                if let IpNet::V4(_) = net {
                    if let Err(e) = self.expand_block(net, &ev, ctx).await {
                        skipped.push(e.to_string());
                    }
                }
            }
        }
        if !skipped.is_empty() {
            anyhow::bail!(
                "{} of AS{asn}'s prefixes were listed but not expanded; the first: {}",
                skipped.len(),
                skipped[0]
            );
        }
        Ok(())
    }

    /// Emit addresses of `net`, within the scan's limit on listed addresses.
    async fn list(
        &self,
        ips: Vec<IpAddr>,
        net: IpNet,
        event: &Event,
        ctx: &ModuleCtx,
    ) -> anyhow::Result<()> {
        let max = ctx.opt_usize("max_addresses", 2048);
        for ip in ips {
            if !ctx.first_in_capped("ip", ip.to_string(), max) {
                if ctx.seen_count("ip") >= max {
                    anyhow::bail!(
                        "{net} not fully listed: the scan's limit of {max} addresses is reached (netblock_hosts.max_addresses)"
                    );
                }
                continue;
            }
            ctx.emit("IP_ADDRESS", ip.to_string(), event).await;
        }
        Ok(())
    }

    async fn expand_block(&self, net: IpNet, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let IpNet::V4(v4) = net else {
            return Ok(());
        };
        let size = block_size(v4.prefix_len());
        let hosts: Vec<IpAddr> = v4.hosts().map(IpAddr::V4).collect();
        if size <= ctx.opt_usize("max_hosts", 256) as u64 {
            return self.list(hosts, net, event, ctx).await;
        }
        let max_sweep = ctx.opt_usize("max_sweep", 1024) as u64;
        if size > max_sweep {
            anyhow::bail!(
                "{net} holds {size} addresses, more than max_sweep ({max_sweep}); scan smaller blocks or raise netblock_hosts.max_sweep"
            );
        }
        let total = ctx.opt_usize("max_sweep_total", 4096);
        if ctx.budget_used("sweep") as u64 + size > total as u64 {
            anyhow::bail!(
                "{net} not swept: it would pass the scan's limit of {total} swept addresses (netblock_hosts.max_sweep_total)"
            );
        }
        for _ in 0..size {
            ctx.take_budget("sweep", total);
        }
        let conc = ctx.opt_usize("concurrency", 64).clamp(1, 128);
        let dns = self.resolver().await;
        let named: Vec<IpAddr> = stream::iter(hosts)
            .map(|ip| async move {
                if ctx.is_cancelled() {
                    return None;
                }
                match dns.names_of(ip).await {
                    Ok(n) if !n.is_empty() => Some(ip),
                    _ => None,
                }
            })
            .buffer_unordered(conc)
            .filter_map(|x| async move { x })
            .collect()
            .await;
        self.list(named, net, event, ctx).await
    }
}

#[async_trait]
impl Module for NetblockHosts {
    /// One handler already fans out over a whole block.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        // Only the scan's own target is expanded.
        let data = event.data.trim();
        match (ctx.target.kind, event.event_type.as_str()) {
            (TargetKind::Asn, "BGP_AS_OWNER") => {
                let Some(asn) = asn_digits(data) else {
                    return Ok(());
                };
                if asn_digits(&ctx.target.value).as_deref() != Some(asn.as_str()) {
                    return Ok(());
                }
                self.expand_as(&asn, event, ctx).await
            }
            (TargetKind::Netblock, "NETBLOCK_OWNER") if data == ctx.target.value => {
                match data.parse::<IpNet>() {
                    Ok(net) => self.expand_block(net, event, ctx).await,
                    Err(_) => Ok(()),
                }
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_as_numbers() {
        assert_eq!(asn_digits("AS64496").as_deref(), Some("64496"));
        assert_eq!(asn_digits("64496").as_deref(), Some("64496"));
        assert_eq!(asn_digits("AS15169 GOOGLE, US").as_deref(), Some("15169"));
        assert_eq!(asn_digits("Example"), None);
    }

    #[test]
    fn sizes_blocks() {
        assert_eq!(block_size(24), 256);
        assert_eq!(block_size(30), 4);
        assert_eq!(block_size(16), 65536);
        assert_eq!(block_size(32), 1);
    }
}
