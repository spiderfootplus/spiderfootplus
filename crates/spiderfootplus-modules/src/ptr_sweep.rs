//! Reverse-DNS (PTR) discovery. Forward DNS and certificate logs find the names a
//! target advertises; the PTR records on its IP addresses — and on the neighbours
//! inside the same netblock — often reveal more: management hosts, mail gateways,
//! co-located services and staging boxes that were never meant to be found by name.
//!
//! Two inputs:
//!   * each IP the scan turns up (IP_ADDRESS / IPV6_ADDRESS) → its own PTR name(s).
//!   * each netblock an IP belongs to (NETBLOCK_MEMBER, from the AS/owner lookup) →
//!     a bounded reverse sweep of every address in the block.
//!
//! Every name found is emitted like any other host, so the rest of the scan fans out
//! over the on-target ones automatically. Fully passive — only reverse-DNS queries to
//! public resolvers, never a packet to the target. It reports intel, not findings, so
//! an empty answer (the usual case for an IP with no PTR) is simply silence.

use crate::dns::{Dns, Setup};
use crate::module_meta;
use crate::net::is_public;
use async_trait::async_trait;
use futures::stream::{self, StreamExt};
use ipnet::IpNet;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::OnceCell;

/// A PTR answer worth keeping: has a dot, label characters only, not a bare
/// "<reversed-ip>.in-addr.arpa" echo.
fn looks_like_host(s: &str) -> bool {
    let s = s.trim_end_matches('.');
    s.len() >= 4
        && s.contains('.')
        && !s.ends_with(".in-addr.arpa")
        && !s.ends_with(".ip6.arpa")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Count of usable addresses in an IPv4 netblock, saturating for huge blocks.
fn ipv4_host_count(prefix_len: u8) -> u64 {
    match 32u32.checked_sub(prefix_len as u32) {
        Some(bits) if bits < 63 => 1u64 << bits,
        _ => u64::MAX,
    }
}

pub struct PtrSweep {
    resolver: Arc<OnceCell<Dns>>,
    servers: Vec<IpAddr>,
}

impl Default for PtrSweep {
    fn default() -> Self {
        Self {
            resolver: Arc::new(OnceCell::new()),
            servers: vec![
                "1.1.1.1".parse().unwrap(),
                "8.8.8.8".parse().unwrap(),
                "9.9.9.9".parse().unwrap(),
            ],
        }
    }
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "ptr_sweep",
        summary: "Reverse-DNS (PTR) names for the target's IPs and a bounded sweep of their netblocks",
        categories: ["DNS"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["IP_ADDRESS", "IPV6_ADDRESS", "NETBLOCK_MEMBER"],
        produced: ["INTERNET_NAME", "AFFILIATE_INTERNET_NAME"],
        options: [
            ("sweep_netblocks", "true", "Reverse-sweep whole netblocks (NETBLOCK_MEMBER), not just individual IPs"),
            ("max_hosts", "512", "Largest IPv4 netblock to sweep, in addresses (bigger blocks are skipped; IPv6 blocks are never swept)"),
            ("concurrency", "24", "Parallel reverse lookups during a netblock sweep"),
            ("max_results", "2000", "Stop after emitting this many distinct hostnames")
        ],
        source: "Reverse DNS"
    }
});

impl PtrSweep {
    async fn resolver(&self) -> &Dns {
        self.resolver
            .get_or_init(|| async {
                Dns::new(
                    Setup::new(self.servers.clone())
                        .timeout(std::time::Duration::from_secs(3))
                        .attempts(1)
                        .cache_size(8192),
                )
            })
            .await
    }

    /// PTR names for one IP. Any error (including "no PTR") yields an empty list —
    /// this module reports intel, so a missing record is just silence.
    async fn ptr(&self, ip: IpAddr) -> Vec<String> {
        match self.resolver().await.names_of(ip).await {
            Ok(r) => r
                .iter()
                .map(|n| n.trim_end_matches('.').to_lowercase())
                .filter(|h| looks_like_host(h))
                .collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Emit a host once, respecting the overall cap. Returns false once the cap is
    /// reached so the caller can stop.
    async fn emit_host(&self, host: &str, ctx: &ModuleCtx, src: &Event, cap: usize) -> bool {
        if !looks_like_host(host) {
            return true;
        }
        if !ctx.first_in_capped("", host, cap) {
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
}

#[async_trait]
impl Module for PtrSweep {
    /// Each handler already sweeps a whole range at once.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let cap = ctx.opt_usize("max_results", 2000);

        match event.event_type.as_str() {
            "IP_ADDRESS" | "IPV6_ADDRESS" => {
                let Ok(ip) = event.data.trim().parse::<IpAddr>() else {
                    return Ok(());
                };
                if !is_public(&ip) {
                    return Ok(());
                }
                for host in self.ptr(ip).await {
                    if !self.emit_host(&host, ctx, event, cap).await {
                        return Ok(());
                    }
                }
            }
            "NETBLOCK_MEMBER" => {
                if !ctx.opt_bool("sweep_netblocks") {
                    return Ok(());
                }
                let Ok(net) = event.data.trim().parse::<IpNet>() else {
                    return Ok(());
                };
                // IPv6 blocks are astronomically large — only ever PTR a specific v6 IP.
                let IpNet::V4(v4net) = net else {
                    return Ok(());
                };
                let max_hosts = ctx.opt_usize("max_hosts", 512) as u64;
                if ipv4_host_count(v4net.prefix_len()) > max_hosts {
                    return Ok(());
                }
                let conc = ctx.opt_usize("concurrency", 24).clamp(1, 128);
                let addrs: Vec<IpAddr> = v4net.hosts().map(IpAddr::V4).filter(is_public).collect();

                let found: Vec<String> = stream::iter(addrs)
                    .map(|ip| async move {
                        if ctx.is_cancelled() {
                            return Vec::new();
                        }
                        self.ptr(ip).await
                    })
                    .buffer_unordered(conc)
                    .flat_map(stream::iter)
                    .collect()
                    .await;

                for host in found {
                    if !self.emit_host(&host, ctx, event, cap).await {
                        return Ok(());
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_shape() {
        assert!(looks_like_host("mail.example.com"));
        assert!(!looks_like_host("1.2.3.4.in-addr.arpa"));
        assert!(!looks_like_host("not a host"));
        assert!(!looks_like_host("localhost"));
    }

    #[test]
    fn public_filter() {
        assert!(is_public(&"8.8.8.8".parse().unwrap()));
        assert!(!is_public(&"10.0.0.1".parse().unwrap()));
        assert!(!is_public(&"192.168.1.1".parse().unwrap()));
        assert!(!is_public(&"127.0.0.1".parse().unwrap()));
        assert!(!is_public(&"100.64.0.1".parse().unwrap())); // CGNAT
        assert!(!is_public(&"169.254.1.1".parse().unwrap())); // link-local
    }

    #[test]
    fn netblock_sizes() {
        assert_eq!(ipv4_host_count(24), 256);
        assert_eq!(ipv4_host_count(30), 4);
        assert_eq!(ipv4_host_count(32), 1);
        assert!(ipv4_host_count(8) > 512); // /8 is skipped at default max_hosts
    }
}
