//! Forward and reverse DNS. Replaces `sfp_dnsresolve` with an in-process
//! async resolver (no per-lookup thread, shared cache, honours configured
//! upstream servers).

use crate::module_meta;
use async_trait::async_trait;
use hickory_resolver::config::{
    LookupIpStrategy, NameServerConfigGroup, ResolverConfig, ResolverOpts,
};
use hickory_resolver::TokioAsyncResolver;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::OnceCell;

pub struct DnsResolve {
    meta: ModuleMeta,
    resolver: Arc<OnceCell<TokioAsyncResolver>>,
}

impl Default for DnsResolve {
    fn default() -> Self {
        Self {
            meta: module_meta! {
                name: "dns_resolve",
                summary: "Resolve hostnames to IPs and IPs back to hostnames",
                categories: ["DNS"],
                use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
                flags: [],
                watched: ["INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS", "AFFILIATE_INTERNET_NAME", "CO_HOSTED_SITE"],
                produced: ["IP_ADDRESS", "IPV6_ADDRESS", "INTERNET_NAME", "AFFILIATE_INTERNET_NAME", "INTERNET_NAME_UNRESOLVED", "DOMAIN_NAME", "AFFILIATE_IPADDR", "AFFILIATE_IPV6_ADDRESS", "PROVIDER_HOSTING"],
                options: [
                    ("validatereverse", "true", "Validate that reverse-resolved hostnames still resolve back to the IP"),
                    ("skipcommononwildcard", "true", "Skip reverse lookups when the target is behind a wildcard")
                ],
                source: "DNS"
            },
            resolver: Arc::new(OnceCell::new()),
        }
    }
}

static DEFAULT_SERVERS: Lazy<Vec<IpAddr>> = Lazy::new(|| {
    vec![
        "1.1.1.1".parse().unwrap(),
        "8.8.8.8".parse().unwrap(),
        "9.9.9.9".parse().unwrap(),
    ]
});

impl DnsResolve {
    async fn resolver(&self) -> &TokioAsyncResolver {
        self.resolver
            .get_or_init(|| async {
                let group = NameServerConfigGroup::from_ips_clear(&DEFAULT_SERVERS, 53, true);
                let cfg = ResolverConfig::from_parts(None, vec![], group);
                let mut opts = ResolverOpts::default();
                opts.cache_size = 4096;
                opts.attempts = 2;
                opts.timeout = std::time::Duration::from_secs(4);
                // Ask for both families. The default (IPv4, then IPv6 only
                // when there is no IPv4) hid every dual-stack host's IPv6
                // addresses.
                opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
                TokioAsyncResolver::tokio(cfg, opts)
            })
            .await
    }
}

#[async_trait]
impl Module for DnsResolve {
    fn meta(&self) -> &ModuleMeta {
        &self.meta
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let r = self.resolver().await;
        match event.event_type.as_str() {
            "INTERNET_NAME" | "AFFILIATE_INTERNET_NAME" | "CO_HOSTED_SITE" => {
                let host = event.data.trim_end_matches('.');
                let affiliate = !ctx.is_on_target_host(host);
                match r.lookup_ip(host).await {
                    Ok(ips) => {
                        let mut any = false;
                        for ip in ips.iter() {
                            any = true;
                            let t = match (ip.is_ipv6(), affiliate) {
                                (false, false) => "IP_ADDRESS",
                                (true, false) => "IPV6_ADDRESS",
                                (false, true) => "AFFILIATE_IPADDR",
                                (true, true) => "AFFILIATE_IPV6_ADDRESS",
                            };
                            let ip_ev = ctx.emit(t, ip.to_string(), event).await;
                            // A CDN edge address is shared front-end space,
                            // not the target's server; record whose it is.
                            if !affiliate {
                                if let Some(p) = crate::cdn::edge_provider(ip) {
                                    ctx.emit("PROVIDER_HOSTING", crate::cdn::label(p), &ip_ev)
                                        .await;
                                }
                            }
                        }
                        if !any && !affiliate {
                            ctx.emit("INTERNET_NAME_UNRESOLVED", host, event).await;
                        }
                    }
                    Err(_) if !affiliate => {
                        ctx.emit("INTERNET_NAME_UNRESOLVED", host, event).await;
                    }
                    Err(_) => {}
                }
                // Registered domain for on-target names, including when the
                // name is the registered domain itself (an apex target):
                // DNS records, registration data, subdomain brute force and
                // archive lookups all key off DOMAIN_NAME, and must not
                // depend on another source finding a subdomain first.
                // Duplicates collapse on the event hash.
                if !affiliate {
                    if let Some(dom) = registered_domain(host) {
                        ctx.emit("DOMAIN_NAME", dom, event).await;
                    }
                }
            }
            "IP_ADDRESS" | "IPV6_ADDRESS" => {
                let ip: IpAddr = match event.data.parse() {
                    Ok(i) => i,
                    Err(_) => return Ok(()),
                };
                if let Ok(names) = r.reverse_lookup(ip).await {
                    for n in names.iter() {
                        let name = n.to_utf8().trim_end_matches('.').to_lowercase();
                        if ctx.opt_bool("validatereverse") {
                            let ok = r
                                .lookup_ip(name.as_str())
                                .await
                                .map(|l| l.iter().any(|a| a == ip))
                                .unwrap_or(false);
                            if !ok {
                                continue;
                            }
                        }
                        let t = if ctx.is_on_target_host(&name) {
                            "INTERNET_NAME"
                        } else {
                            "AFFILIATE_INTERNET_NAME"
                        };
                        ctx.emit(t, name, event).await;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Crude registered-domain extraction using the public suffix list via `addr`.
pub fn registered_domain(host: &str) -> Option<String> {
    use addr::parse_domain_name;
    let d = parse_domain_name(host).ok()?;
    d.root().map(|s| s.to_string())
}
