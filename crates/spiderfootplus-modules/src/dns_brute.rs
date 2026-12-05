//! In-process subdomain brute force. Resolves a wordlist of candidate
//! sub-domains against the target concurrently, with wildcard detection so a
//! catch-all DNS record does not turn every guess into a false positive.
//! Optional one-level mutations of names already discovered (dev-api, api2…)
//! give deeper coverage without a second tool.

use crate::module_meta;
use async_trait::async_trait;
use futures::stream::{self, StreamExt};
use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::OnceCell;

pub struct DnsBrute {
    meta: ModuleMeta,
    resolver: Arc<OnceCell<TokioAsyncResolver>>,
}

const WORDLIST: &str = include_str!("../data/subdomains.txt");

impl Default for DnsBrute {
    fn default() -> Self {
        Self {
            meta: module_meta! {
                name: "dns_brute",
                summary: "Brute-force common sub-domains with wildcard detection and name mutations",
                categories: ["DNS"],
                use_cases: [UseCase::Footprint, UseCase::Investigate],
                flags: ["slow"],
                watched: ["DOMAIN_NAME"],
                produced: ["INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS"],
                options: [
                    ("concurrency", "128", "Simultaneous DNS lookups"),
                    ("maxwords", "2000", "Max wordlist entries to try"),
                    ("mutate", "true", "Also try one-level mutations of discovered names"),
                    ("wordlist", "", "Path to a custom newline-separated wordlist (replaces the built-in)")
                ],
                source: "DNS brute force"
            },
            resolver: Arc::new(OnceCell::new()),
        }
    }
}

impl DnsBrute {
    async fn resolver(&self) -> &TokioAsyncResolver {
        self.resolver
            .get_or_init(|| async {
                let ips: Vec<IpAddr> = vec![
                    "1.1.1.1".parse().unwrap(),
                    "8.8.8.8".parse().unwrap(),
                    "9.9.9.9".parse().unwrap(),
                ];
                let group = NameServerConfigGroup::from_ips_clear(&ips, 53, true);
                let cfg = ResolverConfig::from_parts(None, vec![], group);
                let mut opts = ResolverOpts::default();
                opts.timeout = std::time::Duration::from_secs(3);
                opts.attempts = 1;
                opts.cache_size = 8192;
                TokioAsyncResolver::tokio(cfg, opts)
            })
            .await
    }

    async fn resolves(&self, host: &str) -> Option<Vec<IpAddr>> {
        match self.resolver().await.lookup_ip(host).await {
            Ok(r) => {
                let v: Vec<IpAddr> = r.iter().collect();
                if v.is_empty() {
                    None
                } else {
                    Some(v)
                }
            }
            Err(_) => None,
        }
    }

    /// A wildcard domain answers for a random, certainly-nonexistent label.
    /// Returns the set of IPs the wildcard points at, so real hosts that
    /// resolve elsewhere are still kept.
    async fn wildcard_ips(&self, domain: &str) -> HashSet<String> {
        let mut set = HashSet::new();
        for probe in ["zzzz-nope-7f3a9", "qx8w2-no-such-host", "a9d1c-wildcard-x"] {
            if let Some(ips) = self.resolves(&format!("{probe}.{domain}")).await {
                for ip in ips {
                    set.insert(ip.to_string());
                }
            }
        }
        set
    }
}

#[async_trait]
impl Module for DnsBrute {
    /// Each handler already resolves a whole wordlist at once.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &self.meta
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim_end_matches('.').to_lowercase();
        let max = ctx.opt_usize("maxwords", 2000);
        let conc = ctx.opt_usize("concurrency", 128).max(1);

        let words: Vec<String> = match ctx.opt("wordlist").filter(|s| !s.is_empty()) {
            Some(path) => std::fs::read_to_string(path)
                .map(|s| {
                    s.lines()
                        .map(|l| l.trim().to_lowercase())
                        .filter(|l| !l.is_empty() && !l.starts_with('#'))
                        .collect()
                })
                .unwrap_or_default(),
            None => WORDLIST
                .lines()
                .map(|l| l.trim().to_lowercase())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect(),
        };
        if words.is_empty() {
            return Ok(());
        }

        let wildcard = self.wildcard_ips(&domain).await;
        if !wildcard.is_empty() {
            let _ = ctx.emit("INTERNET_NAME", &domain, event).await; // keep apex
            tracing::debug!(
                "{domain} has a wildcard DNS record; filtering brute-force hits against it"
            );
        }

        let candidates: Vec<String> = words
            .into_iter()
            .take(max)
            .map(|w| format!("{w}.{domain}"))
            .collect();
        let found = self.brute(&candidates, &wildcard, conc, ctx, event).await;

        // One level of mutations on what we found.
        if ctx.opt_bool("mutate") && !found.is_empty() {
            let labels: Vec<String> = found
                .iter()
                .filter_map(|h| h.strip_suffix(&format!(".{domain}")).map(|s| s.to_string()))
                .collect();
            let suffixes = [
                "dev", "staging", "stage", "test", "uat", "prod", "api", "admin", "internal",
                "old", "new", "v2", "2", "1",
            ];
            let mut muts = HashSet::new();
            for l in &labels {
                for s in suffixes {
                    muts.insert(format!("{l}-{s}.{domain}"));
                    muts.insert(format!("{s}-{l}.{domain}"));
                    muts.insert(format!("{l}{s}.{domain}"));
                }
            }
            let muts: Vec<String> = muts.into_iter().filter(|m| !found.contains(m)).collect();
            self.brute(&muts, &wildcard, conc, ctx, event).await;
        }
        Ok(())
    }
}

impl DnsBrute {
    async fn brute(
        &self,
        candidates: &[String],
        wildcard: &HashSet<String>,
        conc: usize,
        ctx: &ModuleCtx,
        event: &Event,
    ) -> HashSet<String> {
        let hits: Vec<(String, Vec<IpAddr>)> = stream::iter(candidates.iter().cloned())
            .map(|host| async move {
                if ctx.is_cancelled() {
                    return None;
                }
                self.resolves(&host).await.map(|ips| (host, ips))
            })
            .buffer_unordered(conc)
            .filter_map(|r| async move { r })
            .collect()
            .await;

        let mut found = HashSet::new();
        for (host, ips) in hits {
            // Skip hosts that only point at the wildcard address(es).
            if !wildcard.is_empty() && ips.iter().all(|ip| wildcard.contains(&ip.to_string())) {
                continue;
            }
            let hev = ctx.emit("INTERNET_NAME", &host, event).await;
            for ip in ips {
                let t = if ip.is_ipv6() {
                    "IPV6_ADDRESS"
                } else {
                    "IP_ADDRESS"
                };
                ctx.emit(t, ip.to_string(), &hev).await;
            }
            found.insert(host);
        }
        found
    }
}
