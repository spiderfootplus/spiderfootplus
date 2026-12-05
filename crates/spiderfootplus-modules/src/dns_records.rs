//! Domain DNS posture: MX, NS, TXT/SPF, DMARC, CAA, SOA. Identifies mail and
//! DNS providers and flags missing email-security records.

use crate::module_meta;
use async_trait::async_trait;
use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
use hickory_resolver::error::ResolveErrorKind;
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::TokioAsyncResolver;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::OnceCell;

pub struct DnsRecords {
    meta: ModuleMeta,
    resolver: Arc<OnceCell<TokioAsyncResolver>>,
    servers: Vec<IpAddr>,
    port: u16,
    timeout: std::time::Duration,
}

impl Default for DnsRecords {
    fn default() -> Self {
        Self {
            meta: module_meta! {
                name: "dns_records",
                summary: "MX, NS, TXT, SPF, DMARC, CAA and SOA records; mail and DNS providers; missing email-security records",
                categories: ["DNS"],
                use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
                flags: [],
                watched: ["DOMAIN_NAME"],
                produced: ["DNS_MX", "DNS_NS", "DNS_TEXT", "DNS_SPF", "DNS_DMARC", "DNS_CAA", "RAW_DNS_RECORDS", "PROVIDER_MAIL", "PROVIDER_DNS", "AFFILIATE_INTERNET_NAME", "SECURITY_HEADER_MISSING"],
                options: [],
                source: "DNS"
            },
            resolver: Arc::new(OnceCell::new()),
            servers: vec!["1.1.1.1".parse().unwrap(), "8.8.8.8".parse().unwrap()],
            port: 53,
            timeout: std::time::Duration::from_secs(4),
        }
    }
}

impl DnsRecords {
    /// Query specific name servers (tests point this at a dead address).
    pub fn with_nameservers(servers: Vec<IpAddr>, port: u16, timeout: std::time::Duration) -> Self {
        Self {
            servers,
            port,
            timeout,
            ..Self::default()
        }
    }

    async fn resolver(&self) -> &TokioAsyncResolver {
        self.resolver
            .get_or_init(|| async {
                let group = NameServerConfigGroup::from_ips_clear(&self.servers, self.port, true);
                let cfg = ResolverConfig::from_parts(None, vec![], group);
                let mut opts = ResolverOpts::default();
                opts.timeout = self.timeout;
                opts.attempts = 2;
                TokioAsyncResolver::tokio(cfg, opts)
            })
            .await
    }

    /// Records of one type. `Ok(vec![])` means the servers answered that
    /// none exist; `Err` means we could not get an answer (timeout, refused,
    /// SERVFAIL), so nothing may be concluded about the record.
    async fn records(&self, name: &str, rt: RecordType) -> Result<Vec<String>, String> {
        match self.resolver().await.lookup(name, rt).await {
            Ok(l) => Ok(l.iter().map(|r| r.to_string()).collect()),
            Err(e) => match e.kind() {
                ResolveErrorKind::NoRecordsFound { .. } => Ok(vec![]),
                _ => Err(e.to_string()),
            },
        }
    }
}

fn provider_host(rdata: &str) -> Option<String> {
    // "10 mail.example.com." or "ns1.example.net."
    let h = rdata
        .split_whitespace()
        .last()?
        .trim_end_matches('.')
        .to_lowercase();
    if h.is_empty() {
        None
    } else {
        Some(h)
    }
}

#[async_trait]
impl Module for DnsRecords {
    fn meta(&self) -> &ModuleMeta {
        &self.meta
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim_end_matches('.').to_lowercase();
        let mut raw = Vec::new();
        let mut failed: Vec<(&str, String)> = Vec::new();
        let mut get = |label: &'static str, r: Result<Vec<String>, String>| match r {
            Ok(v) => Some(v),
            Err(e) => {
                failed.push((label, e));
                None
            }
        };

        let mx = get("MX", self.records(&domain, RecordType::MX).await).unwrap_or_default();
        let ns = get("NS", self.records(&domain, RecordType::NS).await).unwrap_or_default();
        let txt = get("TXT", self.records(&domain, RecordType::TXT).await);
        let dmarc = get(
            "DMARC",
            self.records(&format!("_dmarc.{domain}"), RecordType::TXT)
                .await,
        );
        let caa = get("CAA", self.records(&domain, RecordType::CAA).await).unwrap_or_default();
        let soa = get("SOA", self.records(&domain, RecordType::SOA).await).unwrap_or_default();

        // A domain with no NS and no SOA does not exist in DNS (or is not
        // delegated); "no SPF" says nothing about it, so skip the verdicts.
        let exists = !ns.is_empty() || !soa.is_empty();

        for mx in mx {
            raw.push(format!("MX {mx}"));
            ctx.emit("DNS_MX", &mx, event).await;
            if let Some(h) = provider_host(&mx) {
                let t = if ctx.is_on_target_host(&h) {
                    "INTERNET_NAME"
                } else {
                    "PROVIDER_MAIL"
                };
                ctx.emit(t, h, event).await;
            }
        }
        for ns in ns {
            raw.push(format!("NS {ns}"));
            ctx.emit("DNS_NS", &ns, event).await;
            if let Some(h) = provider_host(&ns) {
                let t = if ctx.is_on_target_host(&h) {
                    "INTERNET_NAME"
                } else {
                    "PROVIDER_DNS"
                };
                ctx.emit(t, h, event).await;
            }
        }
        let mut has_spf = false;
        for txt in txt.clone().unwrap_or_default() {
            let t = txt.trim_matches('"').replace("\" \"", "");
            raw.push(format!("TXT {t}"));
            if t.to_lowercase().starts_with("v=spf1") {
                has_spf = true;
                ctx.emit("DNS_SPF", &t, event).await;
                for tok in t.split_whitespace() {
                    if let Some(v) = tok.strip_prefix("include:") {
                        let v = v.trim_end_matches('.').to_lowercase();
                        if !ctx.is_on_target_host(&v) {
                            ctx.emit("AFFILIATE_INTERNET_NAME", v, event).await;
                        }
                    }
                }
                if t.contains("+all") {
                    ctx.emit(
                        "SECURITY_HEADER_MISSING",
                        "SPF allows any sender (+all)",
                        event,
                    )
                    .await;
                }
            } else {
                ctx.emit("DNS_TEXT", t, event).await;
            }
        }
        // Only a definite answer supports "missing"; a failed lookup proves nothing.
        if !has_spf && txt.is_some() && exists {
            ctx.emit("SECURITY_HEADER_MISSING", "No SPF record", event)
                .await;
        }
        let mut has_dmarc = false;
        for d in dmarc.clone().unwrap_or_default() {
            let d = d.trim_matches('"').to_string();
            if d.to_lowercase().starts_with("v=dmarc1") {
                has_dmarc = true;
                raw.push(format!("DMARC {d}"));
                ctx.emit("DNS_DMARC", &d, event).await;
                if d.to_lowercase().contains("p=none") {
                    ctx.emit(
                        "SECURITY_HEADER_MISSING",
                        "DMARC policy is p=none (monitor only)",
                        event,
                    )
                    .await;
                }
            }
        }
        if !has_dmarc && dmarc.is_some() && exists {
            ctx.emit("SECURITY_HEADER_MISSING", "No DMARC record", event)
                .await;
        }
        for caa in caa {
            raw.push(format!("CAA {caa}"));
            ctx.emit("DNS_CAA", caa, event).await;
        }
        for soa in soa {
            raw.push(format!("SOA {soa}"));
        }
        if !raw.is_empty() {
            ctx.emit("RAW_DNS_RECORDS", raw.join("\n"), event).await;
        }
        if let Some((_, first)) = failed.first() {
            let which: Vec<&str> = failed.iter().map(|(l, _)| *l).collect();
            anyhow::bail!(
                "DNS lookup failed for {domain} ({}): {first}",
                which.join(", ")
            );
        }
        Ok(())
    }
}
