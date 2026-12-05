//! DNS security posture. Beyond the records `dns_records` lists, this judges the
//! zone's defensive configuration:
//!   * **Zone transfer (AXFR)** — the headline check. If any authoritative name server
//!     will hand out the entire zone to an anonymous client, every host, sub-domain and
//!     internal name in it is exposed at once. That is a serious, well-known
//!     misconfiguration, so a successful transfer is a high finding.
//!   * **DNSSEC** — whether the zone is signed (DNSKEY present); without it DNS answers
//!     can be tampered with in transit.
//!   * **CAA** — whether the domain restricts which CAs may issue its certificates;
//!     without it, any CA can.
//!
//! Passive and read-only: DNS look-ups plus, for AXFR, one standard zone-transfer
//! request to the domain's *own* name servers (never a probe of the target's apps).
//! The AXFR wire format is built and parsed here so the logic is unit-tested; the live
//! transfer is confirmed against real name servers.

use crate::module_meta;
use async_trait::async_trait;
use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
use hickory_resolver::error::ResolveErrorKind;
use hickory_resolver::proto::rr::RecordType;
use hickory_resolver::TokioAsyncResolver;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::OnceCell;

/// Build a DNS AXFR query message (no TCP length prefix). Header + one question
/// (QNAME, QTYPE=252 AXFR, QCLASS=1 IN).
pub fn build_axfr_query(domain: &str, id: u16) -> Vec<u8> {
    let mut m = Vec::with_capacity(32);
    m.extend_from_slice(&id.to_be_bytes()); // ID
    m.extend_from_slice(&[0x00, 0x00]); // flags: standard query, RD=0
    m.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    m.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
    m.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    m.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let bytes = label.as_bytes();
        m.push(bytes.len().min(63) as u8);
        m.extend_from_slice(&bytes[..bytes.len().min(63)]);
    }
    m.push(0x00); // root label
    m.extend_from_slice(&[0x00, 0xFC]); // QTYPE = 252 (AXFR)
    m.extend_from_slice(&[0x00, 0x01]); // QCLASS = 1 (IN)
    m
}

/// A zone transfer succeeded if the response is NOERROR with at least one answer
/// record (the zone's SOA + records). `resp` is the DNS message without the TCP
/// length prefix.
pub fn axfr_succeeded(resp: &[u8]) -> bool {
    if resp.len() < 12 {
        return false;
    }
    let rcode = resp[3] & 0x0F;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    rcode == 0 && ancount > 0
}

pub struct DnsPosture {
    resolver: Arc<OnceCell<TokioAsyncResolver>>,
    servers: Vec<IpAddr>,
}

impl Default for DnsPosture {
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
        name: "dns_posture",
        summary: "DNS security posture: zone-transfer (AXFR) attempt, DNSSEC and CAA",
        categories: ["DNS"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["rawtcp"],
        watched: ["DOMAIN_NAME"],
        produced: ["VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_LOW", "DNS_TEXT"],
        options: [
            ("try_axfr", "true", "Attempt a zone transfer (AXFR) against each authoritative name server"),
            ("timeout_ms", "6000", "Per-name-server AXFR timeout, milliseconds")
        ],
        source: "DNS"
    }
});

impl DnsPosture {
    async fn resolver(&self) -> &TokioAsyncResolver {
        self.resolver
            .get_or_init(|| async {
                let group = NameServerConfigGroup::from_ips_clear(&self.servers, 53, true);
                let cfg = ResolverConfig::from_parts(None, vec![], group);
                let mut opts = ResolverOpts::default();
                opts.timeout = Duration::from_secs(4);
                TokioAsyncResolver::tokio(cfg, opts)
            })
            .await
    }

    /// Records of a type; Ok(empty) = answered none, Err = no answer.
    async fn records(&self, name: &str, rt: RecordType) -> Result<Vec<String>, ()> {
        match self.resolver().await.lookup(name, rt).await {
            Ok(l) => Ok(l.iter().map(|r| r.to_string()).collect()),
            Err(e) => match e.kind() {
                ResolveErrorKind::NoRecordsFound { .. } => Ok(Vec::new()),
                _ => Err(()),
            },
        }
    }

    async fn finding(&self, sev: Severity, msg: String, ctx: &ModuleCtx, src: &Event) {
        let ev = Event::new(ctx.scan_id, sev.event_type(), msg, "dns_posture", Some(src))
            .with_risk(sev.risk());
        ctx.emit_event(ev).await;
    }

    /// Try an AXFR against one name server host. Returns true if the zone transferred.
    async fn axfr_one(
        &self,
        ns_host: &str,
        domain: &str,
        ctx: &ModuleCtx,
        timeout: Duration,
    ) -> bool {
        let addrs = match ctx.http.connect_addrs(ns_host, 53).await {
            Ok(a) if !a.is_empty() => a,
            _ => return false,
        };
        let query = build_axfr_query(domain, 0x1337);
        for addr in addrs.into_iter().take(2) {
            let ok = tokio::time::timeout(timeout, async {
                let mut sock = TcpStream::connect(addr).await.ok()?;
                // TCP DNS: 2-byte big-endian length prefix + message.
                let len = (query.len() as u16).to_be_bytes();
                sock.write_all(&len).await.ok()?;
                sock.write_all(&query).await.ok()?;
                sock.flush().await.ok()?;
                let mut lenbuf = [0u8; 2];
                sock.read_exact(&mut lenbuf).await.ok()?;
                let rlen = u16::from_be_bytes(lenbuf) as usize;
                if rlen == 0 || rlen > 65535 {
                    return Some(false);
                }
                let mut resp = vec![0u8; rlen];
                sock.read_exact(&mut resp).await.ok()?;
                Some(axfr_succeeded(&resp))
            })
            .await;
            if matches!(ok, Ok(Some(true))) {
                return true;
            }
        }
        false
    }
}

#[async_trait]
impl Module for DnsPosture {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim().trim_end_matches('.').to_lowercase();
        if domain.is_empty() || !domain.contains('.') {
            return Ok(());
        }
        // Apex must resolve (NS present) or DNS is unreachable — don't cry wolf.
        let ns = match self.records(&domain, RecordType::NS).await {
            Ok(v) if !v.is_empty() => v,
            _ => return Ok(()),
        };

        // DNSSEC: signed zones publish DNSKEY at the apex.
        match self.records(&domain, RecordType::DNSKEY).await {
            Ok(v) if !v.is_empty() => {
                ctx.emit("DNS_TEXT", format!("DNSSEC: enabled ({domain})"), event)
                    .await;
            }
            Ok(_) => {
                self.finding(
                    Severity::Low,
                    format!("[dns_posture] {domain} has no DNSSEC — DNS answers are not cryptographically signed and can be tampered with in transit"),
                    ctx,
                    event,
                )
                .await;
            }
            Err(()) => {}
        }

        // CAA: restricts which CAs may issue certs.
        match self.records(&domain, RecordType::CAA).await {
            Ok(v) if !v.is_empty() => {
                ctx.emit("DNS_TEXT", format!("CAA: present ({domain})"), event)
                    .await;
            }
            Ok(_) => {
                self.finding(
                    Severity::Low,
                    format!("[dns_posture] {domain} has no CAA record — any certificate authority may issue certificates for it"),
                    ctx,
                    event,
                )
                .await;
            }
            Err(()) => {}
        }

        // Zone transfer (AXFR) — the serious check.
        if ctx.opt_bool("try_axfr") {
            let timeout = Duration::from_millis(ctx.opt_usize("timeout_ms", 6000) as u64);
            for rec in ns.iter().take(8) {
                // NS rdata renders as a trailing-dot hostname.
                let ns_host = rec.trim().trim_end_matches('.').to_lowercase();
                if ns_host.is_empty() {
                    continue;
                }
                if self.axfr_one(&ns_host, &domain, ctx, timeout).await {
                    self.finding(
                        Severity::High,
                        format!("[dns_posture] name server {ns_host} allows zone transfer (AXFR) of {domain} — the entire DNS zone (every host and sub-domain) is exposed to anyone"),
                        ctx,
                        event,
                    )
                    .await;
                    break; // one finding per domain is enough
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn axfr_query_shape() {
        let q = build_axfr_query("example.com", 0x1337);
        assert_eq!(&q[0..2], &[0x13, 0x37]); // ID
        assert_eq!(&q[4..6], &[0x00, 0x01]); // QDCOUNT=1
                                             // QNAME: 7 'example' 3 'com' 0
        assert_eq!(q[12], 7);
        assert_eq!(&q[13..20], b"example");
        assert_eq!(q[20], 3);
        assert_eq!(&q[21..24], b"com");
        assert_eq!(q[24], 0);
        assert_eq!(&q[25..27], &[0x00, 0xFC]); // QTYPE=252 AXFR
        assert_eq!(&q[27..29], &[0x00, 0x01]); // QCLASS=IN
    }

    #[test]
    fn detects_axfr_success_and_refusal() {
        // NOERROR + ANCOUNT=2 → transferred
        let mut ok = vec![0x13, 0x37, 0x84, 0x00, 0, 1, 0, 2, 0, 0, 0, 0];
        ok.push(0);
        assert!(axfr_succeeded(&ok));
        // REFUSED (rcode 5), ANCOUNT=0 → not transferred
        let refused = vec![0x13, 0x37, 0x84, 0x05, 0, 1, 0, 0, 0, 0, 0, 0];
        assert!(!axfr_succeeded(&refused));
        // NOERROR but ANCOUNT=0 → not a transfer
        let empty = vec![0x13, 0x37, 0x84, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        assert!(!axfr_succeeded(&empty));
        assert!(!axfr_succeeded(&[0, 1, 2])); // too short
    }
}
