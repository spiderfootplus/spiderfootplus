//! Service (SRV) records. A domain announces some of its services in DNS by
//! name: where its directory, chat, telephony, mail submission and calendar
//! servers are. Each answer names a host and a port that no web crawl or
//! certificate log would turn up.
//!
//! Passive: questions to public resolvers only.

use crate::dns::{Dns, RecordType, Setup};
use crate::module_meta;
use async_trait::async_trait;
use futures::stream::{self, StreamExt};
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::sync::Arc;
use tokio::sync::OnceCell;

/// Service labels worth asking for: what organisations commonly publish.
const SERVICES: &[&str] = &[
    "_ldap._tcp",
    "_ldaps._tcp",
    "_gc._tcp",
    "_kerberos._tcp",
    "_kerberos._udp",
    "_kpasswd._tcp",
    "_ldap._tcp.dc._msdcs",
    "_sip._tcp",
    "_sip._udp",
    "_sip._tls",
    "_sips._tcp",
    "_sipfederationtls._tcp",
    "_h323cs._tcp",
    "_xmpp-client._tcp",
    "_xmpp-server._tcp",
    "_jabber._tcp",
    "_matrix._tcp",
    "_autodiscover._tcp",
    "_submission._tcp",
    "_submissions._tcp",
    "_imap._tcp",
    "_imaps._tcp",
    "_pop3._tcp",
    "_pop3s._tcp",
    "_smtp._tcp",
    "_caldav._tcp",
    "_caldavs._tcp",
    "_carddav._tcp",
    "_carddavs._tcp",
    "_ntp._udp",
    "_stun._udp",
    "_turn._udp",
    "_minecraft._tcp",
    "_mongodb._tcp",
    "_vlmcs._tcp",
    "_http._tcp",
    "_https._tcp",
    "_ftp._tcp",
    "_ssh._tcp",
    "_nfs._tcp",
    "_puppet._tcp",
    "_etcd-server._tcp",
    "_etcd-client._tcp",
    "_ts3._udp",
    "_wpad._tcp",
];

pub struct DnsSrv {
    resolver: Arc<OnceCell<Dns>>,
}

impl Default for DnsSrv {
    fn default() -> Self {
        Self {
            resolver: Arc::new(OnceCell::new()),
        }
    }
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "dns_srv",
        summary: "Service (SRV) records of the domain: directory, chat, telephony, mail and calendar servers it announces in DNS, with their hosts and ports",
        categories: ["DNS"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["DOMAIN_NAME"],
        produced: ["DNS_SRV", "INTERNET_NAME", "AFFILIATE_INTERNET_NAME"],
        options: [("concurrency", "12", "Parallel DNS questions")],
        source: "DNS"
    }
});

/// The target host and port of an SRV answer (`0 5 5060 sip.example.com.`).
/// A target of `.` means "this service is not offered" and gives nothing.
pub fn parse_srv(data: &str) -> Option<(String, u16)> {
    let mut it = data.split_whitespace();
    let (_prio, _weight) = (it.next()?, it.next()?);
    let port: u16 = it.next()?.parse().ok()?;
    let host = it.next()?.trim_end_matches('.').to_lowercase();
    (!host.is_empty() && host.contains('.')).then_some((host, port))
}

#[async_trait]
impl Module for DnsSrv {
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim().trim_end_matches('.').to_lowercase();
        if !ctx.is_on_target_host(&domain) || !ctx.first_time(domain.clone()) {
            return Ok(());
        }
        let dns = self
            .resolver
            .get_or_init(|| async {
                Dns::new(
                    Setup::new(crate::dns::public_servers())
                        .timeout(std::time::Duration::from_secs(4))
                        .attempts(2),
                )
            })
            .await;
        let conc = ctx.opt_usize("concurrency", 12).clamp(1, 64);
        let names: Vec<String> = SERVICES
            .iter()
            .map(|svc| format!("{svc}.{domain}"))
            .collect();
        let answers: Vec<(String, Vec<String>)> = stream::iter(names)
            .map(|name| async move {
                if ctx.is_cancelled() {
                    return None;
                }
                dns.records(&name, RecordType::SRV)
                    .await
                    .ok()
                    .map(|r| (name, r))
            })
            .buffer_unordered(conc)
            .filter_map(|x| async move { x })
            .collect()
            .await;
        for (name, records) in answers {
            for rec in records {
                let Some((host, port)) = parse_srv(&rec) else {
                    continue;
                };
                let ev = ctx
                    .emit("DNS_SRV", format!("{name} → {host}:{port}"), event)
                    .await;
                if ctx.first_in("host", host.clone()) {
                    let ty = if ctx.is_on_target_host(&host) {
                        "INTERNET_NAME"
                    } else {
                        "AFFILIATE_INTERNET_NAME"
                    };
                    ctx.emit(ty, host, &ev).await;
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
    fn reads_srv_answers() {
        assert_eq!(
            parse_srv("0 5 5060 sip.example.com."),
            Some(("sip.example.com".to_string(), 5060))
        );
        assert_eq!(parse_srv("0 0 0 ."), None);
        assert_eq!(parse_srv("junk"), None);
    }
}
