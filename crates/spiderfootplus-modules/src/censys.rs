//! What Censys's internet-wide scans recorded for the target's addresses:
//! open ports, the banner each service sent, software with versions and
//! the operating system.
//!
//! Passive: the query goes to the Censys Platform API, never to the target,
//! so open ports are learned without sending the target a packet. Needs the
//! operator's own personal access token; a free account can look hosts up,
//! one request at a time. An account that belongs to an organisation sets
//! `organization_id` as well.
//!
//! A banner is reported as `TCP_PORT_OPEN_BANNER`, in the form the port
//! scan writes, so the templates' `tcp` entries read it too. Censys last
//! saw the service at some earlier time: what it reports can have changed.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::BTreeMap;

const SOURCE: &str = "Censys";

/// The longest banner reported, in characters.
const BANNER_MAX: usize = 300;

/// What a host record says.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Host {
    /// Port and whether it is UDP, with the service's banner if it sent one.
    pub ports: BTreeMap<(u16, bool), Option<String>>,
    /// "Product Version", vendor first when the product does not name it.
    pub software: Vec<String>,
    pub os: Option<String>,
}

fn text(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// "Vendor Product Version" from a record with those fields, without
/// saying the vendor twice ("nginx nginx 1.24").
fn named(v: &Value) -> Option<String> {
    let product = text(v.get("product"))?;
    let mut parts = Vec::new();
    if let Some(vendor) = text(v.get("vendor")) {
        if !product
            .to_ascii_lowercase()
            .contains(&vendor.to_ascii_lowercase())
        {
            parts.push(vendor);
        }
    }
    parts.push(product);
    parts.extend(text(v.get("version")));
    Some(parts.join(" "))
}

/// A banner on one line, cut to [`BANNER_MAX`].
fn one_line(raw: &str) -> Option<String> {
    let flat: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let flat = flat.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.is_empty() {
        return None;
    }
    Some(flat.chars().take(BANNER_MAX).collect())
}

/// Read the host under `result.resource`. `None` when the answer has no
/// such record.
pub fn parse(v: &Value) -> Option<Host> {
    let rec = v.get("result")?.get("resource")?;
    let mut host = Host {
        os: rec.get("operating_system").and_then(named),
        ..Default::default()
    };
    for svc in rec
        .get("services")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(port) = svc
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0)
        else {
            continue;
        };
        let transport = text(svc.get("transport_protocol")).unwrap_or_default();
        let udp = matches!(transport.to_ascii_lowercase().as_str(), "udp" | "quic");
        let banner = svc.get("banner").and_then(Value::as_str).and_then(one_line);
        let slot = host.ports.entry((port, udp)).or_default();
        if slot.is_none() {
            *slot = banner;
        }
        for sw in svc
            .get("software")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(label) = named(sw) {
                if !host.software.contains(&label) {
                    host.software.push(label);
                }
            }
        }
    }
    Some(host)
}

#[derive(Default)]
pub struct Censys;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "censys",
        summary: "Open ports, banners, software and operating system of each address, from Censys's scans",
        categories: ["Search Engines"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["IP_ADDRESS", "IPV6_ADDRESS"],
        produced: ["TCP_PORT_OPEN", "TCP_PORT_OPEN_BANNER", "UDP_PORT_OPEN", "SOFTWARE_USED", "OPERATING_SYSTEM"],
        options: [
            ("api_key", "", "Censys personal access token (spiderfootplus keys set censys)"),
            ("organization_id", "", "Censys organisation ID, for an account that belongs to one; a free account has none"),
            ("api_base", "https://api.platform.censys.io", "Censys Platform API base URL"),
            ("max_ips", "100", "Stop after looking up this many addresses"),
            ("delay_ms", "1100", "Milliseconds between lookups; a free account may run one request at a time"),
            ("skip_cdn", "true", "Skip CDN edge addresses: their ports belong to the CDN, not the target")
        ],
        source: "Censys"
    }
});

#[async_trait]
impl Module for Censys {
    /// A free account is refused a second request while one is running.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        keyed::require_key(ctx, SOURCE, "censys")
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(ip) = keyed::public_ip(&event.data) else {
            return Ok(());
        };
        if ctx.opt_bool("skip_cdn") && crate::cdn::edge_provider(ip).is_some() {
            return Ok(());
        }
        let ip_str = ip.to_string();
        if !ctx.first_in_capped("ip", ip_str.clone(), ctx.opt_usize("max_ips", 100)) {
            return Ok(());
        }
        keyed::pause(ctx, 1100).await;
        let url = format!(
            "{}/v3/global/asset/host/{ip_str}",
            keyed::base(ctx, "https://api.platform.censys.io")
        );
        let bearer = format!("Bearer {}", keyed::key(ctx));
        let org = ctx.opt("organization_id").unwrap_or("").trim();
        let headers = [
            ("Authorization", bearer.as_str()),
            ("X-Organization-ID", org),
        ];
        // 404: Censys has no record of this address.
        let Some(v) = keyed::ask(ctx, SOURCE, &url, &headers).await? else {
            return Ok(());
        };
        let Some(host) = parse(&v) else {
            anyhow::bail!("{SOURCE} sent an answer without a host record");
        };
        for ((port, udp), banner) in &host.ports {
            let at = crate::net::with_port(&ip, *port);
            if *udp {
                ctx.emit("UDP_PORT_OPEN", at, event).await;
                continue;
            }
            let open = ctx.emit("TCP_PORT_OPEN", at.clone(), event).await;
            if let Some(b) = banner {
                ctx.emit("TCP_PORT_OPEN_BANNER", format!("{at} {b}"), &open)
                    .await;
            }
        }
        for s in &host.software {
            if ctx.first_in("software", format!("{ip_str}|{s}")) {
                ctx.emit("SOFTWARE_USED", s.clone(), event).await;
            }
        }
        if let Some(os) = &host.os {
            ctx.emit("OPERATING_SYSTEM", format!("{ip_str}: {os}"), event)
                .await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_ports_banners_software_and_the_operating_system() {
        let v = json!({"result": {"resource": {
            "ip": "192.88.99.1",
            "operating_system": {"vendor": "Canonical", "product": "Ubuntu Linux", "version": "22.04"},
            "services": [
                {"port": 22, "protocol": "SSH", "transport_protocol": "tcp",
                 "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
                 "software": [{"vendor": "OpenBSD", "product": "OpenSSH", "version": "8.9p1"}]},
                {"port": 443, "protocol": "HTTP", "transport_protocol": "tcp",
                 "software": [{"vendor": "nginx", "product": "nginx", "version": "1.24.0"}]},
                {"port": 443, "protocol": "HTTP", "transport_protocol": "quic"},
                {"port": 53, "protocol": "DNS", "transport_protocol": "udp"},
                {"port": 0, "protocol": "UNKNOWN", "transport_protocol": "tcp"}
            ],
            "service_count": 5
        }, "extensions": {}}});
        let h = parse(&v).unwrap();
        assert_eq!(
            h.ports.keys().copied().collect::<Vec<_>>(),
            [(22, false), (53, true), (443, false), (443, true)]
        );
        assert_eq!(
            h.ports[&(22, false)].as_deref(),
            Some("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")
        );
        assert_eq!(h.software, ["OpenBSD OpenSSH 8.9p1", "nginx 1.24.0"]);
        assert_eq!(h.os.as_deref(), Some("Canonical Ubuntu Linux 22.04"));
    }

    #[test]
    fn an_answer_without_a_host_is_not_one() {
        assert_eq!(parse(&json!({"error": "not found"})), None);
        let bare = parse(&json!({"result": {"resource": {"ip": "192.88.99.1"}}})).unwrap();
        assert_eq!(bare, Host::default());
    }

    #[test]
    fn a_banner_is_one_short_line() {
        assert_eq!(
            one_line("220 mail.example.org ESMTP\r\n\tready\u{0}").as_deref(),
            Some("220 mail.example.org ESMTP ready")
        );
        assert_eq!(one_line(" \r\n"), None);
        assert_eq!(one_line(&"x".repeat(900)).unwrap().len(), BANNER_MAX);
    }
}
