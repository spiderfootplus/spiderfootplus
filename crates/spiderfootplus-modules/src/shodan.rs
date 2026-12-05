//! Shodan's full host record for each of the target's addresses, and the
//! subdomains Shodan's DNS dataset knows for the target's domain.
//!
//! `internetdb` reads Shodan's free summary: port numbers, CPEs and CVE ids.
//! With the operator's own key this module reads the whole record: the
//! transport of each port, the product and version behind it, the operating
//! system, and a CVSS score for each CVE Shodan infers, so findings are
//! graded instead of all landing as "medium".
//!
//! Shodan infers CVEs from the version a service announces. A patched build
//! that keeps its version string is listed anyway, so each finding says
//! whether Shodan verified it.
//!
//! Passive: the queries go to Shodan, never to the target. The subdomain
//! lookup costs one Shodan query credit per domain; a key without credits is
//! refused there and still gets host records.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;
use std::collections::BTreeMap;

const SOURCE: &str = "Shodan";

/// A CVE Shodan lists for a host.
#[derive(Debug, Clone, PartialEq)]
pub struct Vuln {
    pub id: String,
    pub cvss: Option<f64>,
    /// Shodan confirmed it rather than inferring it from a version string.
    pub verified: bool,
    pub port: Option<u16>,
}

/// What a `/shodan/host/<ip>` answer says.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Host {
    /// Open ports with their transport (`tcp` or `udp`), in port order.
    pub ports: Vec<(u16, String)>,
    /// "product version" (or just "product") for each identified service.
    pub software: Vec<String>,
    pub os: Option<String>,
    pub hostnames: Vec<String>,
    pub vulns: Vec<Vuln>,
}

fn number(v: &Value) -> Option<f64> {
    v.as_f64().or_else(|| v.as_str()?.trim().parse().ok())
}

pub fn parse_host(v: &Value) -> Host {
    let mut ports: BTreeMap<(u16, String), ()> = BTreeMap::new();
    let mut software: Vec<String> = Vec::new();
    let mut vulns: BTreeMap<String, Vuln> = BTreeMap::new();
    let text = |r: &Value, k: &str| {
        r.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    for svc in v
        .get("data")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let port = svc
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0);
        if let Some(p) = port {
            let transport = match text(svc, "transport").as_deref() {
                Some("udp") => "udp",
                _ => "tcp",
            };
            ports.insert((p, transport.to_string()), ());
        }
        if let Some(product) = text(svc, "product") {
            let label = match text(svc, "version") {
                Some(ver) => format!("{product} {ver}"),
                None => product,
            };
            if !software.contains(&label) {
                software.push(label);
            }
        }
        // Per-service CVEs: {"CVE-…": {"cvss": 7.5, "verified": false, …}}.
        for (id, d) in svc
            .get("vulns")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            if !id.starts_with("CVE-") {
                continue;
            }
            let found = Vuln {
                id: id.clone(),
                cvss: d.get("cvss").and_then(number),
                verified: d.get("verified").and_then(Value::as_bool) == Some(true),
                port,
            };
            vulns.entry(id.clone()).or_insert(found);
        }
    }
    // The summary lists can name a port or CVE no service record carries.
    for p in v
        .get("ports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let Some(p) = p
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p != 0)
        else {
            continue;
        };
        if !ports.keys().any(|(known, _)| *known == p) {
            ports.insert((p, "tcp".to_string()), ());
        }
    }
    for id in v
        .get("vulns")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(id) = id.as_str().filter(|i| i.starts_with("CVE-")) {
            vulns.entry(id.to_string()).or_insert(Vuln {
                id: id.to_string(),
                cvss: None,
                verified: false,
                port: None,
            });
        }
    }

    Host {
        ports: ports.into_keys().collect(),
        software,
        os: text(v, "os"),
        hostnames: v
            .get("hostnames")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter_map(keyed::clean_host)
                    .collect()
            })
            .unwrap_or_default(),
        vulns: vulns.into_values().collect(),
    }
}

/// The labels in a `/dns/domain/<domain>` answer, as whole names.
pub fn parse_domain(domain: &str, v: &Value) -> Vec<String> {
    v.get("subdomains")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter_map(|l| keyed::under(domain, l))
                .collect()
        })
        .unwrap_or_default()
}

/// The severity band for a CVSS base score. A CVE without a score is
/// reported as medium, the way `internetdb` grades its unscored list.
pub fn grade(cvss: Option<f64>) -> Severity {
    match cvss {
        Some(s) if s >= 9.0 => Severity::Critical,
        Some(s) if s >= 7.0 => Severity::High,
        Some(s) if s >= 4.0 => Severity::Medium,
        Some(_) => Severity::Low,
        None => Severity::Medium,
    }
}

#[derive(Default)]
pub struct Shodan;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "shodan",
        summary: "Open ports, software, operating system and scored CVEs per address, and subdomains, from Shodan",
        categories: ["Search Engines"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["IP_ADDRESS", "IPV6_ADDRESS", "DOMAIN_NAME"],
        produced: ["TCP_PORT_OPEN", "UDP_PORT_OPEN", "SOFTWARE_USED", "OPERATING_SYSTEM", "INTERNET_NAME", "AFFILIATE_INTERNET_NAME", "VULNERABILITY_CVE_CRITICAL", "VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM", "VULNERABILITY_CVE_LOW"],
        options: [
            ("api_key", "", "Shodan API key (spiderfootplus keys set shodan)"),
            ("api_base", "https://api.shodan.io", "Shodan API base URL"),
            ("delay_ms", "1100", "Pause before each request; Shodan allows one a second"),
            ("max_ips", "100", "Stop after looking up this many addresses"),
            ("subdomains", "true", "List subdomains from Shodan's DNS data (one query credit per domain)"),
            ("max_results", "2000", "Stop after this many names per scan"),
            ("max_cves", "25", "Report at most this many CVEs per address, highest score first"),
            ("skip_cdn", "true", "Skip CDN edge addresses: their ports and CVEs belong to the CDN")
        ],
        source: "Shodan"
    }
});

impl Shodan {
    async fn get(&self, ctx: &ModuleCtx, path: &str) -> anyhow::Result<Option<Value>> {
        keyed::pause(ctx, 1100).await;
        // Shodan takes the key in the query string only.
        let url = format!(
            "{}/{path}?key={}",
            keyed::base(ctx, "https://api.shodan.io"),
            keyed::key(ctx)
        );
        keyed::ask(ctx, SOURCE, &url, &[]).await
    }

    async fn domain(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(domain) = keyed::domain_of(event) else {
            return Ok(());
        };
        if !ctx.opt_bool("subdomains") || !ctx.first_in("domain", domain.clone()) {
            return Ok(());
        }
        let Some(v) = self.get(ctx, &format!("dns/domain/{domain}")).await? else {
            return Ok(());
        };
        let cap = ctx.opt_usize("max_results", 2000);
        keyed::emit_subdomains(ctx, event, &domain, parse_domain(&domain, &v), cap).await;
        Ok(())
    }

    async fn address(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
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
        // 404: Shodan has never seen this address answer.
        let Some(v) = self.get(ctx, &format!("shodan/host/{ip_str}")).await? else {
            return Ok(());
        };
        let host = parse_host(&v);
        let at = |port: u16| crate::net::with_port(&ip, port);

        for (port, transport) in &host.ports {
            let ty = if transport == "udp" {
                "UDP_PORT_OPEN"
            } else {
                "TCP_PORT_OPEN"
            };
            ctx.emit(ty, at(*port), event).await;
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
        for h in &host.hostnames {
            if !ctx.first_in("host", h.clone()) {
                continue;
            }
            let ty = if ctx.is_on_target_host(h) {
                "INTERNET_NAME"
            } else {
                "AFFILIATE_INTERNET_NAME"
            };
            ctx.emit(ty, h.clone(), event).await;
        }

        let mut vulns = host.vulns;
        vulns.sort_by(|a, b| {
            b.cvss
                .unwrap_or(0.0)
                .partial_cmp(&a.cvss.unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.id.cmp(&b.id))
        });
        vulns.truncate(ctx.opt_usize("max_cves", 25));
        for vuln in vulns {
            let sev = grade(vuln.cvss);
            let score = vuln
                .cvss
                .map(|s| format!(" (CVSS {s:.1})"))
                .unwrap_or_default();
            let whence = match vuln.port {
                Some(p) => format!(" on port {p}"),
                None => String::new(),
            };
            let basis = if vuln.verified {
                "verified by Shodan"
            } else {
                "inferred by Shodan from the service version, not verified"
            };
            let ev = Event::new(
                ctx.scan_id,
                sev.event_type(),
                format!("[shodan] {ip_str}: {}{score}{whence}, {basis}", vuln.id),
                "shodan",
                Some(event),
            )
            .with_risk(sev.risk());
            ctx.emit_event(ev).await;
        }
        Ok(())
    }
}

#[async_trait]
impl Module for Shodan {
    /// Shodan allows one request a second per key.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        keyed::require_key(ctx, SOURCE, "shodan")
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        match event.event_type.as_str() {
            "DOMAIN_NAME" => self.domain(event, ctx).await,
            _ => self.address(event, ctx).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = r#"{
      "ip_str":"203.0.113.9","org":"Example Hosting","isp":"Example Hosting","asn":"AS64500",
      "os":"Ubuntu","ports":[22,80,161,8443],"hostnames":["Web1.Example.com.","203-0-113-9.host.test"],
      "domains":["example.com","host.test"],"tags":[],"vulns":["CVE-2021-23017","CVE-2019-9511"],
      "data":[
        {"port":22,"transport":"tcp","product":"OpenSSH","version":"8.2p1 Ubuntu 4ubuntu0.5","data":"SSH-2.0-OpenSSH_8.2p1"},
        {"port":80,"transport":"tcp","product":"nginx","version":"1.18.0","data":"HTTP/1.1 200 OK",
         "vulns":{"CVE-2021-23017":{"cvss":9.8,"verified":false,"summary":"..."},
                  "CVE-2021-3618":{"cvss":"7.4","verified":true},
                  "MS17-010":{"cvss":9.3}}},
        {"port":161,"transport":"udp","product":"net-snmp","data":"SNMP"},
        {"port":443,"transport":"tcp","product":"nginx","version":"1.18.0"}
      ]}"#;

    #[test]
    fn reads_a_host_record() {
        let h = parse_host(&serde_json::from_str(HOST).unwrap());
        assert_eq!(
            h.ports,
            vec![
                (22, "tcp".to_string()),
                (80, "tcp".to_string()),
                (161, "udp".to_string()),
                (443, "tcp".to_string()),
                // In the summary list only: taken as TCP.
                (8443, "tcp".to_string()),
            ]
        );
        // The same product on two ports is one piece of software.
        assert_eq!(
            h.software,
            vec![
                "OpenSSH 8.2p1 Ubuntu 4ubuntu0.5",
                "nginx 1.18.0",
                "net-snmp"
            ]
        );
        assert_eq!(h.os.as_deref(), Some("Ubuntu"));
        assert_eq!(
            h.hostnames,
            vec!["web1.example.com", "203-0-113-9.host.test"]
        );
        assert_eq!(
            h.vulns,
            vec![
                // From the summary list only: no score, no port.
                Vuln {
                    id: "CVE-2019-9511".into(),
                    cvss: None,
                    verified: false,
                    port: None
                },
                Vuln {
                    id: "CVE-2021-23017".into(),
                    cvss: Some(9.8),
                    verified: false,
                    port: Some(80)
                },
                // A score written as text is still a score.
                Vuln {
                    id: "CVE-2021-3618".into(),
                    cvss: Some(7.4),
                    verified: true,
                    port: Some(80)
                },
            ]
        );
    }

    #[test]
    fn an_empty_or_error_answer_is_an_empty_host() {
        for body in [
            r#"{"error":"No information available for that IP."}"#,
            "{}",
            "[]",
            "null",
        ] {
            let h = parse_host(&serde_json::from_str(body).unwrap());
            assert_eq!(h, Host::default(), "{body}");
        }
        // Junk where numbers belong is skipped, not a panic.
        let h = parse_host(&serde_json::json!({
            "ports": [0, -1, 70000, "80", 25],
            "data": [{"port": 99999}, {"port": null, "product": ""}, "x"],
            "os": "  ",
            "hostnames": ["not a host", 5]
        }));
        assert_eq!(h.ports, vec![(25, "tcp".to_string())]);
        assert!(h.software.is_empty() && h.os.is_none() && h.hostnames.is_empty());
    }

    #[test]
    fn subdomain_labels_become_whole_names() {
        let v = serde_json::from_str(
            r#"{"domain":"example.com","tags":["ipv6"],"subdomains":["www","mail","*.dev",""],
                "data":[{"subdomain":"www","type":"A","value":"93.184.216.34","last_seen":"2026-11-01T00:00:00"}],
                "more":false}"#,
        )
        .unwrap();
        assert_eq!(
            parse_domain("example.com", &v),
            vec!["www.example.com", "mail.example.com", "dev.example.com"]
        );
    }

    #[test]
    fn cvss_bands() {
        assert_eq!(grade(Some(10.0)), Severity::Critical);
        assert_eq!(grade(Some(9.0)), Severity::Critical);
        assert_eq!(grade(Some(8.9)), Severity::High);
        assert_eq!(grade(Some(7.0)), Severity::High);
        assert_eq!(grade(Some(6.9)), Severity::Medium);
        assert_eq!(grade(Some(4.0)), Severity::Medium);
        assert_eq!(grade(Some(3.9)), Severity::Low);
        assert_eq!(grade(None), Severity::Medium);
    }
}
