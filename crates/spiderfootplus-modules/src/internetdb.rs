//! Per-IP intelligence from the Shodan InternetDB — the free, keyless, no-account
//! endpoint that returns what a mass internet scan already knows about an address:
//! open ports, software (CPEs), hostnames, tags and known CVEs. This is the first
//! brick of the IP-side surface: every resolved IP becomes "here is what is open
//! and what is vulnerable on it" with no scanning of our own.
//!
//! Fully passive — it queries a public dataset, it never touches the target. The
//! CVEs it returns are graded against CISA KEV (actively-exploited ⇒ HIGH), and the
//! CPEs are re-emitted as SOFTWARE_USED so they also feed `cve_lookup` and the
//! software inventory. No key is ever required.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::OnceCell;

/// Public, routable addresses only — never look up RFC1918, loopback, link-local
/// or other non-routable space.
fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
                || v4.octets()[0] >= 224)
        }
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified()),
    }
}

/// Parse a CPE (2.2 `cpe:/a:vendor:product:version` or 2.3
/// `cpe:2.3:a:vendor:product:version:…`) into a (product, optional-version) pair,
/// with underscores in the product turned back into spaces. `*`/`-`/empty count as
/// "not present".
pub fn parse_cpe(cpe: &str) -> Option<(String, Option<String>)> {
    let rest = cpe
        .strip_prefix("cpe:2.3:")
        .or_else(|| cpe.strip_prefix("cpe:/"))?;
    let parts: Vec<&str> = rest.split(':').collect();
    let blank = |s: &str| s.is_empty() || s == "*" || s == "-";
    let product = parts.get(2).map(|s| s.trim())?;
    if blank(product) {
        return None;
    }
    let version = parts
        .get(3)
        .map(|s| s.trim())
        .filter(|v| !blank(v))
        .map(|v| v.to_string());
    Some((product.replace('_', " "), version))
}

/// Tags from the scan dataset that are worth a finding on their own.
const DANGEROUS_TAGS: &[&str] = &[
    "compromised",
    "malware",
    "honeypot",
    "phishing",
    "botnet",
    "c2",
    "ransomware",
];

async fn fetch_once(ctx: &ModuleCtx, url: &str, maxbytes: usize) -> Option<String> {
    if url.is_empty() {
        return None;
    }
    match ctx.http.get_cached(url).await {
        Ok(r) if r.status < 400 => Some(r.body.chars().take(maxbytes).collect()),
        _ => None,
    }
}

fn parse_kev(body: &str) -> HashSet<String> {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("vulnerabilities").and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(|e| e.get("cveID").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
        })
        .unwrap_or_default()
}

pub struct InternetDb {
    kev: Arc<OnceCell<HashSet<String>>>,
}

impl Default for InternetDb {
    fn default() -> Self {
        Self {
            kev: Arc::new(OnceCell::new()),
        }
    }
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "internetdb",
        summary: "Per-IP open ports, software, hostnames and known CVEs from the free Shodan InternetDB (no key)",
        categories: ["Passive DNS and Reputation"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: ["slow"],
        watched: ["IP_ADDRESS"],
        produced: ["TCP_PORT_OPEN", "SOFTWARE_USED", "INTERNET_NAME", "AFFILIATE_INTERNET_NAME", "VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM"],
        options: [
            ("api_base", "https://internetdb.shodan.io", "Shodan InternetDB base URL (no key required)"),
            ("kev_url", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "CISA Known-Exploited-Vulnerabilities JSON feed (for grading)"),
            ("max_ips", "64", "Stop after looking up this many distinct IPs"),
            ("delay_ms", "400", "Pause between lookups to stay friendly to the free endpoint"),
            ("ports", "true", "Emit observed open ports as TCP_PORT_OPEN"),
            ("software", "true", "Emit observed CPEs as SOFTWARE_USED (also feeds cve_lookup)"),
            ("hostnames", "true", "Emit observed reverse hostnames"),
            ("skip_cdn", "true", "Skip CDN edge addresses (Cloudflare, Fastly): their ports/CVEs belong to the CDN, not the target")
        ],
        source: "Shodan InternetDB"
    }
});

impl InternetDb {
    async fn kev_set(&self, ctx: &ModuleCtx) -> &HashSet<String> {
        self.kev
            .get_or_init(|| async {
                match fetch_once(ctx, ctx.opt("kev_url").unwrap_or(""), 16_777_216).await {
                    Some(b) => parse_kev(&b),
                    None => HashSet::new(),
                }
            })
            .await
    }

    /// Emit at most once per (kind|data) across the whole scan.
    async fn emit_unique(&self, ty: &str, data: String, ctx: &ModuleCtx, src: &Event) {
        if !ctx.first_in("emitted", format!("{ty}|{data}")) {
            return;
        }
        ctx.emit(ty, data, src).await;
    }
}

#[async_trait]
impl Module for InternetDb {
    /// One third-party API.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let ip_str = event.data.trim().to_string();
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            return Ok(());
        };
        if !is_public(&ip) {
            return Ok(());
        }
        // A CDN edge address's InternetDB record (ports, CPEs, CVEs) is the CDN's
        // shared infrastructure, not the target's — skip it to avoid false findings.
        if ctx.opt_bool("skip_cdn") && crate::cdn::edge_provider(ip).is_some() {
            return Ok(());
        }
        if !ctx.first_in_capped("ip", ip_str.as_str(), ctx.opt_usize("max_ips", 64)) {
            return Ok(());
        }

        let delay = ctx.opt_usize("delay_ms", 400);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay as u64)).await;
        }

        let base = ctx
            .opt("api_base")
            .unwrap_or("https://internetdb.shodan.io")
            .trim_end_matches('/');
        let url = format!("{base}/{ip_str}");
        // 404 = the dataset has nothing on this IP (normal); any other failure is an error.
        let Some(resp) = crate::source_answer("Shodan InternetDB", ctx.http.get(&url).await)?
        else {
            return Ok(());
        };
        let Ok(v) = serde_json::from_str::<Value>(&resp.body) else {
            return Ok(());
        };

        // Open ports.
        if ctx.opt_bool("ports") {
            if let Some(ports) = v.get("ports").and_then(Value::as_array) {
                for p in ports.iter().filter_map(Value::as_u64) {
                    self.emit_unique("TCP_PORT_OPEN", format!("{ip_str}:{p}"), ctx, event)
                        .await;
                }
            }
        }

        // Software (CPEs) → SOFTWARE_USED, which also feeds cve_lookup.
        if ctx.opt_bool("software") {
            if let Some(cpes) = v.get("cpes").and_then(Value::as_array) {
                for c in cpes.iter().filter_map(Value::as_str) {
                    if let Some((product, version)) = parse_cpe(c) {
                        let label = match version {
                            Some(ver) => format!("{product} {ver}"),
                            None => product,
                        };
                        self.emit_unique("SOFTWARE_USED", label, ctx, event).await;
                    }
                }
            }
        }

        // Reverse hostnames → more names for the asset graph.
        if ctx.opt_bool("hostnames") {
            if let Some(hs) = v.get("hostnames").and_then(Value::as_array) {
                for h in hs.iter().filter_map(Value::as_str) {
                    let h = h.trim().trim_end_matches('.').to_lowercase();
                    if h.is_empty() {
                        continue;
                    }
                    let ty = if ctx.is_on_target_host(&h) {
                        "INTERNET_NAME"
                    } else {
                        "AFFILIATE_INTERNET_NAME"
                    };
                    self.emit_unique(ty, h, ctx, event).await;
                }
            }
        }

        // Known CVEs on the host → graded findings (KEV ⇒ HIGH, else MEDIUM).
        let kev = self.kev_set(ctx).await;
        if let Some(vulns) = v.get("vulns").and_then(Value::as_array) {
            for cve in vulns.iter().filter_map(Value::as_str) {
                let exploited = kev.contains(cve);
                let sev = if exploited {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let tag = if exploited {
                    ", actively exploited (KEV)"
                } else {
                    ""
                };
                let msg = format!("[internetdb] {ip_str}: {cve} known on this host{tag}");
                let ev = Event::new(
                    ctx.scan_id,
                    sev.event_type(),
                    msg,
                    "internetdb",
                    Some(event),
                )
                .with_risk(sev.risk());
                ctx.emit_event(ev).await;
            }
        }

        // High-signal tags (compromised / malware / honeypot / …) → a finding.
        if let Some(tags) = v.get("tags").and_then(Value::as_array) {
            for t in tags.iter().filter_map(Value::as_str) {
                let tl = t.to_ascii_lowercase();
                if DANGEROUS_TAGS.contains(&tl.as_str()) {
                    let msg =
                        format!("[internetdb] {ip_str}: flagged \"{tl}\" by internet-scan data");
                    let ev = Event::new(
                        ctx.scan_id,
                        Severity::Medium.event_type(),
                        msg,
                        "internetdb",
                        Some(event),
                    )
                    .with_risk(Severity::Medium.risk());
                    ctx.emit_event(ev).await;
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
    fn only_public_ips() {
        assert!(is_public(&"8.8.8.8".parse().unwrap()));
        assert!(!is_public(&"10.0.0.1".parse().unwrap()));
        assert!(!is_public(&"127.0.0.1".parse().unwrap()));
        assert!(!is_public(&"169.254.0.1".parse().unwrap()));
    }

    #[test]
    fn parses_cpe_both_versions() {
        assert_eq!(
            parse_cpe("cpe:/a:nginx:nginx:1.18.0"),
            Some(("nginx".into(), Some("1.18.0".into())))
        );
        assert_eq!(
            parse_cpe("cpe:2.3:a:apache:http_server:2.4.41:*:*:*:*:*:*:*"),
            Some(("http server".into(), Some("2.4.41".into())))
        );
        // product but no usable version
        assert_eq!(
            parse_cpe("cpe:/a:openbsd:openssh:*"),
            Some(("openssh".into(), None))
        );
        assert_eq!(parse_cpe("not-a-cpe"), None);
    }

    #[test]
    fn kev_parsing() {
        let k = parse_kev(r#"{"vulnerabilities":[{"cveID":"CVE-2021-26855"}]}"#);
        assert!(k.contains("CVE-2021-26855"));
        assert!(!k.is_empty());
    }
}
