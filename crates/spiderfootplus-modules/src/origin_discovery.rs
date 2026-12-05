//! Origin-server discovery behind a CDN/WAF. When a target's web front end sits
//! behind a CDN (Cloudflare, Fastly, CloudFront, …), the CDN's addresses are all
//! that normal resolution reveals — but the real origin server often remains
//! directly reachable on its own IP, which lets an attacker bypass the CDN's DDoS
//! protection and WAF entirely. This module takes each IP the scan has already
//! discovered (historical DNS, mail records, sibling subdomains, …), asks it for
//! the target's site by name, and reports it as the origin only when it returns
//! the *same page* as the CDN-fronted site **and** carries no CDN edge headers.
//! That dual check keeps false positives near zero. Read-only: it sends a plain
//! GET per candidate and compares the reply; it never logs in or changes data.

use crate::cdn;
use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;
use std::net::IpAddr;
use std::time::Duration;
use tokio::sync::OnceCell;

static TITLE_RE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());

/// A dedicated probe client: it connects straight to a candidate IP (no proxy),
/// does not follow redirects (we want what the IP itself serves), and ignores
/// certificate validity because an origin's cert rarely matches the IP we dial.
static PROBE: Lazy<reqwest::Client> = Lazy::new(|| {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(8))
        .no_proxy()
        .user_agent("Mozilla/5.0 (compatible; recon)")
        .build()
        .expect("probe client builds")
});

/// A lightweight page fingerprint used to compare a candidate origin against the
/// CDN-fronted baseline.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Fp {
    status: u16,
    title: Option<String>,
    body_len: usize,
}

fn extract_title(html: &str) -> Option<String> {
    let t = TITLE_RE.captures(html)?.get(1)?.as_str().trim().to_string();
    (!t.is_empty()).then_some(t)
}

/// Response headers that only a CDN edge adds. If a candidate carries one we have
/// reached the CDN front door again, not the origin.
fn has_cdn_headers(headers: &[(String, String)]) -> bool {
    const REQ_ID: &[&str] = &[
        "cf-ray",
        "cf-cache-status",
        "x-amz-cf-id",
        "x-fastly-request-id",
        "fastly-restarts",
        "x-akamai-transformed",
        "x-akamai-request-id",
        "fly-request-id",
        "x-sucuri-id",
        "x-vercel-id",
    ];
    headers.iter().any(|(k, v)| {
        let k = k.to_ascii_lowercase();
        if REQ_ID.contains(&k.as_str()) {
            return true;
        }
        let v = v.to_ascii_lowercase();
        (k == "server" && (v.contains("cloudflare") || v.contains("cloudfront")))
            || (k == "via" && (v.contains("varnish") || v.contains("cloudfront")))
    })
}

fn within(a: usize, b: usize, tol: f64) -> bool {
    let (a, b) = (a as f64, b as f64);
    (a - b).abs() <= tol * a.max(b).max(1.0)
}

/// Is the candidate serving the same site as the baseline? Strong, conservative:
/// a matching non-empty `<title>` with a similar body size, or — for title-less
/// pages — the same status and a near-identical, non-trivial body length.
fn is_same_site(base: &Fp, cand: &Fp) -> bool {
    if cand.status == 0 || cand.status >= 400 {
        return false;
    }
    if let (Some(b), Some(c)) = (&base.title, &cand.title) {
        if b == c && within(base.body_len, cand.body_len, 0.20) {
            return true;
        }
    }
    base.title.is_none()
        && cand.title.is_none()
        && base.status == cand.status
        && base.body_len >= 512
        && within(base.body_len, cand.body_len, 0.05)
}

/// Format an IP for use as a URL host (IPv6 needs brackets).
fn url_host(ip: IpAddr) -> String {
    match ip {
        IpAddr::V6(_) => format!("[{ip}]"),
        IpAddr::V4(_) => ip.to_string(),
    }
}

/// The CDN-fronted baseline we compare candidates against. `None` means origin
/// discovery does not apply (target is an IP, or its site is not behind a CDN).
struct Baseline {
    host: String,
    fp: Fp,
}

/// Derive the target hostname from the scan target, or None if it is an IP.
fn target_host(ctx: &ModuleCtx) -> Option<String> {
    let v = ctx.target.value.trim();
    if v.parse::<IpAddr>().is_ok() {
        return None;
    }
    let v = v
        .trim_start_matches("https://")
        .trim_start_matches("http://");
    let host = v.split('/').next().unwrap_or(v).trim();
    (!host.is_empty() && host.contains('.')).then(|| host.to_string())
}

async fn setup_baseline(ctx: &ModuleCtx) -> Option<Baseline> {
    let host = target_host(ctx)?;
    let url = format!("https://{host}/");
    let resp = ctx.http.get(&url).await.ok()?;
    // Only meaningful when the public site is actually behind a CDN.
    if !has_cdn_headers(&resp.headers) {
        return None;
    }
    Some(Baseline {
        host,
        fp: Fp {
            status: resp.status,
            title: extract_title(&resp.body),
            body_len: resp.body.len(),
        },
    })
}

#[derive(Default)]
pub struct OriginDiscovery;

/// Per-scan state: the target's CDN-fronted baseline, set up once per scan.
#[derive(Default)]
struct ScanState {
    baseline: OnceCell<Option<Baseline>>,
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "origin_discovery",
        summary: "Find a CDN-fronted site's real origin server among the IPs the scan has discovered",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["slow", "rawtcp"],
        watched: ["IP_ADDRESS"],
        produced: ["VULNERABILITY_CVE_MEDIUM"],
        options: [
            ("max_candidates", "16", "Stop after probing this many candidate IPs")
        ],
        source: "The target's own web hosts"
    }
});

impl OriginDiscovery {
    /// Fetch `scheme://ip/` sending the target's Host header; return its
    /// fingerprint and headers, or None on any error.
    async fn probe(
        &self,
        scheme: &str,
        ip: IpAddr,
        host: &str,
    ) -> Option<(Fp, Vec<(String, String)>)> {
        let url = format!("{scheme}://{}/", url_host(ip));
        let resp = PROBE.get(&url).header("Host", host).send().await.ok()?;
        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        let body = resp.text().await.unwrap_or_default();
        Some((
            Fp {
                status,
                title: extract_title(&body),
                body_len: body.len(),
            },
            headers,
        ))
    }
}

#[async_trait]
impl Module for OriginDiscovery {
    /// Raw connections outside the per-host limit.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        // Establish the CDN-fronted baseline once. None => nothing to unmask.
        let state = ctx.state::<ScanState>();
        let baseline = state
            .baseline
            .get_or_init(|| async { setup_baseline(ctx).await })
            .await;
        let Some(base) = baseline else {
            return Ok(());
        };

        let Ok(ip) = event.data.trim().parse::<IpAddr>() else {
            return Ok(());
        };
        // A CDN edge address trivially returns the fronted page — never an origin.
        if cdn::edge_provider(ip).is_some() {
            return Ok(());
        }
        if !ctx.first_in("tested", ip.to_string()) {
            return Ok(());
        }
        if !ctx.take_budget("candidates", ctx.opt_usize("max_candidates", 16)) {
            return Ok(());
        }
        if ctx.is_cancelled() {
            return Ok(());
        }

        for scheme in ["https", "http"] {
            let Some((fp, headers)) = self.probe(scheme, ip, &base.host).await else {
                continue;
            };
            if has_cdn_headers(&headers) {
                continue; // reached a CDN again, not the origin
            }
            if is_same_site(&base.fp, &fp) {
                let data = format!(
                    "[origin-exposed] Likely origin server for {} reachable directly at {ip} over {scheme}, bypassing the CDN/WAF",
                    base.host
                );
                let ev = Event::new(
                    ctx.scan_id,
                    Severity::Medium.event_type(),
                    data,
                    "origin_discovery",
                    Some(event),
                )
                .with_risk(Severity::Medium.risk());
                ctx.emit_event(ev).await;
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(status: u16, title: Option<&str>, body_len: usize) -> Fp {
        Fp {
            status,
            title: title.map(str::to_string),
            body_len,
        }
    }

    #[test]
    fn extracts_title() {
        assert_eq!(
            extract_title("<html><head><TITLE>Acme Corp</TITLE></head>"),
            Some("Acme Corp".to_string())
        );
        assert_eq!(extract_title("<title>  </title>"), None);
        assert_eq!(extract_title("<p>no title here</p>"), None);
    }

    #[test]
    fn detects_cdn_headers() {
        assert!(has_cdn_headers(&[("CF-RAY".into(), "abc".into())]));
        assert!(has_cdn_headers(&[("Server".into(), "cloudflare".into())]));
        assert!(has_cdn_headers(&[("X-Amz-Cf-Id".into(), "z".into())]));
        // A plain origin's headers are not CDN headers.
        assert!(!has_cdn_headers(&[
            ("Server".into(), "nginx".into()),
            ("Content-Type".into(), "text/html".into())
        ]));
    }

    #[test]
    fn matches_same_title_and_size() {
        let base = fp(200, Some("Acme Corp"), 10_000);
        // Same title, body within tolerance → origin.
        assert!(is_same_site(&base, &fp(200, Some("Acme Corp"), 10_500)));
        // Same title but wildly different body → not a match.
        assert!(!is_same_site(&base, &fp(200, Some("Acme Corp"), 40_000)));
        // Different title → not a match.
        assert!(!is_same_site(
            &base,
            &fp(200, Some("Default Web Page"), 10_000)
        ));
        // Error status → never a match.
        assert!(!is_same_site(&base, &fp(404, Some("Acme Corp"), 10_000)));
    }

    #[test]
    fn titleless_pages_need_strict_size_match() {
        let base = fp(200, None, 4_000);
        assert!(is_same_site(&base, &fp(200, None, 4_050)));
        assert!(!is_same_site(&base, &fp(200, None, 6_000)));
        // Too-small title-less pages are not trusted (avoids matching stubs).
        assert!(!is_same_site(&fp(200, None, 100), &fp(200, None, 100)));
    }

    #[test]
    fn ipv6_url_host_is_bracketed() {
        assert_eq!(url_host("2606:4700::1".parse().unwrap()), "[2606:4700::1]");
        assert_eq!(url_host("203.0.113.5".parse().unwrap()), "203.0.113.5");
    }
}
