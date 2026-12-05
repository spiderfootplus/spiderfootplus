//! Internet background-noise context for an IP. A huge share of the "attacker" IPs
//! a scan surfaces are just the internet's constant background scanning — research
//! crawlers, botnets spraying the whole v4 space, benign services. This module asks a
//! public noise database what an IP *is*, so the operator can tell a targeted threat
//! from ambient noise, and spot when one of the target's own IPs is the thing out
//! there scanning (a sign it is compromised or abused).
//!
//! Three outcomes per IP:
//!   * classified **malicious** (seen conducting malicious internet scanning) → a
//!     finding, because if it is the target's own IP it is likely compromised.
//!   * **RIOT / benign** (a known common service or benign scanner) → context, which
//!     lets later stages discount it as noise rather than a real attacker.
//!   * not observed → silence.
//!
//! Keyed: the source needs a free API key, so the module opts out when none is set.
//! Passive — one lookup per IP against the public API, never a packet to the target.
//! The weekly free quota is small, so it runs only in deeper (`investigate`) scans and
//! caps how many IPs it will spend on.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::net::IpAddr;

/// What the noise database knows about one IP.
#[derive(Debug, PartialEq)]
pub struct Noise {
    pub noise: bool,
    pub riot: bool,
    pub classification: String,
    pub name: String,
}

/// Parse a community-API JSON body. Returns None if it is not a recognizable record
/// (e.g. the "not observed" 404 body).
pub fn parse_noise(body: &str) -> Option<Noise> {
    let v: Value = serde_json::from_str(body).ok()?;
    let noise = v.get("noise").and_then(Value::as_bool).unwrap_or(false);
    let riot = v.get("riot").and_then(Value::as_bool).unwrap_or(false);
    let classification = v
        .get("classification")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    // A record with no signal at all (not noise, not riot, no classification) is the
    // "not observed" case — treat as nothing.
    if !noise && !riot && classification.is_empty() {
        return None;
    }
    let name = v
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    Some(Noise {
        noise,
        riot,
        classification,
        name,
    })
}

fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast())
        }
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified() || v6.is_multicast()),
    }
}

#[derive(Default)]
pub struct IpNoise;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "ip_noise",
        summary: "Internet background-noise and scanner context for each IP (benign/RIOT vs malicious scanning)",
        categories: ["Threat Intelligence"],
        use_cases: [UseCase::Investigate],
        flags: [],
        watched: ["IP_ADDRESS"],
        produced: ["IP_NOISE_CONTEXT", "MALICIOUS_IPADDR", "VULNERABILITY_CVE_MEDIUM"],
        options: [
            ("api_key", "", "Noise-database API key (free community tier; set with `spiderfootplus keys set ip_noise`)"),
            ("api_base", "https://api.greynoise.io/v3/community", "Community lookup base URL"),
            ("max_ips", "50", "Stop after this many IP lookups (the free weekly quota is small)"),
            ("delay_ms", "0", "Pause between lookups, milliseconds")
        ],
        source: "GreyNoise Community"
    }
});

#[async_trait]
impl Module for IpNoise {
    /// The GreyNoise community API is tightly rate-limited.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        if ctx.opt("api_key").unwrap_or("").is_empty() {
            anyhow::bail!("no noise-database API key set (spiderfootplus keys set ip_noise)");
        }
        Ok(())
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let ip_str = event.data.trim().to_string();
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            return Ok(());
        };
        if !is_public(&ip) {
            return Ok(());
        }
        let key = ctx.opt("api_key").unwrap_or("");
        if key.is_empty() {
            return Ok(());
        }
        let max_ips = ctx.opt_usize("max_ips", 50);
        if !ctx.first_in_capped("", ip_str.as_str(), max_ips) {
            return Ok(());
        }

        let delay = ctx.opt_usize("delay_ms", 0);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay as u64)).await;
        }

        let base = ctx
            .opt("api_base")
            .unwrap_or("https://api.greynoise.io/v3/community");
        let url = format!("{}/{ip_str}", base.trim_end_matches('/'));
        let req = ctx.http.raw().get(&url).header("key", key);
        let resp = match ctx.http.send(req).await {
            Ok(r) => r,
            Err(_) => return Ok(()),
        };
        // 404 = not observed (the common, clean case). Other non-200 (401 bad key,
        // 429 quota) → nothing this time, don't fail the scan.
        if resp.status != 200 {
            return Ok(());
        }
        let Some(n) = parse_noise(&resp.body) else {
            return Ok(());
        };

        let label = if n.name.is_empty() {
            String::new()
        } else {
            format!(" ({})", n.name)
        };

        if n.classification.eq_ignore_ascii_case("malicious") {
            ctx.emit(
                "MALICIOUS_IPADDR",
                format!("{ip_str} — malicious internet scanner{label}"),
                event,
            )
            .await;
            let ev = Event::new(
                ctx.scan_id,
                "VULNERABILITY_CVE_MEDIUM",
                format!(
                    "[ip_noise] {ip_str} is classified as a malicious internet scanner{label} — if this is your own host it is likely compromised or abused"
                ),
                "ip_noise",
                Some(event),
            )
            .with_risk(60);
            ctx.emit_event(ev).await;
        } else if n.riot || n.classification.eq_ignore_ascii_case("benign") {
            ctx.emit(
                "IP_NOISE_CONTEXT",
                format!("{ip_str} — known benign service/scanner{label}"),
                event,
            )
            .await;
        } else if n.noise {
            ctx.emit(
                "IP_NOISE_CONTEXT",
                format!("{ip_str} — seen scanning the internet, unclassified{label}"),
                event,
            )
            .await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_malicious() {
        let b = r#"{"ip":"1.2.3.4","noise":true,"riot":false,"classification":"malicious","name":"Mirai","link":"x","last_seen":"2026-10-20"}"#;
        let n = parse_noise(b).unwrap();
        assert!(n.noise);
        assert_eq!(n.classification, "malicious");
        assert_eq!(n.name, "Mirai");
    }

    #[test]
    fn parses_riot_benign() {
        let b = r#"{"ip":"8.8.8.8","noise":false,"riot":true,"classification":"benign","name":"Google Public DNS"}"#;
        let n = parse_noise(b).unwrap();
        assert!(n.riot);
        assert_eq!(n.classification, "benign");
    }

    #[test]
    fn not_observed_is_none() {
        // The 404-style body: no signal at all.
        let b = r#"{"ip":"10.0.0.1","noise":false,"riot":false,"message":"IP not observed scanning the internet or contained in RIOT data set."}"#;
        assert_eq!(parse_noise(b), None);
        assert_eq!(parse_noise("not json"), None);
    }
}
