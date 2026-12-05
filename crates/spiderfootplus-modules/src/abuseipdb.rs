//! Abuse reports for the target's addresses from AbuseIPDB, where network
//! operators report addresses that attacked them. A target address with a
//! high abuse score has been seen attacking others, which usually means a
//! compromised host or a badly behaved tenant on shared hosting.
//!
//! Passive: the query goes to AbuseIPDB, never to the target. Needs the
//! operator's own key; the free plan allows 1,000 checks a day. IPv4 and
//! IPv6 are both checked.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;

const SOURCE: &str = "AbuseIPDB";

/// What a `/api/v2/check` answer says about one address.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    /// AbuseIPDB's confidence that the address is abusive, 0 to 100.
    pub score: u64,
    pub reports: u64,
    pub reporters: u64,
    /// The day of the latest report (`YYYY-MM-DD`).
    pub last: Option<String>,
    /// On AbuseIPDB's list of known-good addresses (search-engine crawlers
    /// and the like), which are reported by mistake all the time.
    pub whitelisted: bool,
}

pub fn parse(v: &Value) -> Option<Report> {
    let d = v.get("data")?;
    let n = |k: &str| d.get(k).and_then(Value::as_u64).unwrap_or(0);
    Some(Report {
        score: d.get("abuseConfidenceScore").and_then(Value::as_u64)?,
        reports: n("totalReports"),
        reporters: n("numDistinctUsers"),
        last: d
            .get("lastReportedAt")
            .and_then(Value::as_str)
            .and_then(|s| s.get(..10))
            .map(str::to_string),
        whitelisted: d.get("isWhitelisted").and_then(Value::as_bool) == Some(true),
    })
}

/// The finding text for a report at or above the threshold.
pub fn describe(ip: &str, r: &Report) -> String {
    let last = r
        .last
        .as_deref()
        .map(|d| format!(", latest {d}"))
        .unwrap_or_default();
    format!(
        "[abuseipdb] {ip} has an abuse confidence score of {}% ({} reports from {} reporters{last})",
        r.score, r.reports, r.reporters
    )
}

#[derive(Default)]
pub struct AbuseIpDb;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "abuseipdb",
        summary: "Abuse reports against the target's addresses, from AbuseIPDB",
        categories: ["Reputation Systems"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["IP_ADDRESS", "IPV6_ADDRESS"],
        produced: ["MALICIOUS_IPADDR"],
        options: [
            ("api_key", "", "AbuseIPDB API key (spiderfootplus keys set abuseipdb)"),
            ("api_base", "https://api.abuseipdb.com", "AbuseIPDB API base URL"),
            ("min_score", "50", "Report an address at or above this abuse confidence score (0-100)"),
            ("max_age_days", "90", "Only count reports from the last N days (1-365)"),
            ("max_ips", "200", "Stop after checking this many addresses"),
            ("skip_cdn", "true", "Skip CDN edge addresses: reports against them are about other tenants")
        ],
        source: "AbuseIPDB"
    }
});

#[async_trait]
impl Module for AbuseIpDb {
    /// One key, a daily allowance.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        keyed::require_key(ctx, SOURCE, "abuseipdb")
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(ip) = keyed::public_ip(&event.data) else {
            return Ok(());
        };
        if ctx.opt_bool("skip_cdn") && crate::cdn::edge_provider(ip).is_some() {
            return Ok(());
        }
        let ip_str = ip.to_string();
        if !ctx.first_in_capped("ip", ip_str.clone(), ctx.opt_usize("max_ips", 200)) {
            return Ok(());
        }
        let url = format!(
            "{}/api/v2/check?ipAddress={ip_str}&maxAgeInDays={}",
            keyed::base(ctx, "https://api.abuseipdb.com"),
            ctx.opt_usize("max_age_days", 90).clamp(1, 365)
        );
        let Some(v) = keyed::ask(ctx, SOURCE, &url, &[("Key", keyed::key(ctx))]).await? else {
            return Ok(());
        };
        let Some(report) = parse(&v) else {
            anyhow::bail!("{SOURCE} sent an answer without a score");
        };
        let min = ctx.opt_usize("min_score", 50) as u64;
        if report.whitelisted || report.score < min.max(1) {
            return Ok(());
        }
        let sev = if report.score >= 90 {
            Severity::High
        } else {
            Severity::Medium
        };
        let ev = Event::new(
            ctx.scan_id,
            "MALICIOUS_IPADDR",
            describe(&ip_str, &report),
            "abuseipdb",
            Some(event),
        )
        .with_risk(sev.risk());
        ctx.emit_event(ev).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_report() {
        let v = serde_json::from_str(
            r#"{"data":{"ipAddress":"203.0.113.9","isPublic":true,"ipVersion":4,
                "isWhitelisted":false,"abuseConfidenceScore":87,"countryCode":"NL",
                "usageType":"Data Center/Web Hosting/Transit","isp":"Example Hosting",
                "domain":"example.net","hostnames":[],"isTor":false,"totalReports":132,
                "numDistinctUsers":41,"lastReportedAt":"2026-11-30T08:15:02+00:00"}}"#,
        )
        .unwrap();
        let r = parse(&v).unwrap();
        assert_eq!(
            r,
            Report {
                score: 87,
                reports: 132,
                reporters: 41,
                last: Some("2026-11-30".into()),
                whitelisted: false
            }
        );
        assert_eq!(
            describe("203.0.113.9", &r),
            "[abuseipdb] 203.0.113.9 has an abuse confidence score of 87% (132 reports from 41 reporters, latest 2026-11-30)"
        );
    }

    #[test]
    fn a_clean_address_has_score_zero_and_no_date() {
        let v = serde_json::from_str(
            r#"{"data":{"ipAddress":"1.1.1.1","isWhitelisted":true,"abuseConfidenceScore":0,
                "totalReports":0,"numDistinctUsers":0,"lastReportedAt":null}}"#,
        )
        .unwrap();
        let r = parse(&v).unwrap();
        assert_eq!(r.score, 0);
        assert_eq!(r.last, None);
        assert!(r.whitelisted);
    }

    #[test]
    fn an_error_answer_is_not_a_report() {
        let v = serde_json::from_str(
            r#"{"errors":[{"detail":"Authentication failed.","status":401}]}"#,
        )
        .unwrap();
        assert_eq!(parse(&v), None);
    }
}
