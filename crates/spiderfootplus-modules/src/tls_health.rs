//! TLS certificate health. `tls_cert` fetches the certificate and records what it
//! found — expiry, hostname mismatch, the raw subject/issuer — but only as plain
//! informational events. This module reads those and turns the problems into
//! graded security findings: an expired certificate, one about to expire, one that
//! does not cover the hostname, or a self-signed certificate all weaken the
//! target's transport security and belong in the report and the grade.
//!
//! Pure analysis of events `tls_cert` already produced: it sends nothing and makes
//! no network calls of its own, so it is deterministic and adds no scan time.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;

/// How soon counts as urgent. A certificate expiring within a week is a Medium;
/// anything further out is a Low heads-up. `tls_cert` phrases the event as
/// "<host> expires in <N> days (<date>)", so we pull the day count back out.
fn expiring_severity(data: &str) -> Severity {
    let days = data
        .split_whitespace()
        .filter_map(|w| w.parse::<i64>().ok())
        .next();
    match days {
        Some(d) if d <= 7 => Severity::Medium,
        _ => Severity::Low,
    }
}

/// Read a labelled line ("subject: …", "issuer: …") out of the RAW blob.
fn field<'a>(raw: &'a str, label: &str) -> Option<&'a str> {
    raw.lines().find_map(|l| {
        let l = l.trim();
        l.strip_prefix(label).map(str::trim)
    })
}

/// A certificate whose subject and issuer are the same distinguished name is
/// self-signed — no certificate authority vouches for it.
pub fn is_self_signed(raw: &str) -> bool {
    match (field(raw, "subject:"), field(raw, "issuer:")) {
        (Some(s), Some(i)) => !s.is_empty() && s == i,
        _ => false,
    }
}

#[derive(Default)]
pub struct TlsHealth;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "tls_health",
        summary: "Turn TLS certificate problems (expired, expiring, hostname mismatch, self-signed) into graded findings",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["SSL_CERTIFICATE_EXPIRED", "SSL_CERTIFICATE_EXPIRING", "SSL_CERTIFICATE_MISMATCH", "SSL_CERTIFICATE_RAW"],
        produced: ["VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM", "VULNERABILITY_CVE_LOW"],
        options: []
    }
});

impl TlsHealth {
    async fn finding(&self, sev: Severity, msg: String, ctx: &ModuleCtx, src: &Event) {
        if !ctx.first_time(msg.clone()) {
            return;
        }
        let ev = Event::new(
            ctx.scan_id,
            sev.event_type(),
            format!("[tls_health] {msg}"),
            "tls_health",
            Some(src),
        )
        .with_risk(sev.risk());
        ctx.emit_event(ev).await;
    }
}

#[async_trait]
impl Module for TlsHealth {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let data = event.data.trim();
        match event.event_type.as_str() {
            "SSL_CERTIFICATE_EXPIRED" => {
                self.finding(
                    Severity::High,
                    format!("TLS certificate has expired — {data}"),
                    ctx,
                    event,
                )
                .await;
            }
            "SSL_CERTIFICATE_EXPIRING" => {
                let sev = expiring_severity(data);
                self.finding(
                    sev,
                    format!("TLS certificate is about to expire — {data}"),
                    ctx,
                    event,
                )
                .await;
            }
            "SSL_CERTIFICATE_MISMATCH" => {
                self.finding(
                    Severity::Medium,
                    format!("TLS certificate does not cover the hostname — {data}"),
                    ctx,
                    event,
                )
                .await;
            }
            "SSL_CERTIFICATE_RAW" if is_self_signed(data) => {
                let host = field(data, "subject:").unwrap_or(data);
                self.finding(
                    Severity::Medium,
                    format!("Self-signed TLS certificate (no CA vouches for it) — {host}"),
                    ctx,
                    event,
                )
                .await;
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiring_days_set_severity() {
        assert_eq!(
            expiring_severity("host.test expires in 3 days (2026-01-01T00:00:00+00:00)"),
            Severity::Medium
        );
        assert_eq!(
            expiring_severity("host.test expires in 21 days (2026-02-01T00:00:00+00:00)"),
            Severity::Low
        );
        // no parseable day count → treat as the softer Low
        assert_eq!(expiring_severity("host.test expires soon"), Severity::Low);
    }

    #[test]
    fn detects_self_signed() {
        let raw = "subject: CN=box.local\nissuer: CN=box.local\nnot_after: 2030-01-01T00:00:00+00:00\nserial: 01";
        assert!(is_self_signed(raw));
    }

    #[test]
    fn ca_signed_is_not_flagged() {
        let raw = "subject: CN=example.com\nissuer: CN=R3, O=Let's Encrypt, C=US\nnot_after: 2026-01-01T00:00:00+00:00\nserial: 02";
        assert!(!is_self_signed(raw));
        // missing fields never count as self-signed
        assert!(!is_self_signed("issuer: CN=R3"));
        assert!(!is_self_signed(""));
    }
}
