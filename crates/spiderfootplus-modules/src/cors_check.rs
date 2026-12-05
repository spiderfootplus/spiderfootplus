//! Checks web hosts for permissive CORS (Cross-Origin Resource Sharing). A
//! server that reflects an arbitrary `Origin` back in
//! `Access-Control-Allow-Origin`, or trusts `null`, lets any website read its
//! responses — and with `Access-Control-Allow-Credentials: true` that includes
//! authenticated responses. This is a misconfiguration check; it only sends a
//! probe `Origin` header and reads the reply.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;

/// A distinctive origin we send and look for reflected back.
const PROBE_ORIGIN: &str = "https://bs-cors-probe.example";

/// Decide the finding (if any) from the two response header values. Pure so it
/// can be unit-tested without the network.
fn classify(acao: Option<&str>, acac: Option<&str>) -> Option<(Severity, String)> {
    let acao = acao?.trim();
    let creds = acac
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    // Reflecting our arbitrary probe origin means the server echoes whatever
    // Origin it is sent — any site can make cross-origin reads.
    if acao.eq_ignore_ascii_case(PROBE_ORIGIN) {
        return Some(if creds {
            (
                Severity::High,
                "reflects any Origin and allows credentials — any site can read authenticated responses".into(),
            )
        } else {
            (
                Severity::Medium,
                "reflects any Origin — any site can read responses".into(),
            )
        });
    }
    // Trusting the literal `null` origin (sandboxed iframes, some redirects).
    if acao.eq_ignore_ascii_case("null") {
        return Some((
            Severity::Medium,
            "trusts the \"null\" Origin, which attacker-controlled contexts can send".into(),
        ));
    }
    // Wildcard with credentials is contradictory but seen in the wild.
    if acao == "*" && creds {
        return Some((
            Severity::Medium,
            "wildcard Access-Control-Allow-Origin together with credentials".into(),
        ));
    }
    None
}

#[derive(Default)]
pub struct CorsCheck;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "cors_check",
        summary: "Detect permissive CORS policies that let other sites read a host's responses",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["LINKED_URL_INTERNAL"],
        produced: ["VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM"],
        options: [],
        source: "The target's own web hosts"
    }
});

#[async_trait]
impl Module for CorsCheck {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let url = event.data.trim();
        let Ok(u) = url::Url::parse(url) else {
            return Ok(());
        };
        if u.path() != "/" || u.query().is_some() {
            return Ok(());
        }
        let Some(host) = u.host_str() else {
            return Ok(());
        };
        if !ctx.first_time(host) {
            return Ok(());
        }
        if !ctx.url_in_scope(url) {
            return Ok(());
        }

        let req = ctx.http.raw().get(url).header("Origin", PROBE_ORIGIN);
        let resp = match ctx.http.send(req).await {
            Ok(r) => r,
            Err(_) => return Ok(()),
        };
        let acao = resp.header("access-control-allow-origin");
        let acac = resp.header("access-control-allow-credentials");
        if let Some((severity, reason)) = classify(acao, acac) {
            let data = format!("[cors-misconfig] Permissive CORS on {host}: {reason}");
            let ev = Event::new(
                ctx.scan_id,
                severity.event_type(),
                data,
                "cors_check",
                Some(event),
            )
            .with_risk(severity.risk());
            ctx.emit_event(ev).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reflected_origin_with_creds_is_high() {
        let (sev, _) = classify(Some(PROBE_ORIGIN), Some("true")).unwrap();
        assert_eq!(sev, Severity::High);
    }

    #[test]
    fn reflected_origin_without_creds_is_medium() {
        let (sev, _) = classify(Some(PROBE_ORIGIN), None).unwrap();
        assert_eq!(sev, Severity::Medium);
    }

    #[test]
    fn null_origin_flagged() {
        assert!(classify(Some("null"), None).is_some());
    }

    #[test]
    fn wildcard_with_creds_flagged_but_plain_wildcard_ok() {
        assert!(classify(Some("*"), Some("true")).is_some());
        assert!(classify(Some("*"), None).is_none());
    }

    #[test]
    fn same_origin_or_absent_is_clean() {
        assert!(classify(Some("https://acme.test"), Some("true")).is_none());
        assert!(classify(None, None).is_none());
    }
}
