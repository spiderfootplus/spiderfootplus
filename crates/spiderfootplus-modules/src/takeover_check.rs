//! Flags possible subdomain takeovers: a hostname whose DNS still points at a
//! third-party service (GitHub Pages, S3, Heroku, Shopify…) that no longer has
//! the content claimed, so the provider serves its "unclaimed / no such site"
//! page. An attacker who registers that resource on the provider inherits the
//! hostname — a classic dangling-record risk.
//!
//! Detection is defensive and signature-based: it only flags a host when the
//! response carries a provider's distinctive "not claimed" marker. It does not
//! attempt to claim anything.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;

/// (service name, distinctive marker found in the unclaimed response).
/// Markers are specific provider error strings, so a match is high-confidence.
const FINGERPRINTS: [(&str, &str); 14] = [
    ("GitHub Pages", "there isn't a github pages site here"),
    ("Amazon S3", "nosuchbucket"),
    ("Amazon S3", "the specified bucket does not exist"),
    ("Heroku", "no such app"),
    ("Heroku", "herokucdn.com/error-pages/no-such-app.html"),
    ("Shopify", "sorry, this shop is currently unavailable"),
    ("Fastly", "fastly error: unknown domain"),
    (
        "Pantheon",
        "the gods are wise, but do not know of the site which you seek",
    ),
    (
        "Tumblr",
        "whatever you were looking for doesn't currently exist at this address",
    ),
    ("Bitbucket", "repository not found"),
    ("Ghost", "the thing you were looking for is no longer here"),
    ("Surge.sh", "project not found"),
    ("Readme.io", "project doesnt exist... yet!"),
    ("WordPress.com", "do you want to register"),
];

/// Return the service whose "unclaimed" marker appears in `body`, if any.
fn match_service(body: &str) -> Option<&'static str> {
    let hay = body.to_ascii_lowercase();
    FINGERPRINTS
        .iter()
        .find(|(_, marker)| hay.contains(marker))
        .map(|(service, _)| *service)
}

#[derive(Default)]
pub struct TakeoverCheck;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "takeover_check",
        summary: "Detect possible subdomain takeovers — hosts whose DNS points at an unclaimed third-party service",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["LINKED_URL_INTERNAL"],
        produced: ["VULNERABILITY_CVE_HIGH"],
        options: [
            ("maxbytes", "65536", "Only inspect the first this-many bytes of the response")
        ],
        source: "The target's own web hosts"
    }
});

#[async_trait]
impl Module for TakeoverCheck {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        // One check per host root.
        let Ok(u) = url::Url::parse(event.data.trim()) else {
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
        if !ctx.url_in_scope(event.data.trim()) {
            return Ok(());
        }
        let resp = match ctx.http.get_cached(event.data.trim()).await {
            Ok(r) => r,
            Err(_) => return Ok(()),
        };
        let maxbytes = ctx.opt_usize("maxbytes", 65_536);
        let body: String = resp.body.chars().take(maxbytes).collect();
        if let Some(service) = match_service(&body) {
            let data = format!(
                "[subdomain-takeover] Possible takeover of {host}: DNS points at {service}, \
                 which is serving its unclaimed-resource page"
            );
            let ev = Event::new(
                ctx.scan_id,
                Severity::High.event_type(),
                data,
                "takeover_check",
                Some(event),
            )
            .with_risk(Severity::High.risk());
            ctx.emit_event(ev).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_providers() {
        assert_eq!(
            match_service("<h1>There isn't a GitHub Pages site here.</h1>"),
            Some("GitHub Pages")
        );
        assert_eq!(
            match_service("<Error><Code>NoSuchBucket</Code></Error>"),
            Some("Amazon S3")
        );
        assert_eq!(match_service("No such app\nheroku"), Some("Heroku"));
    }

    #[test]
    fn ignores_normal_pages() {
        assert_eq!(
            match_service("<html><body>Welcome to Acme</body></html>"),
            None
        );
        assert_eq!(match_service("404 Not Found"), None);
    }
}
