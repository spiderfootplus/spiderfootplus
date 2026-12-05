//! Harvests e-mail addresses from the target's own web pages — contact pages,
//! footers, `mailto:` links, team pages. Addresses on the target's domain are
//! the organisation's own contacts (`EMAILADDR`, or `EMAILADDR_GENERIC` for role
//! inboxes like info@/support@); addresses on other domains are recorded as
//! `AFFILIATE_EMAILADDR`.
//!
//! Complements the registrant e-mail (whois) and security.txt contact (well_known)
//! by reading the live site. It only reads pages the crawler already found.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::BTreeSet;
use url::Url;

static EMAIL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,24}").unwrap());

/// Role inboxes rather than a person — useful, but categorised apart.
const GENERIC: [&str; 26] = [
    "info",
    "admin",
    "administrator",
    "support",
    "contact",
    "sales",
    "hello",
    "hi",
    "help",
    "no-reply",
    "noreply",
    "webmaster",
    "abuse",
    "security",
    "postmaster",
    "hr",
    "jobs",
    "careers",
    "team",
    "office",
    "enquiries",
    "inquiries",
    "press",
    "media",
    "billing",
    "accounts",
];

/// Domains that show up in page source but are never the target's real contacts —
/// library placeholders, CDNs, examples, tracking vendors.
const JUNK_DOMAINS: [&str; 18] = [
    "example.com",
    "example.org",
    "example.net",
    "domain.com",
    "email.com",
    "yoursite.com",
    "yourdomain.com",
    "sentry.io",
    "wixpress.com",
    "w3.org",
    "schema.org",
    "googleapis.com",
    "gstatic.com",
    "jsdelivr.net",
    "fontawesome.com",
    "cloudflare.com",
    "sentry-next.wixpress.com",
    "test.com",
];

fn is_junk(email: &str) -> bool {
    let low = email.to_ascii_lowercase();
    let domain = low.rsplit('@').next().unwrap_or("");
    // Placeholder local parts and obvious examples.
    if [
        "your",
        "example",
        "sample",
        "user@",
        "name@",
        "email@",
        "firstname",
        "lastname",
    ]
    .iter()
    .any(|m| low.contains(m))
    {
        return true;
    }
    // Looks like an asset reference caught by the regex (e.g. "sprite@2x.png").
    if [
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".css", ".js",
    ]
    .iter()
    .any(|e| low.ends_with(e))
    {
        return true;
    }
    JUNK_DOMAINS
        .iter()
        .any(|d| domain == *d || domain.ends_with(&format!(".{d}")))
}

static OBF_AT: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\s*[\[({]\s*at\s*[\])}]\s*").unwrap());
static OBF_DOT: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)\s*[\[({]\s*dot\s*[\])}]\s*").unwrap());

/// Un-obfuscate the common bracketed tricks before matching, collapsing the
/// spacing too: `name [at] x [dot] com` -> `name@x.com`.
fn deobfuscate(text: &str) -> String {
    let at = OBF_AT.replace_all(text, "@");
    OBF_DOT.replace_all(&at, ".").into_owned()
}

/// Extract every plausible, non-junk e-mail from a chunk of page text.
fn extract(text: &str) -> BTreeSet<String> {
    let cleaned = deobfuscate(text);
    let mut out = BTreeSet::new();
    for m in EMAIL.find_iter(&cleaned).take(200) {
        let e = m.as_str().trim_matches('.').to_ascii_lowercase();
        if e.len() <= 320 && !is_junk(&e) {
            out.insert(e);
        }
    }
    out
}

fn is_html(url: &str) -> bool {
    let Ok(u) = Url::parse(url) else {
        return false;
    };
    let p = u.path().to_ascii_lowercase();
    let last = p.rsplit('/').next().unwrap_or("");
    if !last.contains('.') {
        return true;
    }
    [".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".txt"]
        .iter()
        .any(|e| p.ends_with(e))
}

#[derive(Default)]
pub struct EmailHarvest;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "email_harvest",
        summary: "Collect e-mail addresses published on the target's web pages (contact pages, footers, mailto links)",
        categories: ["Content Analysis"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: [],
        watched: ["TARGET_WEB_CONTENT", "LINKED_URL_INTERNAL"],
        produced: ["EMAILADDR", "EMAILADDR_GENERIC", "AFFILIATE_EMAILADDR"],
        options: [
            ("maxfetch", "80", "Stop fetching new pages to inspect after this many (cached pages are free)"),
            ("maxbytes", "1048576", "Only read the first this-many bytes of a page")
        ],
        source: "The target's own web pages"
    }
});

impl EmailHarvest {
    async fn emit_emails(&self, text: &str, ctx: &ModuleCtx, source: &Event) {
        for email in extract(text) {
            if !ctx.first_time(email.clone()) {
                continue;
            }
            let domain = email.rsplit('@').next().unwrap_or("");
            let local = email.split('@').next().unwrap_or("");
            let ty = if ctx.is_on_target_host(domain) {
                if GENERIC.contains(&local) {
                    "EMAILADDR_GENERIC"
                } else {
                    "EMAILADDR"
                }
            } else {
                "AFFILIATE_EMAILADDR"
            };
            ctx.emit(ty, email, source).await;
        }
    }
}

#[async_trait]
impl Module for EmailHarvest {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let maxbytes = ctx.opt_usize("maxbytes", 1_048_576);

        if event.event_type == "TARGET_WEB_CONTENT" {
            let body: String = event.data.chars().take(maxbytes).collect();
            self.emit_emails(&body, ctx, event).await;
            return Ok(());
        }

        let url = event.data.trim();
        if !is_html(url) || !ctx.url_in_scope(url) {
            return Ok(());
        }
        let maxfetch = ctx.opt_usize("maxfetch", 80);
        if !ctx.take_budget("fetch", maxfetch) {
            return Ok(());
        }

        let resp = match ctx.http.get_cached(url).await {
            Ok(r) if r.status < 400 => r,
            _ => return Ok(()),
        };
        let body: String = resp.body.chars().take(maxbytes).collect();
        self.emit_emails(&body, ctx, event).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_and_filters_emails() {
        let html = r#"
            <a href="mailto:Info@Acme.TEST">email us</a>
            Reach jane.doe@acme.test or press@acme.test.
            Vendor: ceo@partner.test
            Placeholder: your@email.com, user@example.com
            Asset: sprite@2x.png
            Obfuscated: bob [at] acme [dot] test
        "#;
        let got = extract(html);
        assert!(got.contains("info@acme.test")); // case-normalised
        assert!(got.contains("jane.doe@acme.test"));
        assert!(got.contains("press@acme.test"));
        assert!(got.contains("ceo@partner.test"));
        assert!(got.contains("bob@acme.test")); // de-obfuscated
        assert!(!got.iter().any(|e| e.contains("example.com")));
        assert!(!got.iter().any(|e| e.contains("your@email.com")));
        assert!(!got.iter().any(|e| e.contains("2x.png")));
    }

    #[test]
    fn generic_vs_personal_classification() {
        // The module decides the type; here just confirm the GENERIC set logic.
        assert!(GENERIC.contains(&"info"));
        assert!(GENERIC.contains(&"support"));
        assert!(!GENERIC.contains(&"jane.doe"));
    }

    #[test]
    fn junk_detection() {
        assert!(is_junk("noreply@sentry.io"));
        assert!(is_junk("a@example.com"));
        assert!(is_junk("icon@2x.png"));
        assert!(!is_junk("hello@realcompany.test"));
    }

    #[test]
    fn html_page_detection() {
        assert!(is_html("https://x.test/contact"));
        assert!(is_html("https://x.test/about.html"));
        assert!(is_html("https://x.test/humans.txt"));
        assert!(!is_html("https://x.test/app.js"));
        assert!(!is_html("https://x.test/logo.png"));
    }
}
