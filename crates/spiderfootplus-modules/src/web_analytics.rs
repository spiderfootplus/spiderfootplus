//! Extracts the tracking / analytics identifiers a site embeds in its pages —
//! Google Analytics, GA4, Tag Manager, AdSense, Facebook Pixel, Yandex Metrica,
//! Hotjar. These IDs are reused across all of an owner's properties, so a shared
//! ID is one of the strongest signals that two domains belong to the same entity.
//!
//! This only reads the page HTML; it emits the IDs so they can be cross-referenced
//! (manually, or against an external reverse-lookup) to pivot to connected domains.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::BTreeSet;
use url::Url;

/// (provider label, regex, capture group index — 0 = whole match).
struct Tracker {
    label: &'static str,
    re: Regex,
    group: usize,
}

static TRACKERS: Lazy<Vec<Tracker>> = Lazy::new(|| {
    let t = |label, pat: &str, group| Tracker {
        label,
        re: Regex::new(pat).unwrap(),
        group,
    };
    vec![
        // Universal Analytics: UA-123456-1
        t("Google Analytics", r"UA-\d{4,10}-\d{1,4}", 0),
        // GA4 measurement id: G-XXXXXXXX
        t("Google Analytics 4", r"G-[A-Z0-9]{6,12}", 0),
        // Tag Manager container: GTM-XXXXXX
        t("Google Tag Manager", r"GTM-[A-Z0-9]{4,10}", 0),
        // AdSense publisher: ca-pub-0000000000000000
        t("Google AdSense", r"ca-pub-\d{10,22}", 0),
        // Facebook Pixel: fbq('init','123456789012345')
        t(
            "Facebook Pixel",
            r#"fbq\(\s*['"]init['"]\s*,\s*['"](\d{8,20})['"]"#,
            1,
        ),
        // Yandex Metrica: ym(12345678, ...)
        t("Yandex Metrica", r"ym\(\s*(\d{5,10})\s*,", 1),
        // Hotjar: hjid:1234567
        t("Hotjar", r"hjid\s*[:=]\s*(\d{4,10})", 1),
        // PostHog project (client) key: phc_XXXXXXXX (also baked into JS bundles)
        t("PostHog", r"phc_[A-Za-z0-9]{32,48}", 0),
        // Microsoft Clarity: https://www.clarity.ms/tag/abcd1234
        t("Microsoft Clarity", r"clarity\.ms/tag/([a-z0-9]{8,12})", 1),
        // LinkedIn Insight: _linkedin_partner_id = "1234567"
        t(
            "LinkedIn Insight",
            r#"_linkedin_partner_id\s*[:=]\s*["']?(\d{4,10})"#,
            1,
        ),
        // Plausible: <script data-domain="example.com" src="...plausible...">
        t(
            "Plausible",
            r#"data-domain=["']([a-z0-9.\-]{3,60})["'][^>]*plausible"#,
            1,
        ),
    ]
});

/// Pull every distinct "Provider: id" tracking identifier out of page HTML.
fn extract_ids(html: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for tk in TRACKERS.iter() {
        for cap in tk.re.captures_iter(html).take(20) {
            if let Some(m) = cap.get(tk.group) {
                out.insert(format!("{}: {}", tk.label, m.as_str()));
            }
        }
    }
    out
}

/// Worth fetching for tracking tags? HTML pages carry inline snippets; JS bundles
/// carry the client-side init (modern SPA frameworks bake the keys into JS), so we
/// read both. Everything else (images, css, fonts, json) is skipped.
fn looks_scannable(url: &str) -> bool {
    let Ok(u) = Url::parse(url) else {
        return false;
    };
    let p = u.path().to_ascii_lowercase();
    let last = p.rsplit('/').next().unwrap_or("");
    if !last.contains('.') {
        return true; // no extension — a route/page
    }
    [
        ".html", ".htm", ".php", ".asp", ".aspx", ".jsp", ".js", ".mjs", ".cjs",
    ]
    .iter()
    .any(|e| p.ends_with(e))
}

#[derive(Default)]
pub struct WebAnalytics;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "web_analytics",
        summary: "Extract tracking/analytics IDs (Analytics, Tag Manager, AdSense, Pixel) that link a target's sites to the same owner",
        categories: ["Content Analysis"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: [],
        watched: ["TARGET_WEB_CONTENT", "LINKED_URL_INTERNAL"],
        produced: ["WEB_ANALYTICS_ID"],
        options: [
            ("maxfetch", "300", "Stop fetching new pages/scripts to inspect after this many (cached ones are free)"),
            ("maxbytes", "1048576", "Only read the first this-many bytes of a page or script")
        ],
        source: "The target's own pages"
    }
});

impl WebAnalytics {
    async fn emit_ids(&self, html: &str, ctx: &ModuleCtx, source: &Event) {
        for id in extract_ids(html) {
            if !ctx.first_time(id.clone()) {
                continue;
            }
            ctx.emit("WEB_ANALYTICS_ID", id, source).await;
        }
    }
}

#[async_trait]
impl Module for WebAnalytics {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let maxbytes = ctx.opt_usize("maxbytes", 1_048_576);

        // Page content already in hand — scan it directly, no fetch.
        if event.event_type == "TARGET_WEB_CONTENT" {
            let body: String = event.data.chars().take(maxbytes).collect();
            self.emit_ids(&body, ctx, event).await;
            return Ok(());
        }

        // A linked page — fetch (shared cache, so usually free) and scan.
        let url = event.data.trim();
        if !looks_scannable(url) || !ctx.url_in_scope(url) {
            return Ok(());
        }
        let maxfetch = ctx.opt_usize("maxfetch", 300);
        if !ctx.take_budget("fetch", maxfetch) {
            return Ok(());
        }

        let resp = match ctx.http.get_cached(url).await {
            Ok(r) if r.status < 400 => r,
            _ => return Ok(()),
        };
        let body: String = resp.body.chars().take(maxbytes).collect();
        self.emit_ids(&body, ctx, event).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_common_trackers() {
        let html = r#"
            <script>gtag('config','UA-123456-1');</script>
            <script src="https://www.googletagmanager.com/gtag/js?id=G-ABCDE12345"></script>
            <script>(function(){GTM-ABC1234})();</script>
            <ins class="adsbygoogle" data-ad-client="ca-pub-1234567890123456"></ins>
            <script>fbq('init','1234567890123456');fbq('track','PageView');</script>
            <script>ym(87654321, "init");</script>
            <script>h._hjSettings={hjid:2468135,hjsv:6};</script>
        "#;
        let ids = extract_ids(html);
        assert!(ids.contains("Google Analytics: UA-123456-1"));
        assert!(ids.contains("Google Analytics 4: G-ABCDE12345"));
        assert!(ids.contains("Google Tag Manager: GTM-ABC1234"));
        assert!(ids.contains("Google AdSense: ca-pub-1234567890123456"));
        assert!(ids.contains("Facebook Pixel: 1234567890123456"));
        assert!(ids.contains("Yandex Metrica: 87654321"));
        assert!(ids.contains("Hotjar: 2468135"));
    }

    #[test]
    fn extracts_posthog_and_others_from_js() {
        // The kind of init that lives inside a JS bundle on a Next.js site.
        let js = r#"posthog.init("phc_aBc123dEf456GhI789jKl012MnO345pQr67",{api_host:"https://r.x.test"});
            (self.__NEXT_DATA__={clarity:"https://www.clarity.ms/tag/ab12cd34ef"});
            _linkedin_partner_id = "2468013";"#;
        let ids = extract_ids(js);
        assert!(ids.contains("PostHog: phc_aBc123dEf456GhI789jKl012MnO345pQr67"));
        assert!(ids.contains("Microsoft Clarity: ab12cd34ef"));
        assert!(ids.contains("LinkedIn Insight: 2468013"));
    }

    #[test]
    fn clean_page_yields_nothing() {
        let html = "<html><body><h1>Hello</h1><p>No trackers here.</p></body></html>";
        assert!(extract_ids(html).is_empty());
    }

    #[test]
    fn scannable_url_detection() {
        assert!(looks_scannable("https://x.test/about"));
        assert!(looks_scannable("https://x.test/"));
        assert!(looks_scannable("https://x.test/index.php"));
        assert!(looks_scannable("https://x.test/_next/static/chunks/app.js")); // JS now scanned
        assert!(looks_scannable("https://x.test/bundle.mjs"));
        assert!(!looks_scannable("https://x.test/logo.png"));
        assert!(!looks_scannable("https://x.test/data.json"));
        assert!(!looks_scannable("https://x.test/style.css"));
    }
}
