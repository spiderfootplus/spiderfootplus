//! Site map: starting from each site root, follow the links a page points
//! to and map the target's own site. A depth- and count-limited walk, so a
//! scan sees more than the front page.
//!
//! As well as listing the pages (LINKED_URL_INTERNAL), it records the input
//! surface an owner should review and protect: pages that carry a form
//! (URL_FORM), a password field (URL_PASSWORD, i.e. a sign-in page) or a file
//! upload (URL_UPLOAD), and links that carry query parameters (URL_PARAMETER,
//! values normalised away). It reads the markup only; it never submits a form
//! or signs in anywhere.

use crate::archive_urls;
use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::{HashSet, VecDeque};

pub struct SiteMap;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "site_map",
        summary: "Crawl the target's own site: list its pages, forms, sign-in and upload pages, parameters, documents, and where its scripts come from",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["slow"],
        watched: ["LINKED_URL_INTERNAL"],
        produced: ["LINKED_URL_INTERNAL", "URL_FORM", "URL_PASSWORD", "URL_UPLOAD", "URL_PARAMETER", "INTERESTING_FILE", "URL_JAVASCRIPT", "URL_STATIC", "URL_FLASH", "URL_JAVA_APPLET", "PROVIDER_JAVASCRIPT"],
        options: [
            ("depth", "2", "How many link hops to follow from the site root"),
            ("maxpages", "150", "Stop after fetching this many pages per site"),
            ("placeholder", "FUZZ", "Value substituted for every query parameter"),
            ("skip_extensions", "png,jpg,jpeg,gif,svg,ico,css,js,woff,woff2,ttf,eot,mp4,mp3,pdf,zip,gz,xml,json,txt", "File extensions not worth following")
        ]
    }
});

/// `href="..."` on anchors (and any other element); fragment-only links are
/// skipped by the capture excluding '#'.
static HREF: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?i)href\s*=\s*["']([^"'\s#]+)"#).unwrap());

/// `<script src="...">` — the site's own JavaScript bundles. These aren't pages,
/// but surfacing them lets the JS-aware modules (endpoint and tracking-ID
/// extraction) read the live bundles, not just archived copies.
static SCRIPT_SRC: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)<script\b[^>]*?\bsrc\s*=\s*["']([^"'\s>]+)"#).unwrap());

/// Any script on the page, inline or loaded.
static SCRIPT: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)<script\b").unwrap());
/// A Flash movie embedded in the page.
pub(crate) static FLASH: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)(?:<embed\b|<object\b|<param\b)[^>]*\.swf\b|application/x-shockwave-flash"#)
        .unwrap()
});
/// A Java applet embedded in the page.
pub(crate) static APPLET: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)<applet\b|application/x-java-applet").unwrap());

/// A page carries at least one form.
pub(crate) static FORM: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)<form\b").unwrap());
/// A form field that takes a password — i.e. the page is a sign-in page.
pub(crate) static PASSWORD_FIELD: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)<input\b[^>]*\btype\s*=\s*["']?password"#).unwrap());
/// A form field that takes a file upload.
pub(crate) static FILE_FIELD: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)<input\b[^>]*\btype\s*=\s*["']?file"#).unwrap());

/// Identify a page by scheme, host and path only — no query or fragment, and
/// a trailing slash folded — so `/a`, `/a/`, `/a#x` and `/a?b=1` are one page
/// and a parameterised page is crawled once. Query parameters are recorded
/// separately as URL_PARAMETER.
fn page_key(u: &url::Url) -> String {
    let mut u = u.clone();
    u.set_fragment(None);
    u.set_query(None);
    let s = u.to_string();
    match s.strip_suffix('/') {
        Some(base) if u.path() != "/" => base.to_string(),
        _ => s,
    }
}

fn has_skipped_ext(path: &str, skip: &HashSet<String>) -> bool {
    let last = path.rsplit('/').next().unwrap_or(path);
    match last.rsplit_once('.') {
        Some((_, ext)) => skip.contains(&ext.to_lowercase()),
        None => false,
    }
}

#[async_trait]
impl Module for SiteMap {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        // Start once per site root, like the other web modules.
        let Ok(root) = url::Url::parse(&event.data) else {
            return Ok(());
        };
        if root.path() != "/" || root.query().is_some() {
            return Ok(());
        }
        let Some(root_host) = root.host_str().map(|h| h.to_lowercase()) else {
            return Ok(());
        };

        let depth = ctx.opt_usize("depth", 2);
        let maxpages = ctx.opt_usize("maxpages", 150).max(1);
        let skip: HashSet<String> = ctx
            .opt("skip_extensions")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();

        let placeholder = ctx.opt("placeholder").unwrap_or("FUZZ").to_string();
        let mut seen: HashSet<String> = HashSet::new();
        let mut params_seen: HashSet<String> = HashSet::new();
        let mut providers: HashSet<String> = HashSet::new();
        let mut queue: VecDeque<(url::Url, usize)> = VecDeque::new();
        seen.insert(page_key(&root));
        queue.push_back((root, 0));
        let mut fetched = 0usize;

        while let Some((page, hops)) = queue.pop_front() {
            if ctx.is_cancelled() || fetched >= maxpages {
                break;
            }
            let resp = match ctx.http.get(page.as_str()).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            fetched += 1;

            // Input surface on the page we just fetched: a form, and whether
            // it takes a password (a sign-in page) or a file upload.
            let body = &resp.body;
            if FORM.is_match(body) {
                ctx.emit("URL_FORM", page.as_str(), event).await;
                if PASSWORD_FIELD.is_match(body) {
                    ctx.emit("URL_PASSWORD", page.as_str(), event).await;
                }
                if FILE_FIELD.is_match(body) {
                    ctx.emit("URL_UPLOAD", page.as_str(), event).await;
                }
            }

            // What kind of page it is. Only pages that are HTML are typed.
            let is_html = resp
                .header("content-type")
                .is_none_or(|c| c.to_ascii_lowercase().contains("html"));
            if is_html {
                let scripted = SCRIPT.is_match(body);
                let ty = if scripted {
                    "URL_JAVASCRIPT"
                } else if !FORM.is_match(body) {
                    "URL_STATIC"
                } else {
                    ""
                };
                if !ty.is_empty() {
                    ctx.emit(ty, page.as_str(), event).await;
                }
                if FLASH.is_match(body) {
                    ctx.emit("URL_FLASH", page.as_str(), event).await;
                }
                if APPLET.is_match(body) {
                    ctx.emit("URL_JAVA_APPLET", page.as_str(), event).await;
                }
            }

            for cap in HREF.captures_iter(body) {
                // Hrefs in HTML escape `&` as `&amp;`; decode so query
                // parameters split correctly (not "amp;name").
                let href = cap[1].replace("&amp;", "&");
                let Ok(next) = page.join(&href) else {
                    continue;
                };
                if !matches!(next.scheme(), "http" | "https") {
                    continue;
                }
                let Some(host) = next.host_str() else {
                    continue;
                };
                // Stay on the target's own site, and honour scan scope.
                if !ctx.is_on_target_host(host) {
                    continue;
                }
                if !ctx.url_in_scope(next.as_str()) {
                    continue;
                }

                // A document on the target's site is worth knowing about,
                // and its properties often name people and software.
                if crate::file_meta::is_document(next.path()) {
                    let mut doc = next.clone();
                    doc.set_fragment(None);
                    if seen.insert(doc.to_string()) {
                        ctx.emit("INTERESTING_FILE", doc.to_string(), event).await;
                    }
                    continue;
                }
                // Assets (css, js, images, …) are linked but are not pages,
                // and their cache-busting queries are not real input points.
                if has_skipped_ext(next.path(), &skip) {
                    continue;
                }

                // A link that carries query parameters is an input point;
                // record it with values normalised away, deduped per path.
                if next.query().is_some() {
                    if let Some((_, Some(fuzzed), _)) =
                        archive_urls::normalise(next.as_str(), &placeholder)
                    {
                        if params_seen.insert(fuzzed.clone()) {
                            ctx.emit("URL_PARAMETER", fuzzed, event).await;
                        }
                    }
                }

                let key = page_key(&next);
                if !seen.insert(key.clone()) {
                    continue;
                }
                ctx.emit("LINKED_URL_INTERNAL", key.clone(), event).await;
                // Follow it if there is depth left and it is on the same host.
                // Enqueue the query-stripped page so each path is fetched once.
                if hops < depth && host.eq_ignore_ascii_case(&root_host) {
                    if let Ok(pg) = url::Url::parse(&key) {
                        queue.push_back((pg, hops + 1));
                    }
                }
            }

            // The page's own <script src> bundles. Emit the internal ones as
            // links (keeping their query, which cache-busts chunk versions) so
            // the JS-aware modules can read the live code — but never enqueue a
            // script as a page to crawl.
            for cap in SCRIPT_SRC.captures_iter(body) {
                let src = cap[1].replace("&amp;", "&");
                let Ok(next) = page.join(&src) else {
                    continue;
                };
                if !matches!(next.scheme(), "http" | "https") {
                    continue;
                }
                let Some(host) = next.host_str() else {
                    continue;
                };
                if !ctx.is_on_target_host(host) {
                    // Someone else serves code that runs in the target's pages.
                    let host = host.to_lowercase();
                    if providers.insert(host.clone()) {
                        ctx.emit("PROVIDER_JAVASCRIPT", host, event).await;
                    }
                    continue;
                }
                if !ctx.url_in_scope(next.as_str()) {
                    continue;
                }
                let mut u = next.clone();
                u.set_fragment(None);
                let key = u.to_string();
                if seen.insert(key.clone()) {
                    ctx.emit("LINKED_URL_INTERNAL", key, event).await;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> url::Url {
        url::Url::parse(s).unwrap()
    }

    #[test]
    fn page_key_folds_slash_query_and_fragment() {
        assert_eq!(page_key(&url("https://a.test/x/")), "https://a.test/x");
        assert_eq!(page_key(&url("https://a.test/x#y")), "https://a.test/x");
        // Root keeps its slash.
        assert_eq!(page_key(&url("https://a.test/")), "https://a.test/");
        // Query is dropped: one page per path (params recorded separately).
        assert_eq!(page_key(&url("https://a.test/x?a=1")), "https://a.test/x");
        assert_eq!(page_key(&url("https://a.test/x?a=2")), "https://a.test/x");
    }

    #[test]
    fn skipped_extensions() {
        let skip: HashSet<String> = ["png", "css", "js"].iter().map(|s| s.to_string()).collect();
        assert!(has_skipped_ext("/a/logo.png", &skip));
        assert!(has_skipped_ext("/app.min.JS", &skip));
        assert!(!has_skipped_ext("/about", &skip));
        assert!(!has_skipped_ext("/", &skip));
        assert!(!has_skipped_ext("/news.html", &skip));
    }

    #[test]
    fn form_field_detection() {
        let login = r#"<form method="post"><input type="text" name="u">
            <input Type='Password' name="p"></form>"#;
        assert!(FORM.is_match(login));
        assert!(PASSWORD_FIELD.is_match(login));
        assert!(!FILE_FIELD.is_match(login));

        let upload = r#"<form><input type="file" name="doc"></form>"#;
        assert!(FORM.is_match(upload));
        assert!(FILE_FIELD.is_match(upload));
        assert!(!PASSWORD_FIELD.is_match(upload));

        let plain = "<p>no form here</p>";
        assert!(!FORM.is_match(plain));
        assert!(!SCRIPT.is_match(plain));
        assert!(SCRIPT.is_match("<SCRIPT>x()</script>"));
        assert!(FLASH.is_match(r#"<embed src="/intro.swf" width="1">"#));
        assert!(!FLASH.is_match(r#"<a href="/about-swf">x</a>"#));
        assert!(APPLET.is_match(r#"<applet code="A.class"></applet>"#));
    }

    #[test]
    fn amp_entity_decodes_to_separate_params() {
        let href = "/login?callbackURL=x&amp;intent=y".replace("&amp;", "&");
        let next = url("https://a.test/").join(&href).unwrap();
        let (_, fuzzed, params) = archive_urls::normalise(next.as_str(), "FUZZ").unwrap();
        assert_eq!(params, vec!["callbackURL", "intent"]);
        assert!(fuzzed.unwrap().contains("intent=FUZZ"));
    }

    #[test]
    fn href_extraction() {
        let body = r##"<a href="/about">a</a> <a href='contact.html'>c</a>
            <a href="#top">skip</a> <a href="https://x.test/out">ext</a>"##;
        let got: Vec<String> = HREF.captures_iter(body).map(|c| c[1].to_string()).collect();
        assert_eq!(got, ["/about", "contact.html", "https://x.test/out"]);
    }

    #[test]
    fn script_src_extraction() {
        let body = r##"<script src="/_next/static/chunks/main-abc.js" defer></script>
            <script defer src='/_next/static/chunks/app.js?v=2'></script>
            <script>inline();</script>
            <script type="module" src="https://cdn.x.test/lib.mjs"></script>"##;
        let got: Vec<String> = SCRIPT_SRC
            .captures_iter(body)
            .map(|c| c[1].to_string())
            .collect();
        assert_eq!(
            got,
            [
                "/_next/static/chunks/main-abc.js",
                "/_next/static/chunks/app.js?v=2",
                "https://cdn.x.test/lib.mjs"
            ]
        );
    }
}
