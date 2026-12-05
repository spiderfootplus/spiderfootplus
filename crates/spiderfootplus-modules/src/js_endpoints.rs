//! Pulls URLs and API paths out of a site's JavaScript. Modern apps bake their
//! backend routes into the JS bundle (`fetch("/api/v2/users")`, base URLs, admin
//! paths); extracting them widens the mapped attack surface and feeds those URLs
//! back to the probing and exposure checks.
//!
//! It reads two kinds of script: the site's *live* JavaScript (as the crawler
//! links it), and *archived* JavaScript from web archives. Build systems rename
//! their bundles on every deploy, so a script that was live months ago is usually
//! gone from the site today — but its archived copy still holds the endpoints the
//! app shipped back then. Fetching those archived bundles recovers routes a plain
//! crawl of the current site can no longer see.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::BTreeSet;
use url::Url;

/// Quoted string literals — the candidates for URLs and paths.
static QUOTED: Lazy<Regex> = Lazy::new(|| Regex::new(r#"["'`]([^"'`\n\r ]{3,300})["'`]"#).unwrap());

/// Static assets and non-endpoints to drop.
const SKIP_EXT: [&str; 18] = [
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".woff2", ".ttf", ".eot", ".ico",
    ".map", ".mp4", ".webp", ".avif", ".scss", ".less", ".wasm",
];

fn looks_static(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    let path = low.split(['?', '#']).next().unwrap_or(&low);
    SKIP_EXT.iter().any(|e| path.ends_with(e))
}

/// Is this a plausible relative endpoint path? Starts with `/`, an alphanumeric
/// next, url-path characters only, and not a protocol-relative `//host`.
fn is_rel_path(s: &str) -> bool {
    if !s.starts_with('/') || s.starts_with("//") {
        return false;
    }
    let rest = &s[1..];
    rest.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphanumeric())
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._~:?#[]@!$&'()*+,;=%-".contains(c))
        && !s.contains("${")
        && !s.contains("{{")
}

/// Extract absolute endpoint URLs from JS text, resolving relative paths against
/// `base`. Returns a deduplicated set.
fn extract(js: &str, base: &Url) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for cap in QUOTED.captures_iter(js) {
        let s = cap.get(1).map(|m| m.as_str()).unwrap_or("").trim();
        if s.contains("${") || s.contains("{{") || looks_static(s) {
            continue;
        }
        let abs = if s.starts_with("http://") || s.starts_with("https://") {
            Url::parse(s).ok()
        } else if is_rel_path(s) {
            base.join(s).ok()
        } else {
            None
        };
        if let Some(u) = abs {
            if (u.scheme() == "http" || u.scheme() == "https") && u.host_str().is_some() {
                out.insert(u.as_str().trim_end_matches('#').to_string());
            }
        }
        if out.len() >= 2000 {
            break;
        }
    }
    out
}

#[derive(Default)]
pub struct JsEndpoints;

/// Build the web-archive URL that serves a script's *original* bytes (the `id_`
/// suffix drops the archive's own toolbar/rewrites). A far-future timestamp makes
/// the archive redirect to its most recent capture of the script.
fn archive_raw_url(wb_base: &str, original: &str) -> String {
    format!("{}/web/3000id_/{original}", wb_base.trim_end_matches('/'))
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "js_endpoints",
        summary: "Extract URLs and API paths baked into a site's JavaScript to widen the mapped attack surface",
        categories: ["Content Analysis"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["LINKED_URL_INTERNAL", "URL_JAVASCRIPT_HISTORIC"],
        produced: ["LINKED_URL_INTERNAL", "LINKED_URL_EXTERNAL"],
        options: [
            ("maxbytes", "2097152", "Only read the first this-many bytes of a script"),
            ("maxurls", "500", "Emit at most this many discovered URLs per scan"),
            ("historic", "true", "Also mine archived JavaScript recovered from web archives"),
            ("maxhistoric", "15", "Fetch at most this many archived scripts per scan (each is one web-archive request)"),
            ("wayback_base", "https://web.archive.org", "Web archive base for fetching archived scripts")
        ],
        source: "The target's own JavaScript (live and archived)"
    }
});

fn is_js(url: &str) -> bool {
    let Ok(u) = Url::parse(url) else {
        return false;
    };
    let p = u.path().to_ascii_lowercase();
    [".js", ".mjs", ".cjs", ".jsx", ".ts"]
        .iter()
        .any(|e| p.ends_with(e))
}

#[async_trait]
impl Module for JsEndpoints {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let src = event.data.trim();
        if !is_js(src) || !ctx.url_in_scope(src) {
            return Ok(());
        }
        // The original script URL is the base for resolving the relative paths
        // found inside it — even when the bytes are fetched from an archive.
        let Ok(base) = Url::parse(src) else {
            return Ok(());
        };

        // Decide where to read the bytes from. Live links are fetched from the
        // site; archived links are fetched from the web archive's raw endpoint,
        // because the live file under that name is almost always gone.
        let fetch_url = if event.event_type == "URL_JAVASCRIPT_HISTORIC" {
            if !ctx.opt_bool("historic") {
                return Ok(());
            }
            let cap = ctx.opt_usize("maxhistoric", 15);
            if !ctx.take_budget("historic", cap) {
                return Ok(());
            }
            let wb = ctx.opt("wayback_base").unwrap_or("https://web.archive.org");
            archive_raw_url(wb, src)
        } else {
            src.to_string()
        };

        // Don't fetch and mine the same script twice within a scan.
        if !ctx.first_in("fetched", src) {
            return Ok(());
        }

        let resp = match ctx.http.get_cached(&fetch_url).await {
            Ok(r) if r.status < 400 => r,
            _ => return Ok(()),
        };
        let maxbytes = ctx.opt_usize("maxbytes", 2_097_152);
        let maxurls = ctx.opt_usize("maxurls", 500);
        let body: String = resp.body.chars().take(maxbytes).collect();

        for url in extract(&body, &base) {
            if ctx.budget_used("emitted") >= maxurls {
                break;
            }
            if !ctx.first_in("url", url.clone()) {
                continue;
            }
            if !ctx.take_budget("emitted", maxurls) {
                break;
            }
            let host = Url::parse(&url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_string))
                .unwrap_or_default();
            let ty = if ctx.is_on_target_host(&host) {
                "LINKED_URL_INTERNAL"
            } else {
                "LINKED_URL_EXTERNAL"
            };
            ctx.emit(ty, url, event).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_absolute_and_relative() {
        let base = Url::parse("https://acme.test/static/app.js").unwrap();
        let js = r#"
            const API = "https://api.acme.test/v2";
            fetch("/api/v2/users?active=true");
            axios.get('/admin/settings');
            var img = "/images/logo.png";   // static, skipped
            var tpl = "/u/${id}/profile";    // template, skipped
            var ct = "application/json";     // not a path, skipped
        "#;
        let found = extract(js, &base);
        assert!(found.contains("https://api.acme.test/v2"));
        assert!(found.contains("https://acme.test/api/v2/users?active=true"));
        assert!(found.contains("https://acme.test/admin/settings"));
        assert!(!found.iter().any(|u| u.contains("logo.png")));
        assert!(!found.iter().any(|u| u.contains("${")));
        assert!(!found.iter().any(|u| u.contains("application/json")));
    }

    #[test]
    fn rel_path_validation() {
        assert!(is_rel_path("/api/v2/users"));
        assert!(is_rel_path("/admin"));
        assert!(!is_rel_path("//cdn.example.com/x"));
        assert!(!is_rel_path("api/v2"));
        assert!(!is_rel_path("/has space"));
    }

    #[test]
    fn skips_static_assets() {
        assert!(looks_static("/a/b/logo.PNG"));
        assert!(looks_static("/app.css?v=2"));
        assert!(!looks_static("/api/data.json"));
    }

    #[test]
    fn archive_url_serves_original_bytes() {
        let u = archive_raw_url(
            "https://web.archive.org",
            "https://acme.test/_next/static/chunks/app-abc123.js",
        );
        // `id_` → original un-rewritten bytes; far-future stamp → latest capture.
        assert_eq!(
            u,
            "https://web.archive.org/web/3000id_/https://acme.test/_next/static/chunks/app-abc123.js"
        );
        // a custom/base with a trailing slash must not double up
        let u2 = archive_raw_url("https://wb.local/", "https://acme.test/a.js");
        assert_eq!(u2, "https://wb.local/web/3000id_/https://acme.test/a.js");
    }

    #[test]
    fn historic_js_url_still_resolves_against_its_own_host() {
        // Endpoints inside an archived bundle must resolve to the target host,
        // not to the web archive — the base is the ORIGINAL url.
        let base = Url::parse("https://acme.test/_next/static/chunks/app.js").unwrap();
        let js = r#"fetch("/api/v3/secret");const b="https://api.acme.test/v1";"#;
        let found = extract(js, &base);
        assert!(found.contains("https://acme.test/api/v3/secret"));
        assert!(found.contains("https://api.acme.test/v1"));
        assert!(!found.iter().any(|u| u.contains("web.archive.org")));
    }
}
