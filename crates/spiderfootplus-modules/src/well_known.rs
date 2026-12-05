//! Well-known files on a web host: robots.txt, sitemap, security.txt,
//! humans.txt. Cheap, and robots/sitemaps hand over URL lists for free.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

pub struct WellKnown;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "well_known",
        summary: "robots.txt, sitemaps, security.txt and humans.txt on each web host",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["LINKED_URL_INTERNAL"],
        produced: ["WEB_ROBOTS", "WEB_SITEMAP", "SECURITY_POLICY", "LINKED_URL_INTERNAL", "INTERESTING_FILE", "EMAILADDR"],
        options: [("maxsitemapurls", "500", "Max URLs to take from sitemaps per host")]
    }
});

static LOC: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?i)<loc>\s*([^<\s]+)\s*</loc>").unwrap());
static MAIL: Lazy<Regex> = Lazy::new(|| Regex::new(r#"(?i)mailto:([^\s<>"']+)"#).unwrap());

#[async_trait]
impl Module for WellKnown {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        // Only act on site roots so we hit each host once.
        let Ok(u) = url::Url::parse(&event.data) else {
            return Ok(());
        };
        if u.path() != "/" || u.query().is_some() {
            return Ok(());
        }
        let base = format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default());
        let base = match u.port() {
            Some(p) => format!("{base}:{p}"),
            None => base,
        };

        // robots.txt
        if let Ok(r) = ctx.http.get(&format!("{base}/robots.txt")).await {
            if r.status == 200 && !r.body.trim_start().starts_with('<') {
                ctx.emit(
                    "WEB_ROBOTS",
                    r.body.chars().take(20_000).collect::<String>(),
                    event,
                )
                .await;
                for line in r.body.lines() {
                    let l = line.trim();
                    if let Some(sm) = l
                        .strip_prefix("Sitemap:")
                        .or_else(|| l.strip_prefix("sitemap:"))
                    {
                        self.sitemap(sm.trim(), event, ctx).await;
                    } else if let Some(p) = l
                        .strip_prefix("Disallow:")
                        .or_else(|| l.strip_prefix("Allow:"))
                    {
                        let p = p.trim();
                        if p.len() > 1 && !p.contains('*') && !p.contains('$') {
                            ctx.emit(
                                "LINKED_URL_INTERNAL",
                                norm_url(&format!("{base}{p}")),
                                event,
                            )
                            .await;
                        }
                    }
                }
            }
        }
        self.sitemap(&format!("{base}/sitemap.xml"), event, ctx)
            .await;

        // security.txt
        for path in ["/.well-known/security.txt", "/security.txt"] {
            if let Ok(r) = ctx.http.get(&format!("{base}{path}")).await {
                if r.status == 200 && r.body.to_lowercase().contains("contact:") {
                    ctx.emit(
                        "SECURITY_POLICY",
                        r.body.chars().take(10_000).collect::<String>(),
                        event,
                    )
                    .await;
                    for m in MAIL.captures_iter(&r.body) {
                        ctx.emit("EMAILADDR", m[1].to_lowercase(), event).await;
                    }
                    break;
                }
            }
        }
        if let Ok(r) = ctx.http.get(&format!("{base}/humans.txt")).await {
            if r.status == 200 && !r.body.trim_start().starts_with('<') {
                ctx.emit("INTERESTING_FILE", format!("{base}/humans.txt"), event)
                    .await;
            }
        }
        Ok(())
    }
}

impl WellKnown {
    async fn sitemap(&self, url: &str, event: &Event, ctx: &ModuleCtx) {
        let Ok(r) = ctx.http.get(url).await else {
            return;
        };
        if r.status != 200 || !r.body.contains("<loc>") {
            return;
        }
        ctx.emit("WEB_SITEMAP", url, event).await;
        let max = ctx.opt_usize("maxsitemapurls", 500);
        let mut n = 0;
        for c in LOC.captures_iter(&r.body) {
            let loc = c[1].trim().to_string();
            if loc.ends_with(".xml") || loc.ends_with(".xml.gz") {
                // Sitemap index: one level down only.
                if let Ok(sub) = ctx.http.get(&loc).await {
                    for c2 in LOC.captures_iter(&sub.body) {
                        n += 1;
                        if n > max {
                            return;
                        }
                        ctx.emit("LINKED_URL_INTERNAL", norm_url(c2[1].trim()), event)
                            .await;
                    }
                }
                continue;
            }
            n += 1;
            if n > max {
                return;
            }
            ctx.emit("LINKED_URL_INTERNAL", norm_url(&loc), event).await;
        }
    }
}

/// `/docs` and `/docs/` are the same page on almost every site; emitting both
/// doubles the URL list for nothing. Drop a trailing slash on non-root paths
/// and let the event bus de-duplicate the rest.
fn norm_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut u) => {
            let path = u.path().to_string();
            if path.len() > 1 && path.ends_with('/') {
                u.set_path(path.trim_end_matches('/'));
            }
            u.to_string()
        }
        Err(_) => raw.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::norm_url;

    #[test]
    fn trailing_slash_is_dropped_except_root() {
        assert_eq!(norm_url("https://a.com/docs/"), "https://a.com/docs");
        assert_eq!(norm_url("https://a.com/docs"), "https://a.com/docs");
        assert_eq!(norm_url("https://a.com/"), "https://a.com/");
        assert_eq!(norm_url("https://a.com"), "https://a.com/");
        assert_eq!(norm_url("https://a.com/a/b/?q=1"), "https://a.com/a/b?q=1");
    }
}
