//! HTTP probe: fetch the root page over https then http, record status,
//! headers, server banner and title. Covers the useful parts of
//! `sfp_spider`'s first hop and `sfp_webserver`/`sfp_webframework`.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

pub struct HttpProbe;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "http_probe",
        summary: "Fetch each hostname over HTTPS/HTTP and record server headers, title and technology hints",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["INTERNET_NAME"],
        produced: ["LINKED_URL_INTERNAL", "WEBSERVER_BANNER", "WEBSERVER_HTTPHEADERS", "WEBSERVER_TECHNOLOGY", "HTTP_CODE", "TARGET_WEB_CONTENT", "URL_WEB_FRAMEWORK", "TARGET_WEB_COOKIE"],
        options: [
            ("storecontent", "false", "Store the fetched page body as TARGET_WEB_CONTENT"),
            ("maxbytes", "262144", "Max body bytes to keep")
        ]
    }
});

static TITLE: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap());
pub(crate) static GENERATOR: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?i)<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)"#).unwrap()
});

#[async_trait]
impl Module for HttpProbe {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let host = event.data.trim_end_matches('.');
        for scheme in ["https", "http"] {
            let url = format!("{scheme}://{host}/");
            let resp = match ctx.http.get_cached(&url).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            ctx.emit("LINKED_URL_INTERNAL", &resp.final_url, event)
                .await;
            ctx.emit("HTTP_CODE", resp.status.to_string(), event).await;
            if let Some(s) = resp.header("server") {
                ctx.emit("WEBSERVER_BANNER", s, event).await;
            }
            for (k, v) in &resp.headers {
                if k.eq_ignore_ascii_case("set-cookie") {
                    // Keep the cookie name and its attributes (Path, HttpOnly,
                    // Secure, SameSite…) but drop the value, so posture checks
                    // can see the flags without storing the secret token.
                    let (first, rest) = v.split_once(';').unwrap_or((v.as_str(), ""));
                    let name = first.split('=').next().unwrap_or(first).trim();
                    let label = if rest.is_empty() {
                        name.to_string()
                    } else {
                        format!("{name};{rest}")
                    };
                    ctx.emit("TARGET_WEB_COOKIE", label, event).await;
                }
            }
            if let Some(p) = resp.header("x-powered-by") {
                ctx.emit("WEBSERVER_TECHNOLOGY", p, event).await;
            }
            let hdrs: Vec<String> = resp
                .headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect();
            ctx.emit("WEBSERVER_HTTPHEADERS", hdrs.join("\n"), event)
                .await;
            if let Some(c) = GENERATOR.captures(&resp.body) {
                ctx.emit("URL_WEB_FRAMEWORK", c[1].trim(), event).await;
            }
            if let Some(c) = TITLE.captures(&resp.body) {
                let title = c[1].split_whitespace().collect::<Vec<_>>().join(" ");
                if !title.is_empty() {
                    ctx.emit("WEBSERVER_TECHNOLOGY", format!("title: {title}"), event)
                        .await;
                }
            }
            if ctx.opt_bool("storecontent") {
                let max = ctx.opt_usize("maxbytes", 262_144);
                let body: String = resp.body.chars().take(max).collect();
                ctx.emit("TARGET_WEB_CONTENT", body, event).await;
            }
            break; // https worked; no need for http
        }
        Ok(())
    }
}
