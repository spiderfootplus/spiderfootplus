//! Technology and CMS fingerprinting for a domain via the whatcms.org API.
//! Complements the native `tech_detect` with a large external signature set —
//! CMS, framework, language, web server and more — and any social profiles the
//! service has associated with the site.
//!
//! Needs an API key: `spiderfootplus keys set cms_detect <key>`. Without one the
//! module opts out of the scan rather than failing it.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

pub struct CmsDetect;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "cms_detect",
        summary: "Detect the CMS, framework, language and server behind a site via whatcms.org",
        categories: ["Content Analysis"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["DOMAIN_NAME"],
        produced: ["SOFTWARE_USED", "WEBSERVER_TECHNOLOGY", "URL_WEB_FRAMEWORK", "SOCIAL_MEDIA", "RAW_RIR_DATA"],
        options: [
            ("api_key", "", "whatcms.org API key (spiderfootplus keys set cms_detect)"),
            ("api_base", "https://whatcms.org", "Service base URL")
        ],
        source: "https://whatcms.org"
    }
});

/// Map one detected technology to an event (type, data). Server tech and
/// frameworks get their specific types; everything else is SOFTWARE_USED.
fn tech_event(result: &Value) -> Option<(&'static str, String)> {
    let name = result.get("name")?.as_str()?.trim();
    if name.is_empty() {
        return None;
    }
    let version = result
        .get("version")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let label = match version {
        Some(v) => format!("{name} {v}"),
        None => name.to_string(),
    };
    let cats: Vec<String> = result
        .get("categories")
        .and_then(|c| c.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str())
                .map(|s| s.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let has = |needle: &str| cats.iter().any(|c| c.contains(needle));
    let ty = if has("web server") {
        "WEBSERVER_TECHNOLOGY"
    } else if has("framework") {
        "URL_WEB_FRAMEWORK"
    } else {
        "SOFTWARE_USED"
    };
    Some((ty, label))
}

/// All detected technologies as events.
fn parse_tech(v: &Value) -> Vec<(&'static str, String)> {
    v.get("results")
        .and_then(|r| r.as_array())
        .map(|arr| arr.iter().filter_map(tech_event).collect())
        .unwrap_or_default()
}

/// Social profiles from `meta.social`.
fn parse_social(v: &Value) -> Vec<String> {
    let Some(arr) = v.pointer("/meta/social").and_then(|s| s.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|s| {
            let net = s
                .get("network")
                .and_then(|x| x.as_str())
                .unwrap_or("Social");
            let url = s.get("url").and_then(|x| x.as_str())?;
            Some(format!("{net}: {url}"))
        })
        .collect()
}

#[async_trait]
impl Module for CmsDetect {
    /// The WhatCMS API is tightly rate-limited.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        if ctx.opt("api_key").unwrap_or("").is_empty() {
            anyhow::bail!("no whatcms.org API key set (spiderfootplus keys set cms_detect)");
        }
        Ok(())
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim_end_matches('.').to_lowercase();
        let key = ctx.opt("api_key").unwrap_or("");
        if key.is_empty() {
            return Ok(());
        }
        let base = ctx
            .opt("api_base")
            .filter(|s| !s.is_empty())
            .unwrap_or("https://whatcms.org")
            .trim_end_matches('/');
        let url = format!("{base}/API/Tech?key={key}&url={domain}");

        let resp = ctx
            .http
            .get(&url)
            .await
            .map_err(|e| anyhow::anyhow!("whatcms.org lookup for {domain} failed: {e}"))?;
        if resp.status >= 400 {
            anyhow::bail!("whatcms.org returned HTTP {} for {domain}", resp.status);
        }
        let v: Value = serde_json::from_str(&resp.body)
            .map_err(|e| anyhow::anyhow!("whatcms.org returned an unreadable response: {e}"))?;

        // Surface API-level errors clearly.
        if let Some(code) = v.pointer("/result/code").and_then(|c| c.as_i64()) {
            match code {
                100 | 101 => anyhow::bail!("whatcms.org rejected the API key (code {code})"),
                120 | 121 => anyhow::bail!("whatcms.org rate limit or quota reached (code {code})"),
                _ => {}
            }
        }

        let techs = parse_tech(&v);
        for (ty, data) in &techs {
            ctx.emit(ty, data.clone(), event).await;
        }
        for social in parse_social(&v) {
            ctx.emit("SOCIAL_MEDIA", social, event).await;
        }
        if !techs.is_empty() {
            let names: Vec<&str> = techs.iter().map(|(_, d)| d.as_str()).collect();
            ctx.emit(
                "RAW_RIR_DATA",
                format!("whatcms.org for {domain}: {}", names.join(", ")),
                event,
            )
            .await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample() -> Value {
        json!({
            "result": {"code": 200, "msg": "Success"},
            "results": [
                {"name": "WordPress", "version": "6.1", "categories": ["CMS", "Blog"]},
                {"name": "Nginx", "version": "1.18", "categories": ["Web Servers"]},
                {"name": "React", "categories": ["JavaScript Frameworks", "Framework"]},
                {"name": "PHP", "version": "8.1", "categories": ["Programming Languages"]}
            ],
            "meta": {"social": [
                {"network": "Twitter", "url": "https://twitter.com/acme", "profile": "acme"}
            ]}
        })
    }

    #[test]
    fn maps_categories_to_types() {
        let techs = parse_tech(&sample());
        assert!(techs.contains(&("SOFTWARE_USED", "WordPress 6.1".to_string())));
        assert!(techs.contains(&("WEBSERVER_TECHNOLOGY", "Nginx 1.18".to_string())));
        assert!(techs.contains(&("URL_WEB_FRAMEWORK", "React".to_string())));
        assert!(techs.contains(&("SOFTWARE_USED", "PHP 8.1".to_string())));
    }

    #[test]
    fn extracts_social() {
        let social = parse_social(&sample());
        assert_eq!(
            social,
            vec!["Twitter: https://twitter.com/acme".to_string()]
        );
    }

    #[test]
    fn empty_when_no_results() {
        assert!(parse_tech(&json!({"result": {"code": 100}})).is_empty());
        assert!(parse_social(&json!({"result": {"code": 100}})).is_empty());
    }
}
