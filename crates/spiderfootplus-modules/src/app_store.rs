//! The target's mobile apps. An app is part of an organisation's attack
//! surface that no DNS record points to: it talks to APIs, embeds keys and
//! is published under a developer account.
//!
//! Apple's public search API is asked for the domain written backwards
//! (`com.example`), the convention for an app's bundle identifier. An app
//! counts only when its identifier is under that prefix or its developer's
//! website is on the target's domain; a text search alone returns strangers.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, TargetKind, UseCase};

pub struct AppStore;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "app_store",
        summary: "iOS apps published by the target: bundle identifiers under its domain, or a developer site on it (Apple's public search API, no key)",
        categories: ["Search Engines"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["DOMAIN_NAME"],
        produced: ["APPSTORE_ENTRY", "AFFILIATE_INTERNET_NAME"],
        options: [
            ("api_base", "https://itunes.apple.com", "Apple search API base URL"),
            ("max_apps", "25", "Most apps to report")
        ],
        source: "Apple App Store"
    }
});

/// `example.co.uk` as a bundle-identifier prefix: `uk.co.example`.
pub fn reversed(domain: &str) -> String {
    domain
        .trim_end_matches('.')
        .to_lowercase()
        .split('.')
        .rev()
        .collect::<Vec<_>>()
        .join(".")
}

pub struct App {
    pub name: String,
    pub bundle: String,
    pub link: String,
    pub seller: String,
    /// Host of the developer's website, when it gives one.
    pub site: Option<String>,
}

pub fn parse(v: &Value) -> Vec<App> {
    let text = |r: &Value, k: &str| {
        r.get(k)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    v.get("results")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|r| r.get("bundleId").is_some_and(Value::is_string))
                .map(|r| App {
                    name: text(r, "trackName"),
                    bundle: text(r, "bundleId"),
                    link: text(r, "trackViewUrl")
                        .split('?')
                        .next()
                        .unwrap_or_default()
                        .to_string(),
                    seller: text(r, "sellerName"),
                    site: url::Url::parse(&text(r, "sellerUrl"))
                        .ok()
                        .and_then(|u| u.host_str().map(str::to_lowercase)),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// True when `bundle` is `prefix` or lies under it (`com.example.app`, not
/// `com.examplestore`).
pub fn under(bundle: &str, prefix: &str) -> bool {
    let b = bundle.to_lowercase();
    b == prefix || b.starts_with(&format!("{prefix}."))
}

#[async_trait]
impl Module for AppStore {
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim().trim_end_matches('.').to_lowercase();
        // The scan's own domain only: a related domain found along the way
        // is someone else's until shown otherwise.
        if ctx.target.kind != TargetKind::Domain
            || domain != ctx.target.value.to_lowercase()
            || !ctx.first_time(domain.as_str())
        {
            return Ok(());
        }
        let prefix = reversed(&domain);
        let base = ctx
            .opt("api_base")
            .unwrap_or("https://itunes.apple.com")
            .trim_end_matches('/');
        let url = format!("{base}/search?term={prefix}&entity=software&limit=100");
        let Some(r) = crate::source_answer("Apple App Store", ctx.http.get(&url).await)? else {
            return Ok(());
        };
        let v: Value = serde_json::from_str(&r.body)
            .map_err(|_| anyhow::anyhow!("the App Store gave an answer that is not JSON"))?;
        let max = ctx.opt_usize("max_apps", 25);
        let mut reported = 0;
        for app in parse(&v) {
            let by_site = app
                .site
                .as_deref()
                .is_some_and(|h| ctx.is_on_target_host(h));
            if !(under(&app.bundle, &prefix) || by_site)
                || !ctx.first_in("app", app.bundle.as_str())
            {
                continue;
            }
            if reported >= max {
                break;
            }
            reported += 1;
            let entry = ctx
                .emit(
                    "APPSTORE_ENTRY",
                    format!(
                        "{} ({}) by {}\n{}",
                        app.name, app.bundle, app.seller, app.link
                    ),
                    event,
                )
                .await;
            // A developer site off the target's domain is a related host.
            if let Some(site) = app.site.filter(|h| !ctx.is_on_target_host(h)) {
                if ctx.first_in("site", site.as_str()) {
                    ctx.emit("AFFILIATE_INTERNET_NAME", site, &entry).await;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverses_a_domain() {
        assert_eq!(reversed("example.com"), "com.example");
        assert_eq!(reversed("Shop.Example.co.uk."), "uk.co.example.shop");
    }

    #[test]
    fn a_bundle_is_under_the_prefix_or_it_is_not() {
        assert!(under("com.example.App", "com.example"));
        assert!(under("com.example", "com.example"));
        assert!(!under("com.examplestore.app", "com.example"));
        assert!(!under("org.example.app", "com.example"));
    }

    #[test]
    fn reads_search_results() {
        let v: Value = serde_json::from_str(
            r#"{"resultCount":2,"results":[
              {"trackName":"Example","bundleId":"com.example.app","sellerName":"Example Inc.",
               "trackViewUrl":"https://apps.apple.com/us/app/example/id1?uo=4","sellerUrl":"https://www.Example.com/apps"},
              {"trackName":"No bundle"}]}"#,
        )
        .unwrap();
        let apps = parse(&v);
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0].link, "https://apps.apple.com/us/app/example/id1");
        assert_eq!(apps[0].site.as_deref(), Some("www.example.com"));
    }
}
