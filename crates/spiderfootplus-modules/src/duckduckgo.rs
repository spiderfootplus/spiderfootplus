//! What the domain's owner is, in a sentence: the DuckDuckGo Instant Answer
//! for the organisation behind the target domain (usually a Wikipedia
//! abstract) and the topics it is filed under.
//!
//! An answer is used only when it names the target's domain as the subject's
//! official site. A search for a domain's first label ("apple", "delta")
//! otherwise returns whatever is most famous under that word.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

pub struct DuckDuckGo;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "duckduckgo",
        summary: "A description of the organisation behind the target domain and the topics it is filed under, from DuckDuckGo Instant Answers (no key)",
        categories: ["Search Engines"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["DOMAIN_NAME"],
        produced: ["DESCRIPTION_ABSTRACT", "DESCRIPTION_CATEGORY"],
        options: [
            ("api_base", "https://api.duckduckgo.com", "DuckDuckGo Instant Answer API base URL"),
            ("max_categories", "10", "Most topics to report")
        ],
        source: "DuckDuckGo"
    }
});

/// (abstract, topics) of an answer, when it is about `domain`.
pub fn parse(v: &Value, domain: &str) -> Option<(String, Vec<String>)> {
    let official = v.get("OfficialDomain").and_then(Value::as_str)?;
    let official = official.trim().trim_start_matches("www.").to_lowercase();
    if official != domain {
        return None;
    }
    let text = v
        .get("AbstractText")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|t| !t.is_empty())?;
    let topics = v
        .get("RelatedTopics")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter(|t| {
                    t.get("FirstURL")
                        .and_then(Value::as_str)
                        .is_some_and(|u| u.contains("duckduckgo.com/c/"))
                })
                .filter_map(|t| t.get("Text").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    Some((text.to_string(), topics))
}

#[async_trait]
impl Module for DuckDuckGo {
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim().trim_end_matches('.').to_lowercase();
        if !ctx.is_on_target_host(&domain) || !ctx.first_time(domain.clone()) {
            return Ok(());
        }
        let Some(label) = domain.split('.').next().filter(|l| l.len() >= 3) else {
            return Ok(());
        };
        let base = ctx
            .opt("api_base")
            .unwrap_or("https://api.duckduckgo.com")
            .trim_end_matches('/');
        let url = format!("{base}/?q={label}&format=json&no_html=1&skip_disambig=1");
        let Some(r) = crate::source_answer("DuckDuckGo", ctx.http.get(&url).await)? else {
            return Ok(());
        };
        let v: Value = serde_json::from_str(&r.body)
            .map_err(|_| anyhow::anyhow!("DuckDuckGo gave an answer that is not JSON"))?;
        let Some((text, topics)) = parse(&v, &domain) else {
            return Ok(());
        };
        ctx.emit("DESCRIPTION_ABSTRACT", text, event).await;
        for t in topics.into_iter().take(ctx.opt_usize("max_categories", 10)) {
            ctx.emit("DESCRIPTION_CATEGORY", t, event).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_about_another_site_is_not_used() {
        let v: Value = serde_json::from_str(
            r#"{"AbstractText":"Cloudflare, Inc., is a company.","OfficialDomain":"cloudflare.com",
                "RelatedTopics":[{"FirstURL":"https://duckduckgo.com/c/Reverse_proxy","Text":"Reverse proxy"},
                                 {"FirstURL":"https://duckduckgo.com/Akamai","Text":"Akamai"}]}"#,
        )
        .unwrap();
        assert_eq!(
            parse(&v, "cloudflare.com"),
            Some((
                "Cloudflare, Inc., is a company.".to_string(),
                vec!["Reverse proxy".to_string()]
            ))
        );
        assert_eq!(parse(&v, "cloudflare.net"), None);
        let empty: Value =
            serde_json::from_str(r#"{"AbstractText":"","OfficialDomain":""}"#).unwrap();
        assert_eq!(parse(&empty, "example.com"), None);
    }
}
