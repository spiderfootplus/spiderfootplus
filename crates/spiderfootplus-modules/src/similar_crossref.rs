//! Does a look-alike domain point back at the target? `typosquat` finds
//! registered domains whose names resemble the target's. Most are parked or
//! unrelated. One whose page names the target's domain is different: it is
//! either the same owner's or an imitation.
//!
//! One request goes to each look-alike's front page. Nothing is sent to the
//! target.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

pub struct SimilarCrossref;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "similar_crossref",
        summary: "Checks whether each registered look-alike domain serves a page that names the target's domain (same owner, or an imitation)",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["SIMILARDOMAIN"],
        produced: ["AFFILIATE_INTERNET_NAME"],
        options: [
            ("max_domains", "40", "Stop after this many look-alike domains"),
            ("maxbytes", "524288", "Only read the first this-many bytes of a page")
        ],
        source: "The look-alike domains' own front pages"
    }
});

/// True when `page` names `target` as a host: the domain itself or a
/// sub-domain of it, not a longer name that merely contains it
/// (`notexample.com`, `example.com.evil.test`).
pub fn mentions(page: &str, target: &str) -> bool {
    let page = page.to_lowercase();
    let target = target.to_lowercase();
    let host_char = |c: char| c.is_ascii_alphanumeric() || c == '-';
    let mut from = 0;
    while let Some(i) = page[from..].find(&target) {
        let start = from + i;
        let end = start + target.len();
        let before = page[..start].chars().next_back();
        let mut after = page[end..].chars();
        let ok_before = match before {
            None => true,
            Some('.') => true, // a sub-domain of the target
            Some(c) => !host_char(c),
        };
        let ok_after = match (after.next(), after.next()) {
            (None, _) => true,
            // "example.com." ends a sentence; "example.com.evil" does not.
            (Some('.'), Some(c)) => !host_char(c),
            (Some('.'), None) => true,
            (Some(c), _) => !host_char(c),
        };
        if ok_before && ok_after {
            return true;
        }
        from = end;
    }
    false
}

#[async_trait]
impl Module for SimilarCrossref {
    fn concurrency(&self) -> usize {
        4
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim().trim_end_matches('.').to_lowercase();
        let target = ctx.target.value.to_lowercase();
        if domain.is_empty()
            || !target.contains('.')
            || ctx.is_on_target_host(&domain)
            || !ctx.first_in_capped("domain", domain.as_str(), ctx.opt_usize("max_domains", 40))
        {
            return Ok(());
        }
        let maxbytes = ctx.opt_usize("maxbytes", 524_288);
        for scheme in ["https", "http"] {
            let Ok(r) = ctx.http.get(&format!("{scheme}://{domain}/")).await else {
                continue;
            };
            // A look-alike that only redirects to the target says the same thing.
            let landed_on_target = url::Url::parse(&r.final_url)
                .ok()
                .and_then(|u| u.host_str().map(|h| ctx.is_on_target_host(h)))
                .unwrap_or(false);
            let body: String = r.body.chars().take(maxbytes).collect();
            if landed_on_target || mentions(&body, &target) {
                ctx.emit("AFFILIATE_INTERNET_NAME", domain.clone(), event)
                    .await;
            }
            break;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mention_is_the_domain_as_a_host() {
        assert!(mentions(
            r#"<a href="https://example.com/login">"#,
            "example.com"
        ));
        assert!(mentions("Visit www.Example.com.", "example.com"));
        assert!(mentions("mail to support@example.com", "example.com"));
        assert!(!mentions("https://notexample.com/", "example.com"));
        assert!(!mentions("https://example.com.evil.test/", "example.com"));
        assert!(!mentions("https://example.community/", "example.com"));
        assert!(!mentions("nothing here", "example.com"));
    }
}
