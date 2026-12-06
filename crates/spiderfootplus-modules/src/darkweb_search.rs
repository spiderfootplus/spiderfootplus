//! Mentions of the target on Tor hidden services, from the Ahmia search
//! index. The index is read over the ordinary web: no hidden service is
//! contacted and Tor is not needed.
//!
//! The value is searched as an exact phrase. A result is a page whose indexed
//! text Ahmia matched; the page itself is not fetched, so the mention is
//! Ahmia's word, and each result says so.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

pub struct DarkwebSearch;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "darkweb_search",
        summary: "Mentions of the target's domain, e-mail addresses or name on Tor hidden services, from the Ahmia search index (read over the ordinary web)",
        categories: ["Search Engines"],
        use_cases: [UseCase::Passive, UseCase::Investigate],
        flags: [],
        watched: ["DOMAIN_NAME", "EMAILADDR", "HUMAN_NAME", "USERNAME"],
        produced: ["DARKNET_MENTION_URL", "DARKNET_MENTION_CONTENT"],
        options: [
            ("base", "https://ahmia.fi", "Ahmia base URL"),
            ("max_results", "20", "Most mentions to report per searched value"),
            ("max_searches", "10", "Stop after this many searches")
        ],
        source: "Ahmia"
    }
});

static TOKEN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"<input[^>]*type="hidden"[^>]*name="([0-9a-zA-Z_]+)"[^>]*value="([^"]*)""#)
        .unwrap()
});
static RESULT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?s)<li class="result">.*?redirect_url=([^"]+)"[^>]*>(.*?)</a>.*?<p>(.*?)</p>"#)
        .unwrap()
});
static TAG: Lazy<Regex> = Lazy::new(|| Regex::new(r"<[^>]+>").unwrap());

/// The hidden field Ahmia's search form carries; a search without it gets
/// an empty page.
pub fn form_token(home: &str) -> Option<(String, String)> {
    TOKEN
        .captures(home)
        .map(|c| (c[1].to_string(), c[2].to_string()))
}

fn clean(s: &str) -> String {
    TAG.replace_all(s, " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// (onion URL, title, summary) of each result on a hidden service.
pub fn parse_results(page: &str) -> Vec<(String, String, String)> {
    RESULT
        .captures_iter(page)
        .filter_map(|c| {
            let url = c[1].trim().to_string();
            let (title, summary) = (clean(&c[2]), clean(&c[3]));
            let host = url::Url::parse(&url).ok()?.host_str()?.to_string();
            host.ends_with(".onion").then_some((url, title, summary))
        })
        .collect()
}

#[async_trait]
impl Module for DarkwebSearch {
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let value = event.data.trim();
        // A domain or address found along the way that is not the target's is not searched.
        let relevant = match event.event_type.as_str() {
            "DOMAIN_NAME" => ctx.is_on_target_host(value),
            "EMAILADDR" => {
                value
                    .rsplit_once('@')
                    .is_some_and(|(_, d)| ctx.is_on_target_host(d))
                    || value.eq_ignore_ascii_case(&ctx.target.value)
            }
            _ => value.eq_ignore_ascii_case(&ctx.target.value),
        };
        if !relevant
            || value.len() < 4
            || !ctx.first_in_capped("q", value.to_lowercase(), ctx.opt_usize("max_searches", 10))
        {
            return Ok(());
        }
        let base = ctx
            .opt("base")
            .unwrap_or("https://ahmia.fi")
            .trim_end_matches('/');
        let Some(home) =
            crate::source_answer("Ahmia", ctx.http.get_cached(&format!("{base}/")).await)?
        else {
            return Ok(());
        };
        let Some((name, token)) = form_token(&home.body) else {
            anyhow::bail!("Ahmia's search form has changed: no form token found");
        };
        let q: String =
            url::form_urlencoded::byte_serialize(format!("\"{value}\"").as_bytes()).collect();
        let url = format!("{base}/search/?q={q}&{name}={token}");
        let Some(r) = crate::source_answer("Ahmia", ctx.http.get(&url).await)? else {
            return Ok(());
        };
        for (link, title, summary) in parse_results(&r.body)
            .into_iter()
            .take(ctx.opt_usize("max_results", 20))
        {
            if !ctx.first_in("url", link.clone()) {
                continue;
            }
            let ev = ctx.emit("DARKNET_MENTION_URL", link, event).await;
            ctx.emit(
                "DARKNET_MENTION_CONTENT",
                format!("{title} — {summary} (matched by Ahmia for \"{value}\"; page not fetched)"),
                &ev,
            )
            .await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_form_token() {
        let home = r#"<form id="searchForm" action="/search/" method="get">
            <input id="id_q" type="search" name="q" title="q">
            <input type="hidden" name="18426c" value="6bdc31">"#;
        assert_eq!(
            form_token(home),
            Some(("18426c".to_string(), "6bdc31".to_string()))
        );
        assert_eq!(form_token("<form></form>"), None);
    }

    #[test]
    fn reads_results_on_hidden_services_only() {
        let page = r#"
          <li class="result"><h4><a
              href="/search/redirect?search_term=x&redirect_url=http://abcdefghijklmnop.onion/leak.html">
              Dump of <b>example.com</b> users </a></h4>
            <p>accounts from example.com, 2024</p><cite>abcdefghijklmnop.onion</cite></li>
          <li class="result"><h4><a
              href="/search/redirect?search_term=x&redirect_url=http://clearweb.example/">
              Unrelated market </a></h4>
            <p>nothing to see</p><cite>zzzzzzzzzzzzzzzz.onion</cite></li>"#;
        let got = parse_results(page);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "http://abcdefghijklmnop.onion/leak.html");
        assert_eq!(got[0].1, "Dump of example.com users");
    }
}
