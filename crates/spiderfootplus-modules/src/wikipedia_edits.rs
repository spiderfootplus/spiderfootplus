//! Wikipedia edits made from the target's addresses, or by the target's
//! username. An edit made without signing in was recorded under the editor's
//! IP address, so an organisation's addresses show which articles its people
//! edited: their own, a competitor's, a politician's.
//!
//! Wikipedia stopped showing the address of new signed-out edits in late
//! 2025 (they appear under a temporary account), so for addresses this is a
//! record of the years before that.
//!
//! Addresses are looked up only when they are the target's own (an IP or
//! netblock scan, or the addresses a domain resolves to, CDN edges left
//! out); a username only when it is the scan's target.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, TargetKind, UseCase};

pub struct WikipediaEdits;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "wikipedia_edits",
        summary: "Wikipedia articles edited from the target's addresses or by the target username (Wikipedia's public API, no key)",
        categories: ["Secondary Networks"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["IP_ADDRESS", "IPV6_ADDRESS", "USERNAME"],
        produced: ["WIKIPEDIA_PAGE_EDIT"],
        options: [
            ("api_base", "https://en.wikipedia.org", "Wikipedia base URL (another language's edition works too)"),
            ("max_lookups", "40", "Most addresses or usernames to look up in one scan"),
            ("max_edits", "25", "Most edits to report for one address or username")
        ],
        source: "Wikipedia"
    }
});

/// (article title, time of the newest edit, number of edits) per article,
/// newest first, from a `usercontribs` answer.
pub fn parse(v: &Value) -> Vec<(String, String, usize)> {
    let mut out: Vec<(String, String, usize)> = Vec::new();
    let edits = v
        .get("query")
        .and_then(|q| q.get("usercontribs"))
        .and_then(Value::as_array);
    for e in edits.into_iter().flatten() {
        let (Some(title), Some(at)) = (
            e.get("title").and_then(Value::as_str),
            e.get("timestamp").and_then(Value::as_str),
        ) else {
            continue;
        };
        match out.iter_mut().find(|(t, _, _)| t == title) {
            Some(seen) => seen.2 += 1,
            None => out.push((title.to_string(), at.to_string(), 1)),
        }
    }
    out
}

#[async_trait]
impl Module for WikipediaEdits {
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let who = event.data.trim();
        if event.event_type == "USERNAME" {
            if ctx.target.kind != TargetKind::Username
                || !who.eq_ignore_ascii_case(&ctx.target.value)
            {
                return Ok(());
            }
        } else {
            let Some(ip) = crate::net::public_ip(who) else {
                return Ok(());
            };
            if crate::cdn::edge_provider(ip).is_some() {
                return Ok(());
            }
        }
        if !ctx.first_in_capped("who", who.to_lowercase(), ctx.opt_usize("max_lookups", 40)) {
            return Ok(());
        }
        let base = ctx
            .opt("api_base")
            .unwrap_or("https://en.wikipedia.org")
            .trim_end_matches('/');
        let user: String = url::form_urlencoded::byte_serialize(who.as_bytes()).collect();
        let url = format!(
            "{base}/w/api.php?action=query&list=usercontribs&ucuser={user}&uclimit=100&ucprop=title%7Ctimestamp&format=json"
        );
        let Some(r) = crate::source_answer("Wikipedia", ctx.http.get(&url).await)? else {
            return Ok(());
        };
        let v: Value = serde_json::from_str(&r.body)
            .map_err(|_| anyhow::anyhow!("Wikipedia gave an answer that is not JSON"))?;
        if let Some(e) = v
            .get("error")
            .and_then(|e| e.get("info"))
            .and_then(Value::as_str)
        {
            // "baduser": the name is not one Wikipedia allows. Not a failure.
            if v["error"]["code"]
                .as_str()
                .is_some_and(|c| c.starts_with("baduser"))
            {
                return Ok(());
            }
            anyhow::bail!("Wikipedia: {e}");
        }
        let host = base
            .trim_start_matches("https://")
            .trim_start_matches("http://");
        for (title, at, n) in parse(&v).into_iter().take(ctx.opt_usize("max_edits", 25)) {
            let page: String =
                url::form_urlencoded::byte_serialize(title.replace(' ', "_").as_bytes()).collect();
            ctx.emit(
                "WIKIPEDIA_PAGE_EDIT",
                format!(
                    "{title}: {n} edit{} by {who}, the latest on {at}\nhttps://{host}/wiki/{page}",
                    if n == 1 { "" } else { "s" }
                ),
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

    #[test]
    fn groups_edits_by_article() {
        let v: Value = serde_json::from_str(
            r#"{"query":{"usercontribs":[
              {"title":"Example Corp","timestamp":"2019-03-02T10:00:00Z"},
              {"title":"Rival Inc","timestamp":"2019-03-01T09:00:00Z"},
              {"title":"Example Corp","timestamp":"2018-01-01T00:00:00Z"},
              {"pageid":3}]}}"#,
        )
        .unwrap();
        assert_eq!(
            parse(&v),
            vec![
                (
                    "Example Corp".to_string(),
                    "2019-03-02T10:00:00Z".to_string(),
                    2
                ),
                (
                    "Rival Inc".to_string(),
                    "2019-03-01T09:00:00Z".to_string(),
                    1
                ),
            ]
        );
        assert!(parse(&serde_json::json!({"batchcomplete": ""})).is_empty());
    }
}
