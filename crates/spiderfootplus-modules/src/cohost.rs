//! The other sites on the target's addresses. A neighbour on the same
//! address shares the server's fate: its compromise can be the target's, and
//! a blocklist that lists the address lists them both.
//!
//! Asked of HackerTarget's reverse-IP lookup, which needs no key (a few
//! dozen lookups a day; your own key lifts that). An address that fronts
//! hundreds of unrelated sites is shared hosting or a CDN and its neighbours
//! say nothing, so past `max_sites` none are reported.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::BTreeSet;

pub struct Cohost;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "cohost",
        summary: "Other sites hosted on the target's addresses, from HackerTarget's reverse-IP lookup (no key needed; your key lifts the daily limit)",
        categories: ["Passive DNS"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["IP_ADDRESS"],
        produced: ["CO_HOSTED_SITE", "CO_HOSTED_SITE_DOMAIN"],
        options: [
            ("api_key", "", "HackerTarget API key; optional"),
            ("api_base", "https://api.hackertarget.com", "HackerTarget API base URL"),
            ("max_lookups", "10", "Most addresses to look up in one scan"),
            ("max_sites", "50", "An address with more sites than this is shared hosting: none are reported")
        ],
        source: "HackerTarget"
    }
});

/// The host names in a reverse-IP answer. The service reports a refusal
/// (quota, bad input) as a line of prose with HTTP 200, which is an error
/// here; "no records" is an empty answer.
pub fn parse(body: &str) -> Result<BTreeSet<String>, String> {
    let text = body.trim();
    let lower = text.to_lowercase();
    if lower.starts_with("no dns a records") || lower.starts_with("no records") {
        return Ok(BTreeSet::new());
    }
    if lower.starts_with("error") || lower.contains("api count exceeded") {
        return Err(text.lines().next().unwrap_or("").to_string());
    }
    let mut out = BTreeSet::new();
    for line in text.lines() {
        let name = line.trim().trim_end_matches('.').to_lowercase();
        let ok = name.contains('.')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
        if !ok {
            return Err(format!("unexpected answer: {}", line.trim()));
        }
        out.insert(name);
    }
    Ok(out)
}

#[async_trait]
impl Module for Cohost {
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(ip) = crate::net::public_ip(&event.data) else {
            return Ok(());
        };
        // A CDN edge fronts sites that have nothing to do with each other.
        if crate::cdn::edge_provider(ip).is_some()
            || !ctx.first_in_capped("ip", ip.to_string(), ctx.opt_usize("max_lookups", 10))
        {
            return Ok(());
        }
        let key = crate::keyed::key(ctx);
        let base = crate::keyed::base(ctx, "https://api.hackertarget.com");
        let mut url = format!("{base}/reverseiplookup/?q={ip}");
        if !key.is_empty() {
            url.push_str(&format!("&apikey={key}"));
        }
        let redact = |s: String| crate::keyed::redact(&s, key);
        let r = ctx
            .http
            .get(&url)
            .await
            .map_err(|e| anyhow::anyhow!(redact(format!("HackerTarget unreachable: {e:#}"))))?;
        if r.status == 429 {
            anyhow::bail!("HackerTarget: the daily limit of free lookups is used up");
        }
        if r.status != 200 {
            anyhow::bail!("HackerTarget returned HTTP {}", r.status);
        }
        let names =
            parse(&r.body).map_err(|e| anyhow::anyhow!(redact(format!("HackerTarget: {e}"))))?;
        let others: Vec<String> = names
            .into_iter()
            .filter(|n| !ctx.is_on_target_host(n))
            .collect();
        if others.len() > ctx.opt_usize("max_sites", 50) {
            return Ok(());
        }
        for name in others {
            if !ctx.first_in("site", name.as_str()) {
                continue;
            }
            let site = ctx.emit("CO_HOSTED_SITE", name.as_str(), event).await;
            if let Some(domain) = crate::dns_resolve::registered_domain(&name) {
                if ctx.first_in("domain", domain.as_str()) {
                    ctx.emit("CO_HOSTED_SITE_DOMAIN", domain, &site).await;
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
    fn reads_names_and_refusals() {
        let got = parse("a.example.org\nWWW.Example.net.\n\n").unwrap();
        assert_eq!(
            got.into_iter().collect::<Vec<_>>(),
            vec!["a.example.org", "www.example.net"]
        );
        assert!(parse("No DNS A records found for 192.0.2.1")
            .unwrap()
            .is_empty());
        assert!(parse("API count exceeded - Increase Quota with Membership").is_err());
        assert!(parse("error check your search parameter").is_err());
        assert!(parse("<html>blocked</html>").is_err());
    }
}
