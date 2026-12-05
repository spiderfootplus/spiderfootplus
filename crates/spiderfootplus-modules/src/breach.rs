//! Checks the e-mail addresses discovered for the target against Have I Been
//! Pwned's breach database, so a scan can say which of an organisation's addresses
//! have turned up in known data breaches.
//!
//! Needs an HIBP API key (the breach endpoint is paid); without one the module
//! opts out cleanly, like the other keyed modules. It only reads breach membership
//! — it never retrieves passwords or breach contents.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

/// Percent-encode the characters an e-mail can carry that matter in a URL path.
fn encode_email(e: &str) -> String {
    let mut s = String::with_capacity(e.len() + 4);
    for c in e.chars() {
        match c {
            '@' => s.push_str("%40"),
            '+' => s.push_str("%2B"),
            ' ' => s.push_str("%20"),
            '/' => s.push_str("%2F"),
            '#' => s.push_str("%23"),
            '?' => s.push_str("%3F"),
            '&' => s.push_str("%26"),
            _ => s.push(c),
        }
    }
    s
}

/// Pull breach names out of the HIBP breachedaccount response
/// (`[{"Name":"Adobe"}, …]` with truncateResponse=true).
fn breach_names(body: &str) -> Vec<String> {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    v.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.get("Name").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Default)]
pub struct Breach;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "breach",
        summary: "Check the target's e-mail addresses against the Have I Been Pwned breach database",
        categories: ["Leaks, Dumps and Breaches"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["EMAILADDR", "EMAILADDR_GENERIC"],
        produced: ["EMAILADDR_COMPROMISED"],
        options: [
            ("api_key", "", "Have I Been Pwned API key (spiderfootplus keys set breach)"),
            ("api_base", "https://haveibeenpwned.com", "HIBP API base URL"),
            ("delay_ms", "1600", "Pause between lookups to respect the HIBP rate limit")
        ],
        source: "Have I Been Pwned"
    }
});

#[async_trait]
impl Module for Breach {
    /// Have I Been Pwned allows about one request a second per key.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        if ctx.opt("api_key").unwrap_or("").is_empty() {
            anyhow::bail!("no Have I Been Pwned API key set (spiderfootplus keys set breach)");
        }
        Ok(())
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let email = event.data.trim().to_ascii_lowercase();
        if !email.contains('@') {
            return Ok(());
        }
        if !ctx.first_time(email.clone()) {
            return Ok(());
        }
        let key = ctx.opt("api_key").unwrap_or("");
        if key.is_empty() {
            return Ok(());
        }
        let base = ctx.opt("api_base").unwrap_or("https://haveibeenpwned.com");

        // Respect the rate limit before each paid lookup.
        let delay = ctx.opt_usize("delay_ms", 1600);
        if delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(delay as u64)).await;
        }

        let url = format!(
            "{}/api/v3/breachedaccount/{}?truncateResponse=true",
            base.trim_end_matches('/'),
            encode_email(&email)
        );
        let req = ctx.http.raw().get(&url).header("hibp-api-key", key);
        let resp = match ctx.http.send(req).await {
            Ok(r) => r,
            Err(_) => return Ok(()),
        };
        // 404 = not found in any breach (good). Non-200 (401 bad key, 429 rate
        // limit) → nothing this time; don't fail the scan.
        if resp.status != 200 {
            return Ok(());
        }
        for name in breach_names(&resp.body) {
            // One descriptor per breach, sourced from the e-mail, so the
            // "multiple breaches" correlation aggregates by address.
            let ev = Event::new(
                ctx.scan_id,
                "EMAILADDR_COMPROMISED",
                format!("{email} ({name})"),
                "breach",
                Some(event),
            )
            .with_risk(40);
            ctx.emit_event(ev).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_email_for_url() {
        assert_eq!(encode_email("jane.doe@acme.test"), "jane.doe%40acme.test");
        assert_eq!(encode_email("a+b@x.test"), "a%2Bb%40x.test");
    }

    #[test]
    fn parses_breach_names() {
        let body = r#"[{"Name":"Adobe"},{"Name":"LinkedIn"},{"Name":"Dropbox"}]"#;
        assert_eq!(breach_names(body), vec!["Adobe", "LinkedIn", "Dropbox"]);
        assert!(breach_names("[]").is_empty());
        assert!(breach_names("not json").is_empty());
    }
}
