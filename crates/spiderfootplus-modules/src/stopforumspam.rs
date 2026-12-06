//! Has an email address or an IP address been reported for spamming forums
//! and sign-up forms? StopForumSpam keeps the reports its member sites send
//! in and answers without a key.
//!
//! One report is weak evidence (anyone can be reported once), so the
//! service's own confidence figure must reach `min_confidence`.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

pub struct StopForumSpam;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "stopforumspam",
        summary: "Email and IP addresses reported to StopForumSpam for forum and sign-up spam (no key)",
        categories: ["Reputation Systems"],
        use_cases: [UseCase::Passive, UseCase::Investigate],
        flags: [],
        watched: ["EMAILADDR", "IP_ADDRESS", "IPV6_ADDRESS"],
        produced: ["MALICIOUS_EMAILADDR", "MALICIOUS_IPADDR"],
        options: [
            ("api_base", "https://api.stopforumspam.org", "StopForumSpam API base URL"),
            ("min_confidence", "50", "Report only at or above this confidence (0-100), the service's own figure"),
            ("max_lookups", "100", "Most addresses to look up in one scan")
        ],
        source: "StopForumSpam"
    }
});

/// What the service says of the `field` ("ip" or "email") it was asked
/// about: (times reported, confidence, last seen), when it is listed.
pub fn listing(v: &Value, field: &str) -> Option<(u64, f64, String)> {
    let f = v.get(field)?;
    if f.get("appears").and_then(Value::as_u64)? == 0 {
        return None;
    }
    Some((
        f.get("frequency").and_then(Value::as_u64).unwrap_or(0),
        f.get("confidence").and_then(Value::as_f64).unwrap_or(0.0),
        f.get("lastseen")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
    ))
}

#[async_trait]
impl Module for StopForumSpam {
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let value = event.data.trim();
        let (field, out) = if event.event_type == "EMAILADDR" {
            ("email", "MALICIOUS_EMAILADDR")
        } else {
            if crate::net::public_ip(value).is_none() {
                return Ok(());
            }
            ("ip", "MALICIOUS_IPADDR")
        };
        if !ctx.first_in_capped(
            "asked",
            value.to_lowercase(),
            ctx.opt_usize("max_lookups", 100),
        ) {
            return Ok(());
        }
        let base = ctx
            .opt("api_base")
            .unwrap_or("https://api.stopforumspam.org")
            .trim_end_matches('/');
        let q: String = url::form_urlencoded::byte_serialize(value.as_bytes()).collect();
        let url = format!("{base}/api?json&{field}={q}");
        let Some(r) = crate::source_answer("StopForumSpam", ctx.http.get(&url).await)? else {
            return Ok(());
        };
        let v: Value = serde_json::from_str(&r.body)
            .map_err(|_| anyhow::anyhow!("StopForumSpam gave an answer that is not JSON"))?;
        if v.get("success").and_then(Value::as_u64) != Some(1) {
            let why = v.get("error").and_then(Value::as_str).unwrap_or("refused");
            anyhow::bail!("StopForumSpam: {why}");
        }
        let Some((times, confidence, last)) = listing(&v, field) else {
            return Ok(());
        };
        let min = ctx
            .opt("min_confidence")
            .and_then(|m| m.parse::<f64>().ok())
            .unwrap_or(50.0);
        if confidence < min {
            return Ok(());
        }
        let mut text = format!(
            "StopForumSpam [{value}]: reported {times} time{} for spam, confidence {confidence:.0}%",
            if times == 1 { "" } else { "s" }
        );
        if !last.is_empty() {
            text.push_str(&format!(", last on {last}"));
        }
        ctx.emit(out, text, event).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_listing() {
        let v: Value = serde_json::from_str(
            r#"{"success":1,"ip":{"value":"192.0.2.1","frequency":0,"appears":0},
                "email":{"value":"a@example.com","appears":1,"frequency":3,"lastseen":"2026-10-31 11:47:01","confidence":82.5}}"#,
        )
        .unwrap();
        assert_eq!(listing(&v, "ip"), None);
        assert_eq!(
            listing(&v, "email"),
            Some((3, 82.5, "2026-10-31 11:47:01".to_string()))
        );
        assert_eq!(listing(&v, "username"), None);
    }
}
