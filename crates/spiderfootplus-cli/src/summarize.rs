//! `spiderfootplus summarize`: an executive brief of a scan, written by Claude
//! with your own Anthropic API key.
//!
//! What is sent: a digest built from the scan, not the raw event dump: the
//! target, grade, every finding with its rule's description and evidence, the
//! count of each kind of data, and the main assets (hostnames, open ports,
//! software, networks). Email addresses are sent only as a count. Nothing is
//! sent unless you run this command.
//!
//! Rust has no official Anthropic SDK, so this calls the Messages API over
//! HTTP (`POST /v1/messages`).

use anyhow::{bail, Context};
use serde_json::{json, Value};
use spiderfootplus_core::Store;
use std::time::Duration;
use uuid::Uuid;

pub const DEFAULT_MODEL: &str = "claude-opus-5-5";
const API_URL: &str = "https://api.anthropic.com/v1/messages";
const API_VERSION: &str = "2026-10-21";
/// Server-side refusal fallback: on a safety decline the API re-runs the
/// request on a fallback model it picks by refusal category.
const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";
/// How many of each asset list go into the digest. The counts are always exact.
const LIST_CAP: usize = 200;
/// Evidence values per finding, each cut to EVIDENCE_CHARS.
const EVIDENCE_PER_FINDING: usize = 10;
const EVIDENCE_CHARS: usize = 300;

const SYSTEM: &str = "You are a senior attack-surface analyst. You receive the results of an \
authorised Spiderfootplus scan as JSON and write a brief for the people who own the target: \
an engineering lead and a security manager.\n\n\
Write Markdown with these sections:\n\
1. **Summary**: two or three sentences on the overall posture, citing the grade.\n\
2. **What to fix first**: the findings that matter most, in priority order. For each: what it \
is, why it matters for this target, and the concrete fix. Group repeats of one rule.\n\
3. **The exposed surface**: what is reachable (hosts, open ports, software, hosting), and \
anything notable in it, such as unsupported software versions.\n\
4. **Next steps**: a short checklist.\n\n\
Use only the data given. Do not invent hosts, versions, CVEs or findings, and say so when the \
data is thin. Lists marked as capped are partial; their counts are exact. Plain, direct \
language; no marketing tone.";

/// The scan, condensed into what the brief needs.
pub async fn digest(store: &Store, scan: Uuid) -> anyhow::Result<Value> {
    let rep = crate::report::gather(store, scan).await?;
    // Only the evidence the brief quotes, not the whole scan.
    let quoted: Vec<uuid::Uuid> = rep
        .findings
        .iter()
        .flat_map(|c| c.event_ids.iter().take(EVIDENCE_PER_FINDING).copied())
        .collect();
    let events = store.events_by_ids(scan, &quoted).await?;
    let by_id: std::collections::HashMap<_, _> = events.iter().map(|e| (e.id, e)).collect();
    let rules = spiderfootplus_core::correlation::bundled_rules();
    let (grade, score) = spiderfootplus_core::correlation::grade(&rep.findings);
    let cap = |v: &[String]| -> Value {
        json!({
            "count": v.len(),
            "items": v.iter().take(LIST_CAP).collect::<Vec<_>>(),
            "capped": v.len() > LIST_CAP,
        })
    };
    let findings: Vec<Value> = rep
        .findings
        .iter()
        .map(|c| {
            let rule = rules.iter().find(|r| r.id == c.rule_id);
            let evidence: Vec<String> = c
                .event_ids
                .iter()
                .filter_map(|i| by_id.get(i))
                .take(EVIDENCE_PER_FINDING)
                .map(|e| {
                    format!(
                        "{}: {}",
                        e.event_type,
                        e.data.chars().take(EVIDENCE_CHARS).collect::<String>()
                    )
                })
                .collect();
            json!({
                "severity": c.risk,
                "title": c.title,
                "rule": c.rule_id,
                "rule_description": rule.map(|r| r.meta.description.trim().to_string()),
                "evidence": evidence,
            })
        })
        .collect();
    let software: Vec<String> = rep
        .software
        .iter()
        .map(|(s, eol)| match eol {
            Some(v) => format!("{s} ({v})"),
            None => s.clone(),
        })
        .collect();
    let networks: Vec<String> = rep
        .networks
        .iter()
        .map(|(a, o)| format!("{a}: {o}"))
        .collect();
    Ok(json!({
        "target": rep.target,
        "target_kind": rep.kind,
        "scan_status": rep.status,
        "scanned": rep.created,
        "modules_run": rep.modules.len(),
        "grade": { "letter": grade.to_string(), "score": (score * 10.0).round() / 10.0 },
        "confidence": rep.confidence.as_ref().map(|c| json!({ "level": c.level.word(), "reasons": c.reasons })),
        "findings": findings,
        "counts_by_type": rep.counts,
        "hostnames": cap(&rep.hostnames),
        "open_ports": cap(&rep.open_ports),
        "software": cap(&software),
        "networks": cap(&networks),
        "email_addresses_found": rep.emails.len(),
    }))
}

/// The API key: ANTHROPIC_API_KEY, else the key store entry `anthropic`.
pub fn api_key() -> anyhow::Result<String> {
    if let Ok(k) = std::env::var("ANTHROPIC_API_KEY") {
        if !k.trim().is_empty() {
            return Ok(k.trim().to_string());
        }
    }
    spiderfootplus_core::Keystore::open()
        .ok()
        .and_then(|ks| ks.get("anthropic").map(str::to_string))
        .context(
            "no Anthropic API key: set ANTHROPIC_API_KEY, or store one with \
             `spiderfootplus keys set anthropic` (get a key at console.anthropic.com)",
        )
}

/// What came back from the model.
pub struct Brief {
    pub markdown: String,
    pub model: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// The answer stopped at max_tokens.
    pub truncated: bool,
}

/// Ask Claude for the brief.
pub async fn brief(digest: &Value, key: &str, model: &str, effort: &str) -> anyhow::Result<Brief> {
    let body = json!({
        "model": model,
        "max_tokens": 16000,
        "system": SYSTEM,
        "output_config": { "effort": effort },
        "fallbacks": "default",
        "messages": [{
            "role": "user",
            "content": format!(
                "Scan results:\n\n```json\n{}\n```\n\nWrite the brief.",
                serde_json::to_string_pretty(digest)?
            ),
        }],
    });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(600))
        .user_agent(format!("Spiderfootplus/{}", spiderfootplus_core::VERSION))
        .build()?;
    let res = client
        .post(API_URL)
        .header("x-api-key", key)
        .header("anthropic-version", API_VERSION)
        .header("anthropic-beta", FALLBACK_BETA)
        .json(&body)
        .send()
        .await
        .context("reaching the Anthropic API")?;
    let status = res.status().as_u16();
    let text = res
        .text()
        .await
        .context("reading the Anthropic API's answer")?;
    // Error bodies from a proxy in between may not be JSON.
    let v: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    parse(status, &v, model)
}

/// Turn the API's answer into a brief, or a clear error.
fn parse(status: u16, v: &Value, model: &str) -> anyhow::Result<Brief> {
    if !(200..300).contains(&status) {
        let msg = v["error"]["message"].as_str().unwrap_or("no details");
        match status {
            401 => bail!("the Anthropic API refused the key: {msg}"),
            429 => bail!("rate-limited by the Anthropic API, try again shortly: {msg}"),
            529 => bail!("the Anthropic API is overloaded, try again shortly: {msg}"),
            _ => bail!("the Anthropic API answered HTTP {status}: {msg}"),
        }
    }
    let stop = v["stop_reason"].as_str().unwrap_or("");
    if stop == "refusal" {
        let why = v["stop_details"]["explanation"]
            .as_str()
            .unwrap_or("no reason given");
        bail!("Claude declined to write this brief ({why})");
    }
    let markdown: String = v["content"]
        .as_array()
        .map(|blocks| {
            blocks
                .iter()
                .filter(|b| b["type"] == "text")
                .filter_map(|b| b["text"].as_str())
                .collect::<Vec<_>>()
                .join("")
        })
        .unwrap_or_default();
    if markdown.trim().is_empty() {
        bail!("the Anthropic API returned no text (stop reason: {stop})");
    }
    Ok(Brief {
        markdown,
        model: v["model"].as_str().unwrap_or(model).to_string(),
        input_tokens: v["usage"]["input_tokens"].as_u64().unwrap_or(0),
        output_tokens: v["usage"]["output_tokens"].as_u64().unwrap_or(0),
        truncated: stop == "max_tokens",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_text_blocks_and_skips_others() {
        let v = json!({
            "model": "claude-opus-5-5",
            "stop_reason": "end_turn",
            "content": [
                { "type": "thinking", "thinking": "" },
                { "type": "text", "text": "## Summary\n" },
                { "type": "text", "text": "Grade A." }
            ],
            "usage": { "input_tokens": 1200, "output_tokens": 300 }
        });
        let b = parse(200, &v, DEFAULT_MODEL).unwrap();
        assert_eq!(b.markdown, "## Summary\nGrade A.");
        assert_eq!((b.input_tokens, b.output_tokens), (1200, 300));
        assert!(!b.truncated);
    }

    #[test]
    fn flags_truncation() {
        let v =
            json!({ "stop_reason": "max_tokens", "content": [{ "type": "text", "text": "x" }] });
        assert!(parse(200, &v, DEFAULT_MODEL).unwrap().truncated);
    }

    #[test]
    fn refusal_and_http_errors_are_errors() {
        let refused = json!({ "stop_reason": "refusal", "content": [] });
        let e = parse(200, &refused, DEFAULT_MODEL)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("declined"), "{e}");
        let bad_key = json!({ "error": { "message": "invalid x-api-key" } });
        let e = parse(401, &bad_key, DEFAULT_MODEL)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("refused the key"), "{e}");
        let e = parse(502, &Value::Null, DEFAULT_MODEL)
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("HTTP 502"), "{e}");
    }
}
