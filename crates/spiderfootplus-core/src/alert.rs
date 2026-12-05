//! Change alerts for recurring scans: when a scan of a watched target differs
//! from the previous one, decide whether that is worth a message and send it
//! to a webhook. Shared by `spiderfootplus watch` and the server's monitors.
//!
//! Slack and Discord webhook URLs get a message in their own format; any
//! other URL gets a JSON document (with `text` and `content` for chat tools
//! that only read those). With a secret, the body is signed with HMAC-SHA256
//! in the `X-Spiderfootplus-Signature` header, so a receiver can check it
//! came from you.

use crate::diff::Diff;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Duration;
use uuid::Uuid;

/// One-line summary of a diff, e.g. "hostnames +1, open ports +2, 1 new finding".
pub fn headline(d: &Diff) -> String {
    let mut parts = Vec::new();
    for delta in &d.deltas {
        let mut p = delta.label.to_lowercase();
        if !delta.added.is_empty() {
            p.push_str(&format!(" +{}", delta.added.len()));
        }
        if !delta.removed.is_empty() {
            p.push_str(&format!(" -{}", delta.removed.len()));
        }
        parts.push(p);
    }
    match d.findings_new.len() {
        0 => {}
        1 => parts.push("1 new finding".into()),
        n => parts.push(format!("{n} new findings")),
    }
    match d.findings_gone.len() {
        0 => {}
        1 => parts.push("1 finding resolved".into()),
        n => parts.push(format!("{n} findings resolved")),
    }
    if parts.is_empty() {
        "no change".into()
    } else {
        parts.join(", ")
    }
}

const SEVERITIES: [&str; 5] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];

/// Rank of a severity word, 0 = critical. Unknown words rank below INFO.
fn rank(sev: &str) -> usize {
    SEVERITIES
        .iter()
        .position(|s| s.eq_ignore_ascii_case(sev))
        .unwrap_or(SEVERITIES.len())
}

/// The severity at the front of a "RISK  title" finding key.
fn finding_severity(f: &str) -> &str {
    f.split_whitespace().next().unwrap_or("")
}

/// When a change is worth an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum AlertOn {
    /// Any change at all (new or gone assets, new or resolved findings).
    #[default]
    Any,
    /// Only new findings, of any severity.
    Findings,
    /// Only new findings of this severity or worse.
    Critical,
    High,
    Medium,
    Low,
}

impl AlertOn {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "any" | "change" | "changes" => Some(Self::Any),
            "findings" | "finding" | "info" => Some(Self::Findings),
            "critical" => Some(Self::Critical),
            "high" => Some(Self::High),
            "medium" => Some(Self::Medium),
            "low" => Some(Self::Low),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Any => "any",
            Self::Findings => "findings",
            Self::Critical => "critical",
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }

    /// Whether `d` should raise an alert under this policy.
    pub fn wants(self, d: &Diff) -> bool {
        let worst = d
            .findings_new
            .iter()
            .map(|f| rank(finding_severity(f)))
            .min();
        match self {
            Self::Any => !d.is_empty(),
            Self::Findings => worst.is_some(),
            Self::Critical => worst == Some(0),
            Self::High => worst.is_some_and(|r| r <= 1),
            Self::Medium => worst.is_some_and(|r| r <= 2),
            Self::Low => worst.is_some_and(|r| r <= 3),
        }
    }
}

/// What an alert is about.
pub struct Alert<'a> {
    pub target: &'a str,
    pub diff: &'a Diff,
    pub scan_id: Uuid,
    pub previous_scan_id: Uuid,
    /// A link to the scan in the web UI, when the sender knows one.
    pub link: Option<String>,
}

impl Alert<'_> {
    fn text(&self, max_items: usize) -> String {
        let mut t = format!("Spiderfootplus · {}: {}", self.target, headline(self.diff));
        let mut new = self.diff.findings_new.clone();
        new.sort_by_key(|f| rank(finding_severity(f)));
        for f in new.iter().take(max_items) {
            t.push_str(&format!("\n• new: {f}"));
        }
        if new.len() > max_items {
            t.push_str(&format!(
                "\n• … and {} more new findings",
                new.len() - max_items
            ));
        }
        for f in self.diff.findings_gone.iter().take(max_items) {
            t.push_str(&format!("\n• resolved: {f}"));
        }
        if let Some(l) = &self.link {
            t.push_str(&format!("\n{l}"));
        }
        t
    }

    /// The generic JSON document (also what `--webhook` sent before).
    pub fn json(&self) -> serde_json::Value {
        let text = self.text(10);
        let changes: Vec<_> = self
            .diff
            .deltas
            .iter()
            .map(|x| {
                serde_json::json!({
                    "what": x.label,
                    "event_type": x.event_type,
                    "added": x.added,
                    "removed": x.removed,
                })
            })
            .collect();
        serde_json::json!({
            "text": text,
            "content": text,
            "target": self.target,
            "scan_id": self.scan_id,
            "previous_scan_id": self.previous_scan_id,
            "summary": headline(self.diff),
            "changes": changes,
            "findings_new": self.diff.findings_new,
            "findings_resolved": self.diff.findings_gone,
            "link": self.link,
        })
    }

    /// The body for `url`: Slack and Discord in their own formats, else JSON.
    pub fn payload_for(&self, url: &str) -> serde_json::Value {
        match Destination::of(url) {
            Destination::Slack => {
                let mut blocks = vec![serde_json::json!({
                    "type": "section",
                    "text": { "type": "mrkdwn", "text": format!("*{}*: {}", self.target, headline(self.diff)) }
                })];
                let lines = self.text(15);
                let detail: Vec<&str> = lines.lines().skip(1).collect();
                if !detail.is_empty() {
                    blocks.push(serde_json::json!({
                        "type": "section",
                        "text": { "type": "mrkdwn", "text": truncate(&detail.join("\n"), 2900) }
                    }));
                }
                serde_json::json!({ "text": truncate(&self.text(5), 3000), "blocks": blocks })
            }
            Destination::Discord => {
                let worst = self
                    .diff
                    .findings_new
                    .iter()
                    .map(|f| rank(finding_severity(f)))
                    .min()
                    .unwrap_or(9);
                let colour = match worst {
                    0 => 0xD4242F,
                    1 => 0xC7530B,
                    2 => 0x9A6C00,
                    3 => 0x2F5BD6,
                    _ => 0x6B6B6B,
                };
                let body = self.text(15);
                let detail: Vec<&str> = body.lines().skip(1).collect();
                serde_json::json!({
                    "content": truncate(&format!("Spiderfootplus · {}: {}", self.target, headline(self.diff)), 1900),
                    "embeds": [{
                        "title": truncate(self.target, 250),
                        "description": truncate(&detail.join("\n"), 4000),
                        "color": colour,
                        "url": self.link,
                    }]
                })
            }
            Destination::Generic => self.json(),
        }
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
    t.push('…');
    t
}

#[derive(Debug, PartialEq, Eq)]
enum Destination {
    Slack,
    Discord,
    Generic,
}

impl Destination {
    fn of(url: &str) -> Self {
        let host = url::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
            .unwrap_or_default();
        if host == "hooks.slack.com" {
            Self::Slack
        } else if (host == "discord.com"
            || host == "discordapp.com"
            || host.ends_with(".discord.com"))
            && url.contains("/api/webhooks/")
        {
            Self::Discord
        } else {
            Self::Generic
        }
    }
}

/// HMAC-SHA256 (RFC 2104) of `body` under `key`, hex-encoded.
pub fn sign(key: &[u8], body: &[u8]) -> String {
    const BLOCK: usize = 64;
    let mut k = if key.len() > BLOCK {
        Sha256::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(BLOCK, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = Sha256::new()
        .chain_update(&ipad)
        .chain_update(body)
        .finalize();
    let outer = Sha256::new()
        .chain_update(&opad)
        .chain_update(inner)
        .finalize();
    hex::encode(outer)
}

/// Header carrying the signature: `sha256=<hex>`.
pub const SIGNATURE_HEADER: &str = "X-Spiderfootplus-Signature";

/// Send `alert` to `url`, signed when `secret` is set.
pub async fn send(url: &str, alert: &Alert<'_>, secret: Option<&str>) -> anyhow::Result<()> {
    let body = serde_json::to_vec(&alert.payload_for(url))?;
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .build()?;
    let mut req = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(
            reqwest::header::USER_AGENT,
            format!("Spiderfootplus/{}", crate::VERSION),
        );
    if let Some(s) = secret.filter(|s| !s.is_empty()) {
        req = req.header(
            SIGNATURE_HEADER,
            format!("sha256={}", sign(s.as_bytes(), &body)),
        );
    }
    let r = req
        .body(body)
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("posting to webhook: {e}"))?;
    if !r.status().is_success() {
        anyhow::bail!("webhook answered HTTP {}", r.status());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::Delta;

    fn diff(new: &[&str], ports: &[&str]) -> Diff {
        Diff {
            old_target: "example.com".into(),
            new_target: "example.com".into(),
            old_id: Uuid::nil(),
            new_id: Uuid::nil(),
            deltas: if ports.is_empty() {
                vec![]
            } else {
                vec![Delta {
                    label: "Open ports".into(),
                    event_type: "TCP_PORT_OPEN".into(),
                    added: ports.iter().map(|s| s.to_string()).collect(),
                    removed: vec![],
                }]
            },
            findings_new: new.iter().map(|s| s.to_string()).collect(),
            findings_gone: vec![],
        }
    }

    #[test]
    fn policy() {
        let ports_only = diff(&[], &["1.2.3.4:22"]);
        let medium = diff(&["MEDIUM  Weak TLS"], &[]);
        let high = diff(&["LOW  x", "HIGH  Database port exposed"], &[]);
        assert!(AlertOn::Any.wants(&ports_only));
        assert!(!AlertOn::Findings.wants(&ports_only));
        assert!(AlertOn::Findings.wants(&medium));
        assert!(!AlertOn::High.wants(&medium));
        assert!(AlertOn::Medium.wants(&medium));
        assert!(AlertOn::High.wants(&high));
        assert!(!AlertOn::Critical.wants(&high));
        assert!(!AlertOn::Any.wants(&diff(&[], &[])));
        assert_eq!(AlertOn::parse("HIGH"), Some(AlertOn::High));
        assert_eq!(AlertOn::parse("nope"), None);
    }

    #[test]
    fn destinations() {
        assert_eq!(
            Destination::of("https://hooks.slack.com/services/T/B/x"),
            Destination::Slack
        );
        assert_eq!(
            Destination::of("https://discord.com/api/webhooks/1/abc"),
            Destination::Discord
        );
        assert_eq!(
            Destination::of("https://discord.com/channels/1"),
            Destination::Generic
        );
        assert_eq!(
            Destination::of("https://hooks.slack.com.evil.test/x"),
            Destination::Generic
        );
        assert_eq!(
            Destination::of("https://example.com/hook"),
            Destination::Generic
        );
    }

    #[test]
    fn payload_shapes() {
        let d = diff(
            &["HIGH  Database port exposed: 1.2.3.4:3306"],
            &["1.2.3.4:3306"],
        );
        let a = Alert {
            target: "example.com",
            diff: &d,
            scan_id: Uuid::nil(),
            previous_scan_id: Uuid::nil(),
            link: None,
        };
        let s = a.payload_for("https://hooks.slack.com/services/x");
        assert!(s["text"].as_str().unwrap().contains("1 new finding"));
        assert_eq!(s["blocks"].as_array().unwrap().len(), 2);
        let dc = a.payload_for("https://discord.com/api/webhooks/1/x");
        assert_eq!(dc["embeds"][0]["color"], 0xC7530B);
        let g = a.payload_for("https://example.com/hook");
        assert_eq!(g["summary"], "open ports +1, 1 new finding");
        assert_eq!(g["changes"][0]["event_type"], "TCP_PORT_OPEN");
    }

    #[test]
    fn hmac_matches_rfc4231() {
        // RFC 4231, test case 2.
        assert_eq!(
            sign(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a key longer than the block size.
        assert_eq!(
            sign(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            ),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }
}
