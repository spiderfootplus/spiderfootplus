//! Spiderfootplus Cloud: keep scan results in your account on
//! spiderfootplus.com and browse them there.
//!
//! A scan is uploaded as a *bundle*: gzip'd JSON (format
//! `spiderfootplus.scan.v1`) with the scan record, its grade, the count of
//! each event type, the findings with their rules' descriptions, and every
//! event. The site stores it encrypted and private to the account. Uploads
//! authenticate with a personal token, made by approving `cloud login` in the
//! browser or on the account page, kept in the encrypted key store under the
//! name `cloud`.

use crate::Store;
use anyhow::{bail, Context};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::time::Duration;
use uuid::Uuid;

pub const DEFAULT_URL: &str = "https://spiderfootplus.com";
pub const FORMAT: &str = "spiderfootplus.scan.v1";
/// Name under which the token is kept in the key store.
pub const KEY_NAME: &str = "cloud";
/// The site refuses larger uploads (compressed).
pub const MAX_UPLOAD_BYTES: usize = 25 * 1024 * 1024;

/// The site to talk to: `SPIDERFOOTPLUS_CLOUD_URL`, else spiderfootplus.com.
pub fn base_url() -> String {
    std::env::var("SPIDERFOOTPLUS_CLOUD_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_URL.to_string())
        .trim_end_matches('/')
        .to_string()
}

/// The token: `SPIDERFOOTPLUS_CLOUD_TOKEN`, else the key store.
pub fn stored_token() -> Option<String> {
    if let Some(t) = std::env::var("SPIDERFOOTPLUS_CLOUD_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
    {
        return Some(t.trim().to_string());
    }
    crate::Keystore::open()
        .ok()
        .and_then(|ks| ks.get(KEY_NAME).map(str::to_string))
}

/// Build the upload bundle for a stored scan: (gzip bytes, uncompressed size).
pub async fn bundle(store: &Store, scan: Uuid) -> anyhow::Result<(Vec<u8>, usize)> {
    let rec = store
        .get_scan(scan)
        .await?
        .with_context(|| format!("no scan {scan}"))?;
    let events = store.all_events(scan).await?;
    let found = store.correlations(scan).await?;
    let summary: Vec<_> = store
        .summary(scan)
        .await?
        .into_iter()
        .map(|(t, n)| serde_json::json!({ "type": t, "count": n }))
        .collect();
    let (grade, score) = crate::correlation::grade(&found);
    let mut by_risk = std::collections::BTreeMap::<String, usize>::new();
    for c in &found {
        *by_risk.entry(c.risk.to_ascii_uppercase()).or_default() += 1;
    }
    // The description of every rule that fired, so the site can explain a
    // finding without its own copy of the rules.
    let used: std::collections::BTreeSet<&str> = found.iter().map(|c| c.rule_id.as_str()).collect();
    let rules: serde_json::Map<String, serde_json::Value> = crate::correlation::bundled_rules()
        .into_iter()
        .filter(|r| used.contains(r.id.as_str()))
        .map(|r| {
            (
                r.id.clone(),
                serde_json::json!({
                    "name": r.meta.name,
                    "description": r.meta.description.trim(),
                    "risk": r.meta.risk,
                }),
            )
        })
        .collect();
    let doc = serde_json::json!({
        "format": FORMAT,
        "client": format!("spiderfootplus/{}", crate::VERSION),
        "exported": chrono::Utc::now().to_rfc3339(),
        "scan": {
            "id": rec.id,
            "name": rec.name,
            "target": rec.target,
            "target_kind": rec.target_kind,
            "status": rec.status.as_str(),
            "modules": rec.modules,
            "created": rec.created.to_rfc3339(),
            "started": rec.started.map(|d| d.to_rfc3339()),
            "ended": rec.ended.map(|d| d.to_rfc3339()),
            "event_count": events.len(),
        },
        "grade": {
            "grade": grade.to_string(),
            "score": (score * 10.0).round() / 10.0,
            "findings": found.len(),
            "by_risk": by_risk,
        },
        "summary": summary,
        "correlations": found,
        "rules": rules,
        "events": events,
    });
    let raw = serde_json::to_vec(&doc)?;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&raw)?;
    Ok((gz.finish()?, raw.len()))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Quota {
    pub scans: u64,
    pub bytes: u64,
    pub max_scans: u64,
    pub max_upload_bytes: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Account {
    pub email: String,
    pub name: String,
    pub quota: Quota,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Pushed {
    /// The scan's id on the site.
    pub id: String,
    /// Where to view it.
    pub url: String,
    /// True when this scan had been uploaded before and was replaced.
    #[serde(default)]
    pub replaced: bool,
    /// How many old uploads were removed to stay within the quota.
    #[serde(default)]
    pub removed_oldest: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct StoredScan {
    pub id: String,
    pub scan_id: String,
    pub target: String,
    pub created: String,
    pub grade: Option<String>,
    pub findings: u64,
    pub event_count: u64,
    pub size: u64,
    pub uploaded: String,
}

/// A client for the site's upload API (`/api/v1`).
pub struct Client {
    base: String,
    token: String,
    http: reqwest::Client,
}

impl Client {
    pub fn new(base: impl Into<String>, token: impl Into<String>) -> anyhow::Result<Self> {
        let token = token.into();
        if !token.starts_with("sfp_") {
            bail!(
                "that is not a Spiderfootplus token (they start with sfp_); make one at {}/account",
                base_url()
            );
        }
        Ok(Self {
            base: base.into().trim_end_matches('/').to_string(),
            token,
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(120))
                .user_agent(format!("Spiderfootplus/{}", crate::VERSION))
                .build()?,
        })
    }

    /// From the stored token and the configured site; an error says how to sign in.
    pub fn from_env() -> anyhow::Result<Self> {
        let token = stored_token().with_context(|| {
            format!(
                "not signed in to Spiderfootplus Cloud ({}): run `spiderfootplus cloud login`",
                base_url()
            )
        })?;
        Self::new(base_url(), token)
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    async fn check(res: reqwest::Response) -> anyhow::Result<reqwest::Response> {
        let status = res.status();
        if status.is_success() {
            return Ok(res);
        }
        let msg = res
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
            .unwrap_or_else(|| format!("HTTP {status}"));
        if status.as_u16() == 401 {
            bail!("the site refused the token ({msg}); sign in again with `spiderfootplus cloud login`");
        }
        bail!("{msg}");
    }

    pub async fn me(&self) -> anyhow::Result<Account> {
        let res = self
            .http
            .get(format!("{}/api/v1/me", self.base))
            .bearer_auth(&self.token)
            .send()
            .await
            .with_context(|| format!("reaching {}", self.base))?;
        Ok(Self::check(res).await?.json().await?)
    }

    pub async fn list(&self) -> anyhow::Result<Vec<StoredScan>> {
        let res = self
            .http
            .get(format!("{}/api/v1/scans", self.base))
            .bearer_auth(&self.token)
            .send()
            .await
            .with_context(|| format!("reaching {}", self.base))?;
        Ok(Self::check(res).await?.json().await?)
    }

    /// Upload one stored scan.
    pub async fn push(&self, store: &Store, scan: Uuid) -> anyhow::Result<Pushed> {
        let (gz, _) = bundle(store, scan).await?;
        if gz.len() > MAX_UPLOAD_BYTES {
            bail!(
                "the scan is {:.1} MB compressed; the site takes up to {} MB",
                gz.len() as f64 / 1048576.0,
                MAX_UPLOAD_BYTES / 1048576
            );
        }
        let res = self
            .http
            .post(format!("{}/api/v1/scans", self.base))
            .bearer_auth(&self.token)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            .body(gz)
            .send()
            .await
            .with_context(|| format!("uploading to {}", self.base))?;
        Ok(Self::check(res).await?.json().await?)
    }
}

// ---- signing in from the browser ---------------------------------------------
//
// `cloud login` without a token: the CLI asks the site for a one-time code,
// the user opens the page it names, checks the code matches and approves while
// signed in, and the CLI, polling meanwhile, receives a new token.
//
//   POST /api/v1/cli/login       {client, name}  → 200 LoginStart
//   POST /api/v1/cli/login/poll  {device_code}   → 202 pending | 200 {token}
//                                                   | 403 denied | 410 expired
//
// A site without these routes answers 404, and the CLI asks for a pasted token
// instead.

/// The site's answer to a sign-in request.
#[derive(Debug, Clone, Deserialize)]
pub struct LoginStart {
    /// Secret: only this CLI knows it, and it is what the token is handed to.
    pub device_code: String,
    /// Shown both here and on the page, so the user can check they match.
    pub user_code: String,
    /// The page to open.
    pub verify_url: String,
    /// Seconds between polls.
    #[serde(default = "default_interval")]
    pub interval: u64,
    /// Seconds until the code expires.
    #[serde(default = "default_expiry")]
    pub expires_in: u64,
}

fn default_interval() -> u64 {
    3
}
fn default_expiry() -> u64 {
    600
}

/// Where a browser sign-in stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginPoll {
    Pending,
    /// Approved, but the site cannot make the token yet (the account has as
    /// many tokens as it may); the message says what to do. Keep polling.
    Held(String),
    Approved(String),
    Denied,
    Expired,
}

fn anon_http() -> anyhow::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .user_agent(format!("Spiderfootplus/{}", crate::VERSION))
        .build()?)
}

/// Ask the site for a sign-in code. `None` when the site does not offer
/// browser sign-in (an older deployment), so the caller can fall back to a
/// pasted token. `name` labels the token on the account page.
pub async fn login_start(base: &str, name: &str) -> anyhow::Result<Option<LoginStart>> {
    let res = anon_http()?
        .post(format!("{base}/api/v1/cli/login"))
        .json(&serde_json::json!({
            "client": format!("spiderfootplus/{}", crate::VERSION),
            "name": name,
        }))
        .send()
        .await
        .with_context(|| format!("reaching {base}"))?;
    if matches!(res.status().as_u16(), 404 | 405) {
        return Ok(None);
    }
    let res = Client::check(res).await?;
    Ok(Some(res.json().await?))
}

/// Ask whether the user has approved the sign-in yet.
pub async fn login_poll(base: &str, device_code: &str) -> anyhow::Result<LoginPoll> {
    let res = anon_http()?
        .post(format!("{base}/api/v1/cli/login/poll"))
        .json(&serde_json::json!({ "device_code": device_code }))
        .send()
        .await
        .with_context(|| format!("reaching {base}"))?;
    match res.status().as_u16() {
        // 429: polled a little early; the next poll counts.
        202 | 429 => Ok(LoginPoll::Pending),
        403 => Ok(LoginPoll::Denied),
        410 => Ok(LoginPoll::Expired),
        409 => Ok(LoginPoll::Held(match Client::check(res).await {
            Err(e) => format!("{e:#}"),
            Ok(_) => "the site cannot make a token for this account yet".into(),
        })),
        _ => {
            #[derive(Deserialize)]
            struct Approved {
                token: String,
            }
            let a: Approved = Client::check(res).await?.json().await?;
            Ok(LoginPoll::Approved(a.token))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[tokio::test]
    async fn bundle_round_trips() {
        let store = Store::open_for_tests().await.unwrap();
        let rec = crate::store::ScanRecord {
            id: Uuid::new_v4(),
            name: "t".into(),
            target: "example.com".into(),
            target_kind: "domain".into(),
            status: crate::ScanStatus::Finished,
            modules: vec!["dns_resolve".into()],
            created: chrono::Utc::now(),
            started: None,
            ended: None,
            event_count: 0,
        };
        store.create_scan(&rec).await.unwrap();
        let root = crate::Event::root(rec.id, "example.com");
        let ip = crate::Event::new(
            rec.id,
            "IP_ADDRESS",
            "192.0.2.1",
            "dns_resolve",
            Some(&root),
        );
        store.insert_events(&[root, ip]).await.unwrap();
        let (gz, raw) = bundle(&store, rec.id).await.unwrap();
        assert!(gz.len() < raw);
        let mut s = String::new();
        flate2::read::GzDecoder::new(&gz[..])
            .read_to_string(&mut s)
            .unwrap();
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["format"], FORMAT);
        assert_eq!(v["scan"]["target"], "example.com");
        assert_eq!(v["scan"]["id"], rec.id.to_string());
        assert_eq!(v["events"].as_array().unwrap().len(), 2);
        assert_eq!(v["grade"]["grade"], "A");
    }

    #[test]
    fn rejects_a_non_token() {
        assert!(Client::new("https://x", "hunter2").is_err());
        assert!(Client::new("https://x", "sfp_abcdefghijklmnop").is_ok());
    }
}
