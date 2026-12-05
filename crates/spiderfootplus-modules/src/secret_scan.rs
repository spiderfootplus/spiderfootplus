//! Finds credentials and secrets a site has accidentally left in its own
//! public web assets — API keys and tokens baked into JavaScript bundles,
//! `.env` or config files served by mistake, private keys in a stray file.
//!
//! This is defensive exposure mapping: it reports *that* a secret is reachable
//! from the outside so the owner can rotate and remove it. It never tries the
//! credential against the provider, never logs in, and never prints the whole
//! value — findings carry a redacted preview only.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;

/// One credential pattern. `keep` is how many leading characters of a match to
/// show before redacting the rest, so a finding is identifiable but the live
/// secret is not reproduced in the report.
struct Detector {
    name: &'static str,
    re: Regex,
    severity: Severity,
    keep: usize,
}

/// The built-in detectors. Each pattern is specific enough that a match is a
/// real credential of that kind, not a guess — so these do not need entropy
/// gating. Ordered roughly by blast radius.
static DETECTORS: Lazy<Vec<Detector>> = Lazy::new(|| {
    let d = |name, pat: &str, severity, keep| Detector {
        name,
        re: Regex::new(pat).unwrap(),
        severity,
        keep,
    };
    vec![
        d(
            "Private key block",
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
            Severity::Critical,
            27,
        ),
        d(
            "AWS secret access key (contextual)",
            r#"(?i)aws(.{0,20})?(secret|private).{0,20}?["'`]?([A-Za-z0-9/+=]{40})["'`]?"#,
            Severity::Critical,
            4,
        ),
        d(
            "Stripe live secret key",
            r"sk_live_[0-9A-Za-z]{24,}",
            Severity::Critical,
            11,
        ),
        d(
            "Stripe live restricted key",
            r"rk_live_[0-9A-Za-z]{24,}",
            Severity::High,
            11,
        ),
        d("AWS access key ID", r"AKIA[0-9A-Z]{16}", Severity::High, 8),
        d(
            "Google API key",
            r"AIza[0-9A-Za-z\-_]{35}",
            Severity::High,
            8,
        ),
        d(
            "Google OAuth client secret",
            r"GOCSPX-[0-9A-Za-z\-_]{28}",
            Severity::High,
            11,
        ),
        d(
            "GitHub token",
            r"gh[pousr]_[0-9A-Za-z]{36,}",
            Severity::High,
            7,
        ),
        d(
            "GitHub fine-grained token",
            r"github_pat_[0-9A-Za-z_]{80,}",
            Severity::High,
            14,
        ),
        d(
            "GitLab personal access token",
            r"glpat-[0-9A-Za-z\-_]{20}",
            Severity::High,
            9,
        ),
        d(
            "npm access token",
            r"npm_[0-9A-Za-z]{36}",
            Severity::High,
            8,
        ),
        d(
            "Slack token",
            r"xox[baprs]-[0-9A-Za-z-]{10,48}",
            Severity::High,
            9,
        ),
        d(
            "Slack incoming webhook",
            r"https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]{16,}",
            Severity::Medium,
            40,
        ),
        d(
            "SendGrid API key",
            r"SG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}",
            Severity::High,
            6,
        ),
        d("Mailgun API key", r"key-[0-9a-f]{32}", Severity::Medium, 7),
        d(
            "Firebase cloud messaging key",
            r"AAAA[0-9A-Za-z_-]{7}:[0-9A-Za-z_-]{140}",
            Severity::High,
            10,
        ),
        d(
            "OpenAI API key",
            r"sk-(?:proj-)?[A-Za-z0-9_-]{32,}",
            Severity::High,
            6,
        ),
        d(
            "Anthropic API key",
            r"sk-ant-[A-Za-z0-9_-]{24,}",
            Severity::High,
            10,
        ),
        d(
            "JSON Web Token",
            r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            Severity::Low,
            12,
        ),
        d(
            "Square access token",
            r"sq0atp-[0-9A-Za-z\-_]{22}",
            Severity::High,
            7,
        ),
        d(
            "Shopify access token",
            r"shp(?:at|ss|ca|pa)_[0-9a-fA-F]{32}",
            Severity::High,
            6,
        ),
        d(
            "DigitalOcean personal access token",
            r"dop_v1_[0-9a-f]{64}",
            Severity::High,
            7,
        ),
        d(
            "PyPI upload token",
            r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}",
            Severity::High,
            9,
        ),
        d(
            "Postman API key",
            r"PMAK-[0-9a-fA-F]{24}-[0-9a-fA-F]{34}",
            Severity::High,
            9,
        ),
        d(
            "HashiCorp Vault token",
            r"hvs\.[A-Za-z0-9_-]{24,}",
            Severity::High,
            4,
        ),
        d(
            "Linear API key",
            r"lin_api_[0-9A-Za-z]{40}",
            Severity::High,
            8,
        ),
        d(
            "Grafana service account token",
            r"glsa_[0-9A-Za-z]{32}_[0-9a-f]{8}",
            Severity::High,
            5,
        ),
        d("New Relic API key", r"NRAK-[0-9A-Z]{27}", Severity::High, 5),
        d("Databricks token", r"dapi[0-9a-f]{32}", Severity::High, 4),
        d(
            "Doppler token",
            r"dp\.pt\.[A-Za-z0-9]{40,}",
            Severity::High,
            6,
        ),
        d(
            "Figma personal access token",
            r"figd_[0-9A-Za-z_-]{40,}",
            Severity::Medium,
            5,
        ),
        d(
            "Telegram bot token",
            r"[0-9]{8,10}:AA[0-9A-Za-z_-]{33}",
            Severity::Medium,
            6,
        ),
        d(
            "Sentry DSN",
            r"https://[0-9a-f]{32}@[A-Za-z0-9.\-]+/[0-9]+",
            Severity::Medium,
            12,
        ),
        // Database connection strings with embedded credentials — among the most
        // damaging leaks (direct data-store access). The `user:pass@` shape is the
        // signal: a bare localhost URL with no credentials does not match.
        d(
            "MongoDB connection string with credentials",
            r"mongodb(?:\+srv)?://[^\s:@/]{3,}:[^\s:@/]{3,}@[A-Za-z0-9.\-]+",
            Severity::High,
            12,
        ),
        d(
            "SQL database connection string with credentials",
            r"(?:postgres(?:ql)?|mysql|mariadb)://[^\s:@/]{3,}:[^\s:@/]{3,}@[A-Za-z0-9.\-]+",
            Severity::Medium,
            12,
        ),
        d(
            "Azure storage account key",
            r"AccountKey=[A-Za-z0-9+/]{86}==",
            Severity::Critical,
            11,
        ),
        d(
            "Terraform Cloud API token",
            r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,}",
            Severity::High,
            24,
        ),
        d(
            "GitLab runner authentication token",
            r"glrt-[0-9A-Za-z_-]{20}",
            Severity::High,
            5,
        ),
        d(
            "Slack app-level token",
            r"xapp-[0-9]-[A-Z0-9]+-[0-9]+-[0-9a-f]{32,}",
            Severity::High,
            10,
        ),
        d(
            "RubyGems API key",
            r"rubygems_[0-9a-f]{48}",
            Severity::High,
            12,
        ),
        d(
            "Cloudinary credentials URL",
            r"cloudinary://[0-9]{12,}:[A-Za-z0-9_-]{20,}@",
            Severity::Medium,
            13,
        ),
        d(
            "Notion integration token",
            r"ntn_[0-9A-Za-z]{36,}",
            Severity::Medium,
            7,
        ),
        d(
            "Discord bot token",
            r"[MNO][\w-]{23}\.[\w-]{6}\.[\w-]{27,}",
            Severity::Medium,
            6,
        ),
    ]
});

/// Keyword-anchored generic secret: a `key`/`secret`/`token`/`password`
/// assignment with a long, high-entropy value. Entropy-gated so ordinary
/// identifiers and minified variable names don't trip it.
static GENERIC: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r#"(?i)(api[_-]?key|secret|token|passwd|password|client[_-]?secret|access[_-]?token|auth[_-]?token|private[_-]?key)["'`]?\s*[:=]\s*["'`]?([A-Za-z0-9+/_\-]{16,120})["'`]?"#,
    )
    .unwrap()
});

/// Values that are *designed* to sit in the browser — publishable / public API
/// keys. Finding one in a page is expected, not a leak, so the generic detector
/// skips them to avoid crying wolf. Precise detectors (Stripe *secret*, AWS,
/// GitHub, …) are unaffected; only the broad keyword=value path consults this.
fn is_public_key(val: &str, extra: &[String]) -> bool {
    let low = val.to_ascii_lowercase();
    // Known publishable-key shapes, public by design.
    const BUILTIN: [&str; 10] = [
        "pk_live_",    // Stripe publishable
        "pk_test_",    // Stripe publishable (test)
        "pk_",         // Stripe publishable (other)
        "pk.",         // Mapbox public access token
        "phc_",        // PostHog project (client) key
        "pub_",        // generic publishable
        "pub-",        // generic publishable
        "public_",     // generic public
        "public-",     // generic public
        "publishable", // generic publishable
    ];
    if BUILTIN.iter().any(|p| low.starts_with(p)) {
        return true;
    }
    extra
        .iter()
        .any(|p| !p.is_empty() && low.starts_with(&p.to_ascii_lowercase()))
}

/// Values that look secret-shaped but are obviously placeholders.
fn is_placeholder(v: &str) -> bool {
    let low = v.to_ascii_lowercase();
    const MARKERS: [&str; 10] = [
        "example",
        "changeme",
        "your",
        "xxxx",
        "placeholder",
        "redacted",
        "dummy",
        "test",
        "sample",
        "0000",
    ];
    if MARKERS.iter().any(|m| low.contains(m)) {
        return true;
    }
    // All one repeated character (e.g. "aaaaaaaa...").
    v.len() > 1 && v.bytes().all(|b| b == v.as_bytes()[0])
}

/// Shannon entropy (bits/char) of a string — high for random credentials,
/// low for words and structured identifiers.
fn entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in s.as_bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Keep the first `keep` characters, redact the rest. Short matches are fully
/// masked so nothing usable survives.
fn redact(m: &str, keep: usize) -> String {
    let chars: Vec<char> = m.chars().collect();
    let keep = keep.min(chars.len().saturating_sub(1));
    if keep == 0 {
        return "…redacted".to_string();
    }
    let head: String = chars.iter().take(keep).collect();
    format!("{head}…redacted")
}

#[derive(Default)]
pub struct SecretScan;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "secret_scan",
        summary: "Find exposed credentials in a site's web assets and in the public code repositories linked to it",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["LINKED_URL_INTERNAL", "TARGET_WEB_CONTENT", "PUBLIC_CODE_REPO"],
        produced: ["VULNERABILITY_CVE_CRITICAL", "VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM", "VULNERABILITY_CVE_LOW", "VULNERABILITY_GENERAL"],
        options: [
            ("maxfetch", "300", "Stop fetching new assets to scan after this many (cached pages are free)"),
            ("maxbytes", "1048576", "Only scan the first this-many bytes of any asset"),
            ("entropy", "3.5", "Minimum Shannon entropy for a generic keyword=value secret to count"),
            ("generic", "true", "Also flag high-entropy key/secret/token assignments, not just known key formats"),
            ("publickeys", "", "Extra value prefixes to treat as public/publishable keys and NOT flag (comma list, e.g. mykey_,site-)"),
            ("scanrepos", "true", "Also scan the files of public code repositories found during the scan"),
            ("maxrepos", "10", "Scan at most this many repositories"),
            ("maxrepofiles", "60", "Scan at most this many files per repository"),
            ("api_key", "", "GitHub token — lifts the repo listing rate limit (spiderfootplus keys set secret_scan)")
        ],
        source: "The target's own web assets and public code repositories"
    }
});

const SCAN_EXTS: [&str; 20] = [
    ".js",
    ".mjs",
    ".cjs",
    ".jsx",
    ".ts",
    ".json",
    ".map",
    ".env",
    ".yml",
    ".yaml",
    ".xml",
    ".txt",
    ".cfg",
    ".conf",
    ".config",
    ".ini",
    ".properties",
    ".bak",
    ".log",
    ".php",
];

/// Filenames that carry secrets regardless of extension.
const SECRET_FILES: [&str; 11] = [
    "credentials",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    ".npmrc",
    ".pgpass",
    ".netrc",
    "wp-config.php",
    "settings.py",
    "application.properties",
    "docker-compose.yml",
];

/// Is this path (a URL path or a repo file path) worth fetching and scanning?
/// Code/config/text files and known secret filenames — where keys actually leak.
fn scannable_path(path: &str) -> bool {
    let lower = path.trim_end_matches('/').to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower);
    SCAN_EXTS.iter().any(|e| lower.ends_with(e))
        || base.starts_with(".env")
        || SECRET_FILES.contains(&base)
}

/// Should this URL's content be fetched and scanned? Root pages (inline
/// secrets) plus anything `scannable_path` accepts. Ordinary HTML subpages are
/// skipped to keep the scan bounded.
fn scannable(url: &str) -> bool {
    let Ok(u) = url::Url::parse(url) else {
        return false;
    };
    let path = u.path();
    path == "/" || path.is_empty() || scannable_path(path)
}

/// Parse a repository URL into (owner, repo) when it's a GitHub repo.
fn parse_github_repo(url: &str) -> Option<(String, String)> {
    let u = url::Url::parse(url).ok()?;
    if u.host_str()? != "github.com" {
        return None;
    }
    let mut segs = u.path().trim_matches('/').split('/');
    let owner = segs.next()?.to_string();
    let repo = segs.next()?.trim_end_matches(".git").to_string();
    if owner.is_empty() || repo.is_empty() {
        return None;
    }
    Some((owner, repo))
}

impl SecretScan {
    /// Scan one blob of text that came from `where_`, emitting a finding per
    /// distinct secret (deduplicated across the whole scan).
    async fn scan_text(&self, text: &str, where_: &str, ctx: &ModuleCtx, source: &Event) {
        let entropy_min: f64 = ctx
            .opt("entropy")
            .and_then(|s| s.parse().ok())
            .unwrap_or(3.5);
        let generic_on = ctx.opt_bool("generic") || ctx.opt("generic").is_none();
        let public_prefixes: Vec<String> = ctx
            .opt("publickeys")
            .unwrap_or("")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let mut hits: Vec<(&str, Severity, String)> = Vec::new();

        for det in DETECTORS.iter() {
            for m in det.re.find_iter(text).take(20) {
                hits.push((det.name, det.severity, redact(m.as_str(), det.keep)));
            }
        }

        if generic_on {
            for cap in GENERIC.captures_iter(text).take(40) {
                let kind = cap.get(1).map(|m| m.as_str()).unwrap_or("secret");
                let val = cap.get(2).map(|m| m.as_str()).unwrap_or("");
                if val.len() < 16
                    || is_placeholder(val)
                    || is_public_key(val, &public_prefixes)
                    || entropy(val) < entropy_min
                {
                    continue;
                }
                hits.push((
                    "Generic high-entropy secret",
                    Severity::Medium,
                    format!("{}={}", kind.to_ascii_lowercase(), redact(val, 3)),
                ));
            }
        }

        for (name, severity, preview) in hits {
            // One finding per distinct secret value, scan-wide.
            let dedup = format!("{name}|{preview}");
            if !ctx.first_time(dedup) {
                continue;
            }
            let data = format!("[exposed-secret] {name} exposed at {where_} ({preview})");
            let ev = Event::new(
                ctx.scan_id,
                severity.event_type(),
                data,
                "secret_scan",
                Some(source),
            )
            .with_risk(severity.risk());
            ctx.emit_event(ev).await;
        }
    }

    /// List a public GitHub repo's default-branch files and scan the ones that
    /// tend to hold secrets. Raw file content comes from the CDN, so only the
    /// two listing calls count against the API rate limit.
    async fn scan_github_repo(
        &self,
        owner: &str,
        repo: &str,
        ctx: &ModuleCtx,
        source: &Event,
    ) -> anyhow::Result<()> {
        let maxrepos = ctx.opt_usize("maxrepos", 10);
        if !ctx.take_budget("repos", maxrepos) {
            return Ok(());
        }
        let token = ctx.opt("api_key").filter(|k| !k.is_empty());
        let api = ctx
            .opt("gh_base")
            .filter(|s| !s.is_empty())
            .unwrap_or("https://api.github.com")
            .trim_end_matches('/')
            .to_string();
        let raw = ctx
            .opt("raw_base")
            .filter(|s| !s.is_empty())
            .unwrap_or("https://raw.githubusercontent.com")
            .trim_end_matches('/')
            .to_string();
        let get = |url: String| {
            let mut req = ctx
                .http
                .raw()
                .get(&url)
                .header("User-Agent", "spiderfootplus")
                .header("Accept", "application/vnd.github+json");
            if let Some(t) = token {
                req = req.bearer_auth(t);
            }
            req
        };

        // Default branch.
        let meta = ctx
            .http
            .send(get(format!("{api}/repos/{owner}/{repo}")))
            .await?;
        if meta.status >= 400 {
            return Ok(());
        }
        let mv: Value = serde_json::from_str(&meta.body)?;
        let branch = mv
            .get("default_branch")
            .and_then(|b| b.as_str())
            .unwrap_or("main")
            .to_string();

        // File tree.
        let tree = ctx
            .http
            .send(get(format!(
                "{api}/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
            )))
            .await?;
        if tree.status >= 400 {
            return Ok(());
        }
        let tv: Value = serde_json::from_str(&tree.body)?;
        let Some(entries) = tv.get("tree").and_then(|t| t.as_array()) else {
            return Ok(());
        };

        let maxrepofiles = ctx.opt_usize("maxrepofiles", 60);
        let maxbytes = ctx.opt_usize("maxbytes", 1_048_576);
        let maxfetch = ctx.opt_usize("maxfetch", 300);
        let mut scanned = 0usize;
        for e in entries {
            if ctx.is_cancelled() || scanned >= maxrepofiles {
                break;
            }
            if e.get("type").and_then(|t| t.as_str()) != Some("blob") {
                continue;
            }
            let Some(path) = e.get("path").and_then(|p| p.as_str()) else {
                continue;
            };
            if !scannable_path(path) {
                continue;
            }
            if e.get("size").and_then(|s| s.as_u64()).unwrap_or(0) > 2_000_000 {
                continue;
            }
            if !ctx.take_budget("fetch", maxfetch) {
                break;
            }
            let url = format!("{raw}/{owner}/{repo}/{branch}/{path}");
            if let Ok(r) = ctx.http.get_cached(&url).await {
                if r.status < 400 {
                    let text: String = r.body.chars().take(maxbytes).collect();
                    self.scan_text(
                        &text,
                        &format!("github.com/{owner}/{repo}/{path}"),
                        ctx,
                        source,
                    )
                    .await;
                    scanned += 1;
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Module for SecretScan {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let maxbytes = ctx.opt_usize("maxbytes", 1_048_576);

        // Content already in hand (when http_probe stored it) — scan for free.
        if event.event_type == "TARGET_WEB_CONTENT" {
            let text: String = event.data.chars().take(maxbytes).collect();
            self.scan_text(&text, "page content", ctx, event).await;
            return Ok(());
        }

        // A discovered public repository — list and scan its files.
        if event.event_type == "PUBLIC_CODE_REPO" {
            let scanrepos = ctx.opt("scanrepos").is_none() || ctx.opt_bool("scanrepos");
            if scanrepos {
                if let Some((owner, repo)) = parse_github_repo(event.data.trim()) {
                    if let Err(e) = self.scan_github_repo(&owner, &repo, ctx, event).await {
                        tracing::debug!("repo secret scan {owner}/{repo}: {e}");
                    }
                }
            }
            return Ok(());
        }

        // Otherwise it's a URL: fetch the asset ourselves if it's the kind that
        // tends to carry secrets, and if it's in scope.
        let url = event.data.trim();
        if !scannable(url) || !ctx.url_in_scope(url) {
            return Ok(());
        }
        let maxfetch = ctx.opt_usize("maxfetch", 300);
        if !ctx.take_budget("fetch", maxfetch) {
            return Ok(());
        }
        let resp = match ctx.http.get_cached(url).await {
            Ok(r) if r.status < 400 => r,
            _ => return Ok(()),
        };
        let text: String = resp.body.chars().take(maxbytes).collect();
        self.scan_text(&text, url, ctx, event).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_separates_random_from_words() {
        assert!(entropy("password") < 3.0);
        assert!(entropy("aGVsbG8td29ybGQtc2VjcmV0LXZhbHVl") > 3.5);
    }

    #[test]
    fn redaction_keeps_prefix_only() {
        assert_eq!(redact("AKIAIOSFODNN7EXAMPLE", 8), "AKIAIOSF…redacted");
        assert_eq!(redact("abc", 8), "ab…redacted");
    }

    #[test]
    fn detects_aws_access_key() {
        let hay = r#"const k = "AKIAIOSFODNN7EXAMPLE";"#;
        let det = DETECTORS
            .iter()
            .find(|d| d.name == "AWS access key ID")
            .unwrap();
        assert!(det.re.is_match(hay));
    }

    #[test]
    fn detects_private_key_and_github_token() {
        assert!(DETECTORS
            .iter()
            .any(|d| d.re.is_match("-----BEGIN OPENSSH PRIVATE KEY-----")));
        assert!(DETECTORS
            .iter()
            .any(|d| d.re.is_match("ghp_1234567890abcdefghijklmnopqrstuvwxyzAB")));
    }

    #[test]
    fn detects_db_connection_strings_and_new_tokens() {
        let m = |name: &str, hay: &str| {
            DETECTORS
                .iter()
                .find(|d| d.name == name)
                .unwrap_or_else(|| panic!("no detector {name}"))
                .re
                .is_match(hay)
        };
        // DB connection strings WITH credentials match.
        assert!(m(
            "MongoDB connection string with credentials",
            "mongodb+srv://admin:S3cretPass@cluster0.ab12.mongodb.net/db"
        ));
        assert!(m(
            "SQL database connection string with credentials",
            "postgres://app_user:hunter2xy@db.internal:5432/prod"
        ));
        // A bare, credential-less URL must NOT match (no user:pass@).
        assert!(!m(
            "MongoDB connection string with credentials",
            "mongodb://localhost:27017/test"
        ));
        // Modern tokens.
        assert!(m(
            "GitLab runner authentication token",
            concat!("glrt", "-abcDEF1234567890_xyz")
        ));
        assert!(m(
            "Azure storage account key",
            "AccountKey=abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwx=="
        ));
        assert!(m(
            "Notion integration token",
            "ntn_123456789012345678901234567890123456AB"
        ));
    }

    #[test]
    fn generic_needs_entropy_and_rejects_placeholders() {
        // High-entropy real-looking value matches.
        let good = r#"api_key = "Zx9Kq2mWv7pLs4Rt8Nc1Yb6Ad3Fh0Gj5" "#;
        let c = GENERIC.captures(good).unwrap();
        let v = c.get(2).unwrap().as_str();
        assert!(entropy(v) >= 3.5 && !is_placeholder(v));

        // Placeholder is rejected even though it matches the shape.
        let bad = r#"api_key = "your-api-key-example-here-xx" "#;
        let c2 = GENERIC.captures(bad).unwrap();
        assert!(is_placeholder(c2.get(2).unwrap().as_str()));
    }

    #[test]
    fn public_keys_are_not_flagged() {
        // Publishable keys are public by design — these must be skipped.
        let no_extra: Vec<String> = vec![];
        assert!(is_public_key("pk_live_51Habc123Def456Ghi789", &no_extra));
        assert!(is_public_key("pk_test_51Habc123Def456Ghi789", &no_extra));
        assert!(is_public_key(
            "phc_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
            &no_extra
        ));
        assert!(is_public_key(
            "pk.eyJ1IjoibWFwYm94IiwiYSI6IjEyMyJ9",
            &no_extra
        ));
        assert!(is_public_key("pub_1234567890abcdefXYZ", &no_extra));
        assert!(is_public_key("public-site-key-abc123def456", &no_extra));
        assert!(is_public_key("publishableKeyAbc123Def456Ghi", &no_extra));
        // A genuine random secret is NOT treated as public.
        assert!(!is_public_key(
            "Zx9Kq2mWv7pLs4Rt8Nc1Yb6Ad3Fh0Gj5",
            &no_extra
        ));
        assert!(!is_public_key(
            concat!("sk_", "live_realSecretValue1234567890"),
            &no_extra
        ));
        // Operator-supplied extra prefix is honoured.
        let extra = vec!["mysite_".to_string()];
        assert!(is_public_key("mysite_frontendkey12345678", &extra));
        assert!(!is_public_key("other_frontendkey12345678", &extra));
    }

    #[test]
    fn scannable_picks_code_and_root_only() {
        assert!(scannable("https://x.test/"));
        assert!(scannable("https://x.test/app.min.js"));
        assert!(scannable("https://x.test/.env"));
        assert!(scannable("https://x.test/config.json"));
        assert!(!scannable("https://x.test/about.html"));
        assert!(!scannable("https://x.test/images/logo.png"));
    }

    #[test]
    fn scannable_path_recognizes_secret_filenames() {
        assert!(scannable_path("src/app.js"));
        assert!(scannable_path(".env.production"));
        assert!(scannable_path("deploy/credentials"));
        assert!(scannable_path("backend/settings.py"));
        assert!(scannable_path("docker-compose.yml"));
        assert!(!scannable_path("README.md"));
        assert!(!scannable_path("assets/logo.png"));
    }

    #[test]
    fn parses_github_repo_urls() {
        assert_eq!(
            parse_github_repo("https://github.com/octocat/hello"),
            Some(("octocat".into(), "hello".into()))
        );
        assert_eq!(
            parse_github_repo("https://github.com/octocat/hello.git"),
            Some(("octocat".into(), "hello".into()))
        );
        assert_eq!(parse_github_repo("https://gitlab.com/octocat/hello"), None);
        assert_eq!(parse_github_repo("https://github.com/octocat"), None);
    }
}
