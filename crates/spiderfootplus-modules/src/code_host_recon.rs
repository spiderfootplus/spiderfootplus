//! Public code-host footprint for a username. Given a handle, it collects what
//! GitHub and GitLab expose publicly: profile details, the email addresses that
//! show up in a user's public commit activity, their published SSH public keys,
//! and their repositories.
//!
//! This is ordinary OSINT over public endpoints — the same data a browser would
//! show. Commit emails and profile fields can be set or spoofed by the account
//! holder, so results are leads, not proof of identity.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::BTreeSet;

#[derive(Default)]
pub struct CodeHostRecon;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "code_host_recon",
        summary: "Collect a username's public footprint on code hosts: profile, commit emails, SSH keys and repositories",
        categories: ["Social Media"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: ["apikey"],
        watched: ["USERNAME"],
        produced: ["EMAILADDR", "AFFILIATE_EMAILADDR", "HUMAN_NAME", "SOCIAL_MEDIA", "PUBLIC_CODE_REPO", "ACCOUNT_EXTERNAL_OWNED", "RAW_RIR_DATA"],
        options: [
            ("sites", "both", "Which hosts to query: both | github | gitlab"),
            ("api_key", "", "GitHub token — lifts the 60/hr anonymous limit to 5000/hr (spiderfootplus keys set code_host_recon)"),
            ("gitlab_token", "", "Optional GitLab token"),
            ("maxrepos", "100", "Report at most this many repositories per host"),
            ("maxevents", "100", "Scan at most this many public events for commit emails")
        ],
        source: "GitHub, GitLab"
    }
});

/// What we pull out of a code-host profile, host-agnostic.
#[derive(Default, Debug, PartialEq)]
struct Profile {
    name: Option<String>,
    email: Option<String>,
    company: Option<String>,
    location: Option<String>,
    blog: Option<String>,
    bio: Option<String>,
    twitter: Option<String>,
    linkedin: Option<String>,
}

fn nonempty(v: &Value, key: &str) -> Option<String> {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn parse_github_profile(v: &Value) -> Profile {
    Profile {
        name: nonempty(v, "name"),
        email: nonempty(v, "email"),
        company: nonempty(v, "company"),
        location: nonempty(v, "location"),
        blog: nonempty(v, "blog"),
        bio: nonempty(v, "bio"),
        twitter: nonempty(v, "twitter_username"),
        linkedin: None,
    }
}

fn parse_gitlab_profile(v: &Value) -> Profile {
    Profile {
        name: nonempty(v, "name"),
        email: nonempty(v, "public_email").or_else(|| nonempty(v, "email")),
        company: nonempty(v, "organization").or_else(|| nonempty(v, "work_information")),
        location: nonempty(v, "location"),
        blog: nonempty(v, "website_url"),
        bio: nonempty(v, "bio"),
        twitter: nonempty(v, "twitter"),
        linkedin: nonempty(v, "linkedin"),
    }
}

/// Pull author/committer emails out of a GitHub public-events array. The
/// interesting ones live in `PushEvent.payload.commits[].author.email`.
fn commit_emails(events: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(arr) = events.as_array() else {
        return out;
    };
    for ev in arr {
        let Some(commits) = ev.pointer("/payload/commits").and_then(|c| c.as_array()) else {
            continue;
        };
        for c in commits {
            if let Some(email) = c.pointer("/author/email").and_then(|e| e.as_str()) {
                let email = email.trim();
                // Skip GitHub's privacy-proxy noreply addresses.
                if email.contains('@') && !email.ends_with("@users.noreply.github.com") {
                    out.insert(email.to_ascii_lowercase());
                }
            }
        }
    }
    out
}

fn looks_like_username(s: &str) -> bool {
    let s = s.trim();
    !s.is_empty()
        && s.len() <= 39
        && !s.contains(['@', ' ', '/', '.'])
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

impl CodeHostRecon {
    async fn emit_profile(
        &self,
        p: &Profile,
        host: &str,
        user: &str,
        ctx: &ModuleCtx,
        src: &Event,
    ) {
        if let Some(n) = &p.name {
            ctx.emit("HUMAN_NAME", n.clone(), src).await;
        }
        if let Some(e) = &p.email {
            if e.contains('@') {
                ctx.emit("EMAILADDR", e.to_ascii_lowercase(), src).await;
            }
        }
        if let Some(t) = &p.twitter {
            let handle = t.trim_start_matches('@');
            ctx.emit(
                "SOCIAL_MEDIA",
                format!("Twitter: https://twitter.com/{handle}"),
                src,
            )
            .await;
        }
        if let Some(l) = &p.linkedin {
            ctx.emit("SOCIAL_MEDIA", format!("LinkedIn: {l}"), src)
                .await;
        }
        let mut raw = format!("{host} profile for {user}");
        for (label, val) in [
            ("name", &p.name),
            ("company", &p.company),
            ("location", &p.location),
            ("blog", &p.blog),
            ("bio", &p.bio),
        ] {
            if let Some(v) = val {
                raw.push_str(&format!("\n{label}: {v}"));
            }
        }
        ctx.emit("RAW_RIR_DATA", raw, src).await;
    }

    async fn github(&self, user: &str, ctx: &ModuleCtx, src: &Event) -> anyhow::Result<()> {
        let token = ctx.opt("api_key").filter(|k| !k.is_empty());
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
        let base = ctx
            .opt("gh_base")
            .filter(|s| !s.is_empty())
            .unwrap_or("https://api.github.com")
            .trim_end_matches('/')
            .to_string();

        // Profile.
        let resp = ctx.http.send(get(format!("{base}/users/{user}"))).await?;
        if resp.status == 404 {
            return Ok(());
        }
        if resp.status == 403 {
            anyhow::bail!(
                "GitHub rate limit for {user} (set a token: spiderfootplus keys set code_host_recon)"
            );
        }
        if resp.status >= 400 {
            anyhow::bail!("GitHub returned HTTP {} for {user}", resp.status);
        }
        let prof: Value = serde_json::from_str(&resp.body)?;
        ctx.emit(
            "ACCOUNT_EXTERNAL_OWNED",
            format!("https://github.com/{user}"),
            src,
        )
        .await;
        self.emit_profile(&parse_github_profile(&prof), "GitHub", user, ctx, src)
            .await;

        // Commit emails from public activity.
        let maxevents = ctx.opt_usize("maxevents", 100).clamp(1, 100);
        if let Ok(r) = ctx
            .http
            .send(get(format!(
                "{base}/users/{user}/events/public?per_page={maxevents}"
            )))
            .await
        {
            if r.status == 200 {
                if let Ok(events) = serde_json::from_str::<Value>(&r.body) {
                    for email in commit_emails(&events) {
                        ctx.emit("EMAILADDR", email, src).await;
                    }
                }
            }
        }

        // Public SSH keys.
        if let Ok(r) = ctx
            .http
            .send(get(format!("{base}/users/{user}/keys")))
            .await
        {
            if r.status == 200 {
                if let Ok(Value::Array(keys)) = serde_json::from_str::<Value>(&r.body) {
                    let n = keys.len();
                    if n > 0 {
                        ctx.emit(
                            "RAW_RIR_DATA",
                            format!("{user} has {n} public SSH key(s) on GitHub"),
                            src,
                        )
                        .await;
                    }
                }
            }
        }

        // Repositories.
        let maxrepos = ctx.opt_usize("maxrepos", 100).clamp(1, 100);
        if let Ok(r) = ctx
            .http
            .send(get(format!(
                "{base}/users/{user}/repos?per_page={maxrepos}&sort=pushed"
            )))
            .await
        {
            if r.status == 200 {
                if let Ok(Value::Array(repos)) = serde_json::from_str::<Value>(&r.body) {
                    for repo in repos.iter().take(maxrepos) {
                        if repo.get("fork").and_then(|f| f.as_bool()) == Some(true) {
                            continue;
                        }
                        if let Some(u) = repo.get("html_url").and_then(|u| u.as_str()) {
                            ctx.emit("PUBLIC_CODE_REPO", u.to_string(), src).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    async fn gitlab(&self, user: &str, ctx: &ModuleCtx, src: &Event) -> anyhow::Result<()> {
        let token = ctx.opt("gitlab_token").filter(|k| !k.is_empty());
        let base = ctx
            .opt("gl_base")
            .filter(|s| !s.is_empty())
            .unwrap_or("https://gitlab.com/api/v4")
            .trim_end_matches('/')
            .to_string();
        let get = |url: String| {
            let mut req = ctx
                .http
                .raw()
                .get(&url)
                .header("User-Agent", "spiderfootplus");
            if let Some(t) = token {
                req = req.header("PRIVATE-TOKEN", t);
            }
            req
        };

        // Resolve the username to a user id.
        let resp = ctx
            .http
            .send(get(format!("{base}/users?username={user}")))
            .await?;
        if resp.status >= 400 {
            return Ok(());
        }
        let Ok(Value::Array(users)) = serde_json::from_str::<Value>(&resp.body) else {
            return Ok(());
        };
        let Some(u0) = users.first() else {
            return Ok(());
        };
        let Some(id) = u0.get("id").and_then(|i| i.as_i64()) else {
            return Ok(());
        };
        ctx.emit(
            "ACCOUNT_EXTERNAL_OWNED",
            format!("https://gitlab.com/{user}"),
            src,
        )
        .await;

        // Full profile.
        if let Ok(r) = ctx.http.send(get(format!("{base}/users/{id}"))).await {
            if r.status == 200 {
                if let Ok(prof) = serde_json::from_str::<Value>(&r.body) {
                    self.emit_profile(&parse_gitlab_profile(&prof), "GitLab", user, ctx, src)
                        .await;
                }
            }
        }

        // Public SSH keys.
        if let Ok(r) = ctx.http.send(get(format!("{base}/users/{id}/keys"))).await {
            if r.status == 200 {
                if let Ok(Value::Array(keys)) = serde_json::from_str::<Value>(&r.body) {
                    if !keys.is_empty() {
                        ctx.emit(
                            "RAW_RIR_DATA",
                            format!("{user} has {} public SSH key(s) on GitLab", keys.len()),
                            src,
                        )
                        .await;
                    }
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl Module for CodeHostRecon {
    /// GitHub and GitLab rate-limit unauthenticated calls hard.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let user = event.data.trim().to_string();
        if !looks_like_username(&user) {
            return Ok(());
        }
        if !ctx.first_time(user.to_ascii_lowercase()) {
            return Ok(());
        }
        let sites = ctx.opt("sites").unwrap_or("both");
        if sites == "both" || sites == "github" {
            if let Err(e) = self.github(&user, ctx, event).await {
                tracing::debug!("github recon for {user}: {e}");
            }
        }
        if sites == "both" || sites == "gitlab" {
            if let Err(e) = self.gitlab(&user, ctx, event).await {
                tracing::debug!("gitlab recon for {user}: {e}");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_github_profile() {
        let v = json!({
            "login": "octocat", "name": "The Octocat", "email": "octo@example.com",
            "company": "@github", "location": "SF", "blog": "https://g.co",
            "bio": "hi", "twitter_username": "octo"
        });
        let p = parse_github_profile(&v);
        assert_eq!(p.name.as_deref(), Some("The Octocat"));
        assert_eq!(p.email.as_deref(), Some("octo@example.com"));
        assert_eq!(p.twitter.as_deref(), Some("octo"));
    }

    #[test]
    fn extracts_commit_emails_and_skips_noreply() {
        let events = json!([
            {"type": "PushEvent", "payload": {"commits": [
                {"author": {"name": "A", "email": "real@dev.io"}},
                {"author": {"name": "B", "email": "123+bob@users.noreply.github.com"}}
            ]}},
            {"type": "WatchEvent", "payload": {}}
        ]);
        let emails = commit_emails(&events);
        assert!(emails.contains("real@dev.io"));
        assert_eq!(emails.len(), 1);
    }

    #[test]
    fn username_validation() {
        assert!(looks_like_username("octocat"));
        assert!(looks_like_username("gonzo-sint_1"));
        assert!(!looks_like_username("a@b.com"));
        assert!(!looks_like_username("has space"));
        assert!(!looks_like_username("path/thing"));
    }

    #[test]
    fn parses_gitlab_profile_public_email() {
        let v = json!({"name": "Gonzo", "public_email": "g@x.io", "organization": "Acme"});
        let p = parse_gitlab_profile(&v);
        assert_eq!(p.email.as_deref(), Some("g@x.io"));
        assert_eq!(p.company.as_deref(), Some("Acme"));
    }
}
