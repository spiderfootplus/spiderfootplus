//! Cookie security posture. `http_probe` and `security_headers` already emit one
//! `TARGET_WEB_COOKIE` per Set-Cookie, carrying the cookie name and its attributes
//! with the value stripped (e.g. `sessionid; Path=/; HttpOnly; Secure`). This
//! module reads those and flags the classic weaknesses: a cookie without `Secure`
//! can leak over plain HTTP, a session cookie without `HttpOnly` is readable by
//! JavaScript (XSS token theft), and a cookie without `SameSite` is exposed to CSRF.
//!
//! Pure analysis of attributes already collected — no network, no stored secret
//! (the value was dropped upstream), fully deterministic.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;

/// Names that indicate a session / authentication cookie, where a missing
/// `HttpOnly` flag is a real token-theft risk (vs. an analytics cookie that
/// legitimately needs to be readable by scripts).
fn is_session_cookie(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    [
        "sess",
        "sid",
        "auth",
        "token",
        "jwt",
        "login",
        "csrf",
        "xsrf",
        "phpsessid",
        "asp.net",
        "connect.sid",
    ]
    .iter()
    .any(|k| n.contains(k))
}

/// Judge one `TARGET_WEB_COOKIE` label (`name; attr; attr…`). Returns a finding
/// per weakness present. A cookie with Secure + (HttpOnly where it matters) +
/// SameSite returns nothing.
pub fn cookie_issues(label: &str) -> Vec<(Severity, String)> {
    let mut parts = label.split(';').map(str::trim);
    let name = parts.next().unwrap_or("").trim();
    if name.is_empty() {
        return Vec::new();
    }
    let attrs: Vec<String> = parts.map(|a| a.to_ascii_lowercase()).collect();
    let has = |flag: &str| {
        attrs
            .iter()
            .any(|a| a == flag || a.starts_with(&format!("{flag}=")))
    };
    let mut out = Vec::new();
    if !has("secure") {
        out.push((
            Severity::Medium,
            format!("Cookie \"{name}\" is set without the Secure flag — it can be transmitted over plain HTTP"),
        ));
    }
    if is_session_cookie(name) && !has("httponly") {
        out.push((
            Severity::Medium,
            format!("Session cookie \"{name}\" is set without HttpOnly — readable by JavaScript (token theft via XSS)"),
        ));
    }
    if !has("samesite") {
        out.push((
            Severity::Low,
            format!("Cookie \"{name}\" has no SameSite attribute — exposed to cross-site request forgery"),
        ));
    }
    out
}

#[derive(Default)]
pub struct CookieSecurity;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "cookie_security",
        summary: "Flag cookies set without Secure, HttpOnly (session cookies) or SameSite from the response's Set-Cookie attributes",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["TARGET_WEB_COOKIE"],
        produced: ["VULNERABILITY_CVE_MEDIUM", "VULNERABILITY_CVE_LOW"],
        options: []
    }
});

impl CookieSecurity {
    async fn finding(&self, sev: Severity, msg: String, ctx: &ModuleCtx, src: &Event) {
        if !ctx.first_time(msg.clone()) {
            return;
        }
        let ev = Event::new(
            ctx.scan_id,
            sev.event_type(),
            format!("[cookie_security] {msg}"),
            "cookie_security",
            Some(src),
        )
        .with_risk(sev.risk());
        ctx.emit_event(ev).await;
    }
}

#[async_trait]
impl Module for CookieSecurity {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        for (sev, msg) in cookie_issues(&event.data) {
            self.finding(sev, msg, ctx, event).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sevs(label: &str) -> Vec<Severity> {
        cookie_issues(label).into_iter().map(|(s, _)| s).collect()
    }

    #[test]
    fn hardened_cookie_is_clean() {
        assert!(cookie_issues("sid; Path=/; Secure; HttpOnly; SameSite=Lax").is_empty());
    }

    #[test]
    fn session_cookie_missing_everything() {
        // no Secure (MED), session + no HttpOnly (MED), no SameSite (LOW)
        let s = sevs("auth_token; Path=/");
        assert_eq!(s.len(), 3);
        assert_eq!(s.iter().filter(|x| **x == Severity::Medium).count(), 2);
        assert_eq!(s.iter().filter(|x| **x == Severity::Low).count(), 1);
    }

    #[test]
    fn non_session_cookie_may_lack_httponly() {
        // analytics-style cookie: Secure+SameSite present, no HttpOnly → no finding
        assert!(cookie_issues("_ga; Secure; SameSite=Lax").is_empty());
        // but missing Secure is still flagged
        assert_eq!(sevs("_ga; SameSite=Lax"), vec![Severity::Medium]);
    }

    #[test]
    fn case_insensitive_flags() {
        assert!(cookie_issues("SID; secure; httponly; samesite=strict").is_empty());
    }
}
