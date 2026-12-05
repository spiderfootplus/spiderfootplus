//! Security-header and cookie posture, computed from headers another
//! module already fetched. No network.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

pub struct SecurityHeaders;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "security_headers",
        summary: "Flag missing or weak HTTP security headers and insecure cookies",
        categories: ["Content Analysis"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["WEBSERVER_HTTPHEADERS"],
        produced: ["SECURITY_HEADER_MISSING", "TARGET_WEB_COOKIE", "WEBSERVER_STRANGEHEADER"],
        options: []
    }
});

const REQUIRED: &[(&str, &str)] = &[
    (
        "strict-transport-security",
        "Strict-Transport-Security missing",
    ),
    ("content-security-policy", "Content-Security-Policy missing"),
    ("x-content-type-options", "X-Content-Type-Options missing"),
    (
        "x-frame-options",
        "X-Frame-Options missing (and no CSP frame-ancestors)",
    ),
    ("referrer-policy", "Referrer-Policy missing"),
    ("permissions-policy", "Permissions-Policy missing"),
];

const LEAKY: &[&str] = &[
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
    "x-drupal-cache",
    "x-backend-server",
];

pub fn analyse(headers: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut present: Vec<(String, String)> = Vec::new();
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            present.push((k.trim().to_lowercase(), v.trim().to_string()));
        }
    }
    let get = |name: &str| {
        present
            .iter()
            .filter(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
    };
    let mut missing = Vec::new();
    let csp = get("content-security-policy").join(" ");
    for (h, msg) in REQUIRED {
        if get(h).is_empty() {
            if *h == "x-frame-options" && csp.contains("frame-ancestors") {
                continue;
            }
            missing.push(msg.to_string());
        }
    }
    if let Some(h) = get("strict-transport-security").first() {
        let max_age: u64 = h
            .split(';')
            .find_map(|p| {
                p.trim()
                    .strip_prefix("max-age=")
                    .and_then(|v| v.trim().parse().ok())
            })
            .unwrap_or(0);
        if max_age < 15_552_000 {
            missing.push(format!(
                "Strict-Transport-Security max-age too low ({max_age} < 15552000)"
            ));
        }
    }
    if !csp.is_empty() && (csp.contains("'unsafe-inline'") || csp.contains("'unsafe-eval'")) {
        missing.push("Content-Security-Policy allows unsafe-inline/unsafe-eval".into());
    }
    if get("x-content-type-options")
        .iter()
        .any(|v| !v.eq_ignore_ascii_case("nosniff"))
    {
        missing.push("X-Content-Type-Options is not nosniff".into());
    }
    let mut cookies = Vec::new();
    for c in get("set-cookie") {
        let lower = c.to_lowercase();
        let name = c.split('=').next().unwrap_or("").trim();
        let mut flags = Vec::new();
        if !lower.contains("secure") {
            flags.push("no Secure");
        }
        if !lower.contains("httponly") {
            flags.push("no HttpOnly");
        }
        if !lower.contains("samesite") {
            flags.push("no SameSite");
        }
        cookies.push(if flags.is_empty() {
            format!("{name} (ok)")
        } else {
            format!("{name} ({})", flags.join(", "))
        });
    }
    let mut leaky = Vec::new();
    for (k, v) in &present {
        if LEAKY.contains(&k.as_str()) {
            leaky.push(format!("{k}: {v}"));
        }
    }
    (missing, cookies, leaky)
}

#[async_trait]
impl Module for SecurityHeaders {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let (missing, cookies, leaky) = analyse(&event.data);
        for m in missing {
            ctx.emit("SECURITY_HEADER_MISSING", m, event).await;
        }
        for c in cookies {
            ctx.emit("TARGET_WEB_COOKIE", c, event).await;
        }
        for l in leaky {
            ctx.emit("WEBSERVER_STRANGEHEADER", l, event).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::analyse;

    #[test]
    fn flags_missing_and_weak() {
        let h = "server: x\nstrict-transport-security: max-age=100\ncontent-security-policy: default-src 'self' 'unsafe-inline'; frame-ancestors 'none'\nset-cookie: sid=1; Path=/\nx-powered-by: PHP/8";
        let (missing, cookies, leaky) = analyse(h);
        assert!(missing.iter().any(|m| m.contains("max-age too low")));
        assert!(missing.iter().any(|m| m.contains("unsafe-inline")));
        assert!(
            !missing.iter().any(|m| m.starts_with("X-Frame-Options")),
            "CSP frame-ancestors covers it"
        );
        assert!(missing.iter().any(|m| m.starts_with("Referrer-Policy")));
        assert_eq!(cookies, vec!["sid (no Secure, no HttpOnly, no SameSite)"]);
        assert_eq!(leaky, vec!["x-powered-by: PHP/8"]);
    }
}
