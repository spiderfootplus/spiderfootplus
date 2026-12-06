//! What a person's name leads to. A name alone matches many people, so this
//! module reports candidates, not facts:
//!
//! * public code-host accounts whose profile carries exactly this name
//!   (`SIMILAR_ACCOUNT_EXTERNAL`: "similar", because a shared name is not
//!   proof of the same person);
//! * the handles such a person would commonly use (`jsmith`, `john.smith`),
//!   as `USERNAME` events for the account modules to check.
//!
//! It acts only when the name is the scan's target. Names found during a
//! domain scan (WHOIS contacts, commit authors) are not expanded, which would
//! pull strangers into the results.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, TargetKind, UseCase};

pub struct NamePivot;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "name_pivot",
        summary: "For a person's-name target: public code-host accounts carrying that name, and the likely handles for the account modules to check",
        categories: ["Social Media"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["HUMAN_NAME"],
        produced: ["SIMILAR_ACCOUNT_EXTERNAL", "USERNAME"],
        options: [
            ("api_base", "https://api.github.com", "GitHub API base URL (user search works without a key)"),
            ("max_accounts", "5", "Most name-matching accounts to report"),
            ("guess_usernames", "true", "Also emit likely handles built from the name (jsmith, john.smith, …)")
        ],
        source: "GitHub"
    }
});

/// Likely handles for a name, most common pattern first. Needs a first and
/// a last name; a single word gives nothing.
pub fn handles(name: &str) -> Vec<String> {
    let parts: Vec<String> = name
        .split_whitespace()
        .map(|p| {
            p.chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                .to_lowercase()
        })
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() < 2 {
        return Vec::new();
    }
    let (first, last) = (&parts[0], &parts[parts.len() - 1]);
    let f = &first[..1];
    let mut out = vec![
        format!("{first}{last}"),
        format!("{first}.{last}"),
        format!("{f}{last}"),
        format!("{first}_{last}"),
        format!("{first}-{last}"),
    ];
    out.dedup();
    out
}

/// (login, profile URL) of each account in a GitHub user-search answer.
pub fn parse_users(v: &Value) -> Vec<(String, String)> {
    v.get("items")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|i| {
                    Some((
                        i.get("login")?.as_str()?.to_string(),
                        i.get("html_url")?.as_str()?.to_string(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// True when a GitHub profile's `name` is this name, ignoring case and
/// extra spaces.
pub fn profile_name_is(profile: &str, name: &str) -> bool {
    let norm = |s: &str| {
        s.split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase()
    };
    serde_json::from_str::<Value>(profile)
        .ok()
        .and_then(|v| v.get("name").and_then(Value::as_str).map(norm))
        .is_some_and(|n| n == norm(name))
}

#[async_trait]
impl Module for NamePivot {
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let name = event.data.trim();
        if ctx.target.kind != TargetKind::HumanName
            || !name.eq_ignore_ascii_case(ctx.target.value.trim())
            || !ctx.first_time(name.to_lowercase())
        {
            return Ok(());
        }
        // Handles first: they need no network, so a search outage cannot lose them.
        if ctx.opt_bool("guess_usernames") {
            for h in handles(name) {
                ctx.emit("USERNAME", h, event).await;
            }
        }
        let base = ctx
            .opt("api_base")
            .unwrap_or("https://api.github.com")
            .trim_end_matches('/');
        let q: String = url::form_urlencoded::byte_serialize(
            format!("fullname:\"{}\"", name.replace('"', "")).as_bytes(),
        )
        .collect();
        let url = format!("{base}/search/users?q={q}&per_page=10");
        let Some(r) = crate::source_answer("GitHub", ctx.http.get(&url).await)? else {
            return Ok(());
        };
        let v: Value = serde_json::from_str(&r.body)
            .map_err(|_| anyhow::anyhow!("GitHub gave an answer that is not JSON"))?;
        // The search is loose (it also matches on parts of the name), so each
        // candidate's profile is read and its name compared.
        let max = ctx.opt_usize("max_accounts", 5);
        let mut reported = 0;
        for (login, link) in parse_users(&v).into_iter().take(10) {
            if reported >= max || ctx.is_cancelled() {
                break;
            }
            let Ok(Some(p)) = crate::source_answer(
                "GitHub",
                ctx.http.get(&format!("{base}/users/{login}")).await,
            ) else {
                break;
            };
            if !profile_name_is(&p.body, name) {
                continue;
            }
            reported += 1;
            ctx.emit(
                "SIMILAR_ACCOUNT_EXTERNAL",
                format!("GitHub: {link} ({login}, profile name matches)"),
                event,
            )
            .await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_handles() {
        assert_eq!(
            handles("John Smith"),
            vec![
                "johnsmith",
                "john.smith",
                "jsmith",
                "john_smith",
                "john-smith"
            ]
        );
        assert_eq!(handles("Mary Jane O'Neil")[0], "maryoneil");
        assert!(handles("Cher").is_empty());
    }

    #[test]
    fn compares_profile_names() {
        assert!(profile_name_is(
            r#"{"login":"torvalds","name":"Linus  Torvalds"}"#,
            "linus torvalds"
        ));
        assert!(!profile_name_is(
            r#"{"login":"x","name":"Linus T"}"#,
            "Linus Torvalds"
        ));
        assert!(!profile_name_is(
            r#"{"login":"x","name":null}"#,
            "Linus Torvalds"
        ));
    }

    #[test]
    fn reads_search_results() {
        let v = serde_json::from_str(
            r#"{"total_count":1,"items":[{"login":"torvalds","html_url":"https://github.com/torvalds"},{"id":3}]}"#,
        )
        .unwrap();
        assert_eq!(
            parse_users(&v),
            vec![(
                "torvalds".to_string(),
                "https://github.com/torvalds".to_string()
            )]
        );
    }
}
