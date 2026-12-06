//! Username → account discovery. A personal email the scan harvests carries a likely
//! username in its local part (`jane.doe@corp.com` → `jane.doe`); this checks that
//! handle against a curated set of major public platforms and reports the profiles that
//! exist. It turns a bare address into a person's footprint across code hosts, package
//! registries and dev communities — a strong OSINT pivot.
//!
//! Only personal addresses are used: role inboxes arrive as `EMAILADDR_GENERIC` (which
//! this does not watch), so `info@`/`support@` never generate junk lookups. Detection is
//! deliberately conservative — a hit needs an HTTP 200 whose final URL still carries the
//! username, which rejects the "missing user redirects to home" and soft-404 cases. The
//! built-in platform list is hand-maintained from public profile-URL patterns.
//!
//! Beyond those, the module reads the community-maintained WhatsMyName list at run time
//! (several hundred sites; fetched, never bundled, since it has its own licence). Each of
//! its entries says what an existing and a missing profile look like, and a hit needs
//! both to agree: the "exists" status and text present, the "missing" text absent.
//!
//! Because it fans out to many external sites, it runs only in the heavier investigate
//! profiles, never in a standard footprint. It never touches the target itself.

use crate::module_meta;
use async_trait::async_trait;
use futures::stream::{self, StreamExt};
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::sync::OnceCell;

/// An improbable handle used to probe each site's "missing user" response, so detection
/// calibrates itself per site instead of assuming a fixed 404 behavior.
const CONTROL_USER: &str = "zzq9x-no-such-user-77x8841";

/// (platform label, URL template with `{u}`). The list can be broad because the control
/// probe (see `hit_with_control`) makes detection safe: a site that soft-404s — returns
/// 200 for a missing user, like PyPI — is auto-skipped rather than false-reported, and
/// only sites that genuinely distinguish a missing user yield hits.
const SITES: &[(&str, &str)] = &[
    ("GitHub", "https://github.com/{u}"),
    ("GitLab", "https://gitlab.com/{u}"),
    ("dev.to", "https://dev.to/{u}"),
    ("Medium", "https://medium.com/@{u}"),
    ("PyPI", "https://pypi.org/user/{u}/"),
    ("npm", "https://www.npmjs.com/~{u}"),
    ("Docker Hub", "https://hub.docker.com/u/{u}"),
    ("Keybase", "https://keybase.io/{u}"),
    ("Replit", "https://replit.com/@{u}"),
    ("HackerOne", "https://hackerone.com/{u}"),
    ("Launchpad", "https://launchpad.net/~{u}"),
    ("GitHub Gist", "https://gist.github.com/{u}"),
    ("Pastebin", "https://pastebin.com/u/{u}"),
    ("About.me", "https://about.me/{u}"),
    ("Gumroad", "https://{u}.gumroad.com"),
];

/// Role / shared mailbox local-parts that are never a person's handle. Guards against
/// junk lookups even though role inboxes normally arrive as EMAILADDR_GENERIC.
const GENERIC: &[&str] = &[
    "info",
    "support",
    "sales",
    "admin",
    "administrator",
    "contact",
    "hello",
    "team",
    "noreply",
    "no-reply",
    "donotreply",
    "help",
    "helpdesk",
    "office",
    "mail",
    "email",
    "marketing",
    "hr",
    "jobs",
    "careers",
    "billing",
    "accounts",
    "abuse",
    "security",
    "webmaster",
    "postmaster",
    "root",
    "service",
    "newsletter",
    "press",
    "media",
];

/// Derive a candidate username from an email address. None when it is a role mailbox or
/// not handle-shaped.
pub fn username_from_email(email: &str) -> Option<String> {
    let (local, domain) = email.split_once('@')?;
    // Require a plausible domain so a bare string isn't treated as a local part.
    if !domain.contains('.') {
        return None;
    }
    let local = local.trim().to_ascii_lowercase();
    // Drop a plus-tag (jane+news@…) and surrounding dots.
    let local = local.split('+').next().unwrap_or(&local).trim_matches('.');
    sanitize_username(local)
}

/// Normalize and validate a bare username. None when it is generic or not handle-shaped.
pub fn sanitize_username(raw: &str) -> Option<String> {
    let u = raw.trim().to_ascii_lowercase();
    if u.len() < 3 || u.len() > 30 {
        return None;
    }
    if !u
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return None;
    }
    if !u.bytes().any(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    if GENERIC.contains(&u.as_str()) {
        return None;
    }
    Some(u)
}

/// A candidate profile looks present when the request lands on a 200 whose final URL
/// still carries the username — rejecting redirects to a site's home/login.
pub fn is_profile_hit(status: u16, final_url: &str, username: &str) -> bool {
    status == 200
        && final_url
            .to_ascii_lowercase()
            .contains(&username.to_ascii_lowercase())
}

/// Confirm a hit against the site's control response. `control_status` is the status the
/// site returns for a known-nonexistent user (None when that probe failed). A hit counts
/// only when the site genuinely distinguishes a missing user (control is not 200) and the
/// candidate looks present — so soft-404 sites (control == 200) never produce a hit.
pub fn hit_with_control(
    cand_status: u16,
    cand_final_url: &str,
    control_status: Option<u16>,
    username: &str,
) -> bool {
    match control_status {
        Some(cs) if cs != 200 => is_profile_hit(cand_status, cand_final_url, username),
        _ => false,
    }
}

/// One site of the WhatsMyName list that can be checked with a plain GET.
#[derive(Debug, Clone, PartialEq)]
pub struct ListedSite {
    pub name: String,
    /// URL to fetch, with `{account}` for the username.
    pub check: String,
    /// URL to show a person, when it differs from the one fetched.
    pub pretty: Option<String>,
    pub exists_status: u16,
    pub exists_text: String,
    pub missing_text: String,
    /// Characters the site drops from a handle.
    pub strip: String,
}

impl ListedSite {
    fn url(&self, template: &str, username: &str) -> String {
        let u: String = username
            .chars()
            .filter(|c| !self.strip.contains(*c))
            .collect();
        template.replace("{account}", &u)
    }

    /// True when a response is this site's "the profile exists" page.
    pub fn is_hit(&self, status: u16, body: &str) -> bool {
        status == self.exists_status
            && !self.exists_text.is_empty()
            && body.contains(&self.exists_text)
            && (self.missing_text.is_empty() || !body.contains(&self.missing_text))
    }
}

/// The checkable sites of a WhatsMyName list. Left out: sites that need a
/// POST or special headers, sites behind bot protection (they answer the same
/// to everything), entries marked invalid, sites in a skipped category, and
/// sites the built-in list already covers.
pub fn parse_site_list(body: &str, skip_categories: &[String]) -> Vec<ListedSite> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
        return Vec::new();
    };
    let builtin: Vec<String> = SITES.iter().map(|(n, _)| n.to_lowercase()).collect();
    let text = |s: &serde_json::Value, k: &str| {
        s.get(k)
            .and_then(serde_json::Value::as_str)
            .map(str::to_string)
    };
    v.get("sites")
        .and_then(serde_json::Value::as_array)
        .map(|sites| {
            sites
                .iter()
                .filter_map(|s| {
                    let name = text(s, "name")?;
                    let check = text(s, "uri_check")?;
                    let cat = text(s, "cat").unwrap_or_default().to_lowercase();
                    if s.get("post_body").is_some()
                        || s.get("headers").is_some()
                        || s.get("protection").is_some()
                        || s.get("valid").and_then(serde_json::Value::as_bool) == Some(false)
                        || !check.starts_with("https://")
                        || !check.contains("{account}")
                        || skip_categories.contains(&cat)
                        || builtin.contains(&name.to_lowercase())
                    {
                        return None;
                    }
                    Some(ListedSite {
                        name,
                        check,
                        pretty: text(s, "uri_pretty"),
                        exists_status: u16::try_from(s.get("e_code")?.as_u64()?).ok()?,
                        exists_text: text(s, "e_string")?,
                        missing_text: text(s, "m_string").unwrap_or_default(),
                        strip: text(s, "strip_bad_char").unwrap_or_default(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

#[derive(Default)]
pub struct AccountHunt {
    /// The fetched site list: public data, the same for every scan.
    listed: Arc<OnceCell<Vec<ListedSite>>>,
    /// Per-site control status (site label → status for a nonexistent user; None = the
    /// probe failed). Cached across usernames so each site is calibrated once per scan.
    controls: Mutex<HashMap<String, Option<u16>>>,
}

static META: once_cell::sync::Lazy<ModuleMeta> = once_cell::sync::Lazy::new(|| {
    module_meta! {
        name: "account_hunt",
        summary: "Finds public accounts (code hosts, package registries, dev communities) for usernames derived from harvested personal emails",
        categories: ["Footprinting"],
        use_cases: [UseCase::Investigate],
        flags: [],
        watched: ["EMAILADDR", "USERNAME"],
        produced: ["USERNAME", "ACCOUNT_EXTERNAL_OWNED", "SOCIAL_MEDIA"],
        options: [
            ("max_lookups", "10", "Stop after this many usernames"),
            ("concurrency", "10", "Parallel site checks per username"),
            ("site_list", "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json", "WhatsMyName-format site list fetched at run time, checked in addition to the built-in sites (empty to use only the built-in ones)"),
            ("max_sites", "700", "Most sites of the fetched list to check per username"),
            ("skip_categories", "xx NSFW xx,dating", "Categories of the fetched list to leave out, comma-separated")
        ],
        source: "The checked sites; site list from WhatsMyName"
    }
});

impl AccountHunt {
    /// Status a site returns for a nonexistent user, cached per scan. None when the probe
    /// failed (site unreachable), which disables detection for that site.
    async fn control_status(&self, name: &str, tmpl: &str, ctx: &ModuleCtx) -> Option<u16> {
        if let Some(v) = self.controls.lock().unwrap().get(name).copied() {
            return v;
        }
        let url = tmpl.replace("{u}", CONTROL_USER);
        let v = ctx.http.get(&url).await.ok().map(|r| r.status);
        self.controls.lock().unwrap().insert(name.to_string(), v);
        v
    }

    /// Hits among the sites of the fetched list.
    async fn hunt_listed(
        &self,
        username: &str,
        ctx: &ModuleCtx,
        conc: usize,
    ) -> Vec<(String, String)> {
        let sites = self
            .listed
            .get_or_init(|| async {
                let Some(url) = ctx
                    .opt("site_list")
                    .map(str::trim)
                    .filter(|u| !u.is_empty())
                else {
                    return Vec::new();
                };
                let skip: Vec<String> = ctx
                    .opt("skip_categories")
                    .unwrap_or("")
                    .split(',')
                    .map(|c| c.trim().to_lowercase())
                    .filter(|c| !c.is_empty())
                    .collect();
                match ctx.http.get(url).await {
                    Ok(r) if r.status == 200 => parse_site_list(&r.body, &skip),
                    _ => Vec::new(),
                }
            })
            .await;
        let max = ctx.opt_usize("max_sites", 700);
        // Owned sites, so each check borrows nothing across the stream.
        let sites: Vec<ListedSite> = sites.iter().take(max).cloned().collect();
        stream::iter(sites)
            .map(|site| {
                let uname = username.to_string();
                async move {
                    if ctx.is_cancelled() {
                        return None;
                    }
                    let r = ctx.http.get(&site.url(&site.check, &uname)).await.ok()?;
                    site.is_hit(r.status, &r.body).then(|| {
                        let link = site.url(site.pretty.as_deref().unwrap_or(&site.check), &uname);
                        (site.name.clone(), link)
                    })
                }
            })
            .buffer_unordered(conc)
            .filter_map(|r| async move { r })
            .collect()
            .await
    }

    async fn hunt(&self, username: &str, event: &Event, ctx: &ModuleCtx) {
        let conc = ctx.opt_usize("concurrency", 10).max(1);
        // Owned per-site (name, template) so each async check captures only owned/`self`
        // data — avoids borrowing `username` across the stream (HRTB inference).
        let targets: Vec<(String, String)> = SITES
            .iter()
            .map(|(name, tmpl)| (name.to_string(), tmpl.to_string()))
            .collect();
        let hits: Vec<(String, String)> = stream::iter(targets)
            .map(|(name, tmpl)| {
                let uname = username.to_string();
                async move {
                    if ctx.is_cancelled() {
                        return None;
                    }
                    let control = self.control_status(&name, &tmpl, ctx).await;
                    // Skip a site we couldn't calibrate or that soft-404s.
                    if !matches!(control, Some(cs) if cs != 200) {
                        return None;
                    }
                    let url = tmpl.replace("{u}", &uname);
                    match ctx.http.get(&url).await {
                        Ok(r) if hit_with_control(r.status, &r.final_url, control, &uname) => {
                            Some((name, r.final_url))
                        }
                        _ => None,
                    }
                }
            })
            .buffer_unordered(conc)
            .filter_map(|r| async move { r })
            .collect()
            .await;

        let mut hits = hits;
        hits.extend(self.hunt_listed(username, ctx, conc).await);
        for (name, link) in hits {
            ctx.emit(
                "ACCOUNT_EXTERNAL_OWNED",
                format!("{username} → {name}: {link}"),
                event,
            )
            .await;
            ctx.emit("SOCIAL_MEDIA", format!("{name}: {link}"), event)
                .await;
        }
    }
}

#[async_trait]
impl Module for AccountHunt {
    /// Each handler already checks many sites at once.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let username = match event.event_type.as_str() {
            "EMAILADDR" => username_from_email(event.data.trim()),
            "USERNAME" => sanitize_username(event.data.trim()),
            _ => None,
        };
        let Some(username) = username else {
            return Ok(());
        };
        if !ctx.first_in_capped("", username.as_str(), ctx.opt_usize("max_lookups", 10)) {
            return Ok(());
        }
        // Record the derived handle so it is visible as its own event, then hunt.
        if event.event_type == "EMAILADDR" {
            ctx.emit("USERNAME", username.clone(), event).await;
        }
        self.hunt(&username, event, ctx).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_site_list_and_judges_answers() {
        let body = r#"{"sites":[
          {"name":"Example Forum","uri_check":"https://forum.example/u/{account}","uri_pretty":"https://forum.example/@{account}",
           "e_code":200,"e_string":"Member since","m_string":"No such member","m_code":404,"cat":"social","strip_bad_char":"."},
          {"name":"Posts","uri_check":"https://p.example/{account}","post_body":"x","e_code":200,"e_string":"a","m_string":"b","m_code":404,"cat":"social"},
          {"name":"Guarded","uri_check":"https://g.example/{account}","protection":["cloudflare"],"e_code":200,"e_string":"a","m_string":"b","m_code":404,"cat":"social"},
          {"name":"Adult","uri_check":"https://a.example/{account}","e_code":200,"e_string":"a","m_string":"b","m_code":404,"cat":"xx NSFW xx"},
          {"name":"GitHub","uri_check":"https://github.com/{account}","e_code":200,"e_string":"a","m_string":"b","m_code":404,"cat":"coding"},
          {"name":"Plain","uri_check":"http://plain.example/{account}","e_code":200,"e_string":"a","m_string":"b","m_code":404,"cat":"social"}]}"#;
        let sites = parse_site_list(body, &["xx nsfw xx".to_string()]);
        assert_eq!(sites.len(), 1, "{sites:?}");
        let s = &sites[0];
        assert_eq!(
            s.url(&s.check, "jane.doe"),
            "https://forum.example/u/janedoe"
        );
        assert!(s.is_hit(200, "<p>Member since 2019</p>"));
        // The "missing" text wins, and so does the wrong status.
        assert!(!s.is_hit(200, "Member since … No such member"));
        assert!(!s.is_hit(404, "Member since 2019"));
        assert!(!s.is_hit(200, "Welcome"));
        assert!(parse_site_list("not json", &[]).is_empty());
    }

    #[test]
    fn derives_username_from_personal_email() {
        assert_eq!(
            username_from_email("jane.doe@corp.com").as_deref(),
            Some("jane.doe")
        );
        assert_eq!(
            username_from_email("Jane+news@corp.com").as_deref(),
            Some("jane")
        );
        assert_eq!(
            username_from_email("bob_smith@x.io").as_deref(),
            Some("bob_smith")
        );
    }

    #[test]
    fn skips_role_and_malformed() {
        assert_eq!(username_from_email("info@corp.com"), None);
        assert_eq!(username_from_email("support@corp.com"), None);
        assert_eq!(username_from_email("a@corp.com"), None); // too short
        assert_eq!(username_from_email("no-reply@corp.com"), None);
        assert_eq!(username_from_email("not-an-email"), None); // no @, whole string is the "local"
    }

    #[test]
    fn sanitize_rules() {
        assert_eq!(sanitize_username("Alice99").as_deref(), Some("alice99"));
        assert_eq!(sanitize_username("ab"), None); // too short
        assert_eq!(sanitize_username("has space"), None);
        assert_eq!(sanitize_username("drop/slash"), None);
        assert_eq!(sanitize_username("___"), None); // no alphanumeric
        assert_eq!(sanitize_username("admin"), None); // generic
    }

    #[test]
    fn hit_requires_200_and_username_in_final_url() {
        assert!(is_profile_hit(200, "https://github.com/janedoe", "janedoe"));
        assert!(is_profile_hit(200, "https://GITHUB.com/JaneDoe", "janedoe")); // case-insensitive
        assert!(!is_profile_hit(
            404,
            "https://github.com/janedoe",
            "janedoe"
        ));
        // Redirected to home / login — username gone from URL ⇒ not a hit.
        assert!(!is_profile_hit(200, "https://medium.com/", "janedoe"));
        assert!(!is_profile_hit(
            301,
            "https://github.com/janedoe",
            "janedoe"
        ));
    }

    #[test]
    fn control_gates_out_soft_404_sites() {
        // Clean-404 site: control is 404, candidate 200 with username ⇒ real hit.
        assert!(hit_with_control(
            200,
            "https://github.com/janedoe",
            Some(404),
            "janedoe"
        ));
        // Soft-404 site (PyPI): control also 200 ⇒ never a hit, no false positive.
        assert!(!hit_with_control(
            200,
            "https://pypi.org/user/janedoe/",
            Some(200),
            "janedoe"
        ));
        // Control probe failed (site unreachable) ⇒ can't confirm ⇒ no hit.
        assert!(!hit_with_control(
            200,
            "https://github.com/janedoe",
            None,
            "janedoe"
        ));
        // Candidate itself not present (404) ⇒ no hit even on a clean-404 site.
        assert!(!hit_with_control(
            404,
            "https://github.com/janedoe",
            Some(404),
            "janedoe"
        ));
    }

    #[test]
    fn every_site_template_has_placeholder() {
        for (name, tmpl) in SITES {
            assert!(tmpl.contains("{u}"), "{name} template missing {{u}}");
            assert!(tmpl.starts_with("https://"), "{name} not https");
        }
    }
}
