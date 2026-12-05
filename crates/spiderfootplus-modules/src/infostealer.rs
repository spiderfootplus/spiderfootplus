//! Infostealer-infection exposure for a domain. Credential-stealing malware
//! (RedLine, Lumma, Raccoon, Vidar, StealC…) harvests everything a victim's browser
//! holds and ships it to logs that are then traded or dumped. This asks a public
//! infostealer-log index whether a domain's own people (employees) or its users show
//! up in those logs — a class of exposure certificate/DNS/port recon can never see,
//! and one of the most direct precursors to a real breach: a single infected employee
//! machine hands an attacker live, valid credentials.
//!
//! Employee infections are the serious signal (corporate access), graded higher than
//! user/customer infections. Fully passive, read-only — one public-API lookup per
//! domain, never a request to the target itself. Only counts and malware-family names
//! are surfaced, never a credential.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;

/// What the infostealer index knows about a domain.
#[derive(Debug, Default, PartialEq)]
pub struct StealerReport {
    pub total: u64,
    pub employees: u64,
    pub users: u64,
    pub last_employee: String,
    pub last_user: String,
    pub families: Vec<String>,
}

/// Parse a search-by-domain response. None when the domain is clean (nothing found)
/// or the body is not the expected shape.
pub fn parse_domain_report(body: &str) -> Option<StealerReport> {
    let v: Value = serde_json::from_str(body).ok()?;
    let num = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(0);
    let total = num("total");
    let employees = num("employees");
    let users = num("users");
    if total == 0 && employees == 0 && users == 0 {
        return None;
    }
    let s = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };
    // stealerFamilies is an object {family: count, ..., "total": n}; keep the
    // non-zero families by count, excluding the "total" key.
    let mut families: Vec<(String, u64)> = Vec::new();
    if let Some(map) = v.get("stealerFamilies").and_then(Value::as_object) {
        for (name, cnt) in map {
            if name.eq_ignore_ascii_case("total") {
                continue;
            }
            let c = cnt.as_u64().unwrap_or(0);
            if c > 0 {
                families.push((name.clone(), c));
            }
        }
    }
    families.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let families = families.into_iter().take(3).map(|(n, _)| n).collect();

    Some(StealerReport {
        total,
        employees,
        users,
        last_employee: s("last_employee_compromised"),
        last_user: s("last_user_compromised"),
        families,
    })
}

/// What the infostealer index knows about an email address.
#[derive(Debug, Default, PartialEq)]
pub struct EmailReport {
    pub logs: usize,
    pub corporate: u64,
    pub user: u64,
    pub last: String,
}

/// Parse a search-by-email response. None when the email is clean (no stealer
/// records) or the body is not the expected shape. Credentials (top_passwords/
/// top_logins) are intentionally ignored — only counts and dates are surfaced.
pub fn parse_email_report(body: &str) -> Option<EmailReport> {
    let v: Value = serde_json::from_str(body).ok()?;
    let stealers = v.get("stealers").and_then(Value::as_array)?;
    if stealers.is_empty() {
        return None;
    }
    let last = stealers
        .iter()
        .filter_map(|s| s.get("date_compromised").and_then(Value::as_str))
        .max()
        .unwrap_or("")
        .to_string();
    Some(EmailReport {
        logs: stealers.len(),
        corporate: v
            .get("total_corporate_services")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        user: v
            .get("total_user_services")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        last,
    })
}

#[derive(Default)]
pub struct Infostealer;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "infostealer",
        summary: "Infostealer-log exposure for the domain (compromised employee/user machines, malware families)",
        categories: ["Threat Intelligence"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["DOMAIN_NAME", "EMAILADDR"],
        produced: ["DOMAIN_INFECTED_MACHINES", "EMAILADDR_COMPROMISED", "VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM"],
        options: [
            ("api_base", "https://cavalier.hudsonrock.com/api/json/v2/osint-tools", "Infostealer-index API base URL"),
            ("max_lookups", "40", "Stop after this many domain + email lookups combined")
        ],
        source: "Hudson Rock Cavalier"
    }
});

impl Infostealer {
    async fn finding(&self, sev: Severity, msg: String, ctx: &ModuleCtx, src: &Event) {
        let ev = Event::new(ctx.scan_id, sev.event_type(), msg, "infostealer", Some(src))
            .with_risk(sev.risk());
        ctx.emit_event(ev).await;
    }
}

#[async_trait]
impl Module for Infostealer {
    /// One rate-limited third-party API.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        match event.event_type.as_str() {
            "DOMAIN_NAME" => self.handle_domain(event, ctx).await,
            "EMAILADDR" => self.handle_email(event, ctx).await,
            _ => Ok(()),
        }
    }
}

impl Infostealer {
    fn api_base<'a>(&self, ctx: &'a ModuleCtx) -> &'a str {
        ctx.opt("api_base")
            .unwrap_or("https://cavalier.hudsonrock.com/api/json/v2/osint-tools")
    }

    async fn handle_domain(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim().trim_end_matches('.').to_lowercase();
        if domain.is_empty() || !domain.contains('.') {
            return Ok(());
        }
        // One lookup slot per domain or address: false if already looked up or the cap is reached.
        if !ctx.first_in_capped("", domain.as_str(), ctx.opt_usize("max_lookups", 40)) {
            return Ok(());
        }

        let url = format!(
            "{}/search-by-domain",
            self.api_base(ctx).trim_end_matches('/')
        );
        let req = ctx
            .http
            .raw()
            .get(&url)
            .query(&[("domain", domain.as_str())]);
        let Some(resp) = crate::source_answer("Hudson Rock", ctx.http.send(req).await)? else {
            return Ok(());
        };
        let Some(rep) = parse_domain_report(&resp.body) else {
            return Ok(());
        };

        let fam = if rep.families.is_empty() {
            String::new()
        } else {
            format!("; families: {}", rep.families.join(", "))
        };

        // Record the raw exposure as intel regardless of severity.
        ctx.emit(
            "DOMAIN_INFECTED_MACHINES",
            format!(
                "{domain}: {} infostealer record(s) — {} employee, {} user",
                rep.total, rep.employees, rep.users
            ),
            event,
        )
        .await;

        // Employee infections = corporate credential theft → the serious finding.
        if rep.employees > 0 {
            let when = if rep.last_employee.is_empty() {
                String::new()
            } else {
                format!("; last {}", rep.last_employee)
            };
            self.finding(
                Severity::High,
                format!(
                    "[infostealer] {} employee machine(s) for {domain} found in infostealer logs — stolen corporate credentials, a direct breach precursor{when}{fam}",
                    rep.employees
                ),
                ctx,
                event,
            )
            .await;
        } else if rep.users > 0 {
            let when = if rep.last_user.is_empty() {
                String::new()
            } else {
                format!("; last {}", rep.last_user)
            };
            self.finding(
                Severity::Medium,
                format!(
                    "[infostealer] {} user/customer account(s) for {domain} found in infostealer logs — stolen credentials for this service{when}{fam}",
                    rep.users
                ),
                ctx,
                event,
            )
            .await;
        }
        Ok(())
    }

    async fn handle_email(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let email = event.data.trim().to_ascii_lowercase();
        if !email.contains('@') {
            return Ok(());
        }
        if !ctx.first_in_capped("", email.as_str(), ctx.opt_usize("max_lookups", 40)) {
            return Ok(());
        }
        let url = format!(
            "{}/search-by-email",
            self.api_base(ctx).trim_end_matches('/')
        );
        let req = ctx.http.raw().get(&url).query(&[("email", email.as_str())]);
        let Some(resp) = crate::source_answer("Hudson Rock", ctx.http.send(req).await)? else {
            return Ok(());
        };
        let Some(rep) = parse_email_report(&resp.body) else {
            return Ok(());
        };
        let when = if rep.last.is_empty() {
            String::new()
        } else {
            format!("; last {}", rep.last)
        };
        // Record the exposure as intel — never the stolen credentials themselves.
        ctx.emit(
            "EMAILADDR_COMPROMISED",
            format!("{email} (infostealer: {} log(s){when})", rep.logs),
            event,
        )
        .await;
        let (sev, kind) = if rep.corporate > 0 {
            (Severity::High, "corporate-service")
        } else {
            (Severity::Medium, "personal-service")
        };
        self.finding(
            sev,
            format!(
                "[infostealer] {email} found in {} infostealer log(s) with {kind} credentials — the account's device was infected and its saved logins stolen{when}",
                rep.logs
            ),
            ctx,
            event,
        )
        .await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_employee_exposure() {
        let body = r#"{
            "total": 42, "totalStealers": 40, "employees": 7, "users": 35,
            "last_employee_compromised": "2026-09-01T00:00:00.000Z",
            "last_user_compromised": "2026-10-02T00:00:00.000Z",
            "stealerFamilies": {"total": 42, "RedLine": 20, "Lumma": 15, "Vidar": 5, "KPOT": 0}
        }"#;
        let r = parse_domain_report(body).unwrap();
        assert_eq!(r.employees, 7);
        assert_eq!(r.users, 35);
        assert_eq!(r.families, vec!["RedLine", "Lumma", "Vidar"]); // sorted desc, KPOT(0) dropped
        assert_eq!(r.last_employee, "2026-09-01T00:00:00.000Z");
    }

    #[test]
    fn clean_domain_is_none() {
        let body = r#"{"total":0,"employees":0,"users":0,"stealerFamilies":{"total":0}}"#;
        assert_eq!(parse_domain_report(body), None);
        assert_eq!(parse_domain_report("not json"), None);
    }

    #[test]
    fn users_only() {
        let body = r#"{"total":3,"employees":0,"users":3,"stealerFamilies":{"StealC":3}}"#;
        let r = parse_domain_report(body).unwrap();
        assert_eq!(r.employees, 0);
        assert_eq!(r.users, 3);
        assert_eq!(r.families, vec!["StealC"]);
    }

    #[test]
    fn parses_email_exposure() {
        let body = r#"{
            "message": "found",
            "total_corporate_services": 2, "total_user_services": 9,
            "stealers": [
                {"date_compromised": "2026-05-01T00:00:00.000Z", "computer_name": "DESKTOP-1"},
                {"date_compromised": "2026-08-15T00:00:00.000Z", "computer_name": "LAPTOP-2"}
            ]
        }"#;
        let r = parse_email_report(body).unwrap();
        assert_eq!(r.logs, 2);
        assert_eq!(r.corporate, 2);
        assert_eq!(r.user, 9);
        assert_eq!(r.last, "2026-08-15T00:00:00.000Z"); // max date
    }

    #[test]
    fn clean_email_is_none() {
        assert_eq!(
            parse_email_report(r#"{"stealers":[],"message":"not found"}"#),
            None
        );
        assert_eq!(parse_email_report(r#"{"message":"not found"}"#), None);
        assert_eq!(parse_email_report("not json"), None);
    }
}
