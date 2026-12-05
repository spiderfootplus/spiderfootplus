//! E-mail addresses at the target's domain from Hunter, which collects the
//! addresses published on public web pages. `email_harvest` only sees the
//! pages a scan fetches; Hunter has already read the rest of the web.
//!
//! Each address is reported as the organisation's own (`EMAILADDR`), or as a
//! role address (`EMAILADDR_GENERIC`) when Hunter marks it generic. A named
//! owner becomes a `HUMAN_NAME` linked to the address.
//!
//! Passive: the query goes to Hunter, never to the target. Needs the
//! operator's own key. Every page of results costs one Hunter search credit.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

const SOURCE: &str = "Hunter";

/// One address in a domain-search answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    pub email: String,
    /// A role address such as `info@` or `support@`.
    pub generic: bool,
    /// "First Last" when Hunter knows both.
    pub name: Option<String>,
}

/// The addresses in a `/v2/domain-search` answer and the total Hunter holds
/// for the domain (more than one page when it exceeds the page size).
pub fn parse(v: &Value) -> (Vec<Found>, usize) {
    let total = v
        .pointer("/meta/results")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    let text = |r: &Value, k: &str| {
        r.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    let found = v
        .pointer("/data/emails")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .filter_map(|r| {
                    let email = text(r, "value")?.to_ascii_lowercase();
                    let name = match (text(r, "first_name"), text(r, "last_name")) {
                        (Some(f), Some(l)) => Some(format!("{f} {l}")),
                        _ => None,
                    };
                    Some(Found {
                        email,
                        generic: r.get("type").and_then(Value::as_str) == Some("generic"),
                        name,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    (found, total)
}

/// The address when it is a plausible mailbox at `domain` or under it.
fn at_domain(email: &str, domain: &str) -> bool {
    let Some((local, host)) = email.rsplit_once('@') else {
        return false;
    };
    !local.is_empty()
        && !local.contains(char::is_whitespace)
        && keyed::within(domain, host).is_some()
}

#[derive(Default)]
pub struct Hunter;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "hunter",
        summary: "E-mail addresses and their owners at the target's domain, from Hunter",
        categories: ["Search Engines"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["DOMAIN_NAME"],
        produced: ["EMAILADDR", "EMAILADDR_GENERIC", "HUMAN_NAME"],
        options: [
            ("api_key", "", "Hunter API key (spiderfootplus keys set hunter)"),
            ("api_base", "https://api.hunter.io", "Hunter API base URL"),
            ("page_size", "10", "Addresses per request; the free plan allows 10, paid plans up to 100"),
            ("max_pages", "3", "Stop after this many requests per domain (one search credit each)"),
            ("names", "true", "Emit the owner's name as HUMAN_NAME when Hunter knows it")
        ],
        source: "Hunter"
    }
});

#[async_trait]
impl Module for Hunter {
    /// One key, a monthly credit allowance.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        keyed::require_key(ctx, SOURCE, "hunter")
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(domain) = keyed::domain_of(event) else {
            return Ok(());
        };
        if !ctx.first_time(domain.clone()) {
            return Ok(());
        }
        let base = keyed::base(ctx, "https://api.hunter.io");
        let size = ctx.opt_usize("page_size", 10).clamp(1, 100);
        let pages = ctx.opt_usize("max_pages", 3).max(1);

        for page in 0..pages {
            if ctx.is_cancelled() {
                break;
            }
            let offset = page * size;
            let url =
                format!("{base}/v2/domain-search?domain={domain}&limit={size}&offset={offset}");
            let Some(v) = keyed::ask(ctx, SOURCE, &url, &[("X-API-KEY", keyed::key(ctx))]).await?
            else {
                break;
            };
            let (found, total) = parse(&v);
            let got = found.len();
            for f in found {
                if !at_domain(&f.email, &domain) || !ctx.first_in("email", f.email.clone()) {
                    continue;
                }
                let ty = if f.generic {
                    "EMAILADDR_GENERIC"
                } else {
                    "EMAILADDR"
                };
                let mail = ctx.emit(ty, f.email, event).await;
                if let Some(name) = f.name.filter(|_| ctx.opt_bool("names")) {
                    ctx.emit("HUMAN_NAME", name, &mail).await;
                }
            }
            if got < size || offset + got >= total {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ANSWER: &str = r#"{"data":{"domain":"example.com","disposable":false,"webmail":false,
        "pattern":"{first}.{last}","organization":"Example Inc","emails":[
          {"value":"Jane.Doe@example.com","type":"personal","confidence":94,
           "first_name":"Jane","last_name":"Doe","position":"CTO","sources":[]},
          {"value":"support@example.com","type":"generic","confidence":80,
           "first_name":null,"last_name":null,"sources":[]},
          {"value":"sam@example.com","type":"personal","first_name":"Sam","last_name":null},
          {"type":"personal"}]},
        "meta":{"results":23,"limit":10,"offset":0}}"#;

    #[test]
    fn reads_addresses_types_and_names() {
        let (found, total) = parse(&serde_json::from_str(ANSWER).unwrap());
        assert_eq!(total, 23);
        assert_eq!(
            found,
            vec![
                Found {
                    email: "jane.doe@example.com".into(),
                    generic: false,
                    name: Some("Jane Doe".into())
                },
                Found {
                    email: "support@example.com".into(),
                    generic: true,
                    name: None
                },
                // Half a name is not a name.
                Found {
                    email: "sam@example.com".into(),
                    generic: false,
                    name: None
                },
            ]
        );
    }

    #[test]
    fn an_error_answer_holds_nothing() {
        let v = serde_json::from_str(r#"{"errors":[{"id":"authentication_failed","code":401}]}"#)
            .unwrap();
        assert_eq!(parse(&v), (Vec::new(), 0));
    }

    #[test]
    fn only_addresses_at_the_domain_count() {
        assert!(at_domain("jane@example.com", "example.com"));
        assert!(at_domain("jane@mail.example.com", "example.com"));
        assert!(!at_domain("jane@other.test", "example.com"));
        assert!(!at_domain("jane@notexample.com", "example.com"));
        assert!(!at_domain("@example.com", "example.com"));
        assert!(!at_domain("no-at-sign", "example.com"));
    }
}
