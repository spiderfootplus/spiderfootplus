//! Domain registration data over RDAP (the structured, JSON successor to
//! classic WHOIS). We query the aggregator at rdap.org, which redirects to the
//! authoritative registry, and pull out the registrar, any contact names and
//! e-mails that are not redacted, and the key dates. These feed the Whois
//! correlation rules (registrar outliers, names and e-mails in Whois).

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

pub struct Whois;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "whois",
        summary: "Domain registration (RDAP): registrar, contacts, and key dates",
        categories: ["Whois"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: [],
        watched: ["DOMAIN_NAME", "SIMILARDOMAIN", "CO_HOSTED_SITE_DOMAIN"],
        produced: ["DOMAIN_WHOIS", "DOMAIN_REGISTRAR", "EMAILADDR", "HUMAN_NAME", "RAW_RIR_DATA", "SIMILARDOMAIN_WHOIS", "CO_HOSTED_SITE_DOMAIN_WHOIS"],
        options: [
            ("rdap_base", "https://rdap.org", "RDAP service base URL"),
            ("max_other_domains", "25", "Most look-alike and co-hosted domains to look up; their registrar and dates are reported, their contacts are not")
        ],
        source: "RDAP"
    }
});

/// Values that mean "no real contact here" (privacy services, GDPR redaction).
fn is_redacted(s: &str) -> bool {
    let l = s.to_lowercase();
    [
        "redacted",
        "data protected",
        "privacy",
        "proxy",
        "whoisguard",
        "not disclosed",
        "gdpr",
        "withheld",
        "obscured",
        "identity protection",
        "contact privacy",
    ]
    .iter()
    .any(|m| l.contains(m))
}

/// A name that looks like an organisation, not a person.
fn looks_like_org(s: &str) -> bool {
    let l = s.to_lowercase();
    [
        " inc",
        " llc",
        " ltd",
        " corp",
        " gmbh",
        " b.v",
        " s.a",
        " co.",
        " company",
        "domains",
        "registr",
        "technolog",
        "hosting",
        "limited",
        "foundation",
        "holdings",
        "group",
        "services",
        "solutions",
        "systems",
    ]
    .iter()
    .any(|m| l.contains(m))
}

/// Pull a field value out of a jCard (vcardArray) by property name, e.g. "fn"
/// or "email". jCard shape: ["vcard", [["fn", {}, "text", "John Doe"], ...]].
fn vcard_get<'a>(entity: &'a Value, prop: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    if let Some(arr) = entity
        .get("vcardArray")
        .and_then(|v| v.as_array())
        .and_then(|a| a.get(1))
        .and_then(|v| v.as_array())
    {
        for item in arr {
            if let Some(fields) = item.as_array() {
                if fields.first().and_then(|v| v.as_str()) == Some(prop) {
                    if let Some(val) = fields.get(3).and_then(|v| v.as_str()) {
                        out.push(val);
                    }
                }
            }
        }
    }
    out
}

fn roles_contains(entity: &Value, role: &str) -> bool {
    entity
        .get("roles")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().any(|r| r.as_str() == Some(role)))
        .unwrap_or(false)
}

/// What we extract from an RDAP domain object, kept separate from emitting so it
/// can be unit-tested without the network.
#[derive(Default, Debug, PartialEq)]
pub struct Parsed {
    pub registrar: Option<String>,
    pub emails: Vec<String>,
    pub names: Vec<String>,
    pub created: Option<String>,
    pub expires: Option<String>,
    pub statuses: Vec<String>,
}

pub fn parse_rdap(v: &Value) -> Parsed {
    let mut p = Parsed::default();
    // Walk entities (may be nested under a registrar entity's own entities).
    fn walk(entity: &Value, p: &mut Parsed) {
        if roles_contains(entity, "registrar") {
            if let Some(name) = vcard_get(entity, "fn").into_iter().next() {
                if p.registrar.is_none() && !name.is_empty() {
                    p.registrar = Some(name.to_string());
                }
            }
        }
        let contact = roles_contains(entity, "registrant")
            || roles_contains(entity, "administrative")
            || roles_contains(entity, "technical");
        if contact {
            for e in vcard_get(entity, "email") {
                if !is_redacted(e) && e.contains('@') {
                    p.emails.push(e.to_lowercase());
                }
            }
            if roles_contains(entity, "registrant") {
                for n in vcard_get(entity, "fn") {
                    if !is_redacted(n) && !looks_like_org(n) && n.contains(' ') {
                        p.names.push(n.to_string());
                    }
                }
            }
        }
        if let Some(subs) = entity.get("entities").and_then(|v| v.as_array()) {
            for s in subs {
                walk(s, p);
            }
        }
    }
    if let Some(entities) = v.get("entities").and_then(|v| v.as_array()) {
        for e in entities {
            walk(e, &mut p);
        }
    }
    if let Some(events) = v.get("events").and_then(|v| v.as_array()) {
        for ev in events {
            let action = ev.get("eventAction").and_then(|v| v.as_str()).unwrap_or("");
            let date = ev.get("eventDate").and_then(|v| v.as_str()).unwrap_or("");
            match action {
                "registration" => p.created = Some(date.to_string()),
                "expiration" => p.expires = Some(date.to_string()),
                _ => {}
            }
        }
    }
    if let Some(st) = v.get("status").and_then(|v| v.as_array()) {
        for s in st {
            if let Some(s) = s.as_str() {
                p.statuses.push(s.to_string());
            }
        }
    }
    p.emails.sort();
    p.emails.dedup();
    p.names.sort();
    p.names.dedup();
    p
}

#[async_trait]
impl Module for Whois {
    /// RDAP servers rate-limit.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim_end_matches('.').to_lowercase();
        // Someone else's domain: its registration says who is behind a
        // look-alike, but its contacts are not the target's people.
        let other = match event.event_type.as_str() {
            "SIMILARDOMAIN" => Some("SIMILARDOMAIN_WHOIS"),
            "CO_HOSTED_SITE_DOMAIN" => Some("CO_HOSTED_SITE_DOMAIN_WHOIS"),
            _ => None,
        };
        if other.is_some()
            && !ctx.first_in_capped(
                "other",
                domain.as_str(),
                ctx.opt_usize("max_other_domains", 25),
            )
        {
            return Ok(());
        }
        let base = ctx
            .opt("rdap_base")
            .filter(|s| !s.is_empty())
            .unwrap_or("https://rdap.org");
        let url = format!("{}/domain/{domain}", base.trim_end_matches('/'));
        let resp = ctx.http.get(&url).await?;
        // 404 means the registry has no RDAP record: not a failure. Throttling
        // and server errors are, so the scan's confidence reflects them.
        if resp.status == 429 || resp.status >= 500 {
            anyhow::bail!("RDAP returned HTTP {}", resp.status);
        }
        if resp.status != 200 {
            return Ok(());
        }
        let v: Value = serde_json::from_str(&resp.body)
            .map_err(|e| anyhow::anyhow!("RDAP returned an unreadable response: {e}"))?;
        let p = parse_rdap(&v);

        // Summary record is the parent for contacts, so the Whois rules see
        // source.type == DOMAIN_WHOIS.
        let mut summary = format!("Domain: {domain}");
        if let Some(r) = &p.registrar {
            summary.push_str(&format!("\nRegistrar: {r}"));
        }
        if let Some(c) = &p.created {
            summary.push_str(&format!("\nCreated: {c}"));
        }
        if let Some(e) = &p.expires {
            summary.push_str(&format!("\nExpires: {e}"));
        }
        if !p.statuses.is_empty() {
            summary.push_str(&format!("\nStatus: {}", p.statuses.join(", ")));
        }
        if let Some(ty) = other {
            ctx.emit(ty, summary, event).await;
            return Ok(());
        }
        let whois_ev = ctx.emit("DOMAIN_WHOIS", summary, event).await;

        if let Some(r) = &p.registrar {
            ctx.emit("DOMAIN_REGISTRAR", r, &whois_ev).await;
        }
        for e in &p.emails {
            ctx.emit("EMAILADDR", e, &whois_ev).await;
        }
        for n in &p.names {
            ctx.emit("HUMAN_NAME", n, &whois_ev).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn extracts_registrar_contact_and_dates() {
        let rdap = json!({
            "status": ["client transfer prohibited"],
            "events": [
                {"eventAction": "registration", "eventDate": "2010-03-01T00:00:00Z"},
                {"eventAction": "expiration", "eventDate": "2027-03-01T00:00:00Z"}
            ],
            "entities": [
                {
                    "roles": ["registrar"],
                    "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar, LLC"]]]
                },
                {
                    "roles": ["registrant"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Jane Smith"], ["email", {}, "text", "jane@example.com"]]]
                }
            ]
        });
        let p = parse_rdap(&rdap);
        assert_eq!(p.registrar.as_deref(), Some("Example Registrar, LLC"));
        assert_eq!(p.emails, vec!["jane@example.com"]);
        assert_eq!(p.names, vec!["Jane Smith"]);
        assert_eq!(p.created.as_deref(), Some("2010-03-01T00:00:00Z"));
        assert_eq!(p.expires.as_deref(), Some("2027-03-01T00:00:00Z"));
    }

    #[test]
    fn redacted_contacts_are_dropped() {
        let rdap = json!({
            "entities": [
                {
                    "roles": ["registrant"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "REDACTED FOR PRIVACY"], ["email", {}, "text", "Please query the RDAP"]]]
                },
                {
                    "roles": ["registrant"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Contact Privacy Inc."], ["email", {}, "text", "owner@contactprivacy.com"]]]
                }
            ]
        });
        let p = parse_rdap(&rdap);
        assert!(p.emails.is_empty(), "{:?}", p.emails);
        assert!(p.names.is_empty(), "{:?}", p.names);
    }

    #[test]
    fn org_registrant_is_not_a_human_name() {
        let rdap = json!({
            "entities": [{
                "roles": ["registrant"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Acme Hosting Solutions"], ["email", {}, "text", "ops@acme.example"]]]
            }]
        });
        let p = parse_rdap(&rdap);
        assert_eq!(p.emails, vec!["ops@acme.example"]);
        assert!(p.names.is_empty());
    }
}
