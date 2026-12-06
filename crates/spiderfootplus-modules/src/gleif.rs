//! The legal entity behind a company name, from the Global Legal Entity
//! Identifier Foundation's public register: its LEI, and its registered and
//! head-office addresses.
//!
//! Only an exact match on the legal name is used. The register's search is
//! otherwise a text search and returns thousands of unrelated companies.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

pub struct Gleif;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "gleif",
        summary: "Legal Entity Identifier and registered addresses of a company name, from the public GLEIF register (no key)",
        categories: ["Real World"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["COMPANY_NAME"],
        produced: ["LEI", "PHYSICAL_ADDRESS"],
        options: [
            ("api_base", "https://api.gleif.org", "GLEIF API base URL"),
            ("max_lookups", "10", "Stop after this many company names")
        ],
        source: "GLEIF"
    }
});

/// A legal name as the register compares it: case, punctuation and spacing
/// do not distinguish two companies.
fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn address(a: &Value) -> Option<String> {
    let mut parts: Vec<String> = a
        .get("addressLines")
        .and_then(Value::as_array)
        .map(|l| {
            l.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    for k in ["city", "region", "postalCode", "country"] {
        if let Some(v) = a.get(k).and_then(Value::as_str).filter(|v| !v.is_empty()) {
            parts.push(v.to_string());
        }
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

/// (LEI, legal name, addresses) of the records whose legal name is `name`.
pub fn parse(v: &Value, name: &str) -> Vec<(String, String, Vec<String>)> {
    let want = norm(name);
    v.get("data")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    let lei = r.get("id")?.as_str()?.to_string();
                    let e = r.get("attributes")?.get("entity")?;
                    let legal = e.get("legalName")?.get("name")?.as_str()?.to_string();
                    if norm(&legal) != want {
                        return None;
                    }
                    let mut addrs: Vec<String> = ["headquartersAddress", "legalAddress"]
                        .iter()
                        .filter_map(|k| e.get(*k).and_then(address))
                        .collect();
                    addrs.dedup();
                    Some((lei, legal, addrs))
                })
                .collect()
        })
        .unwrap_or_default()
}

#[async_trait]
impl Module for Gleif {
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let name = event.data.trim();
        if name.len() < 4
            || !ctx.first_in_capped("name", norm(name), ctx.opt_usize("max_lookups", 10))
        {
            return Ok(());
        }
        let base = ctx
            .opt("api_base")
            .unwrap_or("https://api.gleif.org")
            .trim_end_matches('/');
        let q: String = url::form_urlencoded::byte_serialize(name.as_bytes()).collect();
        let url =
            format!("{base}/api/v1/lei-records?filter%5Bentity.legalName%5D={q}&page%5Bsize%5D=10");
        let Some(r) = crate::source_answer("GLEIF", ctx.http.get(&url).await)? else {
            return Ok(());
        };
        let v: Value = serde_json::from_str(&r.body)
            .map_err(|_| anyhow::anyhow!("GLEIF gave an answer that is not JSON"))?;
        for (lei, legal, addrs) in parse(&v, name) {
            let ev = ctx.emit("LEI", format!("{lei} ({legal})"), event).await;
            for a in addrs {
                ctx.emit("PHYSICAL_ADDRESS", a, &ev).await;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_exact_legal_name_matches() {
        let v: Value = serde_json::from_str(
            r#"{"data":[
              {"id":"5493007DY18BGNLDWU14","attributes":{"entity":{"legalName":{"name":"CLOUDFLARE, INC."},
                "legalAddress":{"addressLines":["838 WALKER ROAD"],"city":"DOVER","region":"US-DE","country":"US","postalCode":"19904"},
                "headquartersAddress":{"addressLines":["101 Townsend Street"],"city":"San Francisco","region":"US-CA","country":"US","postalCode":"94107"}}}},
              {"id":"X","attributes":{"entity":{"legalName":{"name":"Cloudflare Germany GmbH"}}}}]}"#,
        )
        .unwrap();
        let got = parse(&v, "Cloudflare, Inc.");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "5493007DY18BGNLDWU14");
        assert_eq!(
            got[0].2,
            vec![
                "101 Townsend Street, San Francisco, US-CA, 94107, US",
                "838 WALKER ROAD, DOVER, US-DE, 19904, US"
            ]
        );
        assert!(parse(&v, "Cloudflare").is_empty());
    }
}
