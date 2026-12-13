//! Where an address is and whose network it is on, from IPinfo.
//!
//! Passive: the query goes to IPinfo, never to the target. Needs the
//! operator's own token. The free Lite plan answers with the country and
//! the network (AS number and name) and has no request limit; a paid token
//! can ask the Core lookup instead (`plan = core`), which adds the city and
//! region and says whether the address is a hosting, anonymising or mobile
//! one. IPv4 and IPv6 are both asked.

use crate::{keyed, module_meta};
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

const SOURCE: &str = "IPinfo";

/// What an IPinfo answer says about one address.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Info {
    /// City, region and country, as many as the plan gave, widest last.
    pub place: Vec<String>,
    /// The AS number, digits only.
    pub asn: Option<String>,
    pub as_name: Option<String>,
    /// What kind of address IPinfo says it is: `hosting`, `anonymous`
    /// (VPN, proxy, Tor or relay), `mobile`, `satellite`, `anycast`.
    pub kinds: Vec<&'static str>,
}

fn text(v: Option<&Value>) -> Option<String> {
    let s = v?.as_str()?.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// Read a Lite answer (flat), a Core answer (`geo` and `as` objects) or an
/// answer of the older `/{ip}/json` form (flat, `asn` object).
pub fn parse(v: &Value) -> Info {
    let geo = v.get("geo").unwrap_or(v);
    let place: Vec<String> = ["city", "region", "country"]
        .iter()
        .filter_map(|k| text(geo.get(*k)))
        .collect();
    let net = v
        .get("as")
        .or_else(|| v.get("asn").filter(|a| a.is_object()));
    let (asn, as_name) = match net {
        Some(n) => (text(n.get("asn")), text(n.get("name"))),
        None => (text(v.get("asn")), text(v.get("as_name"))),
    };
    let asn = asn
        .map(|a| a.trim_start_matches("AS").to_string())
        .filter(|a| !a.is_empty() && a.bytes().all(|b| b.is_ascii_digit()));
    let kinds = [
        ("is_hosting", "hosting"),
        ("is_anonymous", "anonymous"),
        ("is_mobile", "mobile"),
        ("is_satellite", "satellite"),
        ("is_anycast", "anycast"),
    ]
    .iter()
    .filter(|(k, _)| v.get(*k).and_then(Value::as_bool) == Some(true))
    .map(|(_, name)| *name)
    .collect();
    Info {
        place,
        asn,
        as_name,
        kinds,
    }
}

/// The `GEOINFO` text: the place, then what kind of address it is.
pub fn describe(ip: &str, i: &Info) -> Option<String> {
    if i.place.is_empty() {
        return None;
    }
    let kinds = if i.kinds.is_empty() {
        String::new()
    } else {
        format!(" ({})", i.kinds.join(", "))
    };
    Some(format!("{ip}: {}{kinds}", i.place.join(", ")))
}

#[derive(Default)]
pub struct IpInfo;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "ipinfo",
        summary: "Country, network and kind of each address, from IPinfo",
        categories: ["Real World"],
        use_cases: [UseCase::Passive, UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey"],
        watched: ["IP_ADDRESS", "IPV6_ADDRESS"],
        produced: ["GEOINFO", "BGP_AS_MEMBER", "BGP_AS_OWNER"],
        options: [
            ("api_key", "", "IPinfo token (spiderfootplus keys set ipinfo)"),
            ("api_base", "https://api.ipinfo.io", "IPinfo API base URL"),
            ("plan", "lite", "Which lookup to ask: lite (free: country and network) or core (paid: city, region and kind of address too)"),
            ("max_ips", "500", "Stop after looking up this many addresses")
        ],
        source: "IPinfo"
    }
});

#[async_trait]
impl Module for IpInfo {
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        keyed::require_key(ctx, SOURCE, "ipinfo")
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some(ip) = keyed::public_ip(&event.data) else {
            return Ok(());
        };
        let ip_str = ip.to_string();
        if !ctx.first_in_capped("ip", ip_str.clone(), ctx.opt_usize("max_ips", 500)) {
            return Ok(());
        }
        let path = if ctx.opt("plan").unwrap_or("").trim() == "core" {
            "lookup"
        } else {
            "lite"
        };
        let url = format!(
            "{}/{path}/{ip_str}",
            keyed::base(ctx, "https://api.ipinfo.io")
        );
        let bearer = format!("Bearer {}", keyed::key(ctx));
        let Some(v) = keyed::ask(ctx, SOURCE, &url, &[("Authorization", &bearer)]).await? else {
            return Ok(());
        };
        let info = parse(&v);
        if let Some(geo) = describe(&ip_str, &info) {
            ctx.emit("GEOINFO", geo, event).await;
        }
        if let Some(asn) = &info.asn {
            if ctx.first_in("asn", asn.clone()) {
                ctx.emit("BGP_AS_MEMBER", format!("AS{asn}"), event).await;
                if let Some(name) = &info.as_name {
                    ctx.emit("BGP_AS_OWNER", format!("AS{asn} {name}"), event)
                        .await;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_lite_answer() {
        let v = serde_json::from_str(
            r#"{"ip":"8.8.8.8","asn":"AS15169","as_name":"Google LLC","as_domain":"google.com",
                "country_code":"US","country":"United States","continent_code":"NA",
                "continent":"North America"}"#,
        )
        .unwrap();
        let i = parse(&v);
        assert_eq!(i.place, ["United States"]);
        assert_eq!(i.asn.as_deref(), Some("15169"));
        assert_eq!(i.as_name.as_deref(), Some("Google LLC"));
        assert_eq!(
            describe("8.8.8.8", &i).as_deref(),
            Some("8.8.8.8: United States")
        );
    }

    #[test]
    fn reads_a_core_answer() {
        let v = serde_json::from_str(
            r#"{"ip":"8.8.8.8","hostname":"dns.google",
                "geo":{"city":"Mountain View","region":"California","region_code":"CA",
                       "country":"United States","country_code":"US"},
                "as":{"asn":"AS15169","name":"Google LLC","domain":"google.com","type":"hosting"},
                "is_anonymous":false,"is_anycast":true,"is_hosting":true,"is_mobile":false,
                "is_satellite":false}"#,
        )
        .unwrap();
        let i = parse(&v);
        assert_eq!(
            describe("8.8.8.8", &i).as_deref(),
            Some("8.8.8.8: Mountain View, California, United States (hosting, anycast)")
        );
        assert_eq!(i.asn.as_deref(), Some("15169"));
    }

    #[test]
    fn reads_the_older_form_and_an_answer_with_nothing_in_it() {
        let v = serde_json::from_str(
            r#"{"ip":"8.8.8.8","city":"Mountain View","region":"California","country":"US",
                "asn":{"asn":"AS15169","name":"Google LLC","route":"8.8.8.0/24"}}"#,
        )
        .unwrap();
        let i = parse(&v);
        assert_eq!(i.place, ["Mountain View", "California", "US"]);
        assert_eq!(i.asn.as_deref(), Some("15169"));

        let empty = parse(&serde_json::json!({"ip": "192.0.2.1", "bogon": true}));
        assert_eq!(empty, Info::default());
        assert_eq!(describe("192.0.2.1", &empty), None);
    }
}
