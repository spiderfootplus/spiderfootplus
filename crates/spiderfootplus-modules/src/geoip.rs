//! Geolocates the target's IP addresses — country, region, city and coordinates —
//! so a scan says *where* a domain is hosted, not just on whose network. Uses a
//! free, no-key geolocation API by default; the endpoint is configurable and an
//! optional API key is sent as a bearer token for providers that want one.
//!
//! Private, loopback and reserved addresses are skipped (they have no public
//! location). Public-data only; nothing is sent to the target.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::net::IpAddr;

/// Reserved / non-routable addresses have no meaningful public geolocation.
fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
                || v4.octets()[0] >= 224)
        }
        IpAddr::V6(v6) => !(v6.is_loopback() || v6.is_unspecified()),
    }
}

/// Build the lookup URL for an IP against the configured base.
fn lookup_url(base: &str, ip: &str) -> String {
    format!("{}/{ip}", base.trim_end_matches('/'))
}

/// Turn a geolocation JSON object into a human "City, Region, Country" line, or
/// None if it carries no usable location. Tolerant of the common field names used
/// by the popular free providers.
fn format_geo(v: &Value) -> Option<String> {
    // Providers signal failure with success=false / status="fail".
    if v.get("success").and_then(Value::as_bool) == Some(false)
        || v.get("status").and_then(Value::as_str) == Some("fail")
    {
        return None;
    }
    let s = |k: &str| v.get(k).and_then(Value::as_str).filter(|x| !x.is_empty());
    let country = s("country").or_else(|| s("country_name"));
    let region = s("region")
        .or_else(|| s("region_name"))
        .or_else(|| s("regionName"));
    let city = s("city");
    let parts: Vec<&str> = [city, region, country].into_iter().flatten().collect();
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

/// Extract "lat,lon" if both are present.
fn format_coords(v: &Value) -> Option<String> {
    let num = |k: &str| {
        v.get(k).and_then(|x| {
            x.as_f64()
                .or_else(|| x.as_str().and_then(|s| s.parse().ok()))
        })
    };
    let lat = num("latitude").or_else(|| num("lat"));
    let lon = num("longitude")
        .or_else(|| num("lon"))
        .or_else(|| num("lng"));
    match (lat, lon) {
        (Some(la), Some(lo)) => Some(format!("{la},{lo}")),
        _ => None,
    }
}

#[derive(Default)]
pub struct GeoIp;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "geoip",
        summary: "Geolocate the target's IP addresses (country, region, city, coordinates)",
        categories: ["Real World"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: [],
        watched: ["IP_ADDRESS"],
        produced: ["GEOINFO", "PHYSICAL_COORDINATES"],
        options: [
            ("api_base", "https://ipwho.is", "Geolocation API base URL (a free, no-key provider by default)"),
            ("api_key", "", "Optional API key, sent as a bearer token for providers that require one")
        ],
        source: "A public IP geolocation service"
    }
});

#[async_trait]
impl Module for GeoIp {
    /// The free geolocation API allows about 45 requests a minute.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let ip_str = event.data.trim();
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            return Ok(());
        };
        if !is_public(&ip) {
            return Ok(());
        }
        if !ctx.first_time(ip_str) {
            return Ok(());
        }

        let base = ctx.opt("api_base").unwrap_or("https://ipwho.is");
        let url = lookup_url(base, ip_str);
        let mut req = ctx.http.raw().get(&url);
        if let Some(key) = ctx.opt("api_key").filter(|k| !k.is_empty()) {
            req = req.bearer_auth(key);
        }
        let Some(resp) = crate::source_answer("the geolocation service", ctx.http.send(req).await)?
        else {
            return Ok(());
        };
        let Ok(v) = serde_json::from_str::<Value>(&resp.body) else {
            return Ok(());
        };

        if let Some(geo) = format_geo(&v) {
            ctx.emit("GEOINFO", format!("{ip_str}: {geo}"), event).await;
        }
        if let Some(coords) = format_coords(&v) {
            ctx.emit("PHYSICAL_COORDINATES", coords, event).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_private_and_reserved() {
        assert!(!is_public(&"10.0.0.1".parse().unwrap()));
        assert!(!is_public(&"192.168.1.1".parse().unwrap()));
        assert!(!is_public(&"127.0.0.1".parse().unwrap()));
        assert!(!is_public(&"169.254.1.1".parse().unwrap()));
        assert!(!is_public(&"224.0.0.1".parse().unwrap()));
        assert!(is_public(&"8.8.8.8".parse().unwrap()));
        assert!(is_public(&"69.46.46.110".parse().unwrap()));
    }

    #[test]
    fn builds_lookup_url() {
        assert_eq!(
            lookup_url("https://ipwho.is", "8.8.8.8"),
            "https://ipwho.is/8.8.8.8"
        );
        assert_eq!(
            lookup_url("https://ipwho.is/", "1.1.1.1"),
            "https://ipwho.is/1.1.1.1"
        );
    }

    #[test]
    fn formats_location_and_coords() {
        let v: Value = serde_json::from_str(
            r#"{"success":true,"country":"United States","region":"California",
                "city":"Mountain View","latitude":37.386,"longitude":-122.084}"#,
        )
        .unwrap();
        assert_eq!(
            format_geo(&v),
            Some("Mountain View, California, United States".into())
        );
        assert_eq!(format_coords(&v), Some("37.386,-122.084".into()));
    }

    #[test]
    fn handles_failure_and_missing_fields() {
        let fail: Value =
            serde_json::from_str(r#"{"success":false,"message":"reserved"}"#).unwrap();
        assert_eq!(format_geo(&fail), None);
        let empty: Value = serde_json::from_str(r#"{"success":true}"#).unwrap();
        assert_eq!(format_geo(&empty), None);
        assert_eq!(format_coords(&empty), None);
        // string coordinates (some providers) still parse
        let strc: Value =
            serde_json::from_str(r#"{"status":"success","lat":"51.5","lon":"-0.12"}"#).unwrap();
        assert_eq!(format_coords(&strc), Some("51.5,-0.12".into()));
    }
}
