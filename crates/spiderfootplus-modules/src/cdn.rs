//! CDN edge address ranges (fingerprints/cdn_ranges.yaml). An address in
//! one of them is a CDN's shared front door, not the target's own server.

use ipnet::IpNet;
use once_cell::sync::Lazy;
use std::collections::BTreeMap;
use std::net::IpAddr;

const RANGES_YAML: &str = include_str!("../fingerprints/cdn_ranges.yaml");

static RANGES: Lazy<Vec<(String, IpNet)>> = Lazy::new(|| {
    let raw: BTreeMap<String, Vec<String>> = spiderfootplus_core::yaml::from_str(RANGES_YAML)
        .expect("fingerprints/cdn_ranges.yaml is valid");
    raw.into_iter()
        .flat_map(|(provider, nets)| {
            nets.into_iter().map(move |n| {
                let net: IpNet = n
                    .parse()
                    .unwrap_or_else(|e| panic!("bad range {n} for {provider}: {e}"));
                (provider.clone(), net)
            })
        })
        .collect()
});

/// The CDN whose edge network `ip` belongs to, if any.
pub fn edge_provider(ip: IpAddr) -> Option<&'static str> {
    RANGES
        .iter()
        .find(|(_, net)| net.contains(&ip))
        .map(|(p, _)| p.as_str())
}

/// Text of the PROVIDER_HOSTING event recorded for a CDN edge address.
pub fn label(provider: &str) -> String {
    format!("{provider} (CDN edge)")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn known_edges() {
        // The two addresses seen for www.osintverse.com on 17 Oct.
        assert_eq!(edge_provider(ip("104.21.1.199")), Some("Cloudflare"));
        assert_eq!(edge_provider(ip("172.67.129.226")), Some("Cloudflare"));
        assert_eq!(edge_provider(ip("2606:4700::6810:1")), Some("Cloudflare"));
        assert_eq!(edge_provider(ip("151.101.1.140")), Some("Fastly"));
        assert_eq!(edge_provider(ip("2a04:4e42::1")), Some("Fastly"));
    }

    #[test]
    fn ordinary_addresses_are_not_edges() {
        // The osintverse.com apex server, private and loopback space.
        for a in ["69.46.46.110", "10.0.0.1", "127.0.0.1", "8.8.8.8", "::1"] {
            assert_eq!(edge_provider(ip(a)), None, "{a}");
        }
        // Just outside 104.16.0.0/13 (ends at 104.23.255.255).
        assert_eq!(edge_provider(ip("104.15.255.255")), None);
        assert_eq!(edge_provider(ip("104.23.255.255")), Some("Cloudflare"));
    }

    #[test]
    fn every_range_parses() {
        assert!(RANGES.len() > 40);
    }
}
