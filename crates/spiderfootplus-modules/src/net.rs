//! Address handling shared by the modules that follow IP addresses, so IPv4
//! and IPv6 are treated alike: which addresses are worth asking an outside
//! source about, which event type an address is, how `address:port` is
//! written.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn public_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || o[0] == 0
        || o[0] >= 224
        // Carrier-grade NAT, 100.64.0.0/10.
        || (o[0] == 100 && (o[1] & 0xc0) == 64))
}

fn public_v6(v6: Ipv6Addr) -> bool {
    // An IPv4 address written as IPv6 is as public as the IPv4 address.
    if let Some(v4) = v6.to_ipv4_mapped() {
        return public_v4(v4);
    }
    let first = v6.segments()[0];
    !(v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // Unique local fc00::/7 and link-local fe80::/10.
        || (first & 0xfe00) == 0xfc00
        || (first & 0xffc0) == 0xfe80
        // Documentation 2001:db8::/32.
        || (first == 0x2001 && v6.segments()[1] == 0x0db8))
}

/// Whether an address is public and routable. A private, loopback,
/// link-local or reserved address means nothing to an internet-wide data
/// source, and must not be sent to one.
pub fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(*v4),
        IpAddr::V6(v6) => public_v6(*v6),
    }
}

/// The address in an event's data, when it is public and routable.
pub fn public_ip(s: &str) -> Option<IpAddr> {
    let ip = s.trim().parse::<IpAddr>().ok()?;
    is_public(&ip).then_some(ip)
}

/// The event type that carries an address of the scan target.
pub fn address_event(ip: &IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "IP_ADDRESS",
        IpAddr::V6(_) => "IPV6_ADDRESS",
    }
}

/// `address:port` as port events carry it: an IPv6 address in brackets.
pub fn with_port(ip: &IpAddr, port: u16) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{v4}:{port}"),
        IpAddr::V6(v6) => format!("[{v6}]:{port}"),
    }
}

/// An address as the host of a URL: an IPv6 address in brackets.
pub fn url_host(ip: &IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses_of_both_families() {
        for ok in [
            "8.8.8.8",
            "1.1.1.1",
            "100.63.255.255",
            "100.128.0.1",
            "223.255.255.1",
            "2001:4860:4860::8888",
            "2606:4700:4700::1111",
            "2a00:1450:4001::64",
            " 8.8.4.4 ",
            "::ffff:8.8.8.8",
        ] {
            assert!(public_ip(ok).is_some(), "{ok}");
        }
        for no in [
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.255",
            "0.1.2.3",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001:db8::1",
            // IPv4 private space written as IPv6.
            "::ffff:10.0.0.1",
            "::ffff:127.0.0.1",
            "not an address",
            "",
            "8.8.8.8:53",
        ] {
            assert!(public_ip(no).is_none(), "{no}");
        }
    }

    #[test]
    fn addresses_are_written_for_events_and_urls() {
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let v6: IpAddr = "2001:db8::7".parse().unwrap();
        assert_eq!(address_event(&v4), "IP_ADDRESS");
        assert_eq!(address_event(&v6), "IPV6_ADDRESS");
        assert_eq!(with_port(&v4, 443), "192.0.2.7:443");
        assert_eq!(with_port(&v6, 443), "[2001:db8::7]:443");
        assert_eq!(url_host(&v4), "192.0.2.7");
        assert_eq!(url_host(&v6), "[2001:db8::7]");
    }
}
