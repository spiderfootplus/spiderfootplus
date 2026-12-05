//! Target classification. Same set of target kinds the legacy modules accept, so
//! users can paste the same things they always did.

use ipnet::IpNet;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Domain,
    Ip,
    Ipv6,
    Netblock,
    Netblockv6,
    Asn,
    Email,
    Phone,
    HumanName,
    Username,
    Bitcoin,
}

impl TargetKind {
    /// The event type the ROOT event is "really" of, which is what modules
    /// subscribe to. Kept identical to the legacy mapping.
    pub fn event_type(self) -> &'static str {
        match self {
            TargetKind::Domain => "INTERNET_NAME",
            TargetKind::Ip => "IP_ADDRESS",
            TargetKind::Ipv6 => "IPV6_ADDRESS",
            TargetKind::Netblock => "NETBLOCK_OWNER",
            TargetKind::Netblockv6 => "NETBLOCKV6_OWNER",
            TargetKind::Asn => "BGP_AS_OWNER",
            TargetKind::Email => "EMAILADDR",
            TargetKind::Phone => "PHONE_NUMBER",
            TargetKind::HumanName => "HUMAN_NAME",
            TargetKind::Username => "USERNAME",
            TargetKind::Bitcoin => "BITCOIN_ADDRESS",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Target {
    pub value: String,
    pub kind: TargetKind,
}

static EMAIL: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[^@\s]+@[^@\s]+\.[^@\s]+$").unwrap());
static PHONE: Lazy<Regex> = Lazy::new(|| Regex::new(r"^\+\d{6,15}$").unwrap());
static ASN: Lazy<Regex> = Lazy::new(|| Regex::new(r"^(?i)AS?\d{1,10}$").unwrap());
static BTC: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^(bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$").unwrap());
static USERNAME_Q: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"^"([A-Za-z0-9_.\-]{2,64})"$"#).unwrap());
static HUMAN_Q: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"^"([A-Za-z][A-Za-z'\-]+(?: [A-Za-z][A-Za-z'\-]+)+)"$"#).unwrap());
static USERNAME: Lazy<Regex> = Lazy::new(|| Regex::new(r"^[A-Za-z0-9_.\-]{2,64}$").unwrap());
static HUMAN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^[A-Za-z][A-Za-z'\-]+(?: [A-Za-z][A-Za-z'\-]+)+$").unwrap());

impl TargetKind {
    /// The kind names accepted by `--as` and the `kind:value` form, for help text.
    pub const NAMES: &'static str =
        "domain, ip, netblock, asn, email, phone, name, username, bitcoin";

    /// A kind from its name: `domain`, `ip`, `netblock`, `asn`, `email`,
    /// `phone`, `name`, `username`, `bitcoin` (plus the stored spellings such
    /// as `humanname` and `ipv6`).
    pub fn from_name(s: &str) -> Option<TargetKind> {
        Some(
            match s
                .trim()
                .to_ascii_lowercase()
                .replace(['-', ' '], "_")
                .as_str()
            {
                "domain" | "host" | "hostname" => TargetKind::Domain,
                "ip" | "ipv4" => TargetKind::Ip,
                "ipv6" => TargetKind::Ipv6,
                "netblock" | "cidr" => TargetKind::Netblock,
                "netblockv6" => TargetKind::Netblockv6,
                "asn" => TargetKind::Asn,
                "email" => TargetKind::Email,
                "phone" => TargetKind::Phone,
                "name" | "human_name" | "humanname" | "person" => TargetKind::HumanName,
                "username" | "user" => TargetKind::Username,
                "bitcoin" | "btc" => TargetKind::Bitcoin,
                _ => return None,
            },
        )
    }

    /// The short name users type (`name`, `username`, `ip`, …).
    pub fn name(self) -> &'static str {
        match self {
            TargetKind::Domain => "domain",
            TargetKind::Ip => "ip",
            TargetKind::Ipv6 => "ipv6",
            TargetKind::Netblock => "netblock",
            TargetKind::Netblockv6 => "netblockv6",
            TargetKind::Asn => "asn",
            TargetKind::Email => "email",
            TargetKind::Phone => "phone",
            TargetKind::HumanName => "name",
            TargetKind::Username => "username",
            TargetKind::Bitcoin => "bitcoin",
        }
    }

    /// IPv4 and IPv6 count as one family, and so do v4 and v6 netblocks, so
    /// `--as ip` accepts either.
    fn family(self) -> TargetKind {
        match self {
            TargetKind::Ipv6 => TargetKind::Ip,
            TargetKind::Netblockv6 => TargetKind::Netblock,
            k => k,
        }
    }
}
static DOMAIN: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"^(?i)([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$").unwrap()
});

impl Target {
    /// Classify a user-supplied target string. Quoted strings are either a
    /// human name ("John Smith") or a username ("jsmith"), as the legacy modules expect.
    ///
    /// A `kind:value` form names the kind outright, so no quoting is needed:
    /// `username:jsmith`, `name:John Smith`, `email:a@b.co`.
    pub fn parse(raw: &str) -> Option<Target> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some((k, v)) = s.split_once(':') {
            if let Some(kind) = TargetKind::from_name(k) {
                return Target::parse_as(v, kind);
            }
        }
        Target::classify(s)
    }

    /// Read `raw` as a target of this kind, or None when it is not one.
    /// Surrounding quotes are allowed and dropped.
    pub fn parse_as(raw: &str, kind: TargetKind) -> Option<Target> {
        let s = raw.trim();
        let s = s
            .strip_prefix('"')
            .and_then(|x| x.strip_suffix('"'))
            .unwrap_or(s)
            .trim();
        match kind {
            TargetKind::Username => USERNAME.is_match(s).then(|| Target {
                value: s.to_string(),
                kind,
            }),
            TargetKind::HumanName => HUMAN.is_match(s).then(|| Target {
                value: s.to_string(),
                kind,
            }),
            _ => Target::classify(s).filter(|t| t.kind.family() == kind.family()),
        }
    }

    /// A target read back from storage: its value plus the kind recorded with
    /// it (`humanname`, `username`, …). Names and usernames have no quotes once
    /// stored, so they can only be read back with their kind.
    pub fn from_stored(value: &str, kind: &str) -> Option<Target> {
        TargetKind::from_name(kind)
            .and_then(|k| Target::parse_as(value, k))
            .or_else(|| Target::parse(value))
    }

    /// The form to store or type so that [`Target::parse`] reads it back as
    /// the same target: `username:jsmith` and `name:John Smith` for the kinds
    /// that cannot be recognised from the value alone, else the value.
    pub fn spec(&self) -> String {
        match self.kind {
            TargetKind::Username | TargetKind::HumanName => {
                format!("{}:{}", self.kind.name(), self.value)
            }
            _ => self.value.clone(),
        }
    }

    /// What `raw` probably is when it could not be classified: a person's name
    /// or a username, which have to be marked as such (`--as`, or the
    /// `kind:value` form) because many words look like either.
    pub fn suggest(raw: &str) -> Option<Target> {
        Target::parse_as(raw, TargetKind::HumanName)
            .or_else(|| Target::parse_as(raw, TargetKind::Username))
    }

    /// One line for an API or UI error: how to write `raw` so it is accepted.
    pub fn hint(raw: &str) -> Option<String> {
        Target::suggest(raw).map(|t| {
            let what = match t.kind {
                TargetKind::HumanName => "a person's name",
                _ => "a username",
            };
            format!("if it is {what}, write it as {}", t.spec())
        })
    }

    /// Recognise a target from its shape alone.
    fn classify(s: &str) -> Option<Target> {
        if let Ok(net) = s.parse::<IpNet>() {
            if s.contains('/') {
                let kind = if net.addr().is_ipv6() {
                    TargetKind::Netblockv6
                } else {
                    TargetKind::Netblock
                };
                return Some(Target {
                    value: net.to_string(),
                    kind,
                });
            }
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            let kind = if ip.is_ipv6() {
                TargetKind::Ipv6
            } else {
                TargetKind::Ip
            };
            return Some(Target {
                value: ip.to_string(),
                kind,
            });
        }
        if EMAIL.is_match(s) {
            return Some(Target {
                value: s.to_lowercase(),
                kind: TargetKind::Email,
            });
        }
        if PHONE.is_match(s) {
            return Some(Target {
                value: s.to_string(),
                kind: TargetKind::Phone,
            });
        }
        if ASN.is_match(s) {
            let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
            return Some(Target {
                value: digits,
                kind: TargetKind::Asn,
            });
        }
        if let Some(c) = HUMAN_Q.captures(s) {
            return Some(Target {
                value: c[1].to_string(),
                kind: TargetKind::HumanName,
            });
        }
        if let Some(c) = USERNAME_Q.captures(s) {
            return Some(Target {
                value: c[1].to_string(),
                kind: TargetKind::Username,
            });
        }
        if BTC.is_match(s) {
            return Some(Target {
                value: s.to_string(),
                kind: TargetKind::Bitcoin,
            });
        }
        // "example.com." is the same domain, written with its root dot.
        let name = s.strip_suffix('.').unwrap_or(s);
        if DOMAIN.is_match(name) {
            return Some(Target {
                value: name.to_lowercase(),
                kind: TargetKind::Domain,
            });
        }
        None
    }

    pub fn event_type(&self) -> &'static str {
        self.kind.event_type()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_common_inputs() {
        assert_eq!(
            Target::parse("Example.COM").unwrap().kind,
            TargetKind::Domain
        );
        assert_eq!(Target::parse("example.com").unwrap().value, "example.com");
        assert_eq!(Target::parse("8.8.8.8").unwrap().kind, TargetKind::Ip);
        assert_eq!(
            Target::parse("2606:4700::1111").unwrap().kind,
            TargetKind::Ipv6
        );
        assert_eq!(
            Target::parse("10.0.0.0/8").unwrap().kind,
            TargetKind::Netblock
        );
        assert_eq!(Target::parse("AS15169").unwrap().value, "15169");
        assert_eq!(Target::parse("a@b.co").unwrap().kind, TargetKind::Email);
        assert_eq!(
            Target::parse("+919876543210").unwrap().kind,
            TargetKind::Phone
        );
        assert_eq!(
            Target::parse("\"John Smith\"").unwrap().kind,
            TargetKind::HumanName
        );
        assert_eq!(
            Target::parse("\"jsmith\"").unwrap().kind,
            TargetKind::Username
        );
        assert_eq!(
            Target::parse("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")
                .unwrap()
                .kind,
            TargetKind::Bitcoin
        );
        assert!(Target::parse("not a target!").is_none());
    }

    #[test]
    fn a_kind_prefix_names_the_kind() {
        let u = Target::parse("username:jsmith").unwrap();
        assert_eq!((u.kind, u.value.as_str()), (TargetKind::Username, "jsmith"));
        let n = Target::parse("name:John Smith").unwrap();
        assert_eq!(
            (n.kind, n.value.as_str()),
            (TargetKind::HumanName, "John Smith")
        );
        assert_eq!(
            Target::parse("email:A@B.co").unwrap().kind,
            TargetKind::Email
        );
        // A prefix that does not fit the value is not a target.
        assert!(Target::parse("email:jsmith").is_none());
        // IPv6 addresses contain colons but no kind name.
        assert_eq!(Target::parse("fe80::1").unwrap().kind, TargetKind::Ipv6);
        assert_eq!(Target::parse("::1").unwrap().kind, TargetKind::Ipv6);
    }

    #[test]
    fn parse_as_checks_the_value_fits() {
        assert_eq!(
            Target::parse_as("jsmith", TargetKind::Username)
                .unwrap()
                .value,
            "jsmith"
        );
        assert_eq!(
            Target::parse_as("\"John Smith\"", TargetKind::HumanName)
                .unwrap()
                .value,
            "John Smith"
        );
        // `ip` takes v4 and v6 alike.
        assert_eq!(
            Target::parse_as("2606:4700::1111", TargetKind::Ip)
                .unwrap()
                .kind,
            TargetKind::Ipv6
        );
        assert!(Target::parse_as("example.com", TargetKind::Ip).is_none());
        assert!(Target::parse_as("two words!", TargetKind::Username).is_none());
    }

    #[test]
    fn stored_targets_read_back_with_their_kind() {
        let n = Target::from_stored("John Smith", "humanname").unwrap();
        assert_eq!(n.kind, TargetKind::HumanName);
        let u = Target::from_stored("jsmith", "username").unwrap();
        assert_eq!(u.kind, TargetKind::Username);
        assert_eq!(Target::parse(&u.spec()).unwrap().kind, TargetKind::Username);
        assert_eq!(Target::parse(&n.spec()).unwrap().value, "John Smith");
        assert_eq!(
            Target::from_stored("example.com", "domain").unwrap().spec(),
            "example.com"
        );
    }

    #[test]
    fn unclassified_input_gets_a_hint() {
        assert!(Target::parse("jsmith").is_none());
        assert_eq!(
            Target::suggest("jsmith").unwrap().kind,
            TargetKind::Username
        );
        assert!(Target::hint("jsmith").unwrap().ends_with("username:jsmith"));
        assert!(Target::hint("John Smith")
            .unwrap()
            .ends_with("name:John Smith"));
        assert!(Target::hint("not a target!").is_none());
    }
}
