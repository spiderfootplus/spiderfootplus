//! Scan scope: hosts and addresses a scan must leave alone (`skip`), and,
//! optionally, the only ones it may touch (`only`).
//!
//! Rules are hostnames, IP addresses or CIDR ranges:
//!
//! - `hub.example.com` matches that host and every name under it;
//! - `*.hub.example.com` matches only the names under it;
//! - `203.0.113.7` or `203.0.113.0/24` match addresses.
//!
//! An event about something out of scope is dropped before any module sees
//! it, so nothing derived from it is looked up, probed or stored. The scan
//! target itself is always in scope.
//!
//! `only` restricts each kind separately: hosts are limited only if it names
//! hosts, addresses only if it names addresses or ranges. So
//! `only: [www.example.com]` keeps the scan to that host and the addresses
//! it resolves to.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Start of the error a connection to an out-of-scope address fails with;
/// the scanner does not count such errors as module failures.
pub const OUT_OF_SCOPE: &str = "out of scope:";

/// A connection refused because it would leave the scan scope.
#[derive(Debug, thiserror::Error)]
#[error("{OUT_OF_SCOPE} {0}")]
pub struct OutOfScope(pub String);

/// Whether an error is (or wraps) an out-of-scope refusal. Checks the typed
/// error first; the text check catches modules that re-wrap errors as text.
pub fn is_out_of_scope(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<OutOfScope>()) || format!("{e:#}").contains(OUT_OF_SCOPE)
}

/// Scope as written by the user (CLI flags or the config file).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Scope {
    pub skip: Vec<String>,
    pub only: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
enum Rule {
    /// `name` itself (unless `below_only`) and anything under it.
    Host {
        name: String,
        below_only: bool,
    },
    Net(IpNet),
}

impl Rule {
    fn parse(raw: &str) -> anyhow::Result<Rule> {
        let s = raw.trim().trim_end_matches('.').to_lowercase();
        if s.is_empty() {
            anyhow::bail!("empty scope entry");
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Rule::Net(IpNet::from(ip)));
        }
        if let Ok(net) = s.parse::<IpNet>() {
            return Ok(Rule::Net(net.trunc()));
        }
        let (name, below_only) = match s.strip_prefix("*.") {
            Some(rest) => (rest.to_string(), true),
            None => (s.clone(), false),
        };
        let ok = !name.is_empty()
            && name.contains('.')
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
            && !name.starts_with('.')
            && !name.contains("..");
        if !ok {
            anyhow::bail!(
                "{raw:?} is not a hostname, IP address or CIDR range (examples: hub.example.com, *.example.com, 203.0.113.0/24)"
            );
        }
        Ok(Rule::Host { name, below_only })
    }

    fn matches(&self, s: &Subject) -> bool {
        match (self, s) {
            (Rule::Host { name, below_only }, Subject::Host(h)) => {
                h.ends_with(&format!(".{name}")) || (!below_only && h == name)
            }
            (Rule::Net(n), Subject::Ip(ip)) => n.contains(ip),
            _ => false,
        }
    }
}

/// What an event is about, for scope purposes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subject {
    Host(String),
    Ip(IpAddr),
}

impl std::fmt::Display for Subject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Subject::Host(h) => f.write_str(h),
            Subject::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

fn host_or_ip(s: &str) -> Option<Subject> {
    let s = s.trim().trim_end_matches('.');
    if s.is_empty() {
        return None;
    }
    if let Ok(ip) = s.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
        return Some(Subject::Ip(ip));
    }
    Some(Subject::Host(s.to_lowercase()))
}

/// Host of an `http(s)://` URL.
fn url_host(data: &str) -> Option<Subject> {
    let lower = data.trim_start();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .or_else(|| lower.strip_prefix("HTTPS://"))
        .or_else(|| lower.strip_prefix("HTTP://"))?;
    let authority = rest.split(['/', '?', '#', ' ']).next()?;
    let hostport = authority.rsplit('@').next()?;
    let host = if let Some(v6) = hostport.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        hostport.split(':').next()?
    };
    host_or_ip(host)
}

/// Host of `host:port` or `ip:port …` data (open-port events).
fn port_host(data: &str) -> Option<Subject> {
    let first = data.split_whitespace().next()?;
    if let Some(v6) = first.strip_prefix('[') {
        return host_or_ip(v6.split(']').next()?);
    }
    let (host, _port) = first.rsplit_once(':')?;
    if host.contains(':') {
        return None; // bare IPv6 without brackets: ambiguous
    }
    host_or_ip(host)
}

/// The host or address an event is about, if it is one scope applies to.
/// `affiliate` is true for third-party names and addresses, which `only`
/// does not restrict (they are not part of the target).
pub fn subject(event_type: &str, data: &str) -> Option<(Subject, bool)> {
    const HOSTS: &[&str] = &[
        "INTERNET_NAME",
        "INTERNET_NAME_UNRESOLVED",
        "DOMAIN_NAME",
        "CO_HOSTED_SITE",
    ];
    const AFFILIATE_HOSTS: &[&str] = &[
        "AFFILIATE_INTERNET_NAME",
        "AFFILIATE_INTERNET_NAME_UNRESOLVED",
        "AFFILIATE_DOMAIN_NAME",
    ];
    const IPS: &[&str] = &["IP_ADDRESS", "IPV6_ADDRESS"];
    const AFFILIATE_IPS: &[&str] = &["AFFILIATE_IPADDR", "AFFILIATE_IPV6_ADDRESS"];
    const PORTS: &[&str] = &["TCP_PORT_OPEN", "TCP_PORT_OPEN_BANNER", "UDP_PORT_OPEN"];

    let t = event_type;
    if HOSTS.contains(&t) || IPS.contains(&t) {
        return host_or_ip(data).map(|s| (s, false));
    }
    if AFFILIATE_HOSTS.contains(&t) || AFFILIATE_IPS.contains(&t) {
        return host_or_ip(data).map(|s| (s, true));
    }
    if PORTS.contains(&t) {
        return port_host(data).map(|s| (s, false));
    }
    url_host(data).map(|s| (s, false))
}

/// Scope compiled for fast checks during a scan.
#[derive(Debug, Clone, Default)]
pub struct ScopeRules {
    skip: Vec<Rule>,
    only: Vec<Rule>,
    target: Option<Subject>,
}

impl Scope {
    pub fn is_empty(&self) -> bool {
        self.skip.is_empty() && self.only.is_empty()
    }

    /// Split comma-separated entries and read entries from files: an entry
    /// that names an existing file contributes its lines (`#` comments and
    /// blank lines ignored).
    pub fn expand(entries: &[String]) -> anyhow::Result<Vec<String>> {
        let mut out = Vec::new();
        for e in entries {
            for part in e.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let p = std::path::Path::new(part);
                if p.is_file() {
                    let body = std::fs::read_to_string(p)
                        .map_err(|err| anyhow::anyhow!("reading {part}: {err}"))?;
                    for line in body.lines() {
                        let line = line.split('#').next().unwrap_or("").trim();
                        for item in line.split([',', ' ', '\t']).filter(|s| !s.is_empty()) {
                            out.push(item.to_string());
                        }
                    }
                } else {
                    out.push(part.to_string());
                }
            }
        }
        Ok(out)
    }

    /// Check every entry and prepare for a scan of `target`. Fails if an
    /// entry is malformed or if `skip` would exclude the target itself.
    pub fn compile(&self, target: &str) -> anyhow::Result<ScopeRules> {
        let skip = self
            .skip
            .iter()
            .map(|s| Rule::parse(s))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let only = self
            .only
            .iter()
            .map(|s| Rule::parse(s))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let tsub = host_or_ip(target).filter(|s| match s {
            Subject::Host(h) => h.contains('.') && !h.contains(' ') && !h.contains('@'),
            Subject::Ip(_) => true,
        });
        if let Some(t) = &tsub {
            if let Some(r) = skip.iter().find(|r| r.matches(t)) {
                let shown = match r {
                    Rule::Host { name, below_only } => {
                        format!("{}{name}", if *below_only { "*." } else { "" })
                    }
                    Rule::Net(n) => n.to_string(),
                };
                anyhow::bail!("--skip {shown} would skip the target {target} itself");
            }
        }
        Ok(ScopeRules {
            skip,
            only,
            target: tsub,
        })
    }
}

impl ScopeRules {
    pub fn is_empty(&self) -> bool {
        self.skip.is_empty() && self.only.is_empty()
    }

    /// True if any rule names an address or range, so connections need
    /// checking after name resolution.
    pub fn limits_addresses(&self) -> bool {
        self.skip
            .iter()
            .chain(&self.only)
            .any(|r| matches!(r, Rule::Net(_)))
    }

    /// True if a connection to `ip` would leave the scope.
    pub fn blocks_ip(&self, ip: IpAddr) -> bool {
        let s = Subject::Ip(ip);
        if self.target.as_ref() == Some(&s) {
            return false;
        }
        if self.skip.iter().any(|r| r.matches(&s)) {
            return true;
        }
        let nets: Vec<&Rule> = self
            .only
            .iter()
            .filter(|r| matches!(r, Rule::Net(_)))
            .collect();
        !nets.is_empty() && !nets.iter().any(|r| r.matches(&s))
    }

    /// `None` if the event is in scope, else the out-of-scope host/address.
    pub fn excluded(&self, event_type: &str, data: &str) -> Option<Subject> {
        if self.is_empty() {
            return None;
        }
        let (s, affiliate) = subject(event_type, data)?;
        if self.target.as_ref() == Some(&s) {
            return None;
        }
        if self.skip.iter().any(|r| r.matches(&s)) {
            return Some(s);
        }
        if affiliate || self.only.is_empty() {
            return None;
        }
        let same_kind: Vec<&Rule> = self
            .only
            .iter()
            .filter(|r| {
                matches!(
                    (r, &s),
                    (Rule::Host { .. }, Subject::Host(_)) | (Rule::Net(_), Subject::Ip(_))
                )
            })
            .collect();
        if same_kind.is_empty() || same_kind.iter().any(|r| r.matches(&s)) {
            None
        } else {
            Some(s)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(skip: &[&str], only: &[&str], target: &str) -> ScopeRules {
        Scope {
            skip: skip.iter().map(|s| s.to_string()).collect(),
            only: only.iter().map(|s| s.to_string()).collect(),
        }
        .compile(target)
        .unwrap()
    }

    #[test]
    fn skip_covers_a_host_and_everything_under_it() {
        let r = rules(&["hub.example.com"], &[], "example.com");
        assert!(r.excluded("INTERNET_NAME", "hub.example.com").is_some());
        assert!(r
            .excluded("INTERNET_NAME", "elink.hub.example.com")
            .is_some());
        assert!(r.excluded("INTERNET_NAME", "HUB.Example.com.").is_some());
        assert!(r.excluded("INTERNET_NAME", "github.example.com").is_none());
        assert!(r.excluded("INTERNET_NAME", "www.example.com").is_none());
        // URLs and ports on the host go too; descriptions do not.
        assert!(r
            .excluded("LINKED_URL_INTERNAL", "https://hub.example.com/a?b=c")
            .is_some());
        assert!(r
            .excluded(
                "URL_JAVASCRIPT_HISTORIC",
                "http://user@x.hub.example.com:8080/app.js"
            )
            .is_some());
        assert!(r
            .excluded("TCP_PORT_OPEN", "hub.example.com:443 (https)")
            .is_some());
        assert!(r
            .excluded("WEBSERVER_BANNER", "nginx on hub.example.com")
            .is_none());
    }

    #[test]
    fn wildcard_spares_the_parent() {
        let r = rules(&["*.hub.example.com"], &[], "example.com");
        assert!(r.excluded("INTERNET_NAME", "hub.example.com").is_none());
        assert!(r.excluded("INTERNET_NAME", "a.hub.example.com").is_some());
    }

    #[test]
    fn skip_addresses_and_ranges() {
        let r = rules(&["203.0.113.0/24", "2001:db8::1"], &[], "example.com");
        assert!(r.excluded("IP_ADDRESS", "203.0.113.9").is_some());
        assert!(r.excluded("IP_ADDRESS", "203.0.114.9").is_none());
        assert!(r.excluded("IPV6_ADDRESS", "2001:db8::1").is_some());
        assert!(r
            .excluded("TCP_PORT_OPEN", "203.0.113.9:80 (http)")
            .is_some());
        assert!(r
            .excluded("TCP_PORT_OPEN_BANNER", "203.0.113.9:22 SSH-2.0-x")
            .is_some());
        assert!(r
            .excluded("LINKED_URL_INTERNAL", "http://203.0.113.9/")
            .is_some());
        assert!(r
            .excluded("LINKED_URL_INTERNAL", "http://[2001:db8::1]:81/")
            .is_some());
        assert!(r.excluded("TCP_PORT_OPEN", "[2001:db8::1]:443").is_some());
    }

    #[test]
    fn only_limits_each_kind_separately() {
        let r = rules(&[], &["www.example.com", "api.example.com"], "example.com");
        assert!(r.excluded("INTERNET_NAME", "www.example.com").is_none());
        assert!(r.excluded("INTERNET_NAME", "v2.api.example.com").is_none());
        assert!(r.excluded("INTERNET_NAME", "hub.example.com").is_some());
        // The target is always in scope.
        assert!(r.excluded("DOMAIN_NAME", "example.com").is_none());
        // No address rules: addresses stay in scope.
        assert!(r.excluded("IP_ADDRESS", "198.51.100.4").is_none());
        // Third-party names are not limited by `only`.
        assert!(r
            .excluded("AFFILIATE_INTERNET_NAME", "mail.provider.net")
            .is_none());

        let r = rules(&[], &["198.51.100.0/28"], "example.com");
        assert!(r.excluded("IP_ADDRESS", "198.51.100.4").is_none());
        assert!(r.excluded("IP_ADDRESS", "198.51.100.40").is_some());
        assert!(r
            .excluded("INTERNET_NAME", "anything.example.com")
            .is_none());
    }

    #[test]
    fn skip_beats_only_and_affiliates_can_be_skipped() {
        let r = rules(
            &["mail.provider.net", "x.example.com"],
            &["example.com"],
            "example.com",
        );
        assert!(r.excluded("INTERNET_NAME", "x.example.com").is_some());
        assert!(r
            .excluded("AFFILIATE_INTERNET_NAME", "mail.provider.net")
            .is_some());
    }

    #[test]
    fn address_checks_for_connections() {
        let r = rules(&["203.0.113.0/24"], &[], "example.com");
        assert!(r.limits_addresses());
        assert!(r.blocks_ip("203.0.113.5".parse().unwrap()));
        assert!(!r.blocks_ip("198.51.100.5".parse().unwrap()));
        let r = rules(&[], &["198.51.100.0/24"], "example.com");
        assert!(r.blocks_ip("203.0.113.5".parse().unwrap()));
        assert!(!r.blocks_ip("198.51.100.5".parse().unwrap()));
        let r = rules(&["hub.example.com"], &["www.example.com"], "example.com");
        assert!(!r.limits_addresses());
        assert!(!r.blocks_ip("203.0.113.5".parse().unwrap()));
        // An IP target is always reachable.
        let r = rules(&[], &["198.51.100.0/24"], "203.0.113.9");
        assert!(!r.blocks_ip("203.0.113.9".parse().unwrap()));
    }

    #[test]
    fn rejects_bad_entries_and_skipping_the_target() {
        let bad = |e: &str| {
            Scope {
                skip: vec![e.into()],
                only: vec![],
            }
            .compile("example.com")
            .unwrap_err()
            .to_string()
        };
        assert!(bad("not a host").contains("is not a hostname"));
        assert!(bad("localhost").contains("is not a hostname"));
        assert!(bad("example.com").contains("would skip the target"));
        assert!(bad("*.com").contains("is not a hostname"));
        let ip = Scope {
            skip: vec!["10.0.0.0/8".into()],
            only: vec![],
        }
        .compile("10.1.2.3")
        .unwrap_err()
        .to_string();
        assert!(ip.contains("would skip the target 10.1.2.3"), "{ip}");
        // A skip below the target is fine.
        assert!(Scope {
            skip: vec!["*.example.com".into()],
            only: vec![],
        }
        .compile("example.com")
        .is_ok());
    }

    #[test]
    fn expand_reads_lists_and_files() {
        let dir = std::env::temp_dir().join(format!("bs-scope-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("scope.txt");
        std::fs::write(
            &f,
            "# in scope\nwww.example.com\napi.example.com, 10.0.0.0/24 # lab\n\n",
        )
        .unwrap();
        let got = Scope::expand(&[
            "a.example.com,b.example.com".into(),
            f.to_string_lossy().into_owned(),
        ])
        .unwrap();
        assert_eq!(
            got,
            [
                "a.example.com",
                "b.example.com",
                "www.example.com",
                "api.example.com",
                "10.0.0.0/24"
            ]
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
