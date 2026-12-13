//! The DNS resolver the modules share. Every module that asks DNS a question
//! does it through [`Dns`], so the resolver library is used in one place and
//! "the servers said there is no such record" is told apart from "no server
//! answered" the same way everywhere.
//!
//! Queries go straight to the configured servers over UDP and TCP. They do
//! not pass through `--proxy`; the modules that use this carry that in their
//! own flags and documentation.

use hickory_resolver::config::{
    ConnectionConfig, LookupIpStrategy, NameServerConfig, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::Name;
use hickory_resolver::TokioResolver;
use std::net::IpAddr;
use std::time::Duration;

pub use hickory_resolver::proto::rr::RecordType;

/// Public resolvers used when a module is not given its own.
pub fn public_servers() -> Vec<IpAddr> {
    ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
        .iter()
        .map(|s| s.parse().expect("a literal address"))
        .collect()
}

/// How a resolver is set up.
#[derive(Debug, Clone)]
pub struct Setup {
    pub servers: Vec<IpAddr>,
    pub port: u16,
    /// How long to wait for one answer.
    pub timeout: Duration,
    /// How many times a query is sent before giving up.
    pub attempts: usize,
    /// Answers kept in memory; `None` keeps the library's default.
    pub cache_size: Option<u64>,
}

impl Setup {
    pub fn new(servers: Vec<IpAddr>) -> Self {
        Self {
            servers,
            port: 53,
            timeout: Duration::from_secs(4),
            attempts: 2,
            cache_size: None,
        }
    }

    pub fn port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn attempts(mut self, attempts: usize) -> Self {
        self.attempts = attempts;
        self
    }

    pub fn cache_size(mut self, entries: u64) -> Self {
        self.cache_size = Some(entries);
        self
    }
}

/// Why a question has no usable answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The servers answered: the name does not exist, or has no record of
    /// this type.
    NoRecords,
    /// No answer to conclude anything from: timeout, refusal, SERVFAIL, a
    /// name that is not a DNS name.
    NoAnswer(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::NoRecords => f.write_str("no records found"),
            Failure::NoAnswer(why) => f.write_str(why),
        }
    }
}

impl From<NetError> for Failure {
    fn from(e: NetError) -> Self {
        if e.is_no_records_found() || e.is_nx_domain() {
            Failure::NoRecords
        } else {
            Failure::NoAnswer(e.to_string())
        }
    }
}

/// Why a question got no answer, before it is sorted into a [`Failure`].
enum Unanswered {
    /// The resolver could not be set up.
    Setup(String),
    Net(NetError),
}

/// A resolver for one module.
pub struct Dns {
    /// `Err` when the resolver could not be set up; every question then
    /// fails with that reason instead of the module panicking.
    inner: Result<TokioResolver, String>,
    /// The same servers over TCP only, for answers too large for UDP.
    tcp: Result<TokioResolver, String>,
}

impl Dns {
    pub fn new(setup: Setup) -> Self {
        let servers = |udp: bool| -> Vec<NameServerConfig> {
            setup
                .servers
                .iter()
                .map(|ip| {
                    let mut connections = Vec::new();
                    if udp {
                        let mut c = ConnectionConfig::udp();
                        c.port = setup.port;
                        connections.push(c);
                    }
                    let mut c = ConnectionConfig::tcp();
                    c.port = setup.port;
                    connections.push(c);
                    NameServerConfig::new(*ip, true, connections)
                })
                .collect()
        };
        let mut opts = ResolverOpts::default();
        opts.timeout = setup.timeout;
        opts.attempts = setup.attempts;
        if let Some(n) = setup.cache_size {
            opts.cache_size = n;
        }
        // Both families, always. The library's default asks for IPv6 only
        // when a name has no IPv4 address, which hides the IPv6 addresses of
        // every dual-stack host.
        opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
        let build = |udp: bool| {
            TokioResolver::builder_with_config(
                ResolverConfig::from_name_servers(servers(udp)),
                TokioRuntimeProvider::default(),
            )
            .with_options(opts.clone())
            .build()
            .map_err(|e| format!("the DNS resolver could not be set up: {e}"))
        };
        Self {
            inner: build(true),
            tcp: build(false),
        }
    }

    /// An answer too large for UDP comes back cut short, and is asked for
    /// again over TCP. The library does this itself for one server; when
    /// two servers that were asked at once both answer "cut short", it
    /// gives up instead, so that case is finished here.
    async fn ask_net<'a, T, F>(
        &'a self,
        question: impl Fn(&'a TokioResolver) -> F,
    ) -> Result<T, Unanswered>
    where
        F: std::future::Future<Output = Result<T, NetError>>,
    {
        let setup = |why: &String| Unanswered::Setup(why.clone());
        match question(self.inner.as_ref().map_err(setup)?).await {
            Err(NetError::Truncated) => question(self.tcp.as_ref().map_err(setup)?)
                .await
                .map_err(Unanswered::Net),
            other => other.map_err(Unanswered::Net),
        }
    }

    async fn ask<'a, T, F>(
        &'a self,
        question: impl Fn(&'a TokioResolver) -> F,
    ) -> Result<T, Failure>
    where
        F: std::future::Future<Output = Result<T, NetError>>,
    {
        self.ask_net(question).await.map_err(|e| match e {
            Unanswered::Setup(why) => Failure::NoAnswer(why),
            Unanswered::Net(e) => e.into(),
        })
    }

    /// The IPv4 and IPv6 addresses of a host. Never `Ok` and empty.
    pub async fn addresses(&self, host: &str) -> Result<Vec<IpAddr>, Failure> {
        let found: Vec<IpAddr> = self.ask(|r| r.lookup_ip(host)).await?.iter().collect();
        if found.is_empty() {
            Err(Failure::NoRecords)
        } else {
            Ok(found)
        }
    }

    /// The records of one type at a name, each as DNS writes its data
    /// (`10 mail.example.com.` for an MX). Never `Ok` and empty.
    pub async fn records(&self, name: &str, kind: RecordType) -> Result<Vec<String>, Failure> {
        let answer = self.ask(|r| r.lookup(name, kind)).await?;
        let found: Vec<String> = answer
            .answers()
            .iter()
            // The chain of aliases that led here is not the answer.
            .filter(|r| r.record_type() == kind)
            .map(|r| r.data.to_string())
            .collect();
        if found.is_empty() {
            Err(Failure::NoRecords)
        } else {
            Ok(found)
        }
    }

    /// The names an address points back to (PTR), as DNS writes them.
    pub async fn names_of(&self, ip: IpAddr) -> Result<Vec<String>, Failure> {
        self.records(&Name::from(ip).to_utf8(), RecordType::PTR)
            .await
    }
}

/// The whole answer to one question, for the template engine's `dns`
/// questions: every record with its name and lifetime, and whether the name
/// exists at all.
#[async_trait::async_trait]
impl spiderfootplus_templates::Resolver for Dns {
    async fn query(
        &self,
        name: &str,
        kind: &str,
    ) -> Result<spiderfootplus_templates::DnsAnswer, String> {
        use spiderfootplus_templates::{DnsAnswer, DnsRecord};
        let kind: RecordType = kind
            .parse()
            .map_err(|_| format!("`{kind}` is not a record type"))?;
        let answer = |rcode: &str, records| DnsAnswer {
            rcode: rcode.to_string(),
            records,
        };
        match self.ask_net(|r| r.lookup(name, kind)).await {
            Ok(found) => Ok(answer(
                "NOERROR",
                found
                    .answers()
                    .iter()
                    .map(|r| DnsRecord {
                        name: r.name.to_string(),
                        ttl: r.ttl,
                        kind: r.record_type().to_string(),
                        data: r.data.to_string(),
                    })
                    .collect(),
            )),
            Err(Unanswered::Net(e)) if e.is_nx_domain() => Ok(answer("NXDOMAIN", Vec::new())),
            Err(Unanswered::Net(e)) if e.is_no_records_found() => Ok(answer("NOERROR", Vec::new())),
            Err(Unanswered::Net(e)) => Err(e.to_string()),
            Err(Unanswered::Setup(why)) => Err(why),
        }
    }
}

/// `Ok(vec![])` for "the servers answered: none", `Err` for "no answer":
/// what a check needs when a missing record is itself the finding.
pub fn or_none(answer: Result<Vec<String>, Failure>) -> Result<Vec<String>, String> {
    match answer {
        Ok(found) => Ok(found),
        Err(Failure::NoRecords) => Ok(Vec::new()),
        Err(Failure::NoAnswer(why)) => Err(why),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_record_is_not_a_failed_query() {
        assert_eq!(or_none(Err(Failure::NoRecords)), Ok(vec![]));
        assert_eq!(
            or_none(Err(Failure::NoAnswer("timed out".into()))),
            Err("timed out".to_string())
        );
        assert_eq!(or_none(Ok(vec!["a".into()])), Ok(vec!["a".to_string()]));
    }

    #[test]
    fn an_address_is_asked_about_by_its_reverse_name() {
        let v4: IpAddr = "192.0.2.7".parse().unwrap();
        let v6: IpAddr = "2001:db8::7".parse().unwrap();
        assert_eq!(Name::from(v4).to_utf8(), "7.2.0.192.in-addr.arpa.");
        assert_eq!(
            Name::from(v6).to_utf8(),
            "7.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
        );
    }

    #[tokio::test]
    async fn a_server_that_does_not_answer_is_no_answer() {
        // Nothing listens on this port of the loopback address.
        let dns = Dns::new(
            Setup::new(vec!["127.0.0.1".parse().unwrap()])
                .port(1)
                .timeout(Duration::from_millis(300))
                .attempts(1),
        );
        for answer in [
            dns.records("example.com", RecordType::TXT).await,
            dns.names_of("192.0.2.7".parse().unwrap()).await,
        ] {
            assert!(matches!(answer, Err(Failure::NoAnswer(_))), "{answer:?}");
        }
        assert!(matches!(
            dns.addresses("example.com").await,
            Err(Failure::NoAnswer(_))
        ));
    }
}
