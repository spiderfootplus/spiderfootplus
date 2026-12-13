//! What a `dns` request block asks and reads.
//!
//! This crate does not resolve names itself: the caller hands in a
//! [`Resolver`], so the scan's own resolver is the only one in use.

use async_trait::async_trait;

/// Record types a `dns` block may ask for.
pub const TYPES: &[&str] = &[
    "A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "PTR", "CAA", "SRV",
];

/// One record of an answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// The name the record is at, with its final dot.
    pub name: String,
    pub ttl: u32,
    /// `TXT`, `CNAME`, ...
    pub kind: String,
    /// The record's data as DNS writes it (`10 mail.example.com.`).
    pub data: String,
}

/// The servers' answer to one question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    /// `NOERROR` or `NXDOMAIN`.
    pub rcode: String,
    /// Every record of the answer, aliases followed on the way included.
    pub records: Vec<DnsRecord>,
}

impl DnsAnswer {
    /// The answer as matchers read it: one record a line, the columns
    /// separated by tabs (`name. 300 IN TXT "v=spf1 -all"`).
    pub fn text(&self) -> String {
        self.records
            .iter()
            .map(|r| format!("{}\t{}\tIN\t{}\t{}", r.name, r.ttl, r.kind, r.data))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Asks DNS a question for the template engine.
#[async_trait]
pub trait Resolver: Send + Sync {
    /// The answer to "records of type `kind` at `name`". A name that does
    /// not exist, or has no record of the type, is an answer (`Ok`, with no
    /// records). `Err` is for no answer at all (timeout, refusal, SERVFAIL):
    /// nothing is concluded from it and the block does not fire.
    async fn query(&self, name: &str, kind: &str) -> Result<DnsAnswer, String>;
}
