//! The template format.
//!
//! A template is a YAML file: an `id`, `info` (name, severity, tags), and one
//! or more `http` requests, `dns` questions or `tcp` entries. An `http`
//! request sends HTTP to the scan target (a list of `path`s, or whole
//! requests written out under `raw`); a `dns` question asks for one record
//! type at the host or a name under it; a `tcp` entry reads what an open
//! port said when the port scan connected to it, and an `ssl` entry reads
//! the certificate a host served. `matchers` (and optional `extractors`) are
//! then applied to the answer. A template "fires" when its matchers pass.
//! Severity maps to VULNERABILITY_CVE_* / VULNERABILITY_GENERAL events.
//!
//! [`parse`] refuses a template the engine cannot run in full: an unknown
//! field, a pattern or expression that does not compile, a placeholder
//! nothing fills in, a method that changes the remote side. A template never
//! loads and then quietly checks nothing.

use crate::{dns, dsl, jsonpath};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Methods a template may send. Templates observe; they do not change the
/// remote side.
pub const METHODS: &[&str] = &["GET", "HEAD", "OPTIONS", "POST"];

/// Placeholders the engine fills in from the scan target.
pub const BUILTINS: &[&str] = &[
    "BaseURL", "RootURL", "Hostname", "Host", "FQDN", "Port", "Path", "Scheme",
];

/// The placeholders a `dns` question has: each is the host, which has no
/// URL around it there.
pub const DNS_BUILTINS: &[&str] = &["FQDN", "Host", "Hostname"];

/// The parts of a DNS answer. `body`, `raw` and `all` are the answer too,
/// so a matcher without a `part` reads it.
pub const DNS_PARTS: &[&str] = &["answer", "rcode", "body", "raw", "all"];

/// The placeholders a `tcp` entry has: the address the port is on, the
/// address with the port, and the port.
pub const TCP_BUILTINS: &[&str] = &["Host", "Hostname", "Port"];

/// The parts of what a port said. They are all the banner, so a matcher
/// without a `part` reads it.
pub const TCP_PARTS: &[&str] = &["banner", "data", "body", "raw", "all"];

/// The placeholders an `ssl` entry has: the host the certificate was served
/// for, the host with the port, and the port.
pub const SSL_BUILTINS: &[&str] = &["Host", "Hostname", "Port"];

/// The parts of a certificate as `tls_cert` reports it. A matcher without
/// a `part` reads all of them, one `name: value` line each.
pub const SSL_PARTS: &[&str] = &[
    "subject",
    "issuer",
    "not_after",
    "serial",
    "certificate",
    "body",
    "raw",
    "all",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    pub id: String,
    pub info: Info,
    /// Named values for `{{name}}` placeholders and matcher expressions. A
    /// value may itself hold placeholders.
    #[serde(default, deserialize_with = "scalar_map")]
    pub variables: BTreeMap<String, String>,
    #[serde(default, rename = "http", alias = "requests")]
    pub requests: Vec<Request>,
    /// Questions asked of DNS about the host, apart from the `http` requests:
    /// what one finds is not in reach of the other.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<DnsRequest>,
    /// What an open TCP port said when it was connected to, read by these
    /// entries. Nothing is sent to the port for them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tcp: Vec<TcpRequest>,
    /// The certificate a host served, read by these entries. No connection
    /// is opened for them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssl: Vec<SslRequest>,
    /// Stop after the first request block that fires.
    #[serde(default, rename = "stop-at-first-match")]
    pub stop_at_first_match: bool,
}

/// `info` keeps what the scanner uses. Other keys public templates carry
/// (author, classification, metadata, ...) are accepted and dropped.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Info {
    pub name: String,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub description: String,
    /// A list, or the comma-separated string public templates use.
    #[serde(default, deserialize_with = "comma_list")]
    pub tags: Vec<String>,
    #[serde(default, deserialize_with = "scalar_list")]
    pub reference: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    #[default]
    Info,
    Unknown,
}

impl Severity {
    /// Map to the event type carrying the finding.
    pub fn event_type(self) -> &'static str {
        match self {
            Severity::Critical => "VULNERABILITY_CVE_CRITICAL",
            Severity::High => "VULNERABILITY_CVE_HIGH",
            Severity::Medium => "VULNERABILITY_CVE_MEDIUM",
            Severity::Low => "VULNERABILITY_CVE_LOW",
            Severity::Info | Severity::Unknown => "VULNERABILITY_GENERAL",
        }
    }
    pub fn risk(self) -> u8 {
        match self {
            Severity::Critical => 100,
            Severity::High => 85,
            Severity::Medium => 60,
            Severity::Low => 35,
            Severity::Info | Severity::Unknown => 10,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default = "default_method")]
    pub method: String,
    /// Paths relative to the base URL. `{{BaseURL}}` is also allowed and
    /// replaced with the whole base; a leading `/` is treated as a path.
    #[serde(default)]
    pub path: Vec<String>,
    /// Whole requests written out: a request line, headers, a blank line and
    /// a body. Sent through the same HTTP client as `path` requests.
    #[serde(default)]
    pub raw: Vec<String>,
    #[serde(default, deserialize_with = "scalar_map")]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    /// How matchers combine: "and" (all) or "or" (any). Default "or".
    #[serde(default = "default_condition", rename = "matchers-condition")]
    pub matchers_condition: String,
    #[serde(default)]
    pub matchers: Vec<Matcher>,
    #[serde(default)]
    pub extractors: Vec<Extractor>,
    /// Stop after the first path that fires.
    #[serde(default, rename = "stop-at-first-match")]
    pub stop_at_first_match: bool,
    /// Follow redirects. Off by default: the answer to the request as
    /// written is what the matchers see.
    #[serde(default, rename = "redirects")]
    pub follow_redirects: bool,
    /// Apply the matchers once, after the last request, with every answer
    /// available as `body_1`, `status_code_2`, ... Implied when a matcher
    /// names a numbered part.
    #[serde(default, rename = "req-condition")]
    pub req_condition: bool,
}

/// What to look for in the banner of an open TCP port.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TcpRequest {
    /// The ports this entry reads. Empty: any port.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<u16>,
    #[serde(default = "default_condition", rename = "matchers-condition")]
    pub matchers_condition: String,
    #[serde(default)]
    pub matchers: Vec<Matcher>,
    #[serde(default)]
    pub extractors: Vec<Extractor>,
}

/// What to look for in the certificate a host served.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SslRequest {
    #[serde(default = "default_condition", rename = "matchers-condition")]
    pub matchers_condition: String,
    #[serde(default)]
    pub matchers: Vec<Matcher>,
    #[serde(default)]
    pub extractors: Vec<Extractor>,
}

/// One question asked of DNS, and what to look for in the answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRequest {
    /// The name to ask about: the host (`{{FQDN}}`) or a name under it
    /// (`_dmarc.{{FQDN}}`).
    #[serde(default = "default_dns_name")]
    pub name: String,
    /// The record type (see [`dns::TYPES`]).
    #[serde(default = "default_dns_type", rename = "type")]
    pub kind: String,
    #[serde(default = "default_condition", rename = "matchers-condition")]
    pub matchers_condition: String,
    #[serde(default)]
    pub matchers: Vec<Matcher>,
    #[serde(default)]
    pub extractors: Vec<Extractor>,
}

fn default_dns_name() -> String {
    "{{FQDN}}".into()
}
fn default_dns_type() -> String {
    "A".into()
}

fn default_method() -> String {
    "GET".into()
}
fn default_condition() -> String {
    "or".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Matcher {
    #[serde(rename = "type")]
    pub kind: MatcherKind,
    /// Reported with the hit when this matcher passes.
    #[serde(default)]
    pub name: String,
    /// Where to match: "body" (default), "header", "status", "all" (raw), a
    /// header by name (`content_type`), or one answer of several (`body_2`).
    #[serde(default = "default_part")]
    pub part: String,
    #[serde(default, deserialize_with = "scalar_list")]
    pub words: Vec<String>,
    #[serde(default)]
    pub regex: Vec<String>,
    #[serde(default)]
    pub status: Vec<u16>,
    /// Expressions (see [`crate::dsl`]).
    #[serde(default)]
    pub dsl: Vec<String>,
    /// Lengths of the part, in bytes.
    #[serde(default)]
    pub size: Vec<usize>,
    /// "and" / "or" across this matcher's own words, regexes or
    /// expressions. Default "or".
    #[serde(default = "default_condition")]
    pub condition: String,
    /// Invert the result.
    #[serde(default)]
    pub negative: bool,
    #[serde(default, alias = "case-insensitive")]
    pub case_insensitive: bool,
    /// "hex" when `words` are written as hex.
    #[serde(default)]
    pub encoding: String,
}

fn default_part() -> String {
    "body".into()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MatcherKind {
    Word,
    Regex,
    Status,
    Dsl,
    Size,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extractor {
    /// A named value can be used by later requests and by expressions.
    #[serde(default)]
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ExtractorKind,
    #[serde(default = "default_part")]
    pub part: String,
    #[serde(default)]
    pub regex: Vec<String>,
    /// Capture group index for regex extractors.
    #[serde(default, rename = "group")]
    pub group: usize,
    /// Header names to read (`content_type`, `server`).
    #[serde(default)]
    pub kval: Vec<String>,
    /// Expressions whose value is the extract.
    #[serde(default)]
    pub dsl: Vec<String>,
    /// Paths into a JSON answer (see [`crate::jsonpath`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub json: Vec<String>,
    /// Keep the value for later requests without reporting it.
    #[serde(default)]
    pub internal: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExtractorKind {
    Regex,
    Kval,
    Dsl,
    Json,
}

// ---- lenient scalars --------------------------------------------------------

/// A YAML scalar read as text, so `X-Probe: 1` and `words: [200]` work
/// without quotes.
#[derive(Deserialize)]
#[serde(untagged, expecting = "a string, a number or true/false")]
enum Scalar {
    S(String),
    B(bool),
    U(u64),
    I(i64),
    F(f64),
}

impl Scalar {
    fn text(self) -> String {
        match self {
            Scalar::S(s) => s,
            Scalar::B(b) => b.to_string(),
            Scalar::U(n) => n.to_string(),
            Scalar::I(n) => n.to_string(),
            Scalar::F(n) => n.to_string(),
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged, expecting = "a string or a list of strings")]
enum OneOrMany {
    Many(Vec<Scalar>),
    One(Scalar),
}

fn scalar_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::Many(v) => v.into_iter().map(Scalar::text).collect(),
        OneOrMany::One(s) => vec![s.text()],
    })
}

fn comma_list<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    Ok(match OneOrMany::deserialize(d)? {
        OneOrMany::Many(v) => v.into_iter().map(Scalar::text).collect(),
        OneOrMany::One(s) => s
            .text()
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect(),
    })
}

fn scalar_map<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
    Ok(BTreeMap::<String, Scalar>::deserialize(d)?
        .into_iter()
        .map(|(k, v)| (k, v.text()))
        .collect())
}

// ---- raw requests and placeholders ------------------------------------------

/// A request written out under `raw`, taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRequest {
    pub method: String,
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

/// Headers the HTTP client sets itself; a copy in a raw request is dropped.
const CLIENT_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "accept-encoding",
    "transfer-encoding",
];

/// Take a raw request apart: request line, headers, blank line, body.
pub fn parse_raw(text: &str) -> Result<RawRequest, String> {
    let text = text.replace("\r\n", "\n");
    let mut lines = text.split('\n').peekable();
    // Leading blank lines, and `@timeout` notes the client's own timeout
    // already covers.
    while let Some(l) = lines.peek() {
        let l = l.trim();
        if l.is_empty() {
            lines.next();
        } else if let Some(note) = l.strip_prefix('@') {
            let name = note.split(':').next().unwrap_or("").trim();
            if !name.eq_ignore_ascii_case("timeout") {
                return Err(format!("the request annotation `@{name}` is not supported"));
            }
            lines.next();
        } else {
            break;
        }
    }
    let first = lines.next().unwrap_or("").trim();
    let mut words = first.split_whitespace();
    let (Some(method), Some(target)) = (words.next(), words.next()) else {
        return Err("a raw request starts with a line like `GET /path HTTP/1.1`".into());
    };
    if !method.chars().all(|c| c.is_ascii_alphabetic()) {
        return Err(format!("`{method}` is not an HTTP method"));
    }
    let mut headers = Vec::new();
    for line in lines.by_ref() {
        if line.trim().is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(format!("`{}` is not a header line", line.trim()));
        };
        let name = name.trim();
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(format!("`{}` is not a header line", line.trim()));
        }
        if !CLIENT_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            headers.push((name.to_string(), value.trim().to_string()));
        }
    }
    let body = lines.collect::<Vec<_>>().join("\n");
    let body = body.trim_end_matches('\n');
    Ok(RawRequest {
        method: method.to_ascii_uppercase(),
        target: target.to_string(),
        headers,
        body: (!body.is_empty()).then(|| body.to_string()),
    })
}

/// The pieces of `text`: literal runs and the expressions inside `{{ }}`.
/// A `{{` that is never closed is literal text.
pub fn pieces(text: &str) -> Vec<Piece<'_>> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(open) = rest.find("{{") {
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            break;
        };
        if open > 0 {
            out.push(Piece::Text(&rest[..open]));
        }
        out.push(Piece::Expr(&after[..close]));
        rest = &after[close + 2..];
    }
    if !rest.is_empty() {
        out.push(Piece::Text(rest));
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece<'a> {
    Text(&'a str),
    Expr(&'a str),
}

// ---- parsing and checking ---------------------------------------------------

pub fn parse(yaml: &str) -> Result<Template, String> {
    let t: Template = spiderfootplus_core::yaml::from_str(yaml)?;
    check(&t)?;
    Ok(t)
}

/// A template from YAML that is already read (the importer edits it first).
pub fn from_value(doc: serde_json::Value) -> Result<Template, String> {
    let t: Template = serde_json::from_value(doc).map_err(|e| e.to_string())?;
    check(&t)?;
    Ok(t)
}

fn is_name(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_alphabetic() || c == '_')
        && chars.all(|c| c.is_alphanumeric() || c == '_')
}

fn and_or(what: &str, value: &str) -> Result<(), String> {
    if value.eq_ignore_ascii_case("and") || value.eq_ignore_ascii_case("or") {
        Ok(())
    } else {
        Err(format!("{what} is `and` or `or`, not `{value}`"))
    }
}

/// Everything the engine relies on, checked once when the template is read.
pub fn check(t: &Template) -> Result<(), String> {
    let builtins: BTreeSet<&str> = BUILTINS.iter().copied().collect();
    for name in t.variables.keys() {
        if !is_name(name) {
            return Err(format!("variable `{name}` is not a name"));
        }
        if builtins.contains(name.as_str()) {
            return Err(format!("variable `{name}` has the name of a built-in"));
        }
    }
    let mut names = builtins.clone();
    names.extend(t.variables.keys().map(String::as_str));
    for (name, value) in &t.variables {
        check_fill(value, &names).map_err(|e| format!("variable `{name}`: {e}"))?;
    }
    variable_order(&t.variables)?;
    // A named extract can be used by any later request.
    let mut dns_names: BTreeSet<&str> = DNS_BUILTINS.iter().copied().collect();
    dns_names.extend(t.variables.keys().map(String::as_str));
    for x in t.requests.iter().flat_map(|r| &r.extractors) {
        if is_name(&x.name) {
            names.insert(&x.name);
        }
    }
    for x in t.dns.iter().flat_map(|r| &r.extractors) {
        if is_name(&x.name) {
            dns_names.insert(&x.name);
        }
    }
    for (i, r) in t.requests.iter().enumerate() {
        check_request(r, &names).map_err(|e| format!("request {}: {e}", i + 1))?;
    }
    for (i, r) in t.dns.iter().enumerate() {
        check_dns(r, &dns_names).map_err(|e| format!("dns question {}: {e}", i + 1))?;
    }
    for (i, r) in t.tcp.iter().enumerate() {
        check_tcp(r).map_err(|e| format!("tcp entry {}: {e}", i + 1))?;
    }
    for (i, r) in t.ssl.iter().enumerate() {
        check_read(
            &r.matchers_condition,
            &r.matchers,
            &r.extractors,
            "an ssl entry",
            "a certificate",
            SSL_PARTS,
        )
        .map_err(|e| format!("ssl entry {}: {e}", i + 1))?;
    }
    Ok(())
}

/// A `tcp` entry: matchers and extractors over the banner of a port, and
/// nothing a banner does not have.
fn check_tcp(r: &TcpRequest) -> Result<(), String> {
    if r.ports.contains(&0) {
        return Err("port 0 is not a port".into());
    }
    check_read(
        &r.matchers_condition,
        &r.matchers,
        &r.extractors,
        "a tcp entry",
        "a banner",
        TCP_PARTS,
    )
}

/// An entry that reads text the scan already holds (`what`: a banner, a
/// certificate): it needs matchers, and may ask only for what such text
/// has, which is the `parts` and no status, headers or JSON.
fn check_read(
    condition: &str,
    matchers: &[Matcher],
    extractors: &[Extractor],
    entry: &str,
    what: &str,
    parts: &[&str],
) -> Result<(), String> {
    and_or("matchers-condition", condition)?;
    if matchers.is_empty() {
        return Err(format!("{entry} needs `matchers`"));
    }
    let known = |part: &str| -> Result<(), String> {
        let p = part.trim().to_ascii_lowercase();
        if parts.contains(&p.as_str()) {
            Ok(())
        } else {
            Err(format!(
                "part `{part}` is not a part of {what} ({})",
                parts.join(", ")
            ))
        }
    };
    for (i, m) in matchers.iter().enumerate() {
        let at = |e: String| format!("matcher {}: {e}", i + 1);
        check_matcher(m).map_err(at)?;
        if m.kind == MatcherKind::Status {
            return Err(at(format!("{what} has no status")));
        }
        if m.kind != MatcherKind::Dsl {
            known(&m.part).map_err(at)?;
        }
    }
    for (i, x) in extractors.iter().enumerate() {
        let at = |e: String| format!("extractor {}: {e}", i + 1);
        check_extractor(x).map_err(at)?;
        match x.kind {
            ExtractorKind::Kval => return Err(at(format!("{what} has no headers"))),
            ExtractorKind::Json => return Err(at(format!("{what} is not JSON"))),
            ExtractorKind::Regex => known(&x.part).map_err(at)?,
            ExtractorKind::Dsl => {}
        }
    }
    Ok(())
}

/// A `dns` question: a record type the engine asks for, a name that stays
/// on the scan target, and matchers that read a part a DNS answer has.
fn check_dns(r: &DnsRequest, names: &BTreeSet<&str>) -> Result<(), String> {
    if !dns::TYPES.contains(&r.kind.to_ascii_uppercase().as_str()) {
        return Err(format!(
            "record type `{}` is not supported ({})",
            r.kind,
            dns::TYPES.join(", ")
        ));
    }
    and_or("matchers-condition", &r.matchers_condition)?;
    check_fill(&r.name, names)?;
    // The host, or a name under it: the question ends with the host.
    let ends_with_host = matches!(
        pieces(r.name.trim().trim_end_matches('.')).last(),
        Some(Piece::Expr(src)) if DNS_BUILTINS.contains(&src.trim())
    );
    if !ends_with_host {
        return Err(format!(
            "name `{}` does not end with `{{{{FQDN}}}}`; a question is about the scan target or a name under it",
            r.name
        ));
    }
    if r.matchers.is_empty() {
        return Err("a dns question needs `matchers`".into());
    }
    let dns_part = |part: &str| -> Result<(), String> {
        let p = part.trim().to_ascii_lowercase();
        if DNS_PARTS.contains(&p.as_str()) {
            Ok(())
        } else {
            Err(format!(
                "part `{part}` is not a part of a DNS answer ({})",
                DNS_PARTS.join(", ")
            ))
        }
    };
    for (i, m) in r.matchers.iter().enumerate() {
        let at = |e: String| format!("matcher {}: {e}", i + 1);
        check_matcher(m).map_err(at)?;
        if m.kind == MatcherKind::Status {
            return Err(at(
                "a DNS answer has no status; match the part `rcode`".into()
            ));
        }
        if m.kind != MatcherKind::Dsl {
            dns_part(&m.part).map_err(at)?;
        }
    }
    for (i, x) in r.extractors.iter().enumerate() {
        let at = |e: String| format!("extractor {}: {e}", i + 1);
        check_extractor(x).map_err(at)?;
        match x.kind {
            ExtractorKind::Kval => return Err(at("a DNS answer has no headers".into())),
            ExtractorKind::Json => return Err(at("a DNS answer is not JSON".into())),
            ExtractorKind::Regex => dns_part(&x.part).map_err(at)?,
            ExtractorKind::Dsl => {}
        }
    }
    Ok(())
}

/// The order in which variables can be filled in, each after the ones it
/// uses. An error when two need each other.
pub fn variable_order(vars: &BTreeMap<String, String>) -> Result<Vec<&str>, String> {
    let mut done: BTreeSet<&str> = BUILTINS.iter().copied().collect();
    let mut order: Vec<&str> = Vec::new();
    loop {
        let before = order.len();
        for (name, value) in vars {
            if done.contains(name.as_str()) {
                continue;
            }
            let ready = pieces(value).iter().all(|p| match p {
                Piece::Text(_) => true,
                Piece::Expr(src) => dsl::compile(src.trim())
                    .is_ok_and(|e| e.variables().iter().all(|v| done.contains(v))),
            });
            if ready {
                done.insert(name);
                order.push(name);
            }
        }
        if order.len() == vars.len() {
            return Ok(order);
        }
        if order.len() == before {
            let stuck = vars
                .keys()
                .find(|k| !done.contains(k.as_str()))
                .map(String::as_str)
                .unwrap_or_default();
            return Err(format!(
                "variable `{stuck}` needs a variable that needs it back"
            ));
        }
    }
}

/// Every `{{ }}` in `text` is an expression over names the engine sets.
fn check_fill(text: &str, names: &BTreeSet<&str>) -> Result<(), String> {
    for piece in pieces(text) {
        let Piece::Expr(src) = piece else { continue };
        let shown = format!("{{{{{src}}}}}");
        if src.to_ascii_lowercase().contains("interactsh") {
            return Err(format!("{shown}: out-of-band callbacks are not supported"));
        }
        let expr = dsl::compile(src.trim()).map_err(|why| format!("{shown}: {why}"))?;
        if expr.is_constant() {
            return Err(format!(
                "{shown} has nothing to fill in; write the value itself"
            ));
        }
        if let Some(unset) = expr.variables().into_iter().find(|v| !names.contains(v)) {
            return Err(format!("{shown} uses `{unset}`, which nothing sets"));
        }
    }
    Ok(())
}

fn check_method(method: &str) -> Result<(), String> {
    if METHODS.contains(&method.to_ascii_uppercase().as_str()) {
        Ok(())
    } else {
        Err(format!(
            "method `{method}` is not allowed; a template observes ({})",
            METHODS.join(", ")
        ))
    }
}

/// A request goes to the scan target, so it does not name a host of its own.
fn check_target(target: &str) -> Result<(), String> {
    let t = target.trim_start().to_ascii_lowercase();
    if t.starts_with("http://") || t.starts_with("https://") {
        return Err(format!(
            "`{target}` names a host; a request goes to the scan target (start it with `/` or `{{{{BaseURL}}}}`)"
        ));
    }
    Ok(())
}

fn check_request(r: &Request, names: &BTreeSet<&str>) -> Result<(), String> {
    check_method(&r.method)?;
    and_or("matchers-condition", &r.matchers_condition)?;
    for p in &r.path {
        check_target(p)?;
        check_fill(p, names)?;
    }
    for raw in &r.raw {
        let q = parse_raw(raw)?;
        check_method(&q.method)?;
        check_target(&q.target)?;
        check_fill(raw, names)?;
    }
    for v in r.headers.values() {
        check_fill(v, names)?;
    }
    if let Some(b) = &r.body {
        check_fill(b, names)?;
    }
    for (i, m) in r.matchers.iter().enumerate() {
        check_matcher(m).map_err(|e| format!("matcher {}: {e}", i + 1))?;
    }
    for (i, x) in r.extractors.iter().enumerate() {
        check_extractor(x).map_err(|e| format!("extractor {}: {e}", i + 1))?;
    }
    Ok(())
}

fn check_part(part: &str) -> Result<(), String> {
    let p = part.trim();
    if p.is_empty()
        || !p
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
    {
        return Err(format!("part `{part}` is not a part of a response"));
    }
    if p.to_ascii_lowercase().starts_with("interactsh") {
        return Err(format!(
            "part `{part}`: out-of-band callbacks are not supported"
        ));
    }
    Ok(())
}

fn check_regex(pattern: &str) -> Result<regex::Regex, String> {
    regex::Regex::new(pattern).map_err(|_| format!("`{pattern}` is not a valid regular expression"))
}

/// Compile a matcher or extractor expression, refusing what the engine
/// cannot supply.
fn check_dsl(src: &str) -> Result<(), String> {
    let expr = dsl::compile(src).map_err(|why| format!("`{src}`: {why}"))?;
    for v in expr.variables() {
        if v == "duration" || v.starts_with("duration_") {
            return Err(format!("`{src}`: response time is not measured"));
        }
        if v.starts_with("interactsh") {
            return Err(format!("`{src}`: out-of-band callbacks are not supported"));
        }
    }
    Ok(())
}

fn check_matcher(m: &Matcher) -> Result<(), String> {
    check_part(&m.part)?;
    and_or("condition", &m.condition)?;
    match m.kind {
        MatcherKind::Word => {
            if m.words.is_empty() {
                return Err("a word matcher needs `words`".into());
            }
            if m.words.iter().any(String::is_empty) {
                return Err("an empty word matches everything".into());
            }
            match m.encoding.as_str() {
                "" => {}
                "hex" => {
                    for w in &m.words {
                        hex::decode(w.trim()).map_err(|_| format!("`{w}` is not hex"))?;
                    }
                }
                other => return Err(format!("encoding `{other}` is not supported")),
            }
        }
        MatcherKind::Regex => {
            if m.regex.is_empty() {
                return Err("a regex matcher needs `regex`".into());
            }
            for p in &m.regex {
                check_regex(p)?;
            }
        }
        MatcherKind::Status => {
            if m.status.is_empty() {
                return Err("a status matcher needs `status`".into());
            }
        }
        MatcherKind::Size => {
            if m.size.is_empty() {
                return Err("a size matcher needs `size`".into());
            }
        }
        MatcherKind::Dsl => {
            if m.dsl.is_empty() {
                return Err("a dsl matcher needs `dsl`".into());
            }
            for src in &m.dsl {
                check_dsl(src)?;
            }
        }
    }
    Ok(())
}

fn check_extractor(x: &Extractor) -> Result<(), String> {
    check_part(&x.part)?;
    match x.kind {
        ExtractorKind::Regex => {
            if x.regex.is_empty() {
                return Err("a regex extractor needs `regex`".into());
            }
            for p in &x.regex {
                let re = check_regex(p)?;
                if x.group >= re.captures_len() {
                    return Err(format!("`{p}` has no group {}", x.group));
                }
            }
        }
        ExtractorKind::Kval => {
            if x.kval.is_empty() {
                return Err("a kval extractor needs `kval`".into());
            }
        }
        ExtractorKind::Dsl => {
            if x.dsl.is_empty() {
                return Err("a dsl extractor needs `dsl`".into());
            }
            for src in &x.dsl {
                check_dsl(src)?;
            }
        }
        ExtractorKind::Json => {
            if x.json.is_empty() {
                return Err("a json extractor needs `json`".into());
            }
            for src in &x.json {
                jsonpath::compile(src)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_raw_request_is_taken_apart() {
        let q = parse_raw(
            "@timeout: 10s\nPOST /api/login?x=1 HTTP/1.1\r\nHost: {{Hostname}}\r\nContent-Type: application/json\r\nContent-Length: 12\r\nX-Token:  abc \r\n\r\n{\"a\": 1}\n\nlast\n",
        )
        .unwrap();
        assert_eq!(q.method, "POST");
        assert_eq!(q.target, "/api/login?x=1");
        // Host and Content-Length are the client's to set.
        assert_eq!(
            q.headers,
            [
                ("Content-Type".to_string(), "application/json".to_string()),
                ("X-Token".to_string(), "abc".to_string())
            ]
        );
        assert_eq!(q.body.as_deref(), Some("{\"a\": 1}\n\nlast"));

        let q = parse_raw("get {{BaseURL}}/x\nAccept: */*").unwrap();
        assert_eq!(
            (q.method.as_str(), q.target.as_str()),
            ("GET", "{{BaseURL}}/x")
        );
        assert_eq!(q.body, None);
    }

    #[test]
    fn a_raw_request_that_is_not_one_is_refused() {
        for (src, want) in [
            ("", "starts with a line like"),
            ("GET", "starts with a line like"),
            ("G=T /x HTTP/1.1", "not an HTTP method"),
            ("GET /x HTTP/1.1\nno colon here\n\n", "not a header line"),
            ("GET /x HTTP/1.1\nbad name: v\n\n", "not a header line"),
            (
                "@Host: other.example\nGET / HTTP/1.1",
                "`@Host` is not supported",
            ),
        ] {
            let err = parse_raw(src).unwrap_err();
            assert!(err.contains(want), "{src:?}: {err}");
        }
    }

    #[test]
    fn text_splits_into_literals_and_placeholders() {
        use Piece::*;
        assert_eq!(pieces(""), []);
        assert_eq!(pieces("/plain"), [Text("/plain")]);
        assert_eq!(
            pieces("{{BaseURL}}/a?x={{ token }}&y"),
            [Expr("BaseURL"), Text("/a?x="), Expr(" token "), Text("&y")]
        );
        // Not closed: literal.
        assert_eq!(pieces("a {{ b"), [Text("a {{ b")]);
        assert_eq!(pieces("{\"a\":{\"b\":1}}"), [Text("{\"a\":{\"b\":1}}")]);
    }

    #[test]
    fn variables_are_ordered_after_what_they_use() {
        let vars = |pairs: &[(&str, &str)]| -> BTreeMap<String, String> {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let v = vars(&[("a", "{{b}}/x"), ("b", "{{Host}}-{{c}}"), ("c", "plain")]);
        assert_eq!(variable_order(&v).unwrap(), ["c", "b", "a"]);
        let v = vars(&[("a", "{{b}}"), ("b", "{{a}}")]);
        assert!(variable_order(&v).unwrap_err().contains("needs it back"));
    }
}
