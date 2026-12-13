//! Template execution against one base URL, or one host name.
//!
//! Every request goes to the scan target through the shared HTTP client, so
//! the proxy, the scope and the per-host limit apply. A request that would
//! leave the target, or whose placeholders cannot be filled in, is not sent.
//! A `dns` question goes through the resolver the caller hands in, and is
//! only asked about the host or a name under it.

use crate::dns::{DnsAnswer, Resolver};
use crate::dsl::{self, Value};
use crate::jsonpath;
use crate::model::*;
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::http::{HttpClient, Response};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

#[derive(Debug, Clone)]
pub struct Hit {
    pub template_id: String,
    pub name: String,
    pub severity: Severity,
    /// Where it fired: the URL that was fetched, or for a `dns` question the
    /// name and record type that were asked.
    pub matched_url: String,
    pub extracted: BTreeMap<String, Vec<String>>,
    /// Names of the named matchers that passed.
    pub matchers: Vec<String>,
}

/// Run one template against `base` (e.g. "https://host"). Returns a hit per
/// request that fires. Network errors are swallowed (returns no hit).
pub async fn run(tpl: &Template, base: &str, http: &HttpClient) -> Vec<Hit> {
    let Some(target) = Target::parse(base) else {
        return Vec::new();
    };
    let mut vars = target.vars();
    // Template variables, each after the ones it uses.
    for name in variable_order(&tpl.variables).unwrap_or_default() {
        let view: View = View {
            vars: &vars,
            answers: &[],
        };
        if let Some(value) = fill(&tpl.variables[name], &view) {
            vars.insert(name.to_string(), value);
        }
    }
    let mut hits = Vec::new();
    for req in &tpl.requests {
        let got = run_block(tpl, req, &target, &mut vars, http).await;
        let fired = !got.is_empty();
        hits.extend(got);
        if fired && tpl.stop_at_first_match {
            break;
        }
    }
    hits
}

/// Ask the template's `dns` questions about `host` (e.g. "www.example.com").
/// Returns a hit per question that fires. A question no server answered is
/// not a hit, whatever its matchers say.
/// Read the banner of one open port with a template's `tcp` entries.
/// `address` is the port as the scan names it (`192.0.2.7:22`,
/// `[2001:db8::7]:22`). Nothing is sent anywhere: the banner was collected
/// by whoever found the port open.
pub fn run_tcp(tpl: &Template, address: &str, banner: &str) -> Vec<Hit> {
    let address = address.trim();
    let Some((host, port)) = address.rsplit_once(':') else {
        return Vec::new();
    };
    let Ok(port) = port.parse::<u16>() else {
        return Vec::new();
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if tpl.tcp.is_empty() || host.is_empty() || port == 0 || banner.is_empty() {
        return Vec::new();
    }
    let mut vars: BTreeMap<String, String> = BTreeMap::from([
        ("Host".to_string(), host.to_string()),
        ("Hostname".to_string(), address.to_string()),
        ("Port".to_string(), port.to_string()),
    ]);
    let nothing: [(usize, Banner); 0] = [];
    for name in variable_order(&tpl.variables).unwrap_or_default() {
        let view = View {
            vars: &vars,
            answers: &nothing,
        };
        if let Some(value) = fill(&tpl.variables[name], &view) {
            vars.insert(name.to_string(), value);
        }
    }
    let answers = [(1, Banner(banner))];
    let mut hits = Vec::new();
    for req in &tpl.tcp {
        if !req.ports.is_empty() && !req.ports.contains(&port) {
            continue;
        }
        let (reported, kept) = extract(
            &req.extractors,
            &View {
                vars: &vars,
                answers: &answers,
            },
        );
        vars.extend(kept);
        let view = View {
            vars: &vars,
            answers: &answers,
        };
        if let Some(matchers) = matches(&req.matchers, &req.matchers_condition, &view) {
            hits.push(Hit {
                template_id: tpl.id.clone(),
                name: tpl.info.name.clone(),
                severity: tpl.info.severity,
                matched_url: format!("{address} (banner)"),
                extracted: reported,
                matchers,
            });
            if tpl.stop_at_first_match {
                break;
            }
        }
    }
    hits
}

/// Apply a template's `ssl` entries to a certificate as `tls_cert` reports
/// it (`SSL_CERTIFICATE_RAW`). Its `host:` line says where it was served;
/// a certificate without one is not read. No connection is opened.
pub fn run_ssl(tpl: &Template, certificate: &str) -> Vec<Hit> {
    let cert = Certificate(certificate);
    let Some(address) = cert.line("host").filter(|a| !a.is_empty()) else {
        return Vec::new();
    };
    if tpl.ssl.is_empty() {
        return Vec::new();
    }
    let (host, port) = match address.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h, p),
        _ => (address, "443"),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let mut vars: BTreeMap<String, String> = BTreeMap::from([
        ("Host".to_string(), host.to_string()),
        ("Hostname".to_string(), address.to_string()),
        ("Port".to_string(), port.to_string()),
    ]);
    let nothing: [(usize, Certificate); 0] = [];
    for name in variable_order(&tpl.variables).unwrap_or_default() {
        let view = View {
            vars: &vars,
            answers: &nothing,
        };
        if let Some(value) = fill(&tpl.variables[name], &view) {
            vars.insert(name.to_string(), value);
        }
    }
    let answers = [(1, cert)];
    let mut hits = Vec::new();
    for req in &tpl.ssl {
        let (reported, kept) = extract(
            &req.extractors,
            &View {
                vars: &vars,
                answers: &answers,
            },
        );
        vars.extend(kept);
        let view = View {
            vars: &vars,
            answers: &answers,
        };
        if let Some(matchers) = matches(&req.matchers, &req.matchers_condition, &view) {
            hits.push(Hit {
                template_id: tpl.id.clone(),
                name: tpl.info.name.clone(),
                severity: tpl.info.severity,
                matched_url: format!("{address} (certificate)"),
                extracted: reported,
                matchers,
            });
            if tpl.stop_at_first_match {
                break;
            }
        }
    }
    hits
}

pub async fn run_dns(tpl: &Template, host: &str, dns: &dyn Resolver) -> Vec<Hit> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if tpl.dns.is_empty() || host.is_empty() || host.contains(char::is_whitespace) {
        return Vec::new();
    }
    let mut vars: BTreeMap<String, String> = DNS_BUILTINS
        .iter()
        .map(|k| (k.to_string(), host.clone()))
        .collect();
    let nothing: [(usize, DnsAnswer); 0] = [];
    for name in variable_order(&tpl.variables).unwrap_or_default() {
        let view = View {
            vars: &vars,
            answers: &nothing,
        };
        // One built from a URL placeholder has no value here, and the
        // question that needs it is not asked.
        if let Some(value) = fill(&tpl.variables[name], &view) {
            vars.insert(name.to_string(), value);
        }
    }
    let under_host = format!(".{host}");
    let mut hits = Vec::new();
    for req in &tpl.dns {
        let asked = fill(
            &req.name,
            &View {
                vars: &vars,
                answers: &nothing,
            },
        );
        let Some(name) = asked.map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase()) else {
            continue;
        };
        // The scan target, or a name under it: nothing else is asked about.
        if name != host && !name.ends_with(&under_host) {
            continue;
        }
        let kind = req.kind.to_ascii_uppercase();
        let Ok(answer) = dns.query(&name, &kind).await else {
            continue;
        };
        let answers = [(1, answer)];
        let (reported, kept) = extract(
            &req.extractors,
            &View {
                vars: &vars,
                answers: &answers,
            },
        );
        vars.extend(kept);
        let view = View {
            vars: &vars,
            answers: &answers,
        };
        if let Some(matchers) = matches(&req.matchers, &req.matchers_condition, &view) {
            hits.push(Hit {
                template_id: tpl.id.clone(),
                name: tpl.info.name.clone(),
                severity: tpl.info.severity,
                matched_url: format!("{name} ({kind} record)"),
                extracted: reported,
                matchers,
            });
            if tpl.stop_at_first_match {
                break;
            }
        }
    }
    hits
}

// ---- the target -------------------------------------------------------------

/// The base URL a template runs against.
struct Target {
    /// As given, without a trailing slash.
    base: String,
    url: reqwest::Url,
}

impl Target {
    fn parse(base: &str) -> Option<Self> {
        let base = base.trim_end_matches('/');
        let url = reqwest::Url::parse(base).ok()?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return None;
        }
        Some(Self {
            base: base.to_string(),
            url,
        })
    }

    /// `host`, or `host:port` when the port is not the scheme's own.
    fn hostname(&self) -> String {
        let host = self.url.host_str().unwrap_or_default();
        match self.url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        }
    }

    fn vars(&self) -> BTreeMap<String, String> {
        let host = self.url.host_str().unwrap_or_default().to_string();
        let root = format!("{}://{}", self.url.scheme(), self.hostname());
        let port = self.url.port_or_known_default().unwrap_or(80).to_string();
        [
            ("BaseURL", self.base.clone()),
            ("RootURL", root),
            ("Hostname", self.hostname()),
            ("Host", host.clone()),
            ("FQDN", host),
            ("Port", port),
            ("Path", self.url.path().trim_end_matches('/').to_string()),
            ("Scheme", self.url.scheme().to_string()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
    }

    /// The URL for a request target (a path, or a whole URL built from
    /// `{{BaseURL}}`). `None` when it is not on the scan target.
    fn url(&self, target: &str) -> Option<reqwest::Url> {
        let text = build_url(&self.base, target);
        let url = reqwest::Url::parse(&text).ok()?;
        let same = url.scheme() == self.url.scheme()
            && url.host_str() == self.url.host_str()
            && url.port_or_known_default() == self.url.port_or_known_default();
        same.then_some(url)
    }
}

fn build_url(base: &str, path: &str) -> String {
    if path.starts_with("http://") || path.starts_with("https://") {
        path.to_string()
    } else if let Some(rest) = path.strip_prefix('/') {
        format!("{base}/{rest}")
    } else if path.is_empty() {
        base.to_string()
    } else {
        format!("{base}/{path}")
    }
}

// ---- what a matcher can read ------------------------------------------------

/// One answer as matchers and extractors read it, whatever protocol gave it.
trait Answer {
    /// A part every answer of this protocol has (`body`, `rcode`).
    fn fixed(&self, name: &str) -> Option<Cow<'_, str>>;
    /// A header by the name expressions use. Only HTTP has them.
    fn header(&self, _name: &str) -> Option<&str> {
        None
    }
    /// The HTTP status.
    fn status(&self) -> Option<u16> {
        None
    }
}

impl Answer for Response {
    fn fixed(&self, name: &str) -> Option<Cow<'_, str>> {
        fixed(self, name)
    }
    fn header(&self, name: &str) -> Option<&str> {
        header(self, name)
    }
    fn status(&self) -> Option<u16> {
        Some(self.status)
    }
}

/// What a port said when it was connected to.
struct Banner<'a>(&'a str);

impl Answer for Banner<'_> {
    fn fixed(&self, name: &str) -> Option<Cow<'_, str>> {
        TCP_PARTS.contains(&name).then_some(Cow::Borrowed(self.0))
    }
}

/// A certificate as `tls_cert` reports it: one `name: value` line for each
/// part.
struct Certificate<'a>(&'a str);

impl<'a> Certificate<'a> {
    fn line(&self, name: &str) -> Option<&'a str> {
        self.0
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
            .map(str::trim)
    }
}

impl Answer for Certificate<'_> {
    fn fixed(&self, name: &str) -> Option<Cow<'_, str>> {
        match name {
            "certificate" | "body" | "raw" | "all" => Some(Cow::Borrowed(self.0)),
            "subject" | "issuer" | "not_after" | "serial" => {
                Some(Cow::Borrowed(self.line(name).unwrap_or("")))
            }
            _ => None,
        }
    }
}

impl Answer for DnsAnswer {
    fn fixed(&self, name: &str) -> Option<Cow<'_, str>> {
        match name {
            "answer" | "body" | "raw" | "all" => Some(Cow::Owned(self.text())),
            "rcode" => Some(Cow::Borrowed(self.rcode.as_str())),
            _ => None,
        }
    }
}

/// The values in reach while one request block runs: the target's and the
/// template's variables, what extractors found, and the answers so far
/// (each with its 1-based position in the block).
struct View<'a, A = Response> {
    vars: &'a BTreeMap<String, String>,
    answers: &'a [(usize, A)],
}

fn headers_text(r: &Response) -> String {
    r.headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn all_text(r: &Response) -> String {
    let h: String = r
        .headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}\n"))
        .collect();
    format!("{}\n{h}\n{}", r.status, r.body)
}

/// `name_3` is `name` of the third answer.
fn numbered(name: &str) -> Option<(&str, usize)> {
    let (stem, n) = name.rsplit_once('_')?;
    if stem.is_empty() || n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((stem, n.parse().ok()?))
}

/// A header by the name expressions use: lower case, `-` written `_`.
fn header<'r>(r: &'r Response, name: &str) -> Option<&'r str> {
    r.headers
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase().replace('-', "_") == name)
        .map(|(_, v)| v.as_str())
}

/// The parts every answer has.
fn fixed<'r>(r: &'r Response, name: &str) -> Option<Cow<'r, str>> {
    Some(match name {
        "body" => Cow::Borrowed(r.body.as_str()),
        "header" | "headers" | "all_headers" => Cow::Owned(headers_text(r)),
        "status" | "status_code" => Cow::Owned(r.status.to_string()),
        "all" | "raw" | "response" => Cow::Owned(all_text(r)),
        "content_length" => Cow::Owned(
            header(r, "content_length")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map_or(r.body.len().to_string(), |n| n.to_string()),
        ),
        _ => return None,
    })
}

impl<'a, A: Answer> View<'a, A> {
    fn current(&self) -> Option<&'a A> {
        self.answers.last().map(|(_, r)| r)
    }

    fn answer(&self, n: usize) -> Option<&'a A> {
        self.answers.iter().find(|(i, _)| *i == n).map(|(_, r)| r)
    }

    /// The text a name stands for, or `None` when nothing sets it.
    fn text(&self, name: &str) -> Option<Cow<'a, str>> {
        if let Some(found) = self.current().and_then(|r| r.fixed(name)) {
            return Some(found);
        }
        if let Some((stem, n)) = numbered(name) {
            if let Some(r) = self.answer(n) {
                if let Some(found) = r.fixed(stem) {
                    return Some(found);
                }
                if let Some(h) = r.header(stem) {
                    return Some(Cow::Borrowed(h));
                }
            }
        }
        if let Some(v) = self.vars.get(name) {
            return Some(Cow::Borrowed(v.as_str()));
        }
        self.current()
            .and_then(|r| r.header(&name.to_ascii_lowercase()))
            .map(Cow::Borrowed)
    }

    /// A matcher's `part`.
    fn part(&self, part: &str) -> Option<Cow<'a, str>> {
        self.text(&part.trim().to_ascii_lowercase().replace('-', "_"))
    }

    /// A variable of an expression. Status and length are numbers.
    fn value(&self, name: &str) -> Option<Value> {
        let text = self.text(name)?;
        let stem = numbered(name).map_or(name, |(stem, _)| stem);
        if matches!(stem, "status_code" | "status" | "content_length") {
            if let Ok(n) = text.parse::<f64>() {
                return Some(Value::Num(n));
            }
        }
        Some(Value::Str(text.into_owned()))
    }
}

/// `text` with every `{{ }}` filled in. `None` when one cannot be: the
/// request it belongs to is then not sent.
fn fill<A: Answer>(text: &str, view: &View<A>) -> Option<String> {
    if !text.contains("{{") {
        return Some(text.to_string());
    }
    let mut out = String::with_capacity(text.len());
    for piece in pieces(text) {
        match piece {
            Piece::Text(t) => out.push_str(t),
            Piece::Expr(src) => {
                let expr = dsl::compile(src.trim()).ok()?;
                out.push_str(&expr.eval(&|name| view.value(name)).ok()?.text());
            }
        }
    }
    Some(out)
}

// ---- running a request block ------------------------------------------------

/// One request of a block, before its placeholders are filled in.
struct Planned {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
}

/// The requests a block sends, in order: its paths, then its raw requests.
fn plan(req: &Request) -> Vec<Planned> {
    let mut out: Vec<Planned> = req
        .path
        .iter()
        .map(|p| Planned {
            method: req.method.to_ascii_uppercase(),
            target: p.clone(),
            headers: req
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            body: req.body.clone(),
        })
        .collect();
    for raw in &req.raw {
        // Checked when the template was read; one built in code that does
        // not parse is not sent.
        if let Ok(q) = parse_raw(raw) {
            out.push(Planned {
                method: q.method,
                target: q.target,
                headers: q.headers,
                body: q.body,
            });
        }
    }
    out
}

/// Whether the matchers need several answers at once, so run after the last.
fn waits_for_all(req: &Request) -> bool {
    let in_dsl = |list: &[String]| {
        list.iter().any(|src| {
            dsl::compile(src).is_ok_and(|e| e.variables().iter().any(|v| numbered(v).is_some()))
        })
    };
    req.req_condition
        || req
            .matchers
            .iter()
            .any(|m| numbered(&m.part).is_some() || in_dsl(&m.dsl))
        || req
            .extractors
            .iter()
            .any(|x| numbered(&x.part).is_some() || in_dsl(&x.dsl))
}

async fn send(
    p: &Planned,
    target: &Target,
    view: &View<'_>,
    follow: bool,
    http: &HttpClient,
) -> Option<Response> {
    if !METHODS.contains(&p.method.as_str()) {
        return None;
    }
    let method: reqwest::Method = p.method.parse().ok()?;
    let url = target.url(&fill(&p.target, view)?)?;
    let mut builder = http.raw().request(method, url);
    for (k, v) in &p.headers {
        builder = builder.header(k.as_str(), fill(v, view)?);
    }
    if let Some(b) = &p.body {
        builder = builder.body(fill(b, view)?);
    }
    let answer = if follow {
        http.send(builder).await
    } else {
        http.send_no_redirect(builder).await
    };
    answer.ok()
}

async fn run_block(
    tpl: &Template,
    req: &Request,
    target: &Target,
    vars: &mut BTreeMap<String, String>,
    http: &HttpClient,
) -> Vec<Hit> {
    let hit = |url: &str, extracted, matchers| Hit {
        template_id: tpl.id.clone(),
        name: tpl.info.name.clone(),
        severity: tpl.info.severity,
        matched_url: url.to_string(),
        extracted,
        matchers,
    };
    let planned = plan(req);
    let together = waits_for_all(req);
    let mut answers: Vec<(usize, Response)> = Vec::new();
    let mut found: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut hits = Vec::new();
    for (i, p) in planned.iter().enumerate() {
        let view = View {
            vars: &*vars,
            answers: &answers,
        };
        let Some(resp) = send(p, target, &view, req.follow_redirects, http).await else {
            if together {
                // The matchers need every answer.
                return Vec::new();
            }
            continue;
        };
        answers.push((i + 1, resp));
        let (reported, kept) = extract(
            &req.extractors,
            &View {
                vars: &*vars,
                answers: &answers,
            },
        );
        // What this answer gave is in reach of its own matchers too.
        vars.extend(kept);
        let fired = if together {
            None
        } else {
            matches(
                &req.matchers,
                &req.matchers_condition,
                &View {
                    vars: &*vars,
                    answers: &answers,
                },
            )
        };
        if together {
            for (name, values) in reported {
                found.entry(name).or_default().extend(values);
            }
        } else if let Some(names) = fired {
            hits.push(hit(
                &answers[answers.len() - 1].1.final_url,
                reported,
                names,
            ));
            if req.stop_at_first_match {
                break;
            }
        }
    }
    if together && !planned.is_empty() && answers.len() == planned.len() {
        let view = View {
            vars: &*vars,
            answers: &answers,
        };
        if let Some(names) = matches(&req.matchers, &req.matchers_condition, &view) {
            hits.push(hit(&answers[answers.len() - 1].1.final_url, found, names));
        }
    }
    hits
}

// ---- matchers ---------------------------------------------------------------

/// A compiled pattern, kept: the same templates run against every host.
fn pattern(src: &str) -> Option<Regex> {
    static CACHE: Lazy<Mutex<HashMap<String, Option<Regex>>>> = Lazy::new(Default::default);
    if let Some(hit) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(src) {
        return hit.clone();
    }
    // Compiled outside the lock, so one slow pattern does not hold up every
    // other host's matchers.
    let re = Regex::new(src).ok();
    let mut cache = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    // Room for a public set of several thousand templates on top of the
    // bundled ones; past that a pattern is compiled each time it is used.
    if cache.len() < 16_384 {
        cache.insert(src.to_string(), re.clone());
    }
    re
}

/// The names of the matchers that passed when the block fires, else `None`.
fn matches<A: Answer>(
    matchers: &[Matcher],
    condition: &str,
    view: &View<A>,
) -> Option<Vec<String>> {
    if matchers.is_empty() || view.current().is_none() {
        return None;
    }
    let all = condition.eq_ignore_ascii_case("and");
    let mut names = Vec::new();
    let mut any_true = false;
    for m in matchers {
        let r = match_one(m, view);
        if all && !r {
            return None;
        }
        if r && !m.name.is_empty() && !names.contains(&m.name) {
            names.push(m.name.clone());
        }
        any_true |= r;
    }
    (all || any_true).then_some(names)
}

/// `test` over `items`, all or any. `None` from a test (it could not be
/// decided) makes the whole matcher fail.
fn combine<T>(items: &[T], all: bool, mut test: impl FnMut(&T) -> Option<bool>) -> Option<bool> {
    for item in items {
        let r = test(item)?;
        if r != all {
            return Some(r);
        }
    }
    Some(all && !items.is_empty())
}

fn match_one<A: Answer>(m: &Matcher, view: &View<A>) -> bool {
    let all = m.condition.eq_ignore_ascii_case("and");
    // A part the answer does not have, a pattern that does not compile, an
    // expression that cannot be evaluated: no match, and `negative` does not
    // turn that into one.
    let result = match m.kind {
        MatcherKind::Status => view
            .current()
            .and_then(|r| r.status())
            .map(|s| m.status.contains(&s)),
        MatcherKind::Size => view.part(&m.part).map(|hay| m.size.contains(&hay.len())),
        MatcherKind::Word => view.part(&m.part).and_then(|hay| {
            let hay = if m.case_insensitive {
                Cow::Owned(hay.to_lowercase())
            } else {
                hay
            };
            combine(&m.words, all, |w| {
                let w = if m.encoding == "hex" {
                    String::from_utf8_lossy(&hex::decode(w.trim()).ok()?).into_owned()
                } else {
                    w.clone()
                };
                let w = if m.case_insensitive {
                    w.to_lowercase()
                } else {
                    w
                };
                Some(hay.contains(&w))
            })
        }),
        MatcherKind::Regex => view.part(&m.part).and_then(|hay| {
            combine(&m.regex, all, |p| {
                let re = if m.case_insensitive {
                    pattern(&format!("(?i){p}"))
                } else {
                    pattern(p)
                };
                Some(re?.is_match(&hay))
            })
        }),
        MatcherKind::Dsl => combine(&m.dsl, all, |src| {
            match dsl::compile(src).ok()?.eval(&|name| view.value(name)) {
                Ok(Value::Bool(b)) => Some(b),
                _ => None,
            }
        }),
    };
    match result {
        Some(r) => r != m.negative,
        None => false,
    }
}

// ---- extractors -------------------------------------------------------------

/// What the extractors of one request found: the values to report, by
/// extractor name, and the named values kept for later use.
type Extracted = (BTreeMap<String, Vec<String>>, Vec<(String, String)>);

/// What the extractors find in the current answer: the values to report,
/// and the named values later requests and expressions can use.
fn extract<A: Answer>(extractors: &[Extractor], view: &View<A>) -> Extracted {
    let mut reported = BTreeMap::new();
    let mut kept = Vec::new();
    for (i, ex) in extractors.iter().enumerate() {
        let mut vals: Vec<String> = Vec::new();
        match ex.kind {
            ExtractorKind::Regex => {
                let hay = view.part(&ex.part).unwrap_or_default();
                for re in ex.regex.iter().filter_map(|p| pattern(p)) {
                    for c in re.captures_iter(&hay) {
                        if let Some(m) = c.get(ex.group).or_else(|| c.get(0)) {
                            vals.push(m.as_str().to_string());
                        }
                    }
                }
            }
            ExtractorKind::Kval => {
                let Some(r) = view.current() else { continue };
                for key in &ex.kval {
                    let key = key.trim().to_ascii_lowercase().replace('-', "_");
                    vals.extend(r.header(&key).map(str::to_string));
                }
            }
            ExtractorKind::Json => {
                // An answer that is not JSON has nothing at any path.
                let hay = view.part(&ex.part).unwrap_or_default();
                if let Ok(doc) = serde_json::from_str::<serde_json::Value>(hay.trim()) {
                    for path in ex.json.iter().filter_map(|p| jsonpath::compile(p).ok()) {
                        vals.extend(path.find(&doc));
                    }
                }
            }
            ExtractorKind::Dsl => {
                for src in &ex.dsl {
                    if let Some(v) = dsl::compile(src)
                        .ok()
                        .and_then(|e| e.eval(&|name| view.value(name)).ok())
                    {
                        vals.push(v.text());
                    }
                }
            }
        }
        if vals.is_empty() {
            continue;
        }
        if !ex.name.is_empty() {
            kept.push((ex.name.clone(), vals[0].clone()));
        }
        if !ex.internal {
            let name = if ex.name.is_empty() {
                format!("match{i}")
            } else {
                ex.name.clone()
            };
            reported.insert(name, vals);
        }
    }
    (reported, kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response() -> Response {
        Response {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "text/html".into()),
                ("X-Powered-By".into(), "Express".into()),
                ("content-length".into(), "5".into()),
            ],
            body: "hello".into(),
            final_url: "https://a.com/".into(),
        }
    }

    #[test]
    fn url_building() {
        assert_eq!(build_url("https://a.com", "/x"), "https://a.com/x");
        assert_eq!(build_url("https://a.com", "plain"), "https://a.com/plain");
        assert_eq!(build_url("https://a.com", ""), "https://a.com");
        assert_eq!(
            build_url("https://a.com", "https://a.com/y"),
            "https://a.com/y"
        );
    }

    #[test]
    fn the_target_supplies_the_placeholders() {
        let t = Target::parse("https://a.com:8443/app/").unwrap();
        let v = t.vars();
        assert_eq!(v["BaseURL"], "https://a.com:8443/app");
        assert_eq!(v["RootURL"], "https://a.com:8443");
        assert_eq!(v["Hostname"], "a.com:8443");
        assert_eq!(v["Host"], "a.com");
        assert_eq!(v["Port"], "8443");
        assert_eq!(v["Path"], "/app");
        assert_eq!(v["Scheme"], "https");
        let v = Target::parse("http://[::1]").unwrap().vars();
        assert_eq!(
            (v["Hostname"].as_str(), v["Port"].as_str()),
            ("[::1]", "80")
        );
        assert_eq!(v["Path"], "");
        for bad in ["", "a.com", "ftp://a.com", "http://"] {
            assert!(Target::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn a_request_stays_on_the_target() {
        let t = Target::parse("https://a.com").unwrap();
        assert_eq!(t.url("/x?y=1").unwrap().as_str(), "https://a.com/x?y=1");
        assert_eq!(
            t.url("https://a.com/z").unwrap().as_str(),
            "https://a.com/z"
        );
        assert_eq!(
            t.url("https://a.com:443/z").unwrap().as_str(),
            "https://a.com/z"
        );
        for elsewhere in [
            "https://b.com/",
            "http://a.com/",
            "https://a.com:8443/",
            "https://a.com.evil.example/",
            "https://evil.example/?a.com",
        ] {
            assert!(t.url(elsewhere).is_none(), "{elsewhere}");
        }
    }

    #[test]
    fn names_resolve_to_parts_headers_and_variables() {
        let vars: BTreeMap<String, String> = [("token".to_string(), "abc".to_string())].into();
        let mut second = response();
        second.status = 404;
        second.body = "gone".into();
        let answers = vec![(1, response()), (2, second)];
        let view = View {
            vars: &vars,
            answers: &answers,
        };
        // Unnumbered names are the latest answer.
        assert_eq!(view.text("body").unwrap(), "gone");
        assert_eq!(view.text("body_1").unwrap(), "hello");
        assert_eq!(view.value("status_code_1"), Some(Value::Num(200.0)));
        assert_eq!(view.value("status_code"), Some(Value::Num(404.0)));
        assert_eq!(view.value("content_length"), Some(Value::Num(5.0)));
        assert_eq!(view.text("content_type").unwrap(), "text/html");
        assert_eq!(view.text("x_powered_by_2").unwrap(), "Express");
        assert_eq!(view.part("X-Powered-By").unwrap(), "Express");
        assert_eq!(view.text("token").unwrap(), "abc");
        assert!(view
            .text("all_headers")
            .unwrap()
            .contains("X-Powered-By: Express"));
        assert!(view.text("body_3").is_none());
        assert!(view.text("nothing").is_none());

        assert_eq!(
            fill("/a?t={{token}}&l={{len(token) + 1}}", &view).unwrap(),
            "/a?t=abc&l=4"
        );
        assert_eq!(fill("no placeholders", &view).unwrap(), "no placeholders");
        assert!(fill("/{{unset}}", &view).is_none());
    }

    #[test]
    fn a_matcher_that_cannot_be_decided_does_not_fire_even_when_negative() {
        let vars = BTreeMap::new();
        let answers = vec![(1, response())];
        let view = View {
            vars: &vars,
            answers: &answers,
        };
        let m = |yaml: &str| -> Matcher { spiderfootplus_core::yaml::from_str(yaml).unwrap() };
        // A header the answer does not have.
        assert!(!match_one(
            &m("{type: word, part: x_missing, words: [a]}"),
            &view
        ));
        assert!(!match_one(
            &m("{type: word, part: x_missing, words: [a], negative: true}"),
            &view
        ));
        // An expression over a name nothing sets.
        assert!(!match_one(
            &m("{type: dsl, dsl: ['unset == 1'], negative: true}"),
            &view
        ));
        // A real negative still works.
        assert!(match_one(
            &m("{type: word, words: [absent], negative: true}"),
            &view
        ));
        assert!(match_one(&m("{type: size, size: [5]}"), &view));
        assert!(match_one(
            &m("{type: word, encoding: hex, words: ['68656c6c6f']}"),
            &view
        ));
    }
}
