//! Offline tests for the modules that query a third-party API with the
//! operator's own key. Each module is pointed at a local server that only
//! answers when the key arrives where the real service expects it (the right
//! header, or the query string), so a module that sends the key the wrong
//! way, builds the wrong path or misreads the answer fails here.
//!
//! The answers are in `tests/fixtures/<module>/`. The `.url` file beside each
//! says whether it was recorded from the live service or written by hand
//! from the service's documented format; most need a key to record.
//! `spiderfootplus health` checks the live services, with your keys.

use spiderfootplus_core::{Event, GlobalConfig, ModuleCtx, Target};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// The key every test configures. Nothing a module emits or reports may
/// contain it.
const KEY: &str = "test-key-7f3a9c2e";

/// Where a service expects the key.
#[derive(Clone, Copy)]
enum Auth {
    /// In this request header.
    Header(&'static str),
    /// In the `Authorization` header, as a bearer token.
    Bearer,
    /// As this query parameter.
    Query(&'static str),
    /// The service answers without one.
    Open,
}

/// One canned answer: a request whose path-and-query contains `needle` and
/// carries the key gets it; without the key it gets 401.
struct Route {
    needle: &'static str,
    status: u16,
    body: String,
}

fn fixture(module: &str, file: &str) -> String {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(module)
        .join(file);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn json(needle: &'static str, module: &str, file: &str) -> Route {
    Route {
        needle,
        status: 200,
        body: fixture(module, file),
    }
}

fn answer(needle: &'static str, status: u16, body: &str) -> Route {
    Route {
        needle,
        status,
        body: body.to_string(),
    }
}

/// A local HTTP server answering from `routes` (the first match wins;
/// unmatched requests get 404). Returns its base URL and the request targets
/// it saw.
async fn serve(auth: Auth, routes: Vec<Route>) -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let routes = Arc::new(routes);
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let routes = routes.clone();
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                log.lock().unwrap().push(target.clone());
                let authorised = match auth {
                    Auth::Open => true,
                    Auth::Query(param) => target
                        .split(['?', '&'])
                        .any(|kv| kv == format!("{param}={KEY}")),
                    Auth::Bearer => head.lines().skip(1).any(|line| {
                        line.split_once(':').is_some_and(|(k, v)| {
                            k.trim().eq_ignore_ascii_case("authorization")
                                && v.trim() == format!("Bearer {KEY}")
                        })
                    }),
                    Auth::Header(name) => head.lines().skip(1).any(|line| {
                        line.split_once(':').is_some_and(|(k, v)| {
                            k.trim().eq_ignore_ascii_case(name) && v.trim() == KEY
                        })
                    }),
                };
                let (code, body) = if !authorised {
                    (401, r#"{"error":"bad or missing key"}"#)
                } else {
                    match routes.iter().find(|r| target.contains(r.needle)) {
                        Some(r) => (r.status, r.body.as_str()),
                        None => (404, ""),
                    }
                };
                let resp = format!(
                    "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    (base, seen)
}

/// Run `module` on `events` in turn, with one context as in a scan, and
/// collect what it emits. Stops at the first error.
async fn run_all(
    module: &str,
    target: &str,
    events: &[(&str, &str)],
    opts: &[(&str, &str)],
) -> (anyhow::Result<()>, Vec<Event>) {
    let cfg = GlobalConfig {
        http_timeout_secs: 5,
        http_retries: 0,
        ..Default::default()
    };
    let http = spiderfootplus_core::http::HttpClient::new(&cfg).unwrap();
    let reg = spiderfootplus_modules::registry();
    let m = reg
        .get(module)
        .unwrap_or_else(|| panic!("no module {module}"))
        .clone();
    let mut o = m.meta().default_options();
    // No waiting between requests in tests.
    if o.contains_key("delay_ms") {
        o.insert("delay_ms".into(), "0".into());
    }
    for (k, v) in opts {
        o.insert(k.to_string(), v.to_string());
    }
    let tgt = Target::parse(target).unwrap();
    let (ctx, mut rx) = ModuleCtx::standalone(tgt, module, o, http);
    if let Err(e) = m.setup(&ctx).await {
        return (Err(e), Vec::new());
    }
    let root = Event::root(ctx.scan_id, target);
    let mut res = Ok(());
    for (event_type, data) in events {
        let ev = Event::new(ctx.scan_id, *event_type, *data, "test", Some(&root));
        res = tokio::time::timeout(Duration::from_secs(30), m.handle(&ev, &ctx))
            .await
            .expect("module finished within 30s");
        if res.is_err() {
            break;
        }
    }
    drop(ctx);
    let mut out = Vec::new();
    while let Some(e) = rx.recv().await {
        out.push(e);
    }
    (res, out)
}

async fn run(
    module: &str,
    target: &str,
    event_type: &str,
    data: &str,
    opts: &[(&str, &str)],
) -> (anyhow::Result<()>, Vec<Event>) {
    run_all(module, target, &[(event_type, data)], opts).await
}

/// Event data by type, sorted.
fn by_type(events: &[Event]) -> HashMap<&str, Vec<&str>> {
    let mut m: HashMap<&str, Vec<&str>> = HashMap::new();
    for e in events {
        m.entry(e.event_type.as_str())
            .or_default()
            .push(e.data.as_str());
    }
    for v in m.values_mut() {
        v.sort();
    }
    m
}

fn names(events: &[Event]) -> Vec<&str> {
    by_type(events).remove("INTERNET_NAME").unwrap_or_default()
}

fn no_key_in(events: &[Event], seen: &Arc<Mutex<Vec<String>>>, in_query: bool) {
    for e in events {
        assert!(!e.data.contains(KEY), "key in an event: {}", e.data);
    }
    if !in_query {
        for t in seen.lock().unwrap().iter() {
            assert!(!t.contains(KEY), "key in a URL: {t}");
        }
    }
}

// ---- one source at a time ---------------------------------------------------

#[tokio::test]
async fn securitytrails_lists_subdomains() {
    let (base, seen) = serve(
        Auth::Header("APIKEY"),
        vec![json(
            "/v1/domain/example.com/subdomains?children_only=false&include_inactive=true",
            "securitytrails",
            "subdomains.json",
        )],
    )
    .await;
    let (res, ev) = run(
        "securitytrails",
        "example.com",
        "DOMAIN_NAME",
        "Example.com.",
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    assert_eq!(
        names(&ev),
        vec![
            "dev.api.example.com",
            "legacy-vpn.example.com",
            "mail.example.com",
            "www.example.com"
        ]
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
    no_key_in(&ev, &seen, false);
}

#[tokio::test]
async fn projectdiscovery_lists_subdomains() {
    let (base, seen) = serve(
        Auth::Header("Authorization"),
        vec![json(
            "/dns/example.com/subdomains",
            "projectdiscovery",
            "subdomains.json",
        )],
    )
    .await;
    let (res, ev) = run(
        "projectdiscovery",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    // The wildcard entry `*.dev` is the name `dev`.
    assert_eq!(
        names(&ev),
        vec![
            "api.staging.example.com",
            "dev.example.com",
            "mail.example.com",
            "www.example.com"
        ]
    );
    no_key_in(&ev, &seen, false);
}

#[tokio::test]
async fn leakix_lists_subdomains() {
    let (base, seen) = serve(
        Auth::Header("api-key"),
        vec![json(
            "/api/subdomains/example.com",
            "leakix",
            "subdomains.json",
        )],
    )
    .await;
    let (res, ev) = run(
        "leakix",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    // The domain itself is in the answer and is not a new name.
    assert_eq!(names(&ev), vec!["vpn.example.com", "www.example.com"]);
    no_key_in(&ev, &seen, false);
}

#[tokio::test]
async fn fullhunt_lists_subdomains() {
    let (base, seen) = serve(
        Auth::Header("X-API-KEY"),
        vec![json(
            "/api/v1/domain/example.com/subdomains",
            "fullhunt",
            "subdomains.json",
        )],
    )
    .await;
    let (res, ev) = run(
        "fullhunt",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    assert_eq!(
        names(&ev),
        vec!["api.example.com", "shop.example.com", "www.example.com"]
    );
    no_key_in(&ev, &seen, false);
}

#[tokio::test]
async fn max_results_caps_the_names() {
    let (base, _) = serve(
        Auth::Header("X-API-KEY"),
        vec![json("/subdomains", "fullhunt", "subdomains.json")],
    )
    .await;
    let (res, ev) = run(
        "fullhunt",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("api_base", &base), ("api_key", KEY), ("max_results", "2")],
    )
    .await;
    res.unwrap();
    assert_eq!(names(&ev).len(), 2);
}

#[tokio::test]
async fn urlscan_lists_page_hosts_without_a_key() {
    let (base, seen) = serve(
        Auth::Open,
        vec![json("/api/v1/search/", "urlscan", "search.json")],
    )
    .await;
    let (res, ev) = run(
        "urlscan",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    assert_eq!(names(&ev), vec!["www.example.com"]);
    // Names only: no page URL becomes an event.
    assert!(ev.iter().all(|e| e.event_type == "INTERNET_NAME"), "{ev:?}");
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.as_slice(),
        ["/api/v1/search/?q=page.apexDomain%3Aexample.com%20OR%20page.domain%3Aexample.com&size=100"]
    );
}

#[tokio::test]
async fn urlscan_sends_a_key_when_one_is_set() {
    let (base, seen) = serve(
        Auth::Header("API-Key"),
        vec![json("/api/v1/search/", "urlscan", "search.json")],
    )
    .await;
    let (res, ev) = run(
        "urlscan",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    assert_eq!(names(&ev), vec!["www.example.com"]);
    no_key_in(&ev, &seen, false);
}

#[tokio::test]
async fn hunter_reads_every_page_and_keeps_addresses_at_the_domain() {
    let (base, seen) = serve(
        Auth::Header("X-API-KEY"),
        vec![
            json("offset=0", "hunter", "domain-search-1.json"),
            json("offset=3", "hunter", "domain-search-2.json"),
        ],
    )
    .await;
    let (res, ev) = run(
        "hunter",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("api_base", &base), ("api_key", KEY), ("page_size", "3")],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    // partner@other.test is not at the domain.
    assert_eq!(
        t["EMAILADDR"],
        vec![
            "jane.doe@example.com",
            "ravi.patel@example.com",
            "sam@example.com"
        ]
    );
    assert_eq!(t["EMAILADDR_GENERIC"], vec!["support@example.com"]);
    // Sam has no last name on record.
    assert_eq!(t["HUMAN_NAME"], vec!["Jane Doe", "Ravi Patel"]);
    // A name hangs off its address.
    let jane = ev
        .iter()
        .find(|e| e.data == "jane.doe@example.com")
        .unwrap();
    let name = ev.iter().find(|e| e.data == "Jane Doe").unwrap();
    assert_eq!(name.source_id, Some(jane.id));
    assert_eq!(
        seen.lock().unwrap().as_slice(),
        [
            "/v2/domain-search?domain=example.com&limit=3&offset=0",
            "/v2/domain-search?domain=example.com&limit=3&offset=3"
        ]
    );
    no_key_in(&ev, &seen, false);
}

#[tokio::test]
async fn hunter_stops_at_max_pages() {
    let (base, seen) = serve(
        Auth::Header("X-API-KEY"),
        vec![json("offset=0", "hunter", "domain-search-1.json")],
    )
    .await;
    let (res, ev) = run(
        "hunter",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[
            ("api_base", &base),
            ("api_key", KEY),
            ("page_size", "3"),
            ("max_pages", "1"),
            ("names", "false"),
        ],
    )
    .await;
    res.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(!by_type(&ev).contains_key("HUMAN_NAME"));
}

#[tokio::test]
async fn abuseipdb_reports_a_reported_address() {
    let (base, seen) = serve(
        Auth::Header("Key"),
        vec![json(
            "/api/v2/check?ipAddress=192.88.99.1&maxAgeInDays=90",
            "abuseipdb",
            "check.json",
        )],
    )
    .await;
    let (res, ev) = run(
        "abuseipdb",
        "192.88.99.1",
        "IP_ADDRESS",
        "192.88.99.1",
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0].event_type, "MALICIOUS_IPADDR");
    assert_eq!(
        ev[0].data,
        "[abuseipdb] 192.88.99.1 has an abuse confidence score of 87% (132 reports from 41 reporters, latest 2026-11-30)"
    );
    assert!(ev[0].risk > 0);
    no_key_in(&ev, &seen, false);
}

#[tokio::test]
async fn abuseipdb_is_quiet_below_the_threshold_and_for_whitelisted_addresses() {
    let (base, _) = serve(
        Auth::Header("Key"),
        vec![
            json("ipAddress=192.88.99.1", "abuseipdb", "check.json"),
            json("ipAddress=1.1.1.1", "abuseipdb", "check-clean.json"),
        ],
    )
    .await;
    // Score 87 is under a threshold of 95.
    let (res, ev) = run(
        "abuseipdb",
        "192.88.99.1",
        "IP_ADDRESS",
        "192.88.99.1",
        &[("api_base", &base), ("api_key", KEY), ("min_score", "95")],
    )
    .await;
    res.unwrap();
    assert!(ev.is_empty(), "{ev:?}");
    // A whitelisted address with reports against it is not a finding.
    let (res, ev) = run(
        "abuseipdb",
        "1.1.1.1",
        "IP_ADDRESS",
        "1.1.1.1",
        &[("api_base", &base), ("api_key", KEY), ("min_score", "0")],
    )
    .await;
    res.unwrap();
    assert!(ev.is_empty(), "{ev:?}");
}

#[tokio::test]
async fn censys_reads_a_host_record() {
    let (base, seen) = serve(
        Auth::Bearer,
        vec![json(
            "/v3/global/asset/host/192.88.99.1",
            "censys",
            "host.json",
        )],
    )
    .await;
    let (res, ev) = run(
        "censys",
        "192.88.99.1",
        "IP_ADDRESS",
        "192.88.99.1",
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    let got = by_type(&ev);
    assert_eq!(
        got["TCP_PORT_OPEN"],
        ["192.88.99.1:22", "192.88.99.1:23", "192.88.99.1:443"]
    );
    assert_eq!(got["UDP_PORT_OPEN"], ["192.88.99.1:53"]);
    // In the form the port scan writes, on one line.
    assert_eq!(
        got["TCP_PORT_OPEN_BANNER"],
        [
            "192.88.99.1:22 SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
            "192.88.99.1:23 Ubuntu 22.04 LTS login:"
        ]
    );
    assert_eq!(
        got["SOFTWARE_USED"],
        ["OpenBSD OpenSSH 8.9p1", "nginx 1.24.0"]
    );
    assert_eq!(
        got["OPERATING_SYSTEM"],
        ["192.88.99.1: Canonical Ubuntu Linux 22.04"]
    );
    assert_eq!(ev.len(), 9, "{ev:?}");
    no_key_in(&ev, &seen, false);
}

#[tokio::test]
async fn censys_brackets_an_ipv6_address_and_names_the_organisation() {
    let ip = "2606:4700:4700::1111";
    let (base2, seen2) = serve(
        Auth::Header("X-Organization-ID"),
        vec![json(
            "/v3/global/asset/host/2606:4700",
            "censys",
            "host.json",
        )],
    )
    .await;
    let (res, ev) = run(
        "censys",
        ip,
        "IPV6_ADDRESS",
        ip,
        &[
            ("api_base", &base2),
            ("api_key", KEY),
            ("organization_id", KEY),
            ("skip_cdn", "false"),
        ],
    )
    .await;
    res.unwrap();
    let got = by_type(&ev);
    assert!(
        got["TCP_PORT_OPEN"].contains(&"[2606:4700:4700::1111]:22"),
        "{got:?}"
    );
    assert_eq!(seen2.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn greynoise_reports_what_a_malicious_address_was_seen_doing() {
    let (base, seen) = serve(
        Auth::Header("key"),
        vec![
            json("/v3/ip/192.88.99.1", "greynoise", "malicious.json"),
            json("/v3/ip/192.88.99.2", "greynoise", "service.json"),
        ],
    )
    .await;
    let (res, ev) = run(
        "greynoise",
        "192.88.99.1",
        "IP_ADDRESS",
        "192.88.99.1",
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0].event_type, "MALICIOUS_IPADDR");
    assert_eq!(
        ev[0].data,
        "[greynoise] 192.88.99.1 was seen scanning the internet and is classified malicious (last seen 2026-12-01; tags: Mirai, Telnet Bruteforcer; tried: CVE-2017-17215, CVE-2023-1389)"
    );
    assert!(ev[0].risk > 0);
    no_key_in(&ev, &seen, false);

    // A known service that was never seen scanning is context, not a finding.
    let (res, ev) = run(
        "greynoise",
        "192.88.99.2",
        "IP_ADDRESS",
        "192.88.99.2",
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    assert_eq!(ev.len(), 1, "{ev:?}");
    assert_eq!(ev[0].event_type, "IP_NOISE_CONTEXT");
    assert_eq!(
        ev[0].data,
        "192.88.99.2 — known business service (Example Public DNS)"
    );
    assert_eq!(ev[0].risk, 0);
}

#[tokio::test]
async fn ipinfo_reads_the_lite_and_the_core_lookup() {
    let (base, seen) = serve(
        Auth::Bearer,
        vec![
            json("/lite/192.88.99.1", "ipinfo", "lite.json"),
            json("/lookup/192.88.99.1", "ipinfo", "core.json"),
        ],
    )
    .await;
    let (res, ev) = run(
        "ipinfo",
        "192.88.99.1",
        "IP_ADDRESS",
        "192.88.99.1",
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    let got = by_type(&ev);
    assert_eq!(got["GEOINFO"], ["192.88.99.1: Netherlands"]);
    assert_eq!(got["BGP_AS_MEMBER"], ["AS64500"]);
    assert_eq!(got["BGP_AS_OWNER"], ["AS64500 Example Hosting B.V."]);
    assert_eq!(seen.lock().unwrap().as_slice(), ["/lite/192.88.99.1"]);
    no_key_in(&ev, &seen, false);

    let (res, ev) = run(
        "ipinfo",
        "192.88.99.1",
        "IP_ADDRESS",
        "192.88.99.1",
        &[("api_base", &base), ("api_key", KEY), ("plan", "core")],
    )
    .await;
    res.unwrap();
    let got = by_type(&ev);
    assert_eq!(
        got["GEOINFO"],
        ["192.88.99.1: Amsterdam, North Holland, Netherlands (hosting)"]
    );
    assert_eq!(got["BGP_AS_MEMBER"], ["AS64500"]);
}

#[tokio::test]
async fn private_addresses_are_never_sent_to_a_source() {
    for module in [
        "abuseipdb",
        "alienvault",
        "censys",
        "greynoise",
        "ipinfo",
        "shodan",
        "virustotal",
    ] {
        let auth = if module == "shodan" {
            Auth::Query("key")
        } else {
            Auth::Open
        };
        let (base, seen) = serve(auth, vec![]).await;
        for ip in [
            "10.1.2.3",
            "192.168.0.10",
            "127.0.0.1",
            "fe80::1",
            "fd12::1",
        ] {
            let ty = if ip.contains(':') {
                "IPV6_ADDRESS"
            } else {
                "IP_ADDRESS"
            };
            let (res, ev) = run(
                module,
                "example.com",
                ty,
                ip,
                &[("api_base", &base), ("api_key", KEY)],
            )
            .await;
            res.unwrap();
            assert!(ev.is_empty());
        }
        assert!(
            seen.lock().unwrap().is_empty(),
            "{module} sent a private address"
        );
    }
}

#[tokio::test]
async fn alienvault_reads_passive_dns_and_reputation() {
    let (base, seen) = serve(
        Auth::Header("X-OTX-API-KEY"),
        vec![
            json(
                "/api/v1/indicators/domain/example.com/passive_dns",
                "alienvault",
                "passive_dns.json",
            ),
            json(
                "/api/v1/indicators/IPv4/192.88.99.1/reputation",
                "alienvault",
                "reputation.json",
            ),
            json(
                "/api/v1/indicators/IPv4/8.8.8.8/reputation",
                "alienvault",
                "reputation-none.json",
            ),
            json(
                "/api/v1/indicators/IPv6/2001:4860:4860::8888/reputation",
                "alienvault",
                "reputation-none.json",
            ),
        ],
    )
    .await;
    let (res, ev) = run_all(
        "alienvault",
        "example.com",
        &[
            ("DOMAIN_NAME", "example.com"),
            ("IP_ADDRESS", "192.88.99.1"),
            ("IP_ADDRESS", "8.8.8.8"),
            ("IPV6_ADDRESS", "2001:4860:4860::8888"),
            // A repeat costs no second request.
            ("IP_ADDRESS", "192.88.99.1"),
        ],
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    // www is listed twice (A and AAAA) and reported once; the CNAME target
    // on another domain is not the target's.
    assert_eq!(
        t["INTERNET_NAME"],
        vec!["staging.example.com", "www.example.com"]
    );
    assert_eq!(
        t["MALICIOUS_IPADDR"],
        vec![
            "[alienvault] 192.88.99.1 has OTX threat score 3 of 7 (Malicious Host, Scanning Host)"
        ]
    );
    assert_eq!(ev.len(), 3, "{ev:?}");
    assert_eq!(seen.lock().unwrap().len(), 4);
    no_key_in(&ev, &seen, false);
}

#[tokio::test]
async fn virustotal_follows_the_cursor_and_reports_flagged_hosts() {
    let (base, seen) = serve(
        Auth::Header("x-apikey"),
        vec![
            json(
                "subdomains?limit=40&cursor=",
                "virustotal",
                "subdomains-2.json",
            ),
            json("subdomains?limit=40", "virustotal", "subdomains-1.json"),
            json(
                "/api/v3/domains/old-portal.example.com",
                "virustotal",
                "domain-flagged.json",
            ),
            json("/api/v3/domains/", "virustotal", "domain-clean.json"),
            json(
                "/api/v3/ip_addresses/192.88.99.1",
                "virustotal",
                "ip-flagged.json",
            ),
        ],
    )
    .await;
    let (res, ev) = run_all(
        "virustotal",
        "example.com",
        &[
            ("DOMAIN_NAME", "example.com"),
            ("INTERNET_NAME", "example.com"),
            ("INTERNET_NAME", "old-portal.example.com"),
            ("INTERNET_NAME", "www.example.com"),
            ("IP_ADDRESS", "192.88.99.1"),
        ],
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert_eq!(
        t["INTERNET_NAME"],
        vec![
            "mail.example.com",
            "old-portal.example.com",
            "www.example.com"
        ]
    );
    assert_eq!(
        t["MALICIOUS_INTERNET_NAME"],
        vec!["[virustotal] old-portal.example.com is flagged malicious by 11 of 93 engines"]
    );
    assert_eq!(
        t["MALICIOUS_IPADDR"],
        vec!["[virustotal] 192.88.99.1 is flagged malicious by 4 of 93 engines"]
    );
    let seen_now = seen.lock().unwrap().clone();
    assert_eq!(
        seen_now,
        [
            "/api/v3/domains/example.com/subdomains?limit=40",
            // The cursor is URL-encoded on the way back.
            "/api/v3/domains/example.com/subdomains?limit=40&cursor=eyJvZmZzZXQiOiA0MH0%3D",
            // One verdict per name, though example.com arrived twice.
            "/api/v3/domains/example.com",
            "/api/v3/domains/old-portal.example.com",
            "/api/v3/domains/www.example.com",
            "/api/v3/ip_addresses/192.88.99.1",
        ]
    );
    no_key_in(&ev, &seen, false);
}

#[tokio::test]
async fn virustotal_stops_at_its_request_allowance() {
    let (base, seen) = serve(
        Auth::Header("x-apikey"),
        vec![
            json(
                "subdomains?limit=40&cursor=",
                "virustotal",
                "subdomains-2.json",
            ),
            json("subdomains?limit=40", "virustotal", "subdomains-1.json"),
            json("/api/v3/domains/", "virustotal", "domain-clean.json"),
        ],
    )
    .await;
    let (res, _) = run_all(
        "virustotal",
        "example.com",
        &[
            ("DOMAIN_NAME", "example.com"),
            ("INTERNET_NAME", "www.example.com"),
            ("INTERNET_NAME", "mail.example.com"),
        ],
        &[("api_base", &base), ("api_key", KEY), ("max_lookups", "3")],
    )
    .await;
    res.unwrap();
    assert_eq!(seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn virustotal_min_engines_sets_the_bar() {
    let (base, _) = serve(
        Auth::Header("x-apikey"),
        vec![json(
            "/api/v3/ip_addresses/",
            "virustotal",
            "ip-flagged.json",
        )],
    )
    .await;
    // Four engines flag it; five are asked for.
    let (res, ev) = run(
        "virustotal",
        "192.88.99.1",
        "IP_ADDRESS",
        "192.88.99.1",
        &[("api_base", &base), ("api_key", KEY), ("min_engines", "5")],
    )
    .await;
    res.unwrap();
    assert!(ev.is_empty(), "{ev:?}");
}

#[tokio::test]
async fn shodan_reads_a_recorded_host() {
    let (base, seen) = serve(
        Auth::Query("key"),
        vec![json("/shodan/host/1.1.1.1", "shodan", "host.json")],
    )
    .await;
    let (res, ev) = run(
        "shodan",
        "1.1.1.1",
        "IP_ADDRESS",
        "1.1.1.1",
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    let tcp = &t["TCP_PORT_OPEN"];
    let udp = &t["UDP_PORT_OPEN"];
    // Port 53 answers on both transports.
    assert!(
        tcp.contains(&"1.1.1.1:53") && udp.contains(&"1.1.1.1:53"),
        "{t:?}"
    );
    assert!(
        tcp.contains(&"1.1.1.1:443") && tcp.contains(&"1.1.1.1:80"),
        "{t:?}"
    );
    assert!(udp.contains(&"1.1.1.1:161"), "{t:?}");
    // UDP-only ports are not also reported as TCP.
    assert!(
        !tcp.contains(&"1.1.1.1:161") && !tcp.contains(&"1.1.1.1:69"),
        "{t:?}"
    );
    // Reverse names on other domains are affiliates of a bare-address target.
    assert!(
        t.get("AFFILIATE_INTERNET_NAME")
            .is_some_and(|v| v.contains(&"one.one.one.one")),
        "{t:?}"
    );
    assert!(t.contains_key("SOFTWARE_USED"), "{t:?}");
    no_key_in(&ev, &seen, true);
}

#[tokio::test]
async fn shodan_grades_cves_and_lists_subdomains() {
    let (base, seen) = serve(
        Auth::Query("key"),
        vec![
            json("/shodan/host/192.88.99.1", "shodan", "host-vulns.json"),
            json("/dns/domain/example.com", "shodan", "domain.json"),
        ],
    )
    .await;
    let (res, ev) = run_all(
        "shodan",
        "example.com",
        &[
            ("DOMAIN_NAME", "example.com"),
            ("IP_ADDRESS", "192.88.99.1"),
        ],
        &[("api_base", &base), ("api_key", KEY)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert_eq!(
        t["INTERNET_NAME"],
        // The recorded DNS answer also lists `_dmarc` and `k2._domainkey`,
        // which name TXT records, not hosts.
        vec!["web1.example.com", "www.example.com"]
    );
    assert_eq!(
        t["AFFILIATE_INTERNET_NAME"],
        vec!["192-88-99-1.hosting.test"]
    );
    assert_eq!(
        t["TCP_PORT_OPEN"],
        vec!["192.88.99.1:22", "192.88.99.1:80", "192.88.99.1:8443"]
    );
    assert_eq!(t["UDP_PORT_OPEN"], vec!["192.88.99.1:161"]);
    assert_eq!(
        t["SOFTWARE_USED"],
        vec![
            "OpenSSH 8.2p1 Ubuntu 4ubuntu0.5",
            "net-snmp",
            "nginx 1.18.0"
        ]
    );
    assert_eq!(t["OPERATING_SYSTEM"], vec!["192.88.99.1: Ubuntu"]);
    assert_eq!(
        t["VULNERABILITY_CVE_CRITICAL"],
        vec!["[shodan] 192.88.99.1: CVE-2021-23017 (CVSS 9.8) on port 80, inferred by Shodan from the service version, not verified"]
    );
    assert_eq!(
        t["VULNERABILITY_CVE_HIGH"],
        vec!["[shodan] 192.88.99.1: CVE-2021-3618 (CVSS 7.4) on port 80, verified by Shodan"]
    );
    // No score: medium, like the keyless summary.
    assert_eq!(
        t["VULNERABILITY_CVE_MEDIUM"],
        vec!["[shodan] 192.88.99.1: CVE-2019-9511, inferred by Shodan from the service version, not verified"]
    );
    assert_eq!(t["VULNERABILITY_CVE_LOW"].len(), 1);
    no_key_in(&ev, &seen, true);
}

#[tokio::test]
async fn shodan_brackets_an_ipv6_address_before_the_port() {
    let (base, _) = serve(
        Auth::Query("key"),
        vec![json(
            "/shodan/host/2606:4700:4700::1111",
            "shodan",
            "host.json",
        )],
    )
    .await;
    let (res, ev) = run(
        "shodan",
        "2606:4700:4700::1111",
        "IPV6_ADDRESS",
        "2606:4700:4700::1111",
        &[("api_base", &base), ("api_key", KEY), ("skip_cdn", "false")],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert!(
        t["TCP_PORT_OPEN"].contains(&"[2606:4700:4700::1111]:443"),
        "{t:?}"
    );
}

#[tokio::test]
async fn shodan_without_query_credits_still_reads_hosts() {
    // The DNS lookup is refused (no credits); the host lookup is not.
    let (base, _) = serve(
        Auth::Query("key"),
        vec![
            answer("/dns/domain/", 401, ""),
            json("/shodan/host/1.1.1.1", "shodan", "host.json"),
        ],
    )
    .await;
    let opts = [("api_base", base.as_str()), ("api_key", KEY)];
    let (res, ev) = run("shodan", "example.com", "DOMAIN_NAME", "example.com", &opts).await;
    let why = res.unwrap_err().to_string();
    assert!(
        why.contains("Shodan refused the API key") && why.contains("plan"),
        "{why}"
    );
    assert!(ev.is_empty());
    let (res, ev) = run("shodan", "example.com", "IP_ADDRESS", "1.1.1.1", &opts).await;
    res.unwrap();
    assert!(!ev.is_empty());
    // With the lookup switched off nothing is asked and nothing fails.
    let off = [
        ("api_base", base.as_str()),
        ("api_key", KEY),
        ("subdomains", "false"),
    ];
    let (res, ev) = run("shodan", "example.com", "DOMAIN_NAME", "example.com", &off).await;
    res.unwrap();
    assert!(ev.is_empty());
}

// ---- every keyed source -----------------------------------------------------

/// (module, where its key goes, an event it handles, its data).
const KEYED: &[(&str, Auth, &str, &str)] = &[
    ("shodan", Auth::Query("key"), "IP_ADDRESS", "1.1.1.1"),
    (
        "virustotal",
        Auth::Header("x-apikey"),
        "DOMAIN_NAME",
        "example.com",
    ),
    (
        "securitytrails",
        Auth::Header("APIKEY"),
        "DOMAIN_NAME",
        "example.com",
    ),
    (
        "alienvault",
        Auth::Header("X-OTX-API-KEY"),
        "DOMAIN_NAME",
        "example.com",
    ),
    ("abuseipdb", Auth::Header("Key"), "IP_ADDRESS", "1.1.1.1"),
    ("censys", Auth::Bearer, "IP_ADDRESS", "1.1.1.1"),
    ("greynoise", Auth::Header("key"), "IP_ADDRESS", "1.1.1.1"),
    ("ipinfo", Auth::Bearer, "IP_ADDRESS", "1.1.1.1"),
    (
        "hunter",
        Auth::Header("X-API-KEY"),
        "DOMAIN_NAME",
        "example.com",
    ),
    (
        "projectdiscovery",
        Auth::Header("Authorization"),
        "DOMAIN_NAME",
        "example.com",
    ),
    (
        "leakix",
        Auth::Header("api-key"),
        "DOMAIN_NAME",
        "example.com",
    ),
    (
        "fullhunt",
        Auth::Header("X-API-KEY"),
        "DOMAIN_NAME",
        "example.com",
    ),
];

#[tokio::test]
async fn every_keyed_module_is_covered_here() {
    let reg = spiderfootplus_modules::registry();
    for name in [
        "shodan",
        "virustotal",
        "securitytrails",
        "urlscan",
        "alienvault",
        "abuseipdb",
        "censys",
        "greynoise",
        "ipinfo",
        "hunter",
        "projectdiscovery",
        "leakix",
        "fullhunt",
    ] {
        let m = reg
            .get(name)
            .unwrap_or_else(|| panic!("{name} is not registered"));
        let meta = m.meta();
        assert!(meta.options.iter().any(|o| o.key == "api_key"), "{name}");
        assert!(meta.options.iter().any(|o| o.key == "api_base"), "{name}");
        // The key option never ships with a value.
        assert!(
            meta.options
                .iter()
                .all(|o| o.key != "api_key" || o.default.is_empty()),
            "{name} ships a key"
        );
        // urlscan answers without a key, so it does not ask for one.
        assert_eq!(meta.needs_api_key(), name != "urlscan", "{name}");
        assert_eq!(
            KEYED.iter().any(|k| k.0 == name),
            name != "urlscan",
            "{name} is missing from KEYED"
        );
    }
}

#[tokio::test]
async fn without_a_key_a_module_opts_out_and_says_how_to_set_one() {
    for (module, _, ty, data) in KEYED {
        let (base, seen) = serve(Auth::Open, vec![]).await;
        let (res, ev) = run(module, "example.com", ty, data, &[("api_base", &base)]).await;
        let why = res.unwrap_err().to_string();
        assert!(
            why.contains(&format!("spiderfootplus keys set {module}")),
            "{module}: {why}"
        );
        assert!(ev.is_empty());
        assert!(
            seen.lock().unwrap().is_empty(),
            "{module} asked without a key"
        );
    }
}

#[tokio::test]
async fn a_refused_key_is_an_error_that_does_not_quote_the_key() {
    for (module, auth, ty, data) in KEYED {
        let (base, seen) = serve(*auth, vec![]).await;
        // The server wants KEY; the module is given another.
        let wrong = "wrong-key-55aa55aa";
        let (res, ev) = run(
            module,
            "example.com",
            ty,
            data,
            &[("api_base", &base), ("api_key", wrong)],
        )
        .await;
        let why = format!("{:#}", res.unwrap_err());
        assert!(why.contains("refused the API key"), "{module}: {why}");
        assert!(!why.contains(wrong), "{module} quoted the key: {why}");
        assert!(ev.is_empty());
        assert_eq!(seen.lock().unwrap().len(), 1, "{module}");
    }
}

#[tokio::test]
async fn an_unreachable_source_is_an_error_that_does_not_quote_the_key() {
    // A port nothing listens on.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    drop(l);
    for (module, _, ty, data) in KEYED {
        let (res, _) = run(
            module,
            "example.com",
            ty,
            data,
            &[("api_base", &base), ("api_key", KEY)],
        )
        .await;
        let why = format!("{:#}", res.unwrap_err());
        assert!(why.contains("unreachable"), "{module}: {why}");
        assert!(!why.contains(KEY), "{module} quoted the key: {why}");
    }
}

#[tokio::test]
async fn rate_limits_outages_and_junk_are_errors_and_no_record_is_not() {
    for (module, auth, ty, data) in KEYED {
        for (status, body, want) in [
            (429, "", "rate-limited"),
            (500, "", "HTTP 500"),
            (402, "", "quota is used up"),
            (200, "<html>maintenance</html>", "not JSON"),
        ] {
            let (base, _) = serve(*auth, vec![answer("/", status, body)]).await;
            let (res, ev) = run(
                module,
                "example.com",
                ty,
                data,
                &[("api_base", &base), ("api_key", KEY)],
            )
            .await;
            let why = format!("{:#}", res.expect_err(module));
            assert!(why.contains(want), "{module} on {status}: {why}");
            assert!(!why.contains(KEY), "{module} quoted the key: {why}");
            assert!(ev.is_empty());
        }
        // 404: the source has nothing on this name or address.
        let (base, seen) = serve(*auth, vec![]).await;
        let (res, ev) = run(
            module,
            "example.com",
            ty,
            data,
            &[("api_base", &base), ("api_key", KEY)],
        )
        .await;
        res.unwrap_or_else(|e| panic!("{module} on 404: {e:#}"));
        assert!(ev.is_empty());
        assert!(!seen.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_repeated_input_costs_no_second_request() {
    for (module, auth, ty, data) in KEYED {
        let (base, seen) = serve(*auth, vec![]).await;
        let (res, _) = run_all(
            module,
            "example.com",
            &[(ty, data), (ty, data), (ty, data)],
            &[("api_base", &base), ("api_key", KEY)],
        )
        .await;
        res.unwrap();
        // VirusTotal asks twice for a domain: its subdomains and its verdict.
        let want = if *module == "virustotal" { 2 } else { 1 };
        assert_eq!(seen.lock().unwrap().len(), want, "{module}");
    }
}
