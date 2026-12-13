//! Offline tests for modules that read third-party data sources. Each module
//! is pointed at a local server that answers with a recorded response from
//! the real service (`tests/fixtures/<module>/`), so a change that breaks how a
//! module builds its request or parses the answer fails here, without
//! internet access. `spiderfootplus health` covers the other half: whether
//! the live service still answers the same way.
//!
//! Re-record a fixture by fetching the URL in its `.url` file from the real
//! service and trimming the body to a few representative records.

use spiderfootplus_core::{Event, GlobalConfig, ModuleCtx, Target};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// One canned answer: requests whose path-and-query contains `needle` get it.
struct Route {
    needle: &'static str,
    status: u16,
    body: String,
    content_type: &'static str,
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
        content_type: "application/json",
    }
}

fn status(needle: &'static str, code: u16) -> Route {
    Route {
        needle,
        status: code,
        body: String::new(),
        content_type: "text/plain",
    }
}

/// A local HTTP server answering from `routes`; unmatched requests get 404.
/// Returns its base URL and the request targets it saw.
async fn serve(routes: Vec<Route>) -> (String, Arc<Mutex<Vec<String>>>) {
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
                let head = String::from_utf8_lossy(&buf[..n]);
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                log.lock().unwrap().push(target.clone());
                let (code, body, ct) = match routes.iter().find(|r| target.contains(r.needle)) {
                    Some(r) => (r.status, r.body.as_str(), r.content_type),
                    None => (404, "", "text/plain"),
                };
                let resp = format!(
                    "HTTP/1.1 {code} X\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    (base, seen)
}

/// Run `module` once on one event and collect what it emits.
async fn run(
    module: &str,
    target: &str,
    event_type: &str,
    data: &str,
    opts: &[(&str, &str)],
) -> (anyhow::Result<()>, Vec<Event>) {
    let cfg = GlobalConfig {
        http_timeout_secs: 5,
        ..Default::default()
    };
    let http = spiderfootplus_core::http::HttpClient::new(&cfg).unwrap();
    let reg = spiderfootplus_modules::registry();
    let m = reg
        .get(module)
        .unwrap_or_else(|| panic!("no module {module}"))
        .clone();
    let mut o = m.meta().default_options();
    for (k, v) in opts {
        o.insert(k.to_string(), v.to_string());
    }
    let tgt = Target::parse(target).unwrap();
    let (ctx, mut rx) = ModuleCtx::standalone(tgt, module, o, http);
    if let Err(e) = m.setup(&ctx).await {
        return (Err(e), Vec::new());
    }
    let root = Event::root(ctx.scan_id, target);
    let ev = Event::new(ctx.scan_id, event_type, data, "test", Some(&root));
    let res = tokio::time::timeout(Duration::from_secs(30), m.handle(&ev, &ctx))
        .await
        .expect("module finished within 30s");
    drop(ctx);
    let mut out = Vec::new();
    while let Some(e) = rx.recv().await {
        out.push(e);
    }
    (res, out)
}

fn by_type(events: &[Event]) -> HashMap<&str, Vec<&str>> {
    let mut m: HashMap<&str, Vec<&str>> = HashMap::new();
    for e in events {
        m.entry(e.event_type.as_str())
            .or_default()
            .push(e.data.as_str());
    }
    m
}

fn types(events: &[Event]) -> Vec<&str> {
    let mut t: Vec<&str> = events.iter().map(|e| e.event_type.as_str()).collect();
    t.sort();
    t.dedup();
    t
}

// ---- recorded answers -------------------------------------------------------

#[tokio::test]
async fn crtsh_lists_names_under_the_domain() {
    let (base, seen) = serve(vec![json("output=json", "crtsh", "crtsh.json")]).await;
    let (res, ev) = run(
        "crtsh",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    let names = by_type(&ev);
    let hosts = names.get("INTERNET_NAME").cloned().unwrap_or_default();
    for want in ["www.example.com", "api.example.com"] {
        assert!(hosts.contains(&want), "{want} missing from {hosts:?}");
    }
    assert!(
        !hosts.iter().any(|h| h.contains('@') || h.starts_with('*')),
        "{hosts:?}"
    );
    assert!(seen.lock().unwrap()[0].contains("q=%25.example.com"));
}

#[tokio::test]
async fn certspotter_lists_names() {
    let (base, _) = serve(vec![json("/v1/issuances", "certspotter", "issuances.json")]).await;
    let (res, ev) = run(
        "certspotter",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert!(
        t.get("INTERNET_NAME")
            .is_some_and(|v| v.contains(&"mail.example.com")),
        "{t:?}"
    );
}

#[tokio::test]
async fn cert_intel_reports_certificates() {
    let (base, _) = serve(vec![json("output=json", "crtsh", "crtsh.json")]).await;
    let (res, ev) = run(
        "cert_intel",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert!(
        t.get("INTERNET_NAME")
            .is_some_and(|v| v.contains(&"api.example.com")),
        "{t:?}"
    );
}

#[tokio::test]
async fn cert_intel_reads_the_second_source_when_crtsh_is_down() {
    let (base, seen) = serve(vec![
        status("output=json", 503),
        json("/v1/issuances", "certspotter", "issuances.json"),
    ])
    .await;
    let (res, ev) = run(
        "cert_intel",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[
            ("api_base", &base),
            ("fallback_base", &base),
            ("retries", "0"),
        ],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert!(
        t.get("INTERNET_NAME")
            .is_some_and(|v| v.contains(&"mail.example.com")),
        "{t:?}"
    );
    let notes = t.get("RAW_RIR_DATA").cloned().unwrap_or_default();
    assert!(
        notes.iter().any(|n| n.contains("Cert Spotter instead")),
        "{notes:?}"
    );
    // `spiderfootplus health` reads "unavailable" as a degraded source.
    assert!(
        !notes.iter().any(|n| n.contains("unavailable")),
        "{notes:?}"
    );
    assert!(seen
        .lock()
        .unwrap()
        .iter()
        .any(|u| u.contains("expand=issuer")));
}

#[tokio::test]
async fn cert_intel_says_so_when_both_sources_are_down() {
    let (base, _) = serve(vec![
        status("output=json", 503),
        status("/v1/issuances", 429),
    ])
    .await;
    let (res, ev) = run(
        "cert_intel",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[
            ("api_base", &base),
            ("fallback_base", &base),
            ("retries", "0"),
        ],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert!(!t.contains_key("INTERNET_NAME"), "{t:?}");
    assert!(
        t.get("RAW_RIR_DATA")
            .is_some_and(|v| v.iter().any(|n| n.contains("sources unavailable"))),
        "{t:?}"
    );
}

#[tokio::test]
async fn asn_map_finds_the_announcing_as() {
    let (base, _) = serve(vec![json("network-info", "asn_map", "network-info.json")]).await;
    let (res, ev) = run(
        "asn_map",
        "1.1.1.1",
        "IP_ADDRESS",
        "1.1.1.1",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert!(
        t.get("BGP_AS_MEMBER")
            .is_some_and(|v| v.iter().any(|a| a.contains("13335"))),
        "{t:?}"
    );
    assert!(
        t.get("NETBLOCK_MEMBER")
            .is_some_and(|v| v.contains(&"1.1.1.0/24")),
        "{t:?}"
    );
}

#[tokio::test]
async fn geoip_places_the_address() {
    let (base, _) = serve(vec![json("/1.1.1.1", "geoip", "1.1.1.1.json")]).await;
    let (res, ev) = run(
        "geoip",
        "1.1.1.1",
        "IP_ADDRESS",
        "1.1.1.1",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    assert!(types(&ev).contains(&"GEOINFO"), "{ev:?}");
}

#[tokio::test]
async fn internetdb_reports_ports() {
    let (base, _) = serve(vec![json("/1.1.1.1", "internetdb", "1.1.1.1.json")]).await;
    let (res, ev) = run(
        "internetdb",
        "1.1.1.1",
        "IP_ADDRESS",
        "1.1.1.1",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert!(
        t.get("TCP_PORT_OPEN")
            .is_some_and(|v| v.contains(&"1.1.1.1:443")),
        "{t:?}"
    );
}

#[tokio::test]
async fn ip_owner_finds_the_netblock() {
    let (base, _) = serve(vec![json("/ip/1.1.1.1", "ip_owner", "ip-1.1.1.1.json")]).await;
    let (res, ev) = run(
        "ip_owner",
        "1.1.1.1",
        "IP_ADDRESS",
        "1.1.1.1",
        &[("rdap_base", &base)],
    )
    .await;
    res.unwrap();
    assert!(types(&ev).contains(&"NETBLOCK_MEMBER"), "{ev:?}");
}

#[tokio::test]
async fn whois_finds_the_registrar() {
    let (base, _) = serve(vec![json(
        "/domain/example.com",
        "whois",
        "domain-example.com.json",
    )])
    .await;
    let (res, ev) = run(
        "whois",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("rdap_base", &base)],
    )
    .await;
    res.unwrap();
    assert!(types(&ev).contains(&"DOMAIN_REGISTRAR"), "{ev:?}");
}

#[tokio::test]
async fn passive_dns_merges_both_sources() {
    let (base, _) = serve(vec![
        json("/ht/", "passive_dns", "hackertarget.txt"),
        json("/mn/", "passive_dns", "mnemonic.json"),
    ])
    .await;
    let ht = format!("{base}/ht/");
    let mn = format!("{base}/mn");
    let (res, ev) = run(
        "passive_dns",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("hackertarget_url", &ht), ("mnemonic_url", &mn)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert!(
        t.get("INTERNET_NAME")
            .is_some_and(|v| v.contains(&"www.example.com")),
        "{t:?}"
    );
    assert!(t.get("IP_ADDRESS").is_some_and(|v| !v.is_empty()), "{t:?}");
}

#[tokio::test]
async fn related_domains_lists_cohosted_names() {
    let (base, _) = serve(vec![json("q=1.1.1.1", "related_domains", "reverseip.txt")]).await;
    let url = format!("{base}/rev/");
    let (res, ev) = run(
        "related_domains",
        "1.1.1.1",
        "IP_ADDRESS",
        "1.1.1.1",
        &[("reverseip_url", &url)],
    )
    .await;
    res.unwrap();
    assert!(!ev.is_empty(), "no co-hosted names");
}

// ---- IPv6 -------------------------------------------------------------------

fn text(needle: &'static str, body: &str) -> Route {
    Route {
        needle,
        status: 200,
        body: body.to_string(),
        content_type: "text/plain",
    }
}

#[tokio::test]
async fn geoip_places_an_ipv6_address() {
    let (base, seen) = serve(vec![json(
        "/2001:4860:4860::8888",
        "geoip",
        "2001-4860-4860--8888.json",
    )])
    .await;
    let (res, ev) = run(
        "geoip",
        "example.com",
        "IPV6_ADDRESS",
        "2001:4860:4860::8888",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert!(
        t.get("GEOINFO").is_some_and(
            |v| v[0].starts_with("2001:4860:4860::8888: ") && v[0].contains("United States")
        ),
        "{t:?}"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn internetdb_writes_an_ipv6_port_in_brackets() {
    let (base, _) = serve(vec![json(
        "/2001:4860:4860::8888",
        "internetdb",
        "2001-4860-4860--8888.json",
    )])
    .await;
    let (res, ev) = run(
        "internetdb",
        "example.com",
        "IPV6_ADDRESS",
        "2001:4860:4860::8888",
        &[("api_base", &base), ("delay_ms", "0"), ("kev_url", "")],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    let mut ports = t.get("TCP_PORT_OPEN").cloned().unwrap_or_default();
    ports.sort();
    assert_eq!(
        ports,
        ["[2001:4860:4860::8888]:443", "[2001:4860:4860::8888]:53"],
        "{t:?}"
    );
}

#[tokio::test]
async fn internetdb_drops_a_port_that_is_not_one() {
    let (base, _) = serve(vec![text(
        "/8.8.8.8",
        r#"{"cpes":[],"hostnames":[],"ip":"8.8.8.8","ports":[53,70000,-1,"443"],"tags":[],"vulns":[]}"#,
    )])
    .await;
    let (res, ev) = run(
        "internetdb",
        "example.com",
        "IP_ADDRESS",
        "8.8.8.8",
        &[("api_base", &base), ("delay_ms", "0"), ("kev_url", "")],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert_eq!(t.get("TCP_PORT_OPEN"), Some(&vec!["8.8.8.8:53"]), "{t:?}");
}

/// An address that is not public is never sent to an outside source,
/// however it is written.
#[tokio::test]
async fn a_private_address_is_never_looked_up() {
    let private = [
        ("IP_ADDRESS", "10.0.0.1"),
        ("IP_ADDRESS", "100.64.0.1"),
        ("IP_ADDRESS", "169.254.169.254"),
        ("IP_ADDRESS", "127.0.0.1"),
        ("IPV6_ADDRESS", "::1"),
        ("IPV6_ADDRESS", "fd00::1"),
        ("IPV6_ADDRESS", "fe80::1"),
        ("IPV6_ADDRESS", "2001:db8::1"),
        ("IPV6_ADDRESS", "::ffff:10.0.0.1"),
        ("IPV6_ADDRESS", "::ffff:169.254.169.254"),
        ("IPV6_ADDRESS", "not an address"),
    ];
    for (module, opt) in [
        ("geoip", "api_base"),
        ("internetdb", "api_base"),
        ("asn_map", "api_base"),
    ] {
        let (base, seen) = serve(vec![]).await;
        for (ty, addr) in private {
            let (res, ev) = run(
                module,
                "example.com",
                ty,
                addr,
                &[(opt, &base), ("delay_ms", "0"), ("kev_url", "")],
            )
            .await;
            res.unwrap();
            assert!(ev.is_empty(), "{module} {addr}: {ev:?}");
        }
        let seen = seen.lock().unwrap();
        assert!(seen.is_empty(), "{module} asked about {seen:?}");
    }
}

#[tokio::test]
async fn reputation_checks_ipv6_addresses_and_netblocks() {
    let (base, _) = serve(vec![
        text(
            "/ips",
            "# malware\n198.51.100.7\n2001:db8:9::5\nnot an address\n",
        ),
        text("/drop4", "; Spamhaus DROP\n198.51.100.0/24 ; SBL1\n"),
        text("/drop6", "; Spamhaus DROPv6\n2001:db8:40::/44 ; SBL2\n"),
    ])
    .await;
    let ips = format!("{base}/ips");
    let drop4 = format!("{base}/drop4");
    let drop6 = format!("{base}/drop6");
    let opts = [
        ("malware_feed", ""),
        ("phishing_feed", ""),
        ("malware_ip_feed", ips.as_str()),
        ("spam_netblock_feed", drop4.as_str()),
        ("spam_netblock_feed_v6", drop6.as_str()),
    ];
    let check = |ty: &'static str, addr: &'static str| async move {
        let (res, ev) = run("reputation", "example.com", ty, addr, &opts).await;
        res.unwrap();
        let mut t = types(&ev)
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>();
        t.retain(|x| !x.starts_with("VULNERABILITY"));
        t
    };
    assert_eq!(
        check("IPV6_ADDRESS", "2001:db8:9::5").await,
        ["MALICIOUS_IPADDR"]
    );
    assert_eq!(
        check("IPV6_ADDRESS", "2001:DB8:41::7").await,
        ["BLACKLISTED_IPADDR"]
    );
    assert!(check("IPV6_ADDRESS", "2001:db8:50::7").await.is_empty());
    // IPv4 as before, and an IPv4 address written as IPv6.
    assert_eq!(
        check("IP_ADDRESS", "198.51.100.7").await,
        ["BLACKLISTED_IPADDR", "MALICIOUS_IPADDR"]
    );
    assert_eq!(
        check("IPV6_ADDRESS", "::ffff:198.51.100.9").await,
        ["BLACKLISTED_IPADDR"]
    );
    assert!(check("IP_ADDRESS", "198.51.101.7").await.is_empty());
}

#[tokio::test]
async fn scandb_pivot_types_addresses_by_family() {
    let (base, _) = serve(vec![text(
        "/shodan/host/search",
        r#"{"matches":[
            {"ip_str":"2001:4860:4860::8888","hostnames":[]},
            {"ip_str":"8.8.4.4","hostnames":["dns.google"]},
            {"ip_str":"10.0.0.5","hostnames":[]},
            {"ip_str":"fd00::5","hostnames":[]},
            {"ip_str":"not an address","hostnames":[]}
        ],"total":5}"#,
    )])
    .await;
    let (res, ev) = run(
        "scandb_pivot",
        "example.com",
        "FAVICON_HASH",
        "-1234567",
        &[("shodan_key", "test-key"), ("shodan_base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert_eq!(
        t.get("IPV6_ADDRESS"),
        Some(&vec!["2001:4860:4860::8888"]),
        "{t:?}"
    );
    assert_eq!(t.get("IP_ADDRESS"), Some(&vec!["8.8.4.4"]), "{t:?}");
    assert_eq!(
        t.get("AFFILIATE_INTERNET_NAME"),
        Some(&vec!["dns.google"]),
        "{t:?}"
    );
    assert_eq!(ev.len(), 3, "{ev:?}");
}

#[tokio::test]
async fn infostealer_reports_counts_never_credentials() {
    let (base, _) = serve(vec![json(
        "search-by-domain",
        "infostealer",
        "search-by-domain.json",
    )])
    .await;
    let (res, ev) = run(
        "infostealer",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    let summary = t.get("DOMAIN_INFECTED_MACHINES").expect("a summary event")[0];
    assert!(
        summary.contains("1200") && summary.contains("40 employee"),
        "{summary}"
    );
    let high = t
        .get("VULNERABILITY_CVE_HIGH")
        .expect("employee exposure is high")[0];
    assert!(high.contains("RedLine"), "{high}");
}

/// What is near the target but not the target's is reported under its own
/// types and is not a finding; a netblock the target owns is one.
#[tokio::test]
async fn reputation_covers_affiliates_neighbours_netblocks_and_networks() {
    let (base, _) = serve(vec![
        text("/hosts", "http://bad.neighbour.org/x.exe\n"),
        text("/ips", "9.9.9.9\n9.9.9.200\n9.9.200.1\n"),
        text(
            "/drop4",
            "; DROP\n9.9.8.0/23 ; SBL1\n149.112.0.0/16 ; SBL2\n",
        ),
        text(
            "/asn",
            "{\"asn\":64500,\"asname\":\"BAD-NET\"}\n{\"type\":\"metadata\"}\n",
        ),
    ])
    .await;
    let url = |p: &str| format!("{base}{p}");
    let (hosts, ips, drop4, asn) = (url("/hosts"), url("/ips"), url("/drop4"), url("/asn"));
    let opts = [
        ("malware_feed", hosts.as_str()),
        ("phishing_feed", ""),
        ("malware_ip_feed", ips.as_str()),
        ("spam_netblock_feed", drop4.as_str()),
        ("spam_netblock_feed_v6", ""),
        ("asn_feed", asn.as_str()),
    ];
    let check = |ty: &'static str, data: &'static str| async move {
        let (res, ev) = run("reputation", "example.com", ty, data, &opts).await;
        res.unwrap();
        types(&ev)
            .into_iter()
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        check("CO_HOSTED_SITE", "bad.neighbour.org").await,
        ["MALICIOUS_COHOST"]
    );
    assert_eq!(
        check("AFFILIATE_INTERNET_NAME", "bad.neighbour.org").await,
        ["MALICIOUS_AFFILIATE_INTERNET_NAME"]
    );
    assert!(check("CO_HOSTED_SITE", "fine.neighbour.org")
        .await
        .is_empty());
    assert_eq!(
        check("AFFILIATE_IPADDR", "9.9.9.9").await,
        ["BLACKLISTED_AFFILIATE_IPADDR", "MALICIOUS_AFFILIATE_IPADDR"]
    );
    // A block the target owns: listed in part, and holding listed addresses.
    assert_eq!(
        check("NETBLOCK_OWNER", "9.9.0.0/16").await,
        [
            "BLACKLISTED_NETBLOCK",
            "MALICIOUS_NETBLOCK",
            "VULNERABILITY_CVE_MEDIUM"
        ]
    );
    // A small block the target sits in: reported, no finding.
    assert_eq!(
        check("NETBLOCK_MEMBER", "9.9.9.0/24").await,
        ["BLACKLISTED_SUBNET", "MALICIOUS_SUBNET"]
    );
    // A provider's large block: its other customers are not the target's
    // business, unless the whole block is listed.
    assert!(check("NETBLOCK_MEMBER", "9.9.0.0/16").await.is_empty());
    assert_eq!(
        check("NETBLOCK_MEMBER", "149.112.112.0/20").await,
        ["BLACKLISTED_SUBNET"]
    );
    assert_eq!(
        check("BGP_AS_OWNER", "AS64500 Bad Networks Ltd").await,
        ["MALICIOUS_ASN", "VULNERABILITY_CVE_MEDIUM"]
    );
    assert!(check("BGP_AS_MEMBER", "AS64501").await.is_empty());
}

/// The archived copy of the page most likely to hold a form is read.
#[tokio::test]
async fn archive_urls_reports_what_an_archived_page_held() {
    let (base, _) = serve(vec![
        json("/cdx/search", "archive_urls", "wayback.txt"),
        status("collinfo", 404),
        Route {
            needle: "/web/2id_/https://example.com/",
            status: 200,
            body:
                r#"<meta name="generator" content="Drupal 7"><form><input type="password"></form>"#
                    .to_string(),
            content_type: "text/html",
        },
    ])
    .await;
    let o = [("wayback_base", base.as_str()), ("cc_base", base.as_str())];
    let (res, ev) = run(
        "archive_urls",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &o,
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    let view = format!("{base}/web/2/https://example.com/");
    assert_eq!(t["URL_FORM_HISTORIC"], vec![view.as_str()]);
    assert_eq!(t["URL_PASSWORD_HISTORIC"], vec![view.as_str()]);
    assert_eq!(
        t["URL_WEB_FRAMEWORK_HISTORIC"],
        vec![format!("Drupal 7 ({view})").as_str()]
    );
    assert!(!t.contains_key("URL_UPLOAD_HISTORIC"));

    // inspect_pages=0 asks the archive for the list of URLs and nothing else.
    let o = [
        ("wayback_base", base.as_str()),
        ("cc_base", base.as_str()),
        ("inspect_pages", "0"),
    ];
    let (res, ev) = run(
        "archive_urls",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &o,
    )
    .await;
    res.unwrap();
    assert!(!by_type(&ev).contains_key("URL_FORM_HISTORIC"));
}

#[tokio::test]
async fn archive_urls_keeps_target_urls_and_parameters() {
    let (base, _) = serve(vec![
        json("/cdx/search", "archive_urls", "wayback.txt"),
        status("collinfo", 404),
    ])
    .await;
    let (res, ev) = run(
        "archive_urls",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("wayback_base", &base), ("cc_base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert!(
        t.get("URL_PARAMETER")
            .is_some_and(|v| v.contains(&"https://example.com/login?next=FUZZ")),
        "{t:?}"
    );
    assert!(
        t.get("URL_JAVASCRIPT_HISTORIC")
            .is_some_and(|v| v.contains(&"https://example.com/static/app.js")),
        "{t:?}"
    );
}

#[tokio::test]
async fn cve_lookup_finds_nginx_cves_under_f5() {
    // Only the f5 query answers, as on the live NVD for nginx 1.18.0.
    let (base, seen) = serve(vec![json(
        "%3Af5%3Anginx",
        "cve_lookup",
        "nvd-f5-nginx-1.18.0.json",
    )])
    .await;
    let nvd = format!("{base}/nvd");
    let kev = format!("{base}/kev");
    let epss = format!("{base}/epss");
    let (res, ev) = run(
        "cve_lookup",
        "example.com",
        "SOFTWARE_USED",
        "nginx 1.18.0",
        &[
            ("api_base", &nvd),
            ("delay_ms", "0"),
            ("kev_url", &kev),
            ("epss_base", &epss),
        ],
    )
    .await;
    res.unwrap();
    let all: Vec<&str> = ev.iter().map(|e| e.data.as_str()).collect();
    assert!(all.iter().any(|d| d.contains("CVE-2021-23017")), "{all:?}");
    assert!(all.iter().any(|d| d.contains("CVE-2023-44487")), "{all:?}");
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter().any(|u| u.contains("%3Anginx%3Anginx%3A"))
            && seen.iter().any(|u| u.contains("%3Af5%3Anginx%3A")),
        "{seen:?}"
    );
}

#[tokio::test]
async fn passive_dns_keeps_one_source_when_the_other_fails() {
    let quota = Route {
        needle: "/ht/",
        status: 200,
        body: "API count exceeded - Increase Quota with Membership".into(),
        content_type: "text/plain",
    };
    let (base, _) = serve(vec![quota, json("/mn/", "passive_dns", "mnemonic.json")]).await;
    let ht = format!("{base}/ht/");
    let mn = format!("{base}/mn");
    let (res, ev) = run(
        "passive_dns",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("hackertarget_url", &ht), ("mnemonic_url", &mn)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert!(
        t.get("RAW_RIR_DATA")
            .is_some_and(|v| v[0].contains("API count exceeded")),
        "{t:?}"
    );
    assert!(
        t.get("IP_ADDRESS").is_some_and(|v| !v.is_empty()),
        "Mnemonic results were dropped: {t:?}"
    );
}

// ---- outages are never silent -------------------------------------------------

/// A data source answering HTTP 500 must not look like "nothing found": the
/// module either returns an error or leaves a note saying the source was
/// unavailable (what `spiderfootplus health` reports as degraded).
#[tokio::test]
async fn a_failing_source_is_reported() {
    let cases: &[(&str, &str, &str, &str, &[&str])] = &[
        (
            "crtsh",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            &["api_base"],
        ),
        (
            "certspotter",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            &["api_base"],
        ),
        (
            "cert_intel",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            // Both of its sources: with one left alone it would be asked
            // for real, and answer.
            &["api_base", "fallback_base"],
        ),
        ("asn_map", "1.1.1.1", "IP_ADDRESS", "1.1.1.1", &["api_base"]),
        ("geoip", "1.1.1.1", "IP_ADDRESS", "1.1.1.1", &["api_base"]),
        (
            "internetdb",
            "1.1.1.1",
            "IP_ADDRESS",
            "1.1.1.1",
            &["api_base"],
        ),
        (
            "ip_owner",
            "1.1.1.1",
            "IP_ADDRESS",
            "1.1.1.1",
            &["rdap_base"],
        ),
        (
            "whois",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            &["rdap_base"],
        ),
        (
            "passive_dns",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            &["hackertarget_url", "mnemonic_url"],
        ),
        (
            "related_domains",
            "1.1.1.1",
            "IP_ADDRESS",
            "1.1.1.1",
            &["reverseip_url"],
        ),
        (
            "infostealer",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            &["api_base"],
        ),
        (
            "archive_urls",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            &["wayback_base", "cc_base"],
        ),
        (
            "cve_lookup",
            "example.com",
            "SOFTWARE_USED",
            "nginx 1.18.0",
            &["api_base"],
        ),
    ];
    let mut silent = Vec::new();
    for (module, target, ty, data, keys) in cases {
        let (base, _) = serve(vec![status("/", 500)]).await;
        let urls: Vec<(&str, String)> = keys.iter().map(|k| (*k, format!("{base}/{k}/"))).collect();
        let mut o: Vec<(&str, &str)> = urls.iter().map(|(k, v)| (*k, v.as_str())).collect();
        o.extend([("delay_ms", "0"), ("retries", "0")]);
        let (res, ev) = run(module, target, ty, data, &o).await;
        let noted = ev.iter().any(|e| {
            let d = e.data.to_ascii_lowercase();
            d.contains("unavailable") || d.contains("http 5")
        });
        if res.is_ok() && !noted {
            silent.push(*module);
        }
    }
    assert!(
        silent.is_empty(),
        "these modules treat an outage as nothing found: {silent:?}"
    );
}

/// Discovery helper, not a test: prints the requests each module makes when
/// every answer is 404. `cargo test -p spiderfootplus-modules --test sources
/// -- --ignored --nocapture discover`
#[tokio::test]
#[ignore]
async fn discover() {
    let cases: &[(&str, &str, &str, &str, &[&str])] = &[
        (
            "crtsh",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            &["api_base"],
        ),
        (
            "certspotter",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            &["api_base"],
        ),
        (
            "cert_intel",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            // Both of its sources: with one left alone it would be asked
            // for real, and answer.
            &["api_base", "fallback_base"],
        ),
        ("asn_map", "1.1.1.1", "IP_ADDRESS", "1.1.1.1", &["api_base"]),
        ("geoip", "1.1.1.1", "IP_ADDRESS", "1.1.1.1", &["api_base"]),
        (
            "internetdb",
            "1.1.1.1",
            "IP_ADDRESS",
            "1.1.1.1",
            &["api_base"],
        ),
        (
            "ip_owner",
            "1.1.1.1",
            "IP_ADDRESS",
            "1.1.1.1",
            &["rdap_base"],
        ),
        (
            "whois",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            &["rdap_base"],
        ),
        (
            "passive_dns",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            &["hackertarget_url", "mnemonic_url"],
        ),
        (
            "related_domains",
            "1.1.1.1",
            "IP_ADDRESS",
            "1.1.1.1",
            &["reverseip_url"],
        ),
        (
            "cloud_ranges",
            "52.94.236.248",
            "IP_ADDRESS",
            "52.94.236.248",
            &["aws_url", "gcp_url"],
        ),
        (
            "infostealer",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            &["api_base"],
        ),
        (
            "gravatar",
            "example.com",
            "EMAILADDR",
            "test@example.com",
            &["api_base"],
        ),
        (
            "archive_urls",
            "example.com",
            "DOMAIN_NAME",
            "example.com",
            &["wayback_base", "cc_base"],
        ),
        (
            "cve_lookup",
            "example.com",
            "SOFTWARE_USED",
            "nginx 1.18.0",
            &["api_base", "kev_url", "epss_base"],
        ),
    ];
    for (module, target, ty, data, keys) in cases {
        let (base, seen) = serve(vec![]).await;
        let opts: Vec<(&str, String)> = keys
            .iter()
            .map(|k| {
                let v = match *k {
                    "aws_url" | "gcp_url" | "kev_url" => format!("{base}/{k}.json"),
                    "hackertarget_url" | "reverseip_url" => format!("{base}/{k}/"),
                    _ => format!("{base}/{k}"),
                };
                (*k, v)
            })
            .collect();
        let mut o: Vec<(&str, &str)> = opts.iter().map(|(k, v)| (*k, v.as_str())).collect();
        o.push(("delay_ms", "0"));
        o.push(("retries", "0"));
        let (res, ev) = run(module, target, ty, data, &o).await;
        println!(
            "{module}: {:?} events={} requests={:?}",
            res.err().map(|e| e.to_string()),
            ev.len(),
            seen.lock().unwrap()
        );
    }
}

// ---- targets that are not a host name, and the wider-coverage sources ---------
//
// These answers are short enough to keep inline; each is the shape the live
// service returned when the module was written.

fn inline(needle: &'static str, body: &str) -> Route {
    Route {
        needle,
        status: 200,
        body: body.to_string(),
        content_type: "application/json",
    }
}

#[tokio::test]
async fn an_as_target_becomes_its_prefixes_and_their_addresses() {
    let (base, seen) = serve(vec![inline(
        "announced-prefixes",
        r#"{"data":{"prefixes":[{"prefix":"192.0.2.0/30"},{"prefix":"2001:db8::/32"}]}}"#,
    )])
    .await;
    let (res, ev) = run(
        "netblock_hosts",
        "AS64496",
        "BGP_AS_OWNER",
        "64496",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert_eq!(t["NETBLOCK_OWNER"], vec!["192.0.2.0/30"]);
    assert_eq!(t["NETBLOCKV6_OWNER"], vec!["2001:db8::/32"]);
    assert_eq!(t["IP_ADDRESS"], vec!["192.0.2.1", "192.0.2.2"]);
    assert!(seen.lock().unwrap()[0].contains("resource=AS64496"));
}

#[tokio::test]
async fn an_as_or_netblock_that_is_not_the_target_is_left_alone() {
    let (base, seen) = serve(vec![]).await;
    // A CDN's AS met during a domain scan.
    let (res, ev) = run(
        "netblock_hosts",
        "example.com",
        "BGP_AS_OWNER",
        "AS13335 CLOUDFLARENET",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    assert!(ev.is_empty());
    // Another AS than the one being scanned.
    let (res, ev) = run(
        "netblock_hosts",
        "AS64496",
        "BGP_AS_OWNER",
        "AS13335 CLOUDFLARENET",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    assert!(ev.is_empty());
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_small_netblock_target_is_listed_and_a_huge_one_refused() {
    let (res, ev) = run(
        "netblock_hosts",
        "198.51.100.0/29",
        "NETBLOCK_OWNER",
        "198.51.100.0/29",
        &[],
    )
    .await;
    res.unwrap();
    assert_eq!(by_type(&ev)["IP_ADDRESS"].len(), 6);
    let (res, ev) = run(
        "netblock_hosts",
        "10.0.0.0/8",
        "NETBLOCK_OWNER",
        "10.0.0.0/8",
        &[],
    )
    .await;
    assert!(res.unwrap_err().to_string().contains("max_sweep"));
    assert!(ev.is_empty());
}

#[tokio::test]
async fn crypto_address_reports_balances() {
    let (base, _) = serve(vec![
        inline(
            "/balance?active=1BoatSLRHtKNngkdXEeobR76b53LETtpyT",
            r#"{"1BoatSLRHtKNngkdXEeobR76b53LETtpyT":{"final_balance":150000000,"n_tx":3,"total_received":289968105}}"#,
        ),
        inline(
            "/api/v2/addresses/0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe",
            r#"{"coin_balance":"1500000000000000000","hash":"0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe"}"#,
        ),
    ])
    .await;
    let o = [("btc_base", base.as_str()), ("eth_base", base.as_str())];
    let btc = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
    let (res, ev) = run("crypto_address", btc, "BITCOIN_ADDRESS", btc, &o).await;
    res.unwrap();
    assert_eq!(
        by_type(&ev)["BITCOIN_BALANCE"],
        vec!["1.5 BTC (received 2.89968105 BTC in 3 transactions)"]
    );
    let (res, ev) = run(
        "crypto_address",
        btc,
        "ETHEREUM_ADDRESS",
        "0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe",
        &o,
    )
    .await;
    res.unwrap();
    assert_eq!(by_type(&ev)["ETHEREUM_BALANCE"], vec!["1.5 ETH"]);
}

#[tokio::test]
async fn crypto_address_outage_is_an_error() {
    let (base, _) = serve(vec![status("/balance", 503)]).await;
    let btc = "1BoatSLRHtKNngkdXEeobR76b53LETtpyT";
    let (res, ev) = run(
        "crypto_address",
        btc,
        "BITCOIN_ADDRESS",
        btc,
        &[("btc_base", &base), ("retries", "0")],
    )
    .await;
    assert!(res.is_err());
    assert!(ev.is_empty());
}

#[tokio::test]
async fn phone_info_names_the_country_offline_and_the_carrier_with_a_key() {
    let (res, ev) = run(
        "phone_info",
        "+442071838750",
        "PHONE_NUMBER",
        "+442071838750",
        &[],
    )
    .await;
    res.unwrap();
    assert_eq!(types(&ev), vec!["COUNTRY_NAME"]);

    let (base, seen) = serve(vec![inline(
        "/api/validate",
        r#"{"valid":true,"number":"442071838750","country_name":"United Kingdom","location":"London","carrier":"Example Telecom","line_type":"landline"}"#,
    )])
    .await;
    let (res, ev) = run(
        "phone_info",
        "+442071838750",
        "PHONE_NUMBER",
        "+442071838750",
        &[("api_base", &base), ("api_key", "sekret-key-123")],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert_eq!(t["PROVIDER_TELCO"], vec!["Example Telecom"]);
    assert_eq!(t["PHONE_NUMBER_TYPE"], vec!["landline"]);
    assert_eq!(t["GEOINFO"], vec!["London, United Kingdom"]);
    assert!(seen.lock().unwrap()[0].contains("number=442071838750"));
}

#[tokio::test]
async fn phone_info_refused_key_is_an_error_without_the_key() {
    let (base, _) = serve(vec![inline(
        "/api/validate",
        r#"{"success":false,"error":{"code":101,"type":"invalid_access_key","info":"You have not supplied a valid API Access Key sekret-key-123."}}"#,
    )])
    .await;
    let (res, _) = run(
        "phone_info",
        "+442071838750",
        "PHONE_NUMBER",
        "+442071838750",
        &[("api_base", &base), ("api_key", "sekret-key-123")],
    )
    .await;
    let e = res.unwrap_err().to_string();
    assert!(e.contains("numverify"), "{e}");
    assert!(!e.contains("sekret-key-123"), "{e}");
}

#[tokio::test]
async fn name_pivot_reports_only_accounts_whose_profile_carries_the_name() {
    let (base, _) = serve(vec![
        inline(
            "/search/users",
            r#"{"items":[{"login":"jdoe","html_url":"https://github.com/jdoe"},{"login":"other","html_url":"https://github.com/other"}]}"#,
        ),
        inline("/users/jdoe", r#"{"login":"jdoe","name":"Jane Doe"}"#),
        inline("/users/other", r#"{"login":"other","name":"Jane D."}"#),
    ])
    .await;
    let (res, ev) = run(
        "name_pivot",
        "name:Jane Doe",
        "HUMAN_NAME",
        "Jane Doe",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert_eq!(t["SIMILAR_ACCOUNT_EXTERNAL"].len(), 1, "{t:?}");
    assert!(t["SIMILAR_ACCOUNT_EXTERNAL"][0].contains("github.com/jdoe"));
    assert!(t["USERNAME"].contains(&"jdoe"));

    // A name met during a scan of something else is not expanded.
    let (res, ev) = run(
        "name_pivot",
        "example.com",
        "HUMAN_NAME",
        "Jane Doe",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    assert!(ev.is_empty());
}

#[tokio::test]
async fn duckduckgo_describes_the_owner_of_the_domain_only() {
    let body = r#"{"AbstractText":"Example Corp is a company.","OfficialDomain":"example.com",
        "RelatedTopics":[{"FirstURL":"https://duckduckgo.com/c/Companies","Text":"Companies"}]}"#;
    let (base, _) = serve(vec![inline("format=json", body)]).await;
    let (res, ev) = run(
        "duckduckgo",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert_eq!(
        t["DESCRIPTION_ABSTRACT"],
        vec!["Example Corp is a company."]
    );
    assert_eq!(t["DESCRIPTION_CATEGORY"], vec!["Companies"]);
    // The same answer for a domain it does not name as official: nothing.
    let (res, ev) = run(
        "duckduckgo",
        "example.org",
        "DOMAIN_NAME",
        "example.org",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    assert!(ev.is_empty());
}

#[tokio::test]
async fn gleif_reports_the_entity_with_that_exact_name() {
    let body = r#"{"data":[{"id":"5493007DY18BGNLDWU14","attributes":{"entity":{
        "legalName":{"name":"EXAMPLE WIDGETS LTD"},
        "headquartersAddress":{"addressLines":["1 High Street"],"city":"London","country":"GB","postalCode":"N1 1AA"}}}},
        {"id":"OTHER","attributes":{"entity":{"legalName":{"name":"Example Widgets Holdings Ltd"}}}}]}"#;
    let (base, _) = serve(vec![inline("/api/v1/lei-records", body)]).await;
    let (res, ev) = run(
        "gleif",
        "example.com",
        "COMPANY_NAME",
        "Example Widgets Ltd",
        &[("api_base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert_eq!(t["LEI"], vec!["5493007DY18BGNLDWU14 (EXAMPLE WIDGETS LTD)"]);
    assert_eq!(
        t["PHYSICAL_ADDRESS"],
        vec!["1 High Street, London, N1 1AA, GB"]
    );
}

#[tokio::test]
async fn darkweb_search_uses_the_form_token_and_reports_hidden_services() {
    let home = r#"<form action="/search/"><input type="search" name="q">
        <input type="hidden" name="ab12cd" value="ef34"></form>"#;
    let results = r#"<li class="result"><h4><a
        href="/search/redirect?search_term=x&redirect_url=http://abcdefghijklmnop.onion/dump">
        Customer dump</a></h4><p>accounts from example.com</p><cite>abcdefghijklmnop.onion</cite></li>"#;
    let (base, seen) = serve(vec![
        Route {
            needle: "/search/",
            status: 200,
            body: results.to_string(),
            content_type: "text/html",
        },
        Route {
            needle: "/",
            status: 200,
            body: home.to_string(),
            content_type: "text/html",
        },
    ])
    .await;
    let (res, ev) = run(
        "darkweb_search",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("base", &base)],
    )
    .await;
    res.unwrap();
    let t = by_type(&ev);
    assert_eq!(
        t["DARKNET_MENTION_URL"],
        vec!["http://abcdefghijklmnop.onion/dump"]
    );
    assert!(
        t["DARKNET_MENTION_CONTENT"][0].starts_with("Customer dump — accounts from example.com")
    );
    let seen = seen.lock().unwrap();
    assert!(
        seen.iter()
            .any(|r| r.contains("ab12cd=ef34") && r.contains("q=%22example.com%22")),
        "{seen:?}"
    );
}

#[tokio::test]
async fn darkweb_search_says_when_the_form_changed() {
    let (base, _) = serve(vec![Route {
        needle: "/",
        status: 200,
        body: "<html>maintenance</html>".to_string(),
        content_type: "text/html",
    }])
    .await;
    let (res, _) = run(
        "darkweb_search",
        "example.com",
        "DOMAIN_NAME",
        "example.com",
        &[("base", &base)],
    )
    .await;
    assert!(res.unwrap_err().to_string().contains("form"));
}

#[tokio::test]
async fn ip_anonymity_flags_tor_exits_and_vpn_ranges() {
    let (base, _) = serve(vec![
        Route {
            needle: "/tor",
            status: 200,
            body: "198.51.100.7\n".to_string(),
            content_type: "text/plain",
        },
        Route {
            needle: "/vpn",
            status: 200,
            body: "203.0.113.0/24\n".to_string(),
            content_type: "text/plain",
        },
    ])
    .await;
    let (tor, vpn) = (format!("{base}/tor"), format!("{base}/vpn"));
    let o = [("tor_list", tor.as_str()), ("vpn_list", vpn.as_str())];
    let (res, ev) = run(
        "ip_anonymity",
        "198.51.100.7",
        "IP_ADDRESS",
        "198.51.100.7",
        &o,
    )
    .await;
    res.unwrap();
    assert_eq!(types(&ev), vec!["TOR_EXIT_NODE"]);
    let (res, ev) = run(
        "ip_anonymity",
        "203.0.113.9",
        "IP_ADDRESS",
        "203.0.113.9",
        &o,
    )
    .await;
    res.unwrap();
    assert_eq!(types(&ev), vec!["VPN_HOST"]);
    let (res, ev) = run("ip_anonymity", "192.0.2.1", "IP_ADDRESS", "192.0.2.1", &o).await;
    res.unwrap();
    assert!(ev.is_empty());
}

#[tokio::test]
async fn cohost_lists_neighbours_and_says_when_it_is_refused() {
    let (base, _) = serve(vec![inline(
        "q=9.9.9.9",
        "www.example.com\nshop.neighbour.org\nneighbour.org\n",
    )])
    .await;
    let o = [("api_base", base.as_str())];
    let (res, ev) = run("cohost", "example.com", "IP_ADDRESS", "9.9.9.9", &o).await;
    res.unwrap();
    let t = by_type(&ev);
    // The target's own name is not its neighbour.
    assert_eq!(
        t["CO_HOSTED_SITE"],
        vec!["neighbour.org", "shop.neighbour.org"]
    );
    assert_eq!(t["CO_HOSTED_SITE_DOMAIN"], vec!["neighbour.org"]);

    let (base, _) = serve(vec![inline(
        "reverseiplookup",
        "API count exceeded - Increase Quota with Membership",
    )])
    .await;
    let o = [("api_base", base.as_str())];
    let (res, ev) = run("cohost", "example.com", "IP_ADDRESS", "9.9.9.9", &o).await;
    assert!(res.unwrap_err().to_string().contains("API count exceeded"));
    assert!(ev.is_empty());
}

#[tokio::test]
async fn stopforumspam_reports_only_a_confident_listing() {
    let listed = r#"{"success":1,"email":{"value":"x","appears":1,"frequency":41,"lastseen":"2026-11-30 10:00:00","confidence":97.3}}"#;
    let weak = r#"{"success":1,"ip":{"value":"x","appears":1,"frequency":1,"confidence":0.8}}"#;
    let (base, _) = serve(vec![inline("email=", listed), inline("ip=", weak)]).await;
    let o = [("api_base", base.as_str())];
    let (res, ev) = run(
        "stopforumspam",
        "example.com",
        "EMAILADDR",
        "spam@example.com",
        &o,
    )
    .await;
    res.unwrap();
    assert_eq!(types(&ev), vec!["MALICIOUS_EMAILADDR"]);
    assert!(ev[0].data.contains("reported 41 times"));
    assert!(ev[0].data.contains("97%"));
    let (res, ev) = run("stopforumspam", "example.com", "IP_ADDRESS", "9.9.9.9", &o).await;
    res.unwrap();
    assert!(ev.is_empty());
}

#[tokio::test]
async fn app_store_keeps_the_targets_apps_and_drops_strangers() {
    let body = r#"{"results":[
      {"trackName":"Example","bundleId":"com.example.app","sellerName":"Example Inc.","trackViewUrl":"https://apps.apple.com/app/id1?uo=4"},
      {"trackName":"Partner build","bundleId":"io.agency.example","sellerName":"Agency","trackViewUrl":"https://apps.apple.com/app/id2","sellerUrl":"https://example.com/apps"},
      {"trackName":"Example Store","bundleId":"com.examplestore.shop","sellerName":"Someone","trackViewUrl":"https://apps.apple.com/app/id3","sellerUrl":"https://examplestore.com"}]}"#;
    let (base, seen) = serve(vec![inline("/search", body)]).await;
    let o = [("api_base", base.as_str())];
    let (res, ev) = run("app_store", "example.com", "DOMAIN_NAME", "example.com", &o).await;
    res.unwrap();
    assert!(seen.lock().unwrap()[0].contains("term=com.example"));
    let t = by_type(&ev);
    assert_eq!(t["APPSTORE_ENTRY"].len(), 2);
    assert!(t["APPSTORE_ENTRY"][0].contains("com.example.app"));
    assert!(t["APPSTORE_ENTRY"][1].contains("io.agency.example"));
    // A domain met along the way is not searched for.
    let (res, ev) = run("app_store", "example.com", "DOMAIN_NAME", "other.org", &o).await;
    res.unwrap();
    assert!(ev.is_empty());
}

#[tokio::test]
async fn wikipedia_edits_are_grouped_by_article() {
    let body = r#"{"query":{"usercontribs":[
      {"title":"Example Corp","timestamp":"2019-03-02T10:00:00Z"},
      {"title":"Example Corp","timestamp":"2018-01-01T00:00:00Z"},
      {"title":"Rival Inc","timestamp":"2017-01-01T00:00:00Z"}]}}"#;
    let (base, _) = serve(vec![inline("/w/api.php", body)]).await;
    let o = [("api_base", base.as_str())];
    let (res, ev) = run("wikipedia_edits", "9.9.9.9", "IP_ADDRESS", "9.9.9.9", &o).await;
    res.unwrap();
    assert_eq!(types(&ev), vec!["WIKIPEDIA_PAGE_EDIT"]);
    assert_eq!(ev.len(), 2);
    assert!(ev[0].data.starts_with("Example Corp: 2 edits by 9.9.9.9"));
    assert!(ev[0].data.ends_with("/wiki/Example_Corp"));
    // A username that is not the scan's target is not looked up.
    let (res, ev) = run("wikipedia_edits", "example.com", "USERNAME", "jsmith", &o).await;
    res.unwrap();
    assert!(ev.is_empty());
}

#[tokio::test]
async fn file_meta_reads_a_document_on_the_target() {
    let pdf = "%PDF-1.4\n1 0 obj\n<< /Author (Maria Lopez) /Producer (Acme PDF 9.1) /Title (Plan) >>\nendobj\n";
    let (base, _) = serve(vec![Route {
        needle: "/files/plan.pdf",
        status: 200,
        body: pdf.to_string(),
        content_type: "application/pdf",
    }])
    .await;
    let url = format!("{base}/files/plan.pdf");
    let (res, ev) = run("file_meta", "127.0.0.1", "INTERESTING_FILE", &url, &[]).await;
    res.unwrap();
    let t = by_type(&ev);
    assert_eq!(
        t["RAW_FILE_META_DATA"],
        vec!["Author: Maria Lopez\nProducer: Acme PDF 9.1\nTitle: Plan"]
    );
    assert_eq!(t["SOFTWARE_USED"], vec!["Acme PDF 9.1"]);
    assert_eq!(t["HUMAN_NAME"], vec!["Maria Lopez"]);
    // Someone else's document is not fetched.
    let (res, ev) = run("file_meta", "example.com", "INTERESTING_FILE", &url, &[]).await;
    res.unwrap();
    assert!(ev.is_empty());
}

#[tokio::test]
async fn junk_files_finds_a_backup_copy_and_skips_a_site_that_answers_anything() {
    let (base, seen) = serve(vec![inline("/admin/login.php.bak", "<?php $secret = 1;")]).await;
    let url = format!("{base}/admin/login.php");
    let (res, ev) = run("junk_files", "127.0.0.1", "LINKED_URL_INTERNAL", &url, &[]).await;
    res.unwrap();
    assert_eq!(types(&ev), vec!["JUNK_FILE"]);
    assert_eq!(ev[0].data, format!("{url}.bak"));
    // The first request is for a name that cannot exist.
    assert!(seen.lock().unwrap()[0].contains("sfp-no-such-copy"));

    // Every address answers 200 with the same text: nothing is a finding.
    let (base, seen) = serve(vec![inline("/", "<?php echo 'catch-all';")]).await;
    let url = format!("{base}/admin/login.php");
    let (res, ev) = run("junk_files", "127.0.0.1", "LINKED_URL_INTERNAL", &url, &[]).await;
    res.unwrap();
    assert!(ev.is_empty());
    assert_eq!(seen.lock().unwrap().len(), 1);
}
