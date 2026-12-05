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
            &["api_base"],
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
            &["api_base"],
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
