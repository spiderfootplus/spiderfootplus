//! Offline tests: every module is exercised against a listener on
//! localhost, so the suite runs without internet access.

use spiderfootplus_core::{Event, GlobalConfig, Module, ModuleCtx, Target};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn ctx(
    module: &str,
    opts: &[(&str, &str)],
) -> (ModuleCtx, tokio::sync::mpsc::Receiver<Event>) {
    let cfg = GlobalConfig {
        http_timeout_secs: 3,
        ..Default::default()
    };
    let http = spiderfootplus_core::http::HttpClient::new(&cfg).unwrap();
    let target = Target::parse("127.0.0.1").unwrap();
    // Start from the module's declared defaults, exactly as the scanner does.
    let reg = spiderfootplus_modules::registry();
    let mut o = reg
        .get(module)
        .map(|m| m.meta().default_options())
        .unwrap_or_default();
    for (k, v) in opts {
        o.insert(k.to_string(), v.to_string());
    }
    ModuleCtx::standalone(target, module, o, http)
}

async fn drain(rx: &mut tokio::sync::mpsc::Receiver<Event>) -> Vec<Event> {
    let mut v = Vec::new();
    while let Ok(Some(e)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
        v.push(e);
    }
    v
}

/// Minimal HTTP server that answers every request with one canned page.
async fn http_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let body = "<html><head><title>Hello  Spider</title><meta name=\"generator\" content=\"TestCMS 1.0\"></head></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nServer: TestServer/9\r\nX-Powered-By: Rust\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn http_probe_extracts_banner_title_and_generator() {
    let port = http_server().await;
    let (c, mut rx) = ctx("http_probe", &[]).await;
    let scan = c.scan_id;
    // The module tries https first then http; both hit our plain listener,
    // the https attempt fails fast and the http one succeeds.
    let root = Event::root(scan, "127.0.0.1");
    let ev = Event::new(
        scan,
        "INTERNET_NAME",
        format!("127.0.0.1:{port}"),
        "test",
        Some(&root),
    );
    spiderfootplus_modules::http_probe::HttpProbe
        .handle(&ev, &c)
        .await
        .unwrap();
    let out = drain(&mut rx).await;
    let has = |t: &str, needle: &str| {
        out.iter()
            .any(|e| e.event_type == t && e.data.contains(needle))
    };
    assert!(has("HTTP_CODE", "200"), "{out:?}");
    assert!(has("WEBSERVER_BANNER", "TestServer/9"));
    assert!(has("WEBSERVER_TECHNOLOGY", "Rust"));
    assert!(
        has("WEBSERVER_TECHNOLOGY", "title: Hello Spider"),
        "title whitespace should be collapsed"
    );
    assert!(has("URL_WEB_FRAMEWORK", "TestCMS 1.0"));
    assert!(has("WEBSERVER_HTTPHEADERS", "server: TestServer/9"));
}

#[tokio::test]
async fn port_scan_finds_open_port_and_banner() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.write_all(b"220 fake-smtp ready\r\n").await;
        }
    });
    let ports = format!("{port},1"); // port 1 is closed
    let (c, mut rx) = ctx("port_scan", &[("ports", &ports), ("timeout_ms", "500")]).await;
    let scan = c.scan_id;
    let root = Event::root(scan, "127.0.0.1");
    let ev = Event::new(scan, "IP_ADDRESS", "127.0.0.1", "test", Some(&root));
    spiderfootplus_modules::port_scan::PortScan
        .handle(&ev, &c)
        .await
        .unwrap();
    let out = drain(&mut rx).await;
    let open: Vec<_> = out
        .iter()
        .filter(|e| e.event_type == "TCP_PORT_OPEN")
        .collect();
    assert_eq!(open.len(), 1, "{out:?}");
    assert_eq!(open[0].data, format!("127.0.0.1:{port}"));
    assert!(
        out.iter()
            .any(|e| e.event_type == "TCP_PORT_OPEN_BANNER" && e.data.contains("fake-smtp")),
        "{out:?}"
    );
    // Banner must hang off the port event, not the IP.
    let banner = out
        .iter()
        .find(|e| e.event_type == "TCP_PORT_OPEN_BANNER")
        .unwrap();
    assert_eq!(banner.source_id, Some(open[0].id));
}

#[test]
fn registry_has_metadata_for_every_module() {
    let reg = spiderfootplus_modules::registry();
    assert!(reg.len() >= 4);
    for m in reg.metas() {
        assert!(!m.watched.is_empty(), "{} watches nothing", m.name);
        assert!(!m.produced.is_empty(), "{} produces nothing", m.name);
        for t in m.watched.iter().chain(m.produced.iter()) {
            assert!(
                t == "*" || spiderfootplus_core::EventTypes::global().contains(t),
                "{}: unknown event type {t}",
                m.name
            );
        }
    }
}

#[test]
fn registered_domain_uses_public_suffix_list() {
    use spiderfootplus_modules::dns_resolve::registered_domain;
    assert_eq!(
        registered_domain("www.example.co.uk").as_deref(),
        Some("example.co.uk")
    );
    assert_eq!(
        registered_domain("a.b.example.com").as_deref(),
        Some("example.com")
    );
}

/// http_probe and tech_detect both read a host's root page; the shared
/// client must fetch it once and hand both the same response.
#[tokio::test]
async fn root_page_is_fetched_once_for_probe_and_tech_detect() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    let hits = Arc::new(AtomicUsize::new(0));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let h = hits.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let h = h.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).await.unwrap_or(0);
                // Count only plain-HTTP GETs (the https attempt sends a TLS hello).
                if buf[..n].starts_with(b"GET ") {
                    h.fetch_add(1, Ordering::SeqCst);
                }
                let body = "<html><head><meta name=\"generator\" content=\"WordPress 6.4.2\"></head></html>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let (c, mut rx) = ctx("http_probe", &[]).await;
    let scan = c.scan_id;
    let root = Event::root(scan, "127.0.0.1");
    let host = Event::new(
        scan,
        "INTERNET_NAME",
        format!("127.0.0.1:{port}"),
        "test",
        Some(&root),
    );
    spiderfootplus_modules::http_probe::HttpProbe
        .handle(&host, &c)
        .await
        .unwrap();
    let probe = drain(&mut rx).await;
    let url = probe
        .iter()
        .find(|e| e.event_type == "LINKED_URL_INTERNAL")
        .expect("probe emits the site root")
        .clone();
    // Same client, as in a real scan.
    spiderfootplus_modules::tech_detect::TechDetect
        .handle(&url, &c)
        .await
        .unwrap();
    let out = drain(&mut rx).await;
    let got: Vec<(&str, &str)> = out
        .iter()
        .map(|e| (e.event_type.as_str(), e.data.as_str()))
        .collect();
    assert!(got.contains(&("SOFTWARE_USED", "nginx 1.18.0")), "{got:?}");
    assert!(
        got.contains(&("SOFTWARE_USED", "WordPress 6.4.2")),
        "{got:?}"
    );
    assert!(
        got.iter().any(
            |(t, d)| *t == "SOFTWARE_END_OF_LIFE" && d.starts_with("nginx 1.18.0: 1.18 branch")
        ),
        "{got:?}"
    );
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "root page fetched more than once"
    );
}

/// An apex target must yield DOMAIN_NAME by itself, so DNS-record, whois,
/// brute-force and archive modules run even when no subdomain is found
/// (17 Oct: a crt.sh outage silently skipped all four).
#[tokio::test]
async fn apex_target_emits_its_own_domain_name() {
    let cfg = GlobalConfig {
        http_timeout_secs: 3,
        ..Default::default()
    };
    let http = spiderfootplus_core::http::HttpClient::new(&cfg).unwrap();
    let opts = spiderfootplus_modules::registry()
        .get("dns_resolve")
        .map(|m| m.meta().default_options())
        .unwrap_or_default();
    let (c, mut rx) = ModuleCtx::standalone(
        Target::parse("example.com").unwrap(),
        "dns_resolve",
        opts,
        http,
    );
    let scan = c.scan_id;
    let root = Event::root(scan, "example.com");
    let ev = Event::new(scan, "INTERNET_NAME", "example.com", "test", Some(&root));
    spiderfootplus_modules::dns_resolve::DnsResolve::default()
        .handle(&ev, &c)
        .await
        .unwrap();
    let out = drain(&mut rx).await;
    assert!(
        out.iter()
            .any(|e| e.event_type == "DOMAIN_NAME" && e.data == "example.com"),
        "{:?}",
        out.iter()
            .map(|e| (&e.event_type, &e.data))
            .collect::<Vec<_>>()
    );
}

/// A resolver that can't be reached must not be read as "the domain has no
/// SPF/DMARC": that would raise a false email-spoofing finding. The module
/// reports the failure instead, so scan confidence drops.
#[tokio::test]
async fn dns_failure_is_an_error_not_a_missing_record() {
    // A UDP port on loopback with nothing listening: every query fails.
    let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = dead.local_addr().unwrap().port();
    drop(dead);
    let m = spiderfootplus_modules::dns_records::DnsRecords::with_nameservers(
        vec!["127.0.0.1".parse().unwrap()],
        port,
        Duration::from_millis(300),
    );
    let (c, mut rx) = ctx("dns_records", &[]).await;
    let scan = c.scan_id;
    let root = Event::root(scan, "example.com");
    let ev = Event::new(scan, "DOMAIN_NAME", "example.com", "test", Some(&root));
    let res = m.handle(&ev, &c).await;
    let out = drain(&mut rx).await;
    assert!(
        !out.iter()
            .any(|e| e.data.starts_with("No SPF") || e.data.starts_with("No DMARC")),
        "claimed a missing record on a failed lookup: {:?}",
        out.iter().map(|e| &e.data).collect::<Vec<_>>()
    );
    let err = res.expect_err("a failed lookup must surface as a module error");
    assert!(
        err.to_string()
            .contains("DNS lookup failed for example.com"),
        "{err}"
    );
}

/// The other half: when the server answers definitively that no record
/// exists (NOERROR, zero answers), the module must still flag missing
/// SPF and DMARC.
/// `exists`: the zone answers NS queries (a delegated domain with no other
/// records); otherwise every query gets NOERROR with zero answers.
async fn no_records_case(exists: bool) {
    // Minimal DNS responder: echo the question back with QR set, RCODE 0,
    // no answers (plus one NS answer when `exists`). Resolvers read zero
    // answers as "no records of this type".
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                break;
            };
            if n < 12 {
                continue;
            }
            let mut r = buf[..n].to_vec();
            r[2] = 0x81 | (buf[2] & 0x01); // QR=1, opcode 0, RD copied
            r[3] = 0x80; // RA=1, RCODE=0
            r[6..12].fill(0); // ANCOUNT, NSCOUNT, ARCOUNT = 0
                              // Drop any EDNS OPT record that followed the question.
            let mut i = 12;
            while i < r.len() && r[i] != 0 {
                i += r[i] as usize + 1;
            }
            r.truncate((i + 5).min(r.len()));
            let qtype = u16::from_be_bytes([r[i + 1], r[i + 2]]);
            if exists && qtype == 2 && r.len() == i + 5 {
                // NS answer: name = pointer to the question, TTL 60,
                // rdata "ns1" + pointer back to the question name.
                r[7] = 1;
                r.extend_from_slice(&[0xc0, 0x0c, 0, 2, 0, 1, 0, 0, 0, 60, 0, 6]);
                r.extend_from_slice(&[3, b'n', b's', b'1', 0xc0, 0x0c]);
            }
            let _ = sock.send_to(&r, from).await;
        }
    });
    let m = spiderfootplus_modules::dns_records::DnsRecords::with_nameservers(
        vec!["127.0.0.1".parse().unwrap()],
        port,
        Duration::from_secs(2),
    );
    let (c, mut rx) = ctx("dns_records", &[]).await;
    let scan = c.scan_id;
    let root = Event::root(scan, "example.com");
    let ev = Event::new(scan, "DOMAIN_NAME", "example.com", "test", Some(&root));
    m.handle(&ev, &c)
        .await
        .expect("definite answers are not a failure");
    let data: Vec<String> = drain(&mut rx).await.into_iter().map(|e| e.data).collect();
    if exists {
        assert!(data.iter().any(|d| d == "No SPF record"), "{data:?}");
        assert!(data.iter().any(|d| d == "No DMARC record"), "{data:?}");
    } else {
        assert!(
            !data
                .iter()
                .any(|d| d.starts_with("No SPF") || d.starts_with("No DMARC")),
            "judged SPF/DMARC on a domain that does not exist: {data:?}"
        );
    }
}

#[tokio::test]
async fn definite_no_records_still_flags_missing_spf_and_dmarc() {
    no_records_case(true).await;
}

#[tokio::test]
async fn nonexistent_domain_gets_no_spf_verdict() {
    no_records_case(false).await;
}
