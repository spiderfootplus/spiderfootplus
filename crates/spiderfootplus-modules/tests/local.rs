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

/// A UDP service that answers is reported with what it said; a port with
/// nothing behind it, and a service asked in the wrong protocol's port, are
/// not reported at all.
#[tokio::test]
async fn udp_probe_reports_the_service_that_answers() {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        loop {
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            // An NTP server: answers a 48-byte client request, nothing else.
            if n == 48 && buf[0] & 7 == 3 {
                let mut reply = [0u8; 48];
                reply[0] = 0x24;
                reply[1] = 1;
                reply[12..16].copy_from_slice(b"GPS\0");
                let _ = server.send_to(&reply, from).await;
            }
        }
    });
    // Nothing listens on the second port.
    let closed = {
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.local_addr().unwrap().port()
    };
    let ports = format!("ntp:{port},dns:{port},memcached:{closed}");
    let opts = [
        ("ports", ports.as_str()),
        ("timeout_ms", "400"),
        ("retries", "0"),
    ];
    let (c, mut rx) = ctx("udp_probe", &opts).await;
    let root = Event::root(c.scan_id, "127.0.0.1");
    let ev = Event::new(c.scan_id, "IP_ADDRESS", "127.0.0.1", "test", Some(&root));
    spiderfootplus_modules::udp_probe::UdpProbe
        .handle(&ev, &c)
        .await
        .unwrap();
    let out = drain(&mut rx).await;
    let got: Vec<(&str, &str)> = out
        .iter()
        .map(|e| (e.event_type.as_str(), e.data.as_str()))
        .collect();
    let at = format!("127.0.0.1:{port}");
    assert_eq!(
        got,
        [
            ("UDP_PORT_OPEN", at.as_str()),
            (
                "UDP_PORT_OPEN_INFO",
                "NTP version 4, stratum 1, reference GPS"
            )
        ]
    );
    // What the service said hangs off the port, not the address.
    assert_eq!(out[1].source_id, Some(out[0].id));
}

/// With `method=syn` the open port is found by a SYN scan where one can run
/// (Linux, as root: CI runs this under sudo) and by the connect scan
/// everywhere else. Either way the result is the same.
#[tokio::test]
async fn port_scan_with_method_syn_scan_finds_the_same_port() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.write_all(b"220 fake-smtp ready\r\n").await;
        }
    });
    let ports = format!("{port},1");
    for banner in ["true", "false"] {
        let (c, mut rx) = ctx(
            "port_scan",
            &[
                ("method", "syn"),
                ("ports", &ports),
                ("timeout_ms", "500"),
                ("banner", banner),
            ],
        )
        .await;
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
            .map(|e| e.data.clone())
            .collect();
        assert_eq!(open, vec![format!("127.0.0.1:{port}")], "{out:?}");
        let banners = out
            .iter()
            .filter(|e| e.event_type == "TCP_PORT_OPEN_BANNER")
            .count();
        assert_eq!(banners, usize::from(banner == "true"), "{out:?}");
    }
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

/// The answer to one DNS query: the record data `zone` gives for (name,
/// type); no data is NOERROR with no answers.
fn dns_answer(query: &[u8], zone: fn(&str, u16) -> Vec<Vec<u8>>) -> Option<Vec<u8>> {
    let n = query.len();
    if n < 17 {
        return None;
    }
    // The question: labels, a zero byte, type and class.
    let mut i = 12;
    let mut labels = Vec::new();
    while i < n && query[i] != 0 {
        let len = query[i] as usize;
        if i + 1 + len > n {
            return None;
        }
        labels.push(String::from_utf8_lossy(&query[i + 1..i + 1 + len]).to_lowercase());
        i += len + 1;
    }
    if i + 5 > n {
        return None;
    }
    let qtype = u16::from_be_bytes([query[i + 1], query[i + 2]]);
    let answers = zone(&labels.join("."), qtype);
    let mut r = query[..i + 5].to_vec();
    r[2] = 0x81 | (query[2] & 0x01); // QR=1, RD copied
    r[3] = 0x80; // RA=1, RCODE=0
    r[4..6].copy_from_slice(&[0, 1]);
    r[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
    r[8..12].fill(0);
    for rdata in answers {
        // Name: a pointer to the question. Class IN, TTL 60.
        r.extend_from_slice(&[0xc0, 0x0c]);
        r.extend_from_slice(&qtype.to_be_bytes());
        r.extend_from_slice(&[0, 1, 0, 0, 0, 60]);
        r.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        r.extend_from_slice(&rdata);
    }
    Some(r)
}

/// A DNS server on loopback, over UDP and TCP on one port. Over UDP an
/// answer past 512 bytes is cut short (the TC bit, no records), as a real
/// server does; the whole answer is there over TCP.
async fn dns_server(zone: fn(&str, u16) -> Vec<Vec<u8>>) -> u16 {
    // The same port number for both; taken by another program, try again.
    let (sock, tcp) = loop {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        if let Ok(tcp) = TcpListener::bind(("127.0.0.1", port)).await {
            break (sock, tcp);
        }
    };
    let port = sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((n, from)) = sock.recv_from(&mut buf).await else {
                break;
            };
            let Some(mut r) = dns_answer(&buf[..n], zone) else {
                continue;
            };
            if r.len() > 512 {
                // Keep the header and the question; say the rest is missing.
                let mut i = 12;
                while r[i] != 0 {
                    i += r[i] as usize + 1;
                }
                r.truncate(i + 5);
                r[2] |= 0x02;
                r[6..8].fill(0);
            }
            let _ = sock.send_to(&r, from).await;
        }
    });
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = tcp.accept().await else {
                break;
            };
            tokio::spawn(async move {
                // Each message has its length in front, two bytes.
                loop {
                    let mut len = [0u8; 2];
                    if s.read_exact(&mut len).await.is_err() {
                        break;
                    }
                    let mut query = vec![0u8; u16::from_be_bytes(len) as usize];
                    if s.read_exact(&mut query).await.is_err() {
                        break;
                    }
                    let Some(r) = dns_answer(&query, zone) else {
                        break;
                    };
                    let mut out = (r.len() as u16).to_be_bytes().to_vec();
                    out.extend_from_slice(&r);
                    if s.write_all(&out).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

/// A name in DNS wire form.
fn wire_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// TXT record data: each string with its length in front.
fn wire_txt(strings: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for s in strings {
        out.push(s.len() as u8);
        out.extend_from_slice(s.as_bytes());
    }
    out
}

fn example_zone(name: &str, qtype: u16) -> Vec<Vec<u8>> {
    match (name, qtype) {
        ("example.com", 15) => vec![[vec![0, 10], wire_name("mail.example.net")].concat()],
        ("example.com", 2) => vec![wire_name("ns1.example.net"), wire_name("ns2.example.net")],
        ("example.com", 16) => vec![
            wire_txt(&["v=spf1 include:_spf.example.net -all"]),
            // One record sent as two strings: they are one value.
            wire_txt(&["site-verification=abc", "def"]),
        ],
        ("_dmarc.example.com", 16) => {
            vec![wire_txt(&["v=DMARC1; p=reject; rua=mailto:d@example.com"])]
        }
        ("example.com", 257) => {
            vec![[vec![0, 5], b"issue".to_vec(), b"letsencrypt.org".to_vec()].concat()]
        }
        ("example.com", 6) => vec![[
            wire_name("ns1.example.net"),
            wire_name("hostmaster.example.net"),
            [2026u32, 7200, 3600, 1209600, 300]
                .iter()
                .flat_map(|n| n.to_be_bytes())
                .collect(),
        ]
        .concat()],
        _ => Vec::new(),
    }
}

/// Each record type as the module reports it. The resolver library prints
/// the record data, and the SPF, DMARC and provider checks read that text,
/// so a library that prints it another way must fail here.
#[tokio::test]
async fn dns_records_are_reported_as_dns_writes_them() {
    let port = dns_server(example_zone).await;
    let m = spiderfootplus_modules::dns_records::DnsRecords::with_nameservers(
        vec!["127.0.0.1".parse().unwrap()],
        port,
        Duration::from_secs(2),
    );
    let (c, mut rx) = ctx("dns_records", &[]).await;
    let scan = c.scan_id;
    let root = Event::root(scan, "example.com");
    let ev = Event::new(scan, "DOMAIN_NAME", "example.com", "test", Some(&root));
    m.handle(&ev, &c).await.expect("every query was answered");
    let out: Vec<(String, String)> = drain(&mut rx)
        .await
        .into_iter()
        .map(|e| (e.event_type, e.data))
        .collect();
    let has = |ty: &str, data: &str| out.iter().any(|(t, d)| t == ty && d == data);
    for (ty, data) in [
        ("DNS_MX", "10 mail.example.net."),
        ("PROVIDER_MAIL", "mail.example.net"),
        ("DNS_NS", "ns1.example.net."),
        ("DNS_NS", "ns2.example.net."),
        ("PROVIDER_DNS", "ns1.example.net"),
        ("DNS_SPF", "v=spf1 include:_spf.example.net -all"),
        ("DNS_TEXT", "site-verification=abcdef"),
        ("DNS_DMARC", "v=DMARC1; p=reject; rua=mailto:d@example.com"),
        ("DNS_CAA", "0 issue \"letsencrypt.org\""),
    ] {
        assert!(has(ty, data), "no {ty} `{data}` in {out:#?}");
    }
    assert!(
        !out.iter()
            .any(|(_, d)| d.starts_with("No SPF") || d.starts_with("No DMARC")),
        "{out:#?}"
    );
    let raw = out
        .iter()
        .find(|(t, _)| t == "RAW_DNS_RECORDS")
        .map(|(_, d)| d.as_str())
        .unwrap_or_default();
    assert!(
        raw.contains("SOA ns1.example.net. hostmaster.example.net. 2026 7200 3600 1209600 300"),
        "{raw}"
    );
}

/// A domain with many TXT records: the answer does not fit in UDP.
fn large_zone(name: &str, qtype: u16) -> Vec<Vec<u8>> {
    match (name, qtype) {
        ("example.com", 16) => {
            let mut v = vec![wire_txt(&["v=spf1 include:_spf.example.net -all"])];
            for i in 0..30 {
                v.push(wire_txt(&[&format!(
                    "site-verification-{i:02}=0123456789abcdef0123456789abcdef"
                )]));
            }
            v
        }
        ("example.com", 2) => vec![wire_name("ns1.example.net")],
        _ => Vec::new(),
    }
}

/// An answer too large for UDP is fetched over TCP. Two servers are asked
/// at once here, and both say "cut short" over UDP: the SPF record must
/// still be found, not reported as a failed lookup or as missing.
#[tokio::test]
async fn a_dns_answer_too_large_for_udp_is_read_over_tcp() {
    let port = dns_server(large_zone).await;
    let m = spiderfootplus_modules::dns_records::DnsRecords::with_nameservers(
        vec!["127.0.0.1".parse().unwrap(), "127.0.0.1".parse().unwrap()],
        port,
        Duration::from_secs(3),
    );
    let (c, mut rx) = ctx("dns_records", &[]).await;
    let scan = c.scan_id;
    let root = Event::root(scan, "example.com");
    let ev = Event::new(scan, "DOMAIN_NAME", "example.com", "test", Some(&root));
    m.handle(&ev, &c).await.expect("the large answer was read");
    let out: Vec<(String, String)> = drain(&mut rx)
        .await
        .into_iter()
        .map(|e| (e.event_type, e.data))
        .collect();
    assert!(
        out.iter()
            .any(|(t, d)| t == "DNS_SPF" && d == "v=spf1 include:_spf.example.net -all"),
        "{out:#?}"
    );
    assert_eq!(
        out.iter().filter(|(t, _)| t == "DNS_TEXT").count(),
        30,
        "{out:#?}"
    );
    assert!(
        !out.iter().any(|(_, d)| d.starts_with("No SPF")),
        "{out:#?}"
    );
}

#[tokio::test]
async fn definite_no_records_still_flags_missing_spf_and_dmarc() {
    no_records_case(true).await;
}

#[tokio::test]
async fn nonexistent_domain_gets_no_spf_verdict() {
    no_records_case(false).await;
}

/// A template's `dns` questions are asked about each host name the scan
/// finds, once, through the shared resolver; the HTTP-only templates ask
/// nothing there.
#[tokio::test]
async fn template_scan_asks_a_templates_dns_questions_about_a_host_name() {
    let port = dns_server(example_zone).await;
    let spf = spiderfootplus_templates::parse(
        r#"id: spf-hard-fail
info:
  name: SPF record ends in a hard fail
  severity: low
dns:
  - name: "{{FQDN}}"
    type: TXT
    matchers-condition: and
    matchers:
      - type: word
        words: ["v=spf1"]
      - type: regex
        regex: ['(?m)IN\tTXT\tv=spf1 .*-all$']
      - type: word
        part: rcode
        words: [NOERROR]
    extractors:
      - type: regex
        name: spf
        regex: ['v=spf1 [^\n]*']
  - name: "_dmarc.{{FQDN}}"
    type: TXT
    matchers:
      - type: word
        name: reject
        words: ["p=reject"]
  - name: "absent.{{FQDN}}"
    type: TXT
    matchers:
      - type: word
        words: ["v=spf1"]
"#,
    )
    .unwrap();
    let mut templates = spiderfootplus_templates::bundled();
    templates.push(spf);
    let m = spiderfootplus_modules::templates::TemplateScan::new(templates).with_nameservers(
        vec!["127.0.0.1".parse().unwrap()],
        port,
        Duration::from_secs(2),
    );
    assert!(m.meta().watched.iter().any(|t| t == "INTERNET_NAME"));
    let (c, mut rx) = ctx("template_scan", &[]).await;
    let root = Event::root(c.scan_id, "example.com");
    let host = Event::new(
        c.scan_id,
        "INTERNET_NAME",
        "Example.com",
        "test",
        Some(&root),
    );
    m.handle(&host, &c).await.unwrap();
    // The same name again, as another module would report it.
    let again = Event::new(
        c.scan_id,
        "INTERNET_NAME",
        "example.com.",
        "test",
        Some(&root),
    );
    m.handle(&again, &c).await.unwrap();
    let out: Vec<(String, String, u8)> = drain(&mut rx)
        .await
        .into_iter()
        .map(|e| (e.event_type, e.data, e.risk))
        .collect();
    assert_eq!(out.len(), 2, "{out:#?}");
    assert_eq!(
        out[0],
        (
            "VULNERABILITY_CVE_LOW".to_string(),
            "[spf-hard-fail] SPF record ends in a hard fail at example.com (TXT record) spf=v=spf1 include:_spf.example.net -all".to_string(),
            35
        )
    );
    assert_eq!(
        out[1].1,
        "[spf-hard-fail] SPF record ends in a hard fail at _dmarc.example.com (TXT record) (reject)"
    );
}

/// A template's `tcp` entries read the banner the port scan reported; the
/// module sends nothing to the port and opens no connection for them.
#[tokio::test]
async fn template_scan_reads_a_port_banner_with_a_templates_tcp_entries() {
    let telnet = spiderfootplus_templates::parse(
        r#"id: telnet-exposed
info:
  name: Telnet service reachable
  severity: medium
tcp:
  - ports: [23]
    matchers:
      - type: word
        words: ["login:"]
"#,
    )
    .unwrap();
    let mut templates = spiderfootplus_templates::bundled();
    templates.push(telnet);
    let m = spiderfootplus_modules::templates::TemplateScan::new(templates);
    assert!(m.meta().watched.iter().any(|t| t == "TCP_PORT_OPEN_BANNER"));
    let (c, mut rx) = ctx("template_scan", &[]).await;
    let root = Event::root(c.scan_id, "192.0.2.7");
    let on = |data: &str| {
        Event::new(
            c.scan_id,
            "TCP_PORT_OPEN_BANNER",
            data,
            "port_scan",
            Some(&root),
        )
    };
    m.handle(&on("192.0.2.7:23 Ubuntu 22.04 LTS host login:"), &c)
        .await
        .unwrap();
    // The same words on a port the entry does not read, and a banner that
    // is not one.
    m.handle(&on("192.0.2.7:8023 host login:"), &c)
        .await
        .unwrap();
    m.handle(&on("192.0.2.7:23"), &c).await.unwrap();
    let out: Vec<(String, String)> = drain(&mut rx)
        .await
        .into_iter()
        .map(|e| (e.event_type, e.data))
        .collect();
    assert_eq!(out.len(), 1, "{out:#?}");
    assert_eq!(out[0].0, "VULNERABILITY_CVE_MEDIUM", "{out:#?}");
    assert!(out[0].1.contains("192.0.2.7:23 (banner)"), "{out:#?}");
}

/// A template's `ssl` entries read the certificate `tls_cert` reported.
/// The module opens no connection for them.
#[tokio::test]
async fn template_scan_reads_a_certificate_with_a_templates_ssl_entries() {
    let internal = spiderfootplus_templates::parse(
        r#"id: internal-ca
info:
  name: Certificate from the internal CA
  severity: low
ssl:
  - matchers:
      - type: word
        part: issuer
        words: ["Example Internal CA"]
"#,
    )
    .unwrap();
    let mut templates = spiderfootplus_templates::bundled();
    templates.push(internal);
    let m = spiderfootplus_modules::templates::TemplateScan::new(templates);
    assert!(m.meta().watched.iter().any(|t| t == "SSL_CERTIFICATE_RAW"));
    let (c, mut rx) = ctx("template_scan", &[]).await;
    let root = Event::root(c.scan_id, "example.org");
    let on = |data: &str| {
        Event::new(
            c.scan_id,
            "SSL_CERTIFICATE_RAW",
            data,
            "tls_cert",
            Some(&root),
        )
    };
    m.handle(
        &on("subject: CN=vpn.example.org\nissuer: O=Example Corp, CN=Example Internal CA\nnot_after: 2027-02-01T09:30:00+00:00\nserial: 01:02\nhost: vpn.example.org:443"),
        &c,
    )
    .await
    .unwrap();
    // The CA's name in the subject is not the issuer, and a certificate
    // from a store written before the `host:` line is not read.
    m.handle(
        &on("subject: CN=Example Internal CA\nissuer: CN=R11\nnot_after: 2027-02-01T09:30:00+00:00\nserial: 03\nhost: ca.example.org:443"),
        &c,
    )
    .await
    .unwrap();
    m.handle(
        &on("subject: CN=old.example.org\nissuer: CN=Example Internal CA\nnot_after: 2027-02-01T09:30:00+00:00\nserial: 04"),
        &c,
    )
    .await
    .unwrap();
    let out: Vec<(String, String)> = drain(&mut rx)
        .await
        .into_iter()
        .map(|e| (e.event_type, e.data))
        .collect();
    assert_eq!(out.len(), 1, "{out:#?}");
    assert_eq!(out[0].0, "VULNERABILITY_CVE_LOW", "{out:#?}");
    assert!(
        out[0].1.contains("vpn.example.org:443 (certificate)"),
        "{out:#?}"
    );
}
