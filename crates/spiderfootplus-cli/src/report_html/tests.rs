//! Tests of the HTML report.

use super::*;
use crate::confidence::{Confidence, Level};
use spiderfootplus_core::ModuleHealth;

fn ev(id: u128, ty: &str, data: &str, module: &str, src: Option<u128>) -> Event {
    Event {
        id: Uuid::from_u128(id),
        scan_id: Uuid::nil(),
        event_type: ty.into(),
        data: data.into(),
        module: module.into(),
        source_id: src.map(Uuid::from_u128),
        confidence: 100,
        visibility: 100,
        risk: 0,
        generated: chrono::Utc::now(),
        hash: String::new(),
        on_target: true,
        false_positive: false,
    }
}

pub(crate) fn fixture() -> (Report, Vec<Event>, HashMap<String, RuleInfo>) {
    let events = vec![
        ev(1, "ROOT", "example.com", "spiderfootplus", None),
        ev(2, "INTERNET_NAME", "example.com", "spiderfootplus", Some(1)),
        ev(3, "IP_ADDRESS", "192.0.2.10", "dns_resolve", Some(2)),
        ev(
            4,
            "LINKED_URL_INTERNAL",
            "https://example.com/",
            "http_probe",
            Some(2),
        ),
        ev(5, "HTTP_CODE", "200", "http_probe", Some(4)),
        ev(6, "WEBSERVER_BANNER", "nginx", "http_probe", Some(4)),
        ev(
            7,
            "SECURITY_HEADER_MISSING",
            "Content-Security-Policy missing",
            "security_headers",
            Some(4),
        ),
        ev(
            8,
            "SECURITY_HEADER_MISSING",
            "X-Frame-Options missing <b>",
            "security_headers",
            Some(4),
        ),
        ev(
            9,
            "TCP_PORT_OPEN",
            "192.0.2.10:443 (https)",
            "port_scan",
            Some(3),
        ),
        ev(
            10,
            "SSL_CERTIFICATE_ISSUER",
            "C=US, O=Let's Encrypt, CN=R3",
            "tls_cert",
            Some(2),
        ),
        ev(
            11,
            "INTERNET_NAME_UNRESOLVED",
            "old.example.com",
            "dns_resolve",
            Some(2),
        ),
    ];
    let findings = vec![Correlation {
        id: Uuid::nil(),
        scan_id: Uuid::nil(),
        rule_id: "weak_security_headers".into(),
        rule_name: "hdrs".into(),
        risk: "MEDIUM".into(),
        title: "Multiple security headers missing: example.com/<script>alert(1)</script>".into(),
        event_ids: vec![Uuid::from_u128(7), Uuid::from_u128(8)],
    }];
    let mut counts = BTreeMap::new();
    counts.insert("INTERNET_NAME".to_string(), 1);
    counts.insert("IP_ADDRESS".to_string(), 1);
    counts.insert("TCP_PORT_OPEN".to_string(), 1);
    let rep = Report {
        target: "example.com".into(),
        kind: "domain".into(),
        status: "FINISHED".into(),
        created: "2026-10-17T06:04:49Z".into(),
        duration: Some("1m 2s".into()),
        total_events: events.len() as i64,
        counts,
        findings,
        health: vec![ModuleHealth {
            module: "http_probe".into(),
            events: 3,
            errors: 1,
            skipped: false,
            ..Default::default()
        }],
        hostnames: vec![],
        open_ports: vec![],
        emails: vec![],
        software: vec![],
        networks: vec![],
        modules: vec!["http_probe".into(), "crtsh".into(), "whois".into()],
        confidence: Some(Confidence {
            level: Level::Low,
            reasons: vec!["http_probe failed (timeout)".into()],
        }),
        scope: spiderfootplus_core::Scope {
            skip: vec!["hub.example.com".into()],
            only: vec![],
        },
        not_scanned: (
            vec!["hub.example.com".into(), "a.hub.example.com".into()],
            2,
        ),
    };
    let mut rules = HashMap::new();
    rules.insert(
        "weak_security_headers".to_string(),
        RuleInfo {
            name: "Multiple security headers missing".into(),
            description: "A web host is missing several headers. More text.".into(),
        },
    );
    (rep, events, rules)
}

#[test]
fn renders_a_complete_escaped_document() {
    let (rep, events, rules) = fixture();
    let html = render(
        &rep,
        &events,
        &rules,
        Uuid::nil(),
        &Engagement {
            code: "EXA".into(),
            number: 1,
        },
    );
    assert!(html.starts_with("<!doctype html>"));
    assert!(html.ends_with("</html>"));
    assert!(html.contains("Content-Security-Policy"));
    // Scope rows: what was excluded and what was left alone.
    assert!(html.contains("<th>Excluded</th><td><span class=\"mono\">hub.example.com</span></td>"));
    assert!(html.contains("<th>Not scanned</th><td>2 out of scope: "));
    assert!(!html.contains("<th>Limited to</th>"));
    // Grouped issue with an ID, its evidence and a recommendation.
    assert!(html.contains("id=\"EXA-01-001\""));
    assert!(html.contains("Content-Security-Policy missing"));
    assert!(html.contains("<h4>Recommendation</h4>"));
    assert!(html.contains("Steps to reproduce"));
    assert!(html.contains("curl -sI https://example.com/"));
    // Everything user-controlled is escaped.
    assert!(html.contains("example.com/&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert(1)"));
    assert!(html.contains("X-Frame-Options missing &lt;b&gt;"));
    assert!(!html.contains("<script>\""));
    // A failed module is called out in the summary.
    assert!(html.contains("Incomplete scan:"));
}

#[test]
fn rolls_assets_up_per_host_from_lineage() {
    let (_, events, _) = fixture();
    let by_id: HashMap<Uuid, &Event> = events.iter().map(|e| (e.id, e)).collect();
    let a = collect_assets(&events, &by_id, "example.com");
    let html = assets_section(&a, "example.com", 5);
    // HTTP status and server attach to the host via the URL's lineage.
    assert!(html.contains("<span class=\"num\">200</span>"));
    assert!(html.contains("nginx"));
    // Header names collapse to their standard abbreviations.
    assert!(html.contains("CSP XFO"));
    // Ports attach to the IP, and the IP to its hostname.
    assert!(html.contains("<span class=\"port\">443/https</span>"));
    assert!(html.contains("Let's Encrypt (R3)"));
    assert!(html.contains("does not resolve"));
}

#[test]
fn parses_ports_and_urls() {
    assert_eq!(
        parse_port("69.46.46.110:8443 (https)"),
        Some(("69.46.46.110".into(), 8443, "https".into()))
    );
    assert_eq!(
        host_of_url("https://Hub.Example.com:8443/a?b"),
        Some("hub.example.com".into())
    );
    assert_eq!(
        header_abbrev("Strict-Transport-Security max-age too low (1 < 2)"),
        "HSTS weak"
    );
}

/// A scan shaped like a real external footprint (hosts, lineage, ports,
/// certificates, header gaps, findings) for visual checks of the layout.
fn realistic() -> (Report, Vec<Event>, HashMap<String, RuleInfo>) {
    let mut evs: Vec<Event> = Vec::new();
    let mut next = 100u128;
    let mut push = |evs: &mut Vec<Event>, ty: &str, data: &str, m: &str, src: Option<u128>| {
        next += 1;
        evs.push(ev(next, ty, data, m, src));
        next
    };
    let root = push(&mut evs, "ROOT", "osintverse.com", "spiderfootplus", None);
    let apex = push(
        &mut evs,
        "INTERNET_NAME",
        "osintverse.com",
        "spiderfootplus",
        Some(root),
    );
    let dom = push(
        &mut evs,
        "DOMAIN_NAME",
        "osintverse.com",
        "dns_resolve",
        Some(apex),
    );
    let mut ids: HashMap<&str, Vec<u128>> = HashMap::new();
    // (host, addresses, (HTTP code, server, page title))
    type HostSpec<'a> = (&'a str, &'a [&'a str], Option<(&'a str, &'a str, &'a str)>);
    let hosts: &[HostSpec] = &[
        (
            "osintverse.com",
            &["69.46.46.110", "69.46.46.116"],
            Some((
                "200",
                "railway-hikari",
                "OSINTverse — OSINT Investigation Platform",
            )),
        ),
        (
            "apiv1.osintverse.com",
            &["104.16.24.120", "104.16.23.120"],
            Some(("404", "railway-hikari", "")),
        ),
        (
            "www.osintverse.com",
            &["104.21.1.199", "172.67.129.226"],
            Some((
                "200",
                "railway-hikari",
                "OSINTverse — OSINT Investigation Platform",
            )),
        ),
        (
            "hub.osintverse.com",
            &["172.66.169.73", "104.20.19.245"],
            Some(("200", "cloudflare", "OSINTverse Hub")),
        ),
        (
            "helpdesk.osintverse.com",
            &["3.173.182.75"],
            Some(("403", "cloudflare", "CNAME Cross-User Banned | Cloudflare")),
        ),
        (
            "elink70c.hub.osintverse.com",
            &["3.173.182.90"],
            Some(("404", "cloudflare", "404 Not Found")),
        ),
        (
            "links.login.osintverse.com",
            &["18.66.41.110", "18.66.41.79"],
            Some(("400", "CloudFront", "")),
        ),
        (
            "links.news.osintverse.com",
            &["18.66.41.72", "18.66.41.53"],
            Some(("400", "CloudFront", "")),
        ),
        (
            "r.osintverse.com",
            &["3.173.182.113", "3.173.182.38"],
            Some(("404", "cloudflare", "")),
        ),
        ("dashboard.osintverse.com", &[], None),
        ("links.notifications.osintverse.com", &[], None),
    ];
    let tls: HashMap<&str, (&str, &str)> = [
        (
            "osintverse.com",
            ("C=US, O=Let's Encrypt, CN=YR2", "2027-01-10T17:32:36+00:00"),
        ),
        (
            "apiv1.osintverse.com",
            ("C=US, O=Let's Encrypt, CN=YE2", "2026-11-16T07:07:03+00:00"),
        ),
        (
            "www.osintverse.com",
            (
                "C=US, O=Google Trust Services, CN=WE1",
                "2027-01-11T12:14:00+00:00",
            ),
        ),
        (
            "hub.osintverse.com",
            ("C=US, O=Let's Encrypt, CN=YE2", "2027-01-13T10:37:52+00:00"),
        ),
        (
            "elink70c.hub.osintverse.com",
            ("C=US, O=Let's Encrypt, CN=YE2", "2027-01-13T10:37:52+00:00"),
        ),
        (
            "links.login.osintverse.com",
            (
                "C=US, O=Amazon, CN=Amazon ECDSA 256 M01",
                "2027-02-02T00:00:00+00:00",
            ),
        ),
        (
            "links.news.osintverse.com",
            (
                "C=US, O=Amazon, CN=Amazon ECDSA 256 M01",
                "2027-02-02T00:00:00+00:00",
            ),
        ),
        (
            "r.osintverse.com",
            (
                "C=US, O=Google Trust Services, CN=WE1",
                "2026-12-13T14:10:00+00:00",
            ),
        ),
    ]
    .into_iter()
    .collect();
    let headers = [
        "Strict-Transport-Security missing",
        "Content-Security-Policy missing",
        "X-Content-Type-Options missing",
        "X-Frame-Options missing (and no CSP frame-ancestors)",
        "Referrer-Policy missing",
        "Permissions-Policy missing",
    ];
    let mut admin = 0;
    let mut helpdesk_code = 0;
    let mut expiring = 0;
    for (h, ips, web) in hosts {
        let hid = if *h == "osintverse.com" {
            apex
        } else {
            push(&mut evs, "INTERNET_NAME", h, "crtsh", Some(apex))
        };
        if ips.is_empty() {
            push(
                &mut evs,
                "INTERNET_NAME_UNRESOLVED",
                h,
                "dns_resolve",
                Some(hid),
            );
            continue;
        }
        for ip in *ips {
            let ipid = push(&mut evs, "IP_ADDRESS", ip, "dns_resolve", Some(hid));
            let cf = ip.starts_with("104.") || ip.starts_with("172.");
            let ports: &[(&str, &str)] = if cf {
                &[
                    ("80", "http"),
                    ("443", "https"),
                    ("8080", "http"),
                    ("8443", "https"),
                ]
            } else {
                &[("80", "http"), ("443", "https")]
            };
            for (p, s) in ports {
                push(
                    &mut evs,
                    "TCP_PORT_OPEN",
                    &format!("{ip}:{p} ({s})"),
                    "port_scan",
                    Some(ipid),
                );
            }
        }
        if let Some((iss, exp)) = tls.get(h) {
            push(
                &mut evs,
                "SSL_CERTIFICATE_ISSUED",
                &format!("CN={h}"),
                "tls_cert",
                Some(hid),
            );
            push(
                &mut evs,
                "SSL_CERTIFICATE_ISSUER",
                iss,
                "tls_cert",
                Some(hid),
            );
            push(
                &mut evs,
                "SSL_CERTIFICATE_RAW",
                &format!("subject: CN={h} issuer: {iss} not_after: {exp}"),
                "tls_cert",
                Some(hid),
            );
            if *h == "apiv1.osintverse.com" {
                expiring = push(
                    &mut evs,
                    "SSL_CERTIFICATE_EXPIRING",
                    &format!("{h} expires in 30 days ({exp})"),
                    "tls_cert",
                    Some(hid),
                );
            }
        }
        if let Some((code, server, title)) = web {
            let url = push(
                &mut evs,
                "LINKED_URL_INTERNAL",
                &format!("https://{h}/"),
                "http_probe",
                Some(hid),
            );
            let c = push(&mut evs, "HTTP_CODE", code, "http_probe", Some(url));
            if *h == "helpdesk.osintverse.com" {
                helpdesk_code = c;
            }
            push(
                &mut evs,
                "WEBSERVER_BANNER",
                server,
                "http_probe",
                Some(url),
            );
            if !title.is_empty() {
                push(
                    &mut evs,
                    "WEBSERVER_TECHNOLOGY",
                    &format!("title: {title}"),
                    "http_probe",
                    Some(url),
                );
            }
            let n = if *h == "helpdesk.osintverse.com" {
                4
            } else {
                6
            };
            for hd in headers.iter().take(n) {
                let id = push(
                    &mut evs,
                    "SECURITY_HEADER_MISSING",
                    hd,
                    "security_headers",
                    Some(url),
                );
                ids.entry(h).or_default().push(id);
            }
        }
    }
    for p in [
        "docs",
        "pricing",
        "integrations",
        "use-cases",
        "about",
        "login",
        "dashboard",
        "api",
        "careers",
        "privacy",
        "terms",
        "compare/shodan",
        "resources/books",
        "agents/recipes",
    ] {
        let id = push(
            &mut evs,
            "LINKED_URL_INTERNAL",
            &format!("https://osintverse.com/{p}"),
            "well_known",
            Some(apex),
        );
        let _ = id;
    }
    admin = push(
        &mut evs,
        "LINKED_URL_INTERNAL",
        "https://osintverse.com/admin",
        "well_known",
        Some(apex),
    )
    .max(admin);
    for i in 0..40 {
        push(
            &mut evs,
            "URL_STATIC_HISTORIC",
            &format!("https://osintverse.com/compare/tool-{i}"),
            "archive_urls",
            Some(apex),
        );
    }
    for i in 0..18 {
        push(
            &mut evs,
            "URL_JAVASCRIPT_HISTORIC",
            &format!("https://osintverse.com/_next/static/chunks/0{i:02}x7q.js"),
            "archive_urls",
            Some(apex),
        );
    }
    push(
        &mut evs,
        "WEB_ROBOTS",
        "User-agent: * Allow: / Sitemap: https://osintverse.com/sitemap.xml",
        "well_known",
        Some(apex),
    );
    push(
        &mut evs,
        "SECURITY_POLICY",
        "Contact: mailto:hi@osintverse.com Expires: 2027-10-14T00:00:00.000Z",
        "well_known",
        Some(apex),
    );
    push(
        &mut evs,
        "EMAILADDR",
        "hi@osintverse.com",
        "well_known",
        Some(apex),
    );
    push(
        &mut evs,
        "DNS_MX",
        "1 smtp.google.com.",
        "dns_records",
        Some(dom),
    );
    push(
        &mut evs,
        "PROVIDER_MAIL",
        "smtp.google.com",
        "dns_records",
        Some(dom),
    );
    push(
        &mut evs,
        "PROVIDER_DNS",
        "paris.ns.cloudflare.com",
        "dns_records",
        Some(dom),
    );
    push(
        &mut evs,
        "PROVIDER_DNS",
        "pedro.ns.cloudflare.com",
        "dns_records",
        Some(dom),
    );
    let spf = push(
        &mut evs,
        "SECURITY_HEADER_MISSING",
        "No SPF record",
        "dns_records",
        Some(dom),
    );
    push(&mut evs, "DNS_DMARC", "v=DMARC1; p=none; rua=mailto:76143972000e4c6ab409cb1e582ab311@dmarc-reports.cloudflare.net", "dns_records", Some(dom));
    let dm = push(
        &mut evs,
        "SECURITY_HEADER_MISSING",
        "DMARC policy is p=none (monitor only)",
        "dns_records",
        Some(dom),
    );
    push(
        &mut evs,
        "DOMAIN_REGISTRAR",
        "Cloudflare, Inc.",
        "whois",
        Some(dom),
    );
    let v1 = push(&mut evs, "VULNERABILITY_CVE_LOW", "[swagger-api-docs] API documentation / schema exposed at https://osintverse.com/openapi.json", "template_scan", Some(apex));
    let _ = v1;

    let corr = |rule: &str, risk: &str, title: &str, ev: Vec<u128>| Correlation {
        id: Uuid::nil(),
        scan_id: Uuid::nil(),
        rule_id: rule.into(),
        rule_name: String::new(),
        risk: risk.into(),
        title: title.into(),
        event_ids: ev.into_iter().map(Uuid::from_u128).collect(),
    };
    let mut findings = vec![corr(
        "email_spoofing_risk",
        "HIGH",
        "Email spoofing possible (weak SPF/DMARC): osintverse.com",
        vec![spf, dm],
    )];
    for (h, _, web) in hosts {
        if web.is_some() {
            findings.push(corr(
                "weak_security_headers",
                "MEDIUM",
                &format!("Multiple security headers missing: {h}"),
                ids.get(h).cloned().unwrap_or_default(),
            ));
        }
    }
    findings.push(corr("cert_expiring_soon", "MEDIUM", "TLS certificate expiring soon: apiv1.osintverse.com expires in 30 days (2026-11-16T07:07:03+00:00)", vec![expiring]));
    findings.push(corr(
        "admin_path_exposed",
        "LOW",
        "Administrative path exposed: https://osintverse.com/admin",
        vec![admin],
    ));
    findings.push(corr(
        "root_path_needs_auth",
        "INFO",
        "Base URL requires authentication: helpdesk.osintverse.com",
        vec![helpdesk_code],
    ));

    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    for e in &evs {
        *counts.entry(e.event_type.clone()).or_insert(0) += 1;
    }
    let mh = |m: &str, n: i64, err: i64| ModuleHealth {
        module: m.into(),
        events: n,
        errors: err,
        skipped: false,
        ..Default::default()
    };
    let rep = Report {
        target: "osintverse.com".into(),
        kind: "domain".into(),
        status: "FINISHED".into(),
        created: "2026-10-17T06:04:49Z".into(),
        duration: Some("3m 4s".into()),
        total_events: evs.len() as i64,
        counts,
        findings,
        health: vec![
            mh("archive_urls", 58, 0),
            mh("crtsh", 11, 0),
            mh("dns_records", 9, 0),
            mh("dns_resolve", 20, 0),
            mh("http_probe", 30, 0),
            mh("port_scan", 56, 0),
            mh("security_headers", 52, 0),
            mh("template_scan", 1, 0),
            mh("tls_cert", 25, 0),
            mh("well_known", 18, 0),
            mh("whois", 0, 1),
        ],
        hostnames: vec![],
        open_ports: vec![],
        emails: vec![],
        software: vec![],
        networks: vec![],
        modules: vec!["http_probe".into(), "crtsh".into(), "whois".into()],
        confidence: Some(Confidence {
            level: Level::Low,
            reasons: vec!["whois failed (RDAP returned HTTP 429)".into()],
        }),
        scope: Default::default(),
        not_scanned: Default::default(),
    };
    let rules = spiderfootplus_core::correlation::bundled_rules()
        .into_iter()
        .map(|r| {
            (
                r.id.clone(),
                RuleInfo {
                    name: r.meta.name,
                    description: r.meta.description,
                },
            )
        })
        .collect();
    (rep, evs, rules)
}

// SPIDERFOOTPLUS_DUMP_HTML=/path renders a realistic scan for a visual check.
#[test]
fn dump_realistic_html() {
    let (rep, events, rules) = realistic();
    let html = render(
        &rep,
        &events,
        &rules,
        Uuid::from_u128(0x82674a71_f2c2_4354_86be_bb4cc09a8a3d),
        &Engagement {
            code: Engagement::code_for(&rep.target),
            number: 3,
        },
    );
    if let Ok(path) = std::env::var("SPIDERFOOTPLUS_DUMP_HTML") {
        std::fs::write(path, &html).unwrap();
    }
    // Grouping: nine per-host header findings collapse into one issue.
    assert!(html.contains("9 assets"));
    assert!(html.contains("id=\"OSI-03-001\""));
    assert!(html.contains("dig +short TXT _dmarc.osintverse.com"));
    assert!(html.contains("End of report"));
}

/// A clean scan collapses: no empty finding sections, numbers close up,
/// and the whole report fits on five sheets.
#[test]
fn clean_scan_report_is_short() {
    let (mut rep, events, rules) = fixture();
    rep.findings.clear();
    rep.target = "shantisaathi.app".into();
    rep.confidence = Some(Confidence {
        level: Level::Medium,
        reasons: vec!["only 18 events were collected, so coverage is thin".into()],
    });
    let html = render(
        &rep,
        &events,
        &rules,
        Uuid::nil(),
        &Engagement {
            code: "SHA".into(),
            number: 2,
        },
    );
    if let Ok(path) = std::env::var("SPIDERFOOTPLUS_DUMP_CLEAN") {
        std::fs::write(path, &html).unwrap();
    }
    assert!(!html.contains("Identified vulnerabilities"));
    assert!(!html.contains("Miscellaneous issues"));
    assert!(html.contains("id=\"s-findings\""));
    // Findings is section 3, so Assets is 4 and Conclusions 5.
    assert!(html.contains("<span class=\"sn\">4</span>Assets"));
    assert!(html.contains("<span class=\"sn\">5</span>Conclusions"));
    assert_eq!(html.matches("<section class=\"page").count(), 5);
    // Modules that ran but found nothing are listed, not hidden.
    assert!(html.contains("No results"));
}

#[test]
fn engagement_codes() {
    assert_eq!(Engagement::code_for("osintverse.com"), "OSI");
    assert_eq!(Engagement::code_for("www.shantisaathi.app"), "SHA");
    assert_eq!(Engagement::code_for("127.0.0.1"), "TGT");
    let e = Engagement {
        code: "OSI".into(),
        number: 3,
    };
    assert_eq!(e.reference(), "OSI-03");
}
