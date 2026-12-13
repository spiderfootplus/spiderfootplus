//! A template's `ssl` entries: matchers and extractors over the certificate
//! `tls_cert` reported for a host. No connection is opened for them.

use spiderfootplus_templates::{parse, run_ssl, Template};

const CERT: &str = "subject: CN=www.example.org\nissuer: C=US, O=Let's Encrypt, CN=R11\nnot_after: 2027-02-01T09:30:00+00:00\nserial: 04:9a:1f\nhost: www.example.org:443";

fn tpl(yaml: &str) -> Template {
    parse(yaml).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn a_part_of_the_certificate_is_matched_and_extracted() {
    let t = tpl(r#"
id: issued-by-lets-encrypt
info: {name: Certificate from Let's Encrypt, severity: info}
ssl:
  - matchers:
      - type: word
        part: issuer
        words: ["Let's Encrypt"]
    extractors:
      - type: regex
        name: ca
        part: issuer
        group: 1
        regex: ['CN=(\w+)$']
"#);
    let hits = run_ssl(&t, CERT);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].matched_url, "www.example.org:443 (certificate)");
    assert_eq!(hits[0].extracted["ca"], ["R11"]);
    // The word is in the issuer, not the subject.
    let other = CERT.replace("O=Let's Encrypt", "O=Example CA");
    assert!(run_ssl(&t, &other).is_empty());
}

#[test]
fn a_matcher_without_a_part_reads_the_whole_certificate() {
    let t = tpl(r#"
id: self-named
info: {name: The host is named in its certificate, severity: info}
ssl:
  - matchers:
      - type: dsl
        dsl: ['contains(subject, Host) && Port == "443" && contains(all, "serial: 04")']
"#);
    assert_eq!(run_ssl(&t, CERT).len(), 1);
}

#[test]
fn a_certificate_that_does_not_say_where_it_was_served_is_not_read() {
    let t = tpl(r#"
id: any
info: {name: Any, severity: info}
ssl:
  - matchers:
      - type: regex
        regex: ['.']
"#);
    assert!(run_ssl(&t, "subject: CN=x\nissuer: CN=x").is_empty());
    assert!(run_ssl(&t, "").is_empty());
    // A template with no ssl entries reads nothing.
    let http = tpl("id: h\ninfo: {name: H, severity: info}\nhttp:\n  - path: ['{{BaseURL}}/']\n    matchers:\n      - type: status\n        status: [200]\n");
    assert!(run_ssl(&http, CERT).is_empty());
}

#[test]
fn what_a_certificate_cannot_be_asked_is_refused_when_the_template_is_read() {
    let bad = |body: &str| {
        parse(&format!(
            "id: x\ninfo: {{name: X, severity: info}}\nssl:\n{body}"
        ))
        .unwrap_err()
    };
    assert!(bad("  - extractors: []\n").contains("an ssl entry needs `matchers`"));
    assert!(
        bad("  - matchers:\n      - type: status\n        status: [200]\n")
            .contains("a certificate has no status")
    );
    assert!(
        bad("  - matchers:\n      - type: word\n        part: header\n        words: [a]\n")
            .contains("is not a part of a certificate")
    );
    assert!(bad(
        "  - address: '{{Host}}:8443'\n    matchers:\n      - type: word\n        words: [a]\n"
    )
    .contains("unknown field `address`"));
}
