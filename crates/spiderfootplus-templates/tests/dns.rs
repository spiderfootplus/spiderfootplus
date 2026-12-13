//! A template's `dns` questions against a resolver that answers from a
//! table: what is asked, what the matchers and extractors read, and that
//! nothing is asked about a name outside the scan target.

use async_trait::async_trait;
use spiderfootplus_templates::{parse, run_dns, DnsAnswer, DnsRecord, Resolver, Template};
use std::sync::Mutex;

/// Answers from a table of (name, type, record data). A name in `dead`
/// gets no answer at all; a name in `missing` does not exist.
#[derive(Default)]
struct Zone {
    records: Vec<(&'static str, &'static str, &'static str)>,
    missing: Vec<&'static str>,
    dead: Vec<&'static str>,
    asked: Mutex<Vec<String>>,
}

#[async_trait]
impl Resolver for Zone {
    async fn query(&self, name: &str, kind: &str) -> Result<DnsAnswer, String> {
        self.asked.lock().unwrap().push(format!("{name} {kind}"));
        if self.dead.contains(&name) {
            return Err("no server answered".into());
        }
        let records: Vec<DnsRecord> = self
            .records
            .iter()
            .filter(|(n, k, _)| *n == name && *k == kind)
            .map(|(n, k, data)| DnsRecord {
                name: format!("{n}."),
                ttl: 300,
                kind: k.to_string(),
                data: data.to_string(),
            })
            .collect();
        Ok(DnsAnswer {
            rcode: if self.missing.contains(&name) {
                "NXDOMAIN".into()
            } else {
                "NOERROR".into()
            },
            records,
        })
    }
}

fn zone() -> Zone {
    Zone {
        records: vec![
            (
                "example.com",
                "TXT",
                "\"v=spf1 include:_spf.example.net ~all\"",
            ),
            ("example.com", "TXT", "\"site-verification=abc123\""),
            ("_dmarc.example.com", "TXT", "\"v=DMARC1; p=none\""),
            ("www.example.com", "CNAME", "example.github.io."),
        ],
        missing: vec!["gone.example.com"],
        dead: vec!["dead.example.com"],
        asked: Mutex::default(),
    }
}

fn tpl(questions: &str) -> Template {
    let src = format!("id: t\ninfo:\n  name: Test\n  severity: low\ndns:\n{questions}");
    parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"))
}

fn asked(z: &Zone) -> Vec<String> {
    z.asked.lock().unwrap().clone()
}

#[tokio::test]
async fn a_question_reads_the_answer_and_reports_what_it_extracts() {
    let z = zone();
    let t = tpl(r#"  - name: "{{FQDN}}"
    type: txt
    matchers-condition: and
    matchers:
      - type: word
        name: soft-fail
        words: ["v=spf1", "~all"]
        condition: and
      - type: word
        part: rcode
        words: [NOERROR]
      - type: regex
        part: answer
        regex: ['IN\tTXT\t"v=spf1']
    extractors:
      - type: regex
        name: spf
        group: 1
        regex: ['"(v=spf1[^"]*)"']
"#);
    // The host is asked about as DNS names are compared: without the final
    // dot, in lower case.
    let hits = run_dns(&t, "Example.COM.", &z).await;
    assert_eq!(asked(&z), ["example.com TXT"]);
    assert_eq!(hits.len(), 1, "{hits:?}");
    let hit = &hits[0];
    assert_eq!(hit.template_id, "t");
    assert_eq!(hit.matched_url, "example.com (TXT record)");
    assert_eq!(hit.matchers, ["soft-fail"]);
    assert_eq!(
        hit.extracted["spf"],
        ["v=spf1 include:_spf.example.net ~all"]
    );
}

#[tokio::test]
async fn a_question_can_be_about_a_name_under_the_host() {
    let z = zone();
    let t = tpl(r#"  - name: "_dmarc.{{FQDN}}"
    type: TXT
    matchers:
      - type: dsl
        dsl: ['contains(answer, "p=none") && rcode == "NOERROR"']
"#);
    let hits = run_dns(&t, "example.com", &z).await;
    assert_eq!(asked(&z), ["_dmarc.example.com TXT"]);
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].matched_url, "_dmarc.example.com (TXT record)");
}

#[tokio::test]
async fn a_name_that_does_not_exist_is_an_answer_and_no_answer_is_not() {
    let nx = r#"  - name: "{{FQDN}}"
    type: A
    matchers:
      - type: word
        part: rcode
        words: [NXDOMAIN]
"#;
    let z = zone();
    assert_eq!(run_dns(&tpl(nx), "gone.example.com", &z).await.len(), 1);
    assert!(run_dns(&tpl(nx), "example.com", &z).await.is_empty());

    // No server answered: nothing is concluded, even by a negative matcher
    // that an empty answer would satisfy.
    let absent = r#"  - name: "{{FQDN}}"
    type: TXT
    matchers:
      - type: word
        words: ["v=spf1"]
        negative: true
"#;
    let z = zone();
    assert!(run_dns(&tpl(absent), "dead.example.com", &z)
        .await
        .is_empty());
    assert_eq!(asked(&z), ["dead.example.com TXT"]);
    // The same matcher on a name that answered, without the record: fires.
    assert_eq!(run_dns(&tpl(absent), "www.example.com", &z).await.len(), 1);
}

#[tokio::test]
async fn an_extract_feeds_the_next_question_and_never_leaves_the_target() {
    // What the first answer gave names the second question, which is still
    // about a name under the host.
    let z = zone();
    let t = tpl(r#"  - name: "{{FQDN}}"
    type: CNAME
    matchers:
      - type: word
        words: ["github.io"]
    extractors:
      - type: regex
        name: alias
        internal: true
        group: 1
        regex: ['CNAME\t(\S+?)\.?$']
  - name: "{{alias}}.{{FQDN}}"
    type: A
    matchers:
      - type: word
        part: rcode
        words: [NOERROR]
"#);
    let hits = run_dns(&t, "www.example.com", &z).await;
    assert_eq!(
        asked(&z),
        [
            "www.example.com CNAME",
            "example.github.io.www.example.com A"
        ]
    );
    assert_eq!(hits.len(), 2);
    // Kept for the next question, not reported.
    assert!(hits[0].extracted.is_empty());

    // A name that only ends with the host's letters is another domain
    // (`notexample.com`): it is checked once filled in, and not asked.
    let t = tpl("  - name: \"not{{FQDN}}\"\n    matchers:\n      - type: word\n        part: rcode\n        words: [NOERROR]\n");
    let z = zone();
    assert!(run_dns(&t, "example.com", &z).await.is_empty());
    assert!(asked(&z).is_empty());
}

#[tokio::test]
async fn stop_at_first_match_and_templates_without_questions() {
    let z = zone();
    let src = "id: t\ninfo: {name: T}\nstop-at-first-match: true\ndns:\n  - type: TXT\n    matchers:\n      - type: word\n        words: [spf1]\n  - type: TXT\n    matchers:\n      - type: word\n        words: [site-verification]\n";
    let hits = run_dns(&parse(src).unwrap(), "example.com", &z).await;
    assert_eq!(hits.len(), 1);
    assert_eq!(asked(&z).len(), 1);

    // An HTTP-only template asks nothing.
    let http = parse("id: h\ninfo: {name: H}\nhttp:\n  - path: [\"/\"]\n    matchers:\n      - type: status\n        status: [200]\n").unwrap();
    let z = zone();
    assert!(run_dns(&http, "example.com", &z).await.is_empty());
    assert!(asked(&z).is_empty());
    // Not a host name: nothing is asked.
    for host in ["", "  ", "two words"] {
        assert!(run_dns(
            &tpl("  - type: TXT\n    matchers:\n      - type: word\n        words: [a]\n"),
            host,
            &z
        )
        .await
        .is_empty());
    }
    assert!(asked(&z).is_empty());
}

#[test]
fn a_question_the_engine_cannot_ask_is_refused_when_the_template_is_read() {
    let q = |body: &str| parse(&format!("id: t\ninfo: {{name: T}}\ndns:\n{body}"));
    const M: &str = "    matchers:\n      - type: word\n        words: [a]\n";
    for (body, want) in [
        (format!("  - type: ANY\n{M}"), "record type `ANY` is not supported"),
        ("  - type: TXT\n".to_string(), "needs `matchers`"),
        (
            format!("  - name: example.org\n{M}"),
            "does not end with `{{FQDN}}`",
        ),
        (
            format!("  - name: \"{{{{FQDN}}}}.dnsbl.example.org\"\n{M}"),
            "does not end with `{{FQDN}}`",
        ),
        (
            format!("  - name: \"{{{{BaseURL}}}}.{{{{FQDN}}}}\"\n{M}"),
            "uses `BaseURL`, which nothing sets",
        ),
        (
            "  - type: TXT\n    matchers:\n      - type: word\n        part: header\n        words: [a]\n".to_string(),
            "part `header` is not a part of a DNS answer",
        ),
        (
            "  - type: TXT\n    matchers:\n      - type: status\n        status: [200]\n".to_string(),
            "a DNS answer has no status",
        ),
        (
            format!("  - type: TXT\n{M}    extractors:\n      - type: kval\n        kval: [server]\n"),
            "a DNS answer has no headers",
        ),
        (
            format!("  - type: TXT\n{M}    extractors:\n      - type: json\n        json: ['.a']\n"),
            "a DNS answer is not JSON",
        ),
        (
            format!("  - type: TXT\n    made-up: 1\n{M}"),
            "unknown field `made-up`",
        ),
    ] {
        let err = q(&body).expect_err(want);
        assert!(err.contains(want), "wanted {want:?}, got {err:?}\n{body}");
        assert!(err.contains("dns question 1") || want.starts_with("unknown field"), "{err}");
    }
    // Lower case, the final dot and the host's other names are fine.
    for body in [
        format!("  - name: \"{{{{Host}}}}.\"\n    type: cname\n{M}"),
        format!("  - name: \"_sip._tcp.{{{{ Hostname }}}}\"\n    type: SRV\n{M}"),
    ] {
        q(&body).unwrap_or_else(|e| panic!("{e}\n{body}"));
    }
}
