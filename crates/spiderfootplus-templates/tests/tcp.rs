//! A template's `tcp` entries over the banner of an open port: what they
//! read, which ports they read it on, and what a banner cannot be asked.

use spiderfootplus_templates::{parse, run_tcp, Template};

fn telnet() -> Template {
    parse(
        r#"id: telnet-exposed
info:
  name: Telnet service reachable
  severity: medium
tcp:
  - ports: [23, 2323]
    matchers:
      - type: regex
        regex: ['(?i)login:|telnet']
"#,
    )
    .unwrap()
}

fn old_openssh() -> Template {
    parse(
        r#"id: openssh-before-8
info:
  name: OpenSSH older than 8.0
  severity: low
tcp:
  - matchers-condition: and
    matchers:
      - type: word
        part: banner
        words: ["SSH-2.0-OpenSSH_"]
      - type: dsl
        dsl: ['compare_versions(version, "< 8.0")']
    extractors:
      - type: regex
        name: version
        group: 1
        regex: ['OpenSSH_([0-9]+\.[0-9]+)']
"#,
    )
    .unwrap()
}

#[test]
fn a_banner_is_matched_and_what_it_holds_is_extracted() {
    let hits = run_tcp(&old_openssh(), "192.0.2.7:22", "SSH-2.0-OpenSSH_7.4");
    assert_eq!(hits.len(), 1, "{hits:#?}");
    assert_eq!(hits[0].template_id, "openssh-before-8");
    assert_eq!(hits[0].matched_url, "192.0.2.7:22 (banner)");
    assert_eq!(hits[0].extracted["version"], ["7.4"]);
    // A current server is not reported.
    assert!(run_tcp(&old_openssh(), "192.0.2.7:22", "SSH-2.0-OpenSSH_9.6").is_empty());
}

#[test]
fn an_entry_with_ports_reads_only_those_ports() {
    let banner = "Ubuntu 22.04 LTS\r\nhost login:";
    assert_eq!(run_tcp(&telnet(), "192.0.2.7:23", banner).len(), 1);
    assert_eq!(run_tcp(&telnet(), "[2001:db8::7]:2323", banner).len(), 1);
    // The same words on a port the entry does not name.
    assert!(run_tcp(&telnet(), "192.0.2.7:8023", banner).is_empty());
}

#[test]
fn the_address_and_port_are_placeholders() {
    let t = parse(
        r#"id: port-in-banner
info:
  name: The banner names its own port
  severity: info
tcp:
  - matchers:
      - type: dsl
        dsl: ['contains(banner, concat("listening on ", Port)) && Host == "2001:db8::7"']
"#,
    )
    .unwrap();
    assert_eq!(
        run_tcp(&t, "[2001:db8::7]:6379", "redis listening on 6379").len(),
        1
    );
    assert!(run_tcp(&t, "[2001:db8::7]:6380", "redis listening on 6379").is_empty());
}

#[test]
fn nothing_is_read_without_a_port_or_a_banner() {
    let t = telnet();
    assert!(run_tcp(&t, "192.0.2.7:23", "").is_empty());
    assert!(run_tcp(&t, "192.0.2.7", "login:").is_empty());
    assert!(run_tcp(&t, "192.0.2.7:telnet", "login:").is_empty());
    assert!(run_tcp(&t, ":23", "login:").is_empty());
    // A template with no `tcp` entries reads no banner.
    let http = parse(
        "id: http-only\ninfo:\n  name: n\n  severity: info\nhttp:\n  - path: ['{{BaseURL}}/']\n    matchers:\n      - type: status\n        status: [200]\n",
    )
    .unwrap();
    assert!(run_tcp(&http, "192.0.2.7:23", "login:").is_empty());
}

#[test]
fn what_a_banner_cannot_be_asked_is_refused_when_the_template_is_read() {
    let with = |entry: &str| {
        parse(&format!(
            "id: t\ninfo:\n  name: n\n  severity: info\ntcp:\n{entry}"
        ))
        .map(|_| ())
        .map_err(|e| e.to_string())
    };
    let cases = [
        ("  - ports: [22]\n", "a tcp entry needs `matchers`"),
        (
            "  - matchers:\n      - type: status\n        status: [200]\n",
            "a banner has no status",
        ),
        (
            "  - matchers:\n      - type: word\n        part: header\n        words: [x]\n",
            "is not a part of a banner",
        ),
        (
            "  - ports: [0]\n    matchers:\n      - type: word\n        words: [x]\n",
            "port 0 is not a port",
        ),
        (
            "  - matchers:\n      - type: word\n        words: [x]\n    extractors:\n      - type: json\n        json: ['.a']\n",
            "a banner is not JSON",
        ),
        (
            "  - inputs:\n      - data: \"INFO\\r\\n\"\n    matchers:\n      - type: word\n        words: [x]\n",
            "unknown field `inputs`",
        ),
    ];
    for (entry, expected) in cases {
        let err = with(entry).expect_err(entry);
        assert!(err.contains(expected), "{entry:?} gave {err:?}");
    }
}
