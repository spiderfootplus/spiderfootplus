//! Property tests for the code that reads what a user or a scanned system
//! controls: target strings, scope rules, correlation rule files, and the
//! exports that carry event data into other tools.
//!
//! Each test draws a few thousand inputs from a seeded generator, so a
//! failure is repeatable: the assertion prints the input, and the seed is
//! fixed per test. Set `SFP_PROPTEST_CASES` to run more.

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use spiderfootplus_core::correlation::{parse_rule, run_rule};
use spiderfootplus_core::export::{render, Format};
use spiderfootplus_core::scope::Scope;
use spiderfootplus_core::store::ScanRecord;
use spiderfootplus_core::{Event, EventTypes, Target, TargetKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use uuid::Uuid;

fn cases() -> usize {
    std::env::var("SFP_PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3000)
}

fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

// ---- generators -----------------------------------------------------------

/// Text made to be awkward: quotes, separators, control characters, markup,
/// spreadsheet formulas, long runs and characters outside ASCII.
fn nasty(r: &mut StdRng, max: usize) -> String {
    const PIECES: &[&str] = &[
        "a",
        "Z",
        "0",
        "9",
        " ",
        "  ",
        "\t",
        "\n",
        "\r\n",
        ",",
        ";",
        ":",
        ".",
        "..",
        "-",
        "_",
        "/",
        "\\",
        "\"",
        "'",
        "`",
        "<",
        ">",
        "&",
        "&amp;",
        "<script>",
        "]]>",
        "<!--",
        "=",
        "+",
        "@",
        "=1+1",
        "=cmd|' /C calc'!A0",
        "%00",
        "%2e%2e",
        "{{",
        "}}",
        "${",
        "*",
        "?",
        "#",
        "[",
        "]",
        "(",
        ")",
        "|",
        "\u{0}",
        "\u{1}",
        "\u{8}",
        "\u{b}",
        "\u{1f}",
        "\u{7f}",
        "\u{85}",
        "\u{a0}",
        "é",
        "ß",
        "日本",
        "🕷",
        "\u{202e}",
        "\u{feff}",
        "\u{fffe}",
        "example",
        "com",
        "192.0.2.1",
        "::1",
        "AS",
        "name:",
        "username:",
        "@example.com",
        "https://",
    ];
    let n = r.gen_range(0..=max);
    let mut s = String::new();
    for _ in 0..n {
        s.push_str(PIECES.choose(r).unwrap());
    }
    s
}

fn label(r: &mut StdRng) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let n = r.gen_range(1..=12);
    let mut s: String = (0..n).map(|_| *CHARS.choose(r).unwrap() as char).collect();
    if n > 2 && r.gen_bool(0.2) {
        s.insert(n / 2, '-');
    }
    s
}

fn hostname(r: &mut StdRng) -> String {
    const TLDS: &[&str] = &["com", "org", "net", "io", "co.uk", "dev", "example"];
    let depth = r.gen_range(1..=3);
    let mut parts: Vec<String> = (0..depth).map(|_| label(r)).collect();
    parts.push(TLDS.choose(r).unwrap().to_string());
    parts.join(".")
}

fn ipv4(r: &mut StdRng) -> Ipv4Addr {
    Ipv4Addr::from(r.gen::<u32>())
}

fn ipv6(r: &mut StdRng) -> Ipv6Addr {
    Ipv6Addr::from(r.gen::<u128>())
}

// ---- targets --------------------------------------------------------------

#[test]
fn any_text_classifies_without_panic_and_reads_back_the_same() {
    let mut r = rng(1);
    let types = EventTypes::global();
    for _ in 0..cases() {
        let raw = nasty(&mut r, 8);
        // None of these may panic, whatever the input.
        let parsed = Target::parse(&raw);
        let _ = Target::suggest(&raw);
        let _ = Target::hint(&raw);
        for kind in ["domain", "ip", "username", "name", "email", "nonsense", ""] {
            let _ = Target::from_stored(&raw, kind);
        }
        let Some(t) = parsed else { continue };
        assert!(!t.value.trim().is_empty(), "{raw:?} gave an empty target");
        assert!(
            types.get(t.event_type()).is_some(),
            "{raw:?}: unknown event type {}",
            t.event_type()
        );
        // What is stored for a scan must be read back as the same target,
        // or `resume` and `diff` would work on something else.
        let again = Target::parse(&t.spec()).unwrap_or_else(|| {
            panic!(
                "{raw:?} parsed to {t:?}, whose spec {:?} does not",
                t.spec()
            )
        });
        assert_eq!(
            (again.kind, &again.value),
            (t.kind, &t.value),
            "{raw:?}: spec {:?} reads back differently",
            t.spec()
        );
        let stored = Target::from_stored(&t.value, t.kind.name()).expect("stored form parses");
        assert_eq!((stored.kind, &stored.value), (t.kind, &t.value), "{raw:?}");
        // Space around a target is not part of it.
        let padded = Target::parse(&format!("  {raw}\t")).map(|p| (p.kind, p.value));
        assert_eq!(padded, Some((t.kind, t.value.clone())), "{raw:?}");
    }
}

#[test]
fn well_formed_targets_get_the_kind_they_have() {
    let mut r = rng(2);
    for _ in 0..cases() {
        let v4 = ipv4(&mut r);
        let t = Target::parse(&v4.to_string()).unwrap();
        assert_eq!((t.kind, t.value), (TargetKind::Ip, v4.to_string()));

        let v6 = ipv6(&mut r);
        let t = Target::parse(&v6.to_string()).unwrap();
        assert_eq!((t.kind, t.value), (TargetKind::Ipv6, v6.to_string()));

        let bits = r.gen_range(0..=32);
        let t = Target::parse(&format!("{v4}/{bits}")).unwrap();
        assert_eq!(t.kind, TargetKind::Netblock, "{v4}/{bits}");
        let bits = r.gen_range(0..=128);
        let t = Target::parse(&format!("{v6}/{bits}")).unwrap();
        assert_eq!(t.kind, TargetKind::Netblockv6, "{v6}/{bits}");

        let asn = r.gen_range(1..=4_000_000_000u32);
        for form in [format!("AS{asn}"), format!("as{asn}")] {
            let t = Target::parse(&form).unwrap_or_else(|| panic!("{form}"));
            assert_eq!(
                (t.kind, t.value),
                (TargetKind::Asn, asn.to_string()),
                "{form}"
            );
        }

        let host = hostname(&mut r);
        let t = Target::parse(&host).unwrap_or_else(|| panic!("{host}"));
        assert_eq!((t.kind, &t.value), (TargetKind::Domain, &host));
        // Case and a trailing dot do not make a different domain.
        let t = Target::parse(&format!("{}.", host.to_uppercase())).unwrap();
        assert_eq!((t.kind, &t.value), (TargetKind::Domain, &host));

        let mail = format!("{}@{host}", label(&mut r));
        let t = Target::parse(&mail).unwrap_or_else(|| panic!("{mail}"));
        assert_eq!((t.kind, &t.value), (TargetKind::Email, &mail));

        // A name or username is only taken when marked as one.
        // A username is at least two characters.
        let user = format!("u{}", label(&mut r));
        let t = Target::parse(&format!("username:{user}")).unwrap_or_else(|| panic!("{user}"));
        assert_eq!((t.kind, &t.value), (TargetKind::Username, &user));
        assert_eq!(t.spec(), format!("username:{user}"));
    }
}

#[test]
fn a_kind_prefix_never_turns_a_value_into_another_kind() {
    let mut r = rng(3);
    for _ in 0..cases() {
        let v4 = ipv4(&mut r).to_string();
        let host = hostname(&mut r);
        // "domain:<an address>" and "ip:<a hostname>" are refused, not
        // quietly read as what the value looks like.
        assert!(Target::parse(&format!("domain:{v4}")).is_none(), "{v4}");
        assert!(Target::parse(&format!("ip:{host}")).is_none(), "{host}");
        assert!(Target::parse(&format!("email:{host}")).is_none(), "{host}");
        let t = Target::parse(&format!("domain:{host}")).unwrap();
        assert_eq!(t.kind, TargetKind::Domain);
    }
}

// ---- scope ----------------------------------------------------------------

#[test]
fn scope_entries_are_checked_without_panic() {
    let mut r = rng(4);
    for _ in 0..cases() {
        let scope = Scope {
            skip: vec![nasty(&mut r, 5)],
            only: vec![nasty(&mut r, 5)],
        };
        let target = if r.gen_bool(0.5) {
            hostname(&mut r)
        } else {
            nasty(&mut r, 4)
        };
        // Malformed entries are an error for the user, never a panic.
        if let Ok(rules) = scope.compile(&target) {
            let _ = rules.excluded("INTERNET_NAME", &nasty(&mut r, 5));
            let _ = rules.excluded("IP_ADDRESS", &nasty(&mut r, 5));
            let _ = rules.excluded(&nasty(&mut r, 2), &nasty(&mut r, 5));
            let _ = rules.blocks_ip(IpAddr::V4(ipv4(&mut r)));
            let _ = rules.limits_addresses();
        }
    }
}

#[test]
fn a_skipped_host_covers_itself_and_everything_below_it_and_nothing_else() {
    let mut r = rng(5);
    for _ in 0..cases() {
        let skipped = hostname(&mut r);
        let target = format!("target-{}", hostname(&mut r));
        let scope = Scope {
            skip: vec![skipped.clone()],
            only: vec![],
        };
        let rules = scope.compile(&target).unwrap();
        let out = |host: &str| rules.excluded("INTERNET_NAME", host).is_some();
        assert!(out(&skipped), "{skipped}");
        assert!(out(&format!("{}.{skipped}", label(&mut r))), "{skipped}");
        assert!(out(&skipped.to_uppercase()), "{skipped}: case");
        // A name that merely ends with the same letters is another host.
        assert!(!out(&format!("x{skipped}")), "x{skipped}");
        assert!(!out(&format!("{skipped}.{}", label(&mut r))), "{skipped}");
        // The target itself is never out of its own scan.
        assert!(!out(&target), "{target}");

        // `*.name` leaves the name itself in.
        let below = Scope {
            skip: vec![format!("*.{skipped}")],
            only: vec![],
        }
        .compile(&target)
        .unwrap();
        assert!(below.excluded("INTERNET_NAME", &skipped).is_none());
        assert!(below
            .excluded("INTERNET_NAME", &format!("a.{skipped}"))
            .is_some());

        // Skipping the target itself is refused up front.
        assert!(Scope {
            skip: vec![skipped.clone()],
            only: vec![]
        }
        .compile(&skipped)
        .is_err());
    }
}

#[test]
fn address_rules_agree_with_plain_range_arithmetic() {
    let mut r = rng(6);
    for _ in 0..cases() {
        let net_addr = ipv4(&mut r);
        let bits = r.gen_range(8..=30u8);
        let mask = u32::MAX << (32 - bits);
        let inside = Ipv4Addr::from((u32::from(net_addr) & mask) | (r.gen::<u32>() & !mask));
        let probe = ipv4(&mut r);
        let probe_inside = u32::from(probe) & mask == u32::from(net_addr) & mask;
        let cidr = format!("{net_addr}/{bits}");

        let skip = Scope {
            skip: vec![cidr.clone()],
            only: vec![],
        }
        .compile("example.com")
        .unwrap();
        assert!(skip.limits_addresses());
        assert!(skip.blocks_ip(IpAddr::V4(inside)), "{inside} in {cidr}");
        assert_eq!(
            skip.blocks_ip(IpAddr::V4(probe)),
            probe_inside,
            "{probe} vs {cidr}"
        );
        assert_eq!(
            skip.excluded("IP_ADDRESS", &probe.to_string()).is_some(),
            probe_inside,
            "{probe} vs {cidr}"
        );

        let only = Scope {
            skip: vec![],
            only: vec![cidr.clone()],
        }
        .compile("example.com")
        .unwrap();
        assert!(!only.blocks_ip(IpAddr::V4(inside)), "{inside} in {cidr}");
        assert_eq!(
            only.blocks_ip(IpAddr::V4(probe)),
            !probe_inside,
            "{probe} vs {cidr}"
        );
        // `only` with addresses says nothing about hostnames.
        assert!(only
            .excluded("INTERNET_NAME", "other.example.org")
            .is_none());

        // Skip wins where both name the same range.
        let both = Scope {
            skip: vec![cidr.clone()],
            only: vec![cidr.clone()],
        }
        .compile("example.com")
        .unwrap();
        assert!(both.blocks_ip(IpAddr::V4(inside)));
    }
}

// ---- correlation rules ----------------------------------------------------

fn rule_files() -> Vec<(String, String)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../correlations");
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("yaml"))
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&p).unwrap().replace("\r\n", "\n"),
            )
        })
        .collect();
    v.sort();
    v
}

/// `src` with one small random edit: a line dropped, doubled or swapped, a
/// run of bytes cut, or a few characters replaced.
fn mutate(r: &mut StdRng, src: &str) -> String {
    let mut lines: Vec<String> = src.lines().map(str::to_string).collect();
    if lines.is_empty() {
        return nasty(r, 6);
    }
    let at = r.gen_range(0..lines.len());
    match r.gen_range(0..7) {
        0 => {
            lines.remove(at);
        }
        1 => {
            let l = lines[at].clone();
            lines.insert(at, l);
        }
        2 => {
            let other = r.gen_range(0..lines.len());
            lines.swap(at, other);
        }
        3 => lines[at] = nasty(r, 6),
        4 => {
            // Change the indentation, which changes the structure.
            let trimmed = lines[at].trim_start().to_string();
            lines[at] = format!("{}{trimmed}", " ".repeat(r.gen_range(0..8)));
        }
        5 => {
            let chars: Vec<char> = lines[at].chars().collect();
            if !chars.is_empty() {
                let cut = r.gen_range(0..chars.len());
                lines[at] = chars[..cut].iter().collect::<String>() + &nasty(r, 2);
            }
        }
        _ => {
            let junk = nasty(r, 3);
            let pos = r.gen_range(0..=lines[at].chars().count());
            let mut chars: Vec<char> = lines[at].chars().collect();
            for (i, c) in junk.chars().enumerate() {
                chars.insert((pos + i).min(chars.len()), c);
            }
            lines[at] = chars.into_iter().collect();
        }
    }
    lines.join("\n")
}

fn sample_events(scan: Uuid) -> Vec<Event> {
    let root = Event::root(scan, "example.com");
    let host = Event::new(scan, "INTERNET_NAME", "www.example.com", "m", Some(&root));
    let ip = Event::new(scan, "IP_ADDRESS", "192.0.2.10", "m", Some(&host));
    let port = Event::new(scan, "TCP_PORT_OPEN", "192.0.2.10:22", "m", Some(&ip));
    let vuln = Event::new(
        scan,
        "VULNERABILITY_CVE_HIGH",
        "CVE-2024-0001",
        "m",
        Some(&host),
    );
    let cert = Event::new(scan, "SSL_CERTIFICATE_EXPIRED", "expired", "m", Some(&host));
    vec![root, host, ip, port, vuln, cert]
}

#[test]
fn a_damaged_rule_file_is_refused_or_runs_but_never_panics() {
    let files = rule_files();
    assert!(files.len() >= 40, "found {} rule files", files.len());
    let mut r = rng(7);
    let scan = Uuid::new_v4();
    let graph = spiderfootplus_core::correlation::EventGraph::new(sample_events(scan));
    let per_file = (cases() / files.len()).max(8);
    for (name, src) in &files {
        // Every shipped file parses as it is (template.yaml is the starter).
        let rule = parse_rule(src).unwrap_or_else(|e| panic!("{name}: {e}"));
        let _ = run_rule(&rule, scan, &graph);
        for _ in 0..per_file {
            let mut damaged = mutate(&mut r, src);
            if r.gen_bool(0.3) {
                damaged = mutate(&mut r, &damaged);
            }
            // Refused with a reason, or accepted; if accepted it must run.
            match parse_rule(&damaged) {
                Ok(rule) => {
                    let _ = run_rule(&rule, scan, &graph);
                }
                Err(why) => assert!(!why.is_empty(), "{name}: refused without a reason"),
            }
        }
    }
    for _ in 0..cases() / 4 {
        let _ = parse_rule(&nasty(&mut r, 30));
    }
}

// ---- exports --------------------------------------------------------------

fn scan_record(scan: Uuid, target: &str) -> ScanRecord {
    serde_json::from_value(serde_json::json!({
        "id": scan,
        "name": target,
        "target": target,
        "target_kind": "domain",
        "status": "FINISHED",
        "modules": ["m"],
        "created": "2026-01-01T00:00:00Z",
        "started": "2026-01-01T00:00:01Z",
        "ended": "2026-01-01T00:01:00Z",
        "event_count": 0,
    }))
    .unwrap()
}

/// Events whose data, type and module are awkward text, as a banner, a page
/// title or a TXT record read from a hostile system can be.
fn hostile_events(r: &mut StdRng, scan: Uuid) -> Vec<Event> {
    let root = Event::root(scan, "example.com");
    let mut out = vec![root.clone()];
    for _ in 0..r.gen_range(1..6) {
        let parent = out.choose(r).unwrap().clone();
        let data = match r.gen_range(0..3) {
            0 => nasty(r, 10),
            1 => format!(
                "{}{}",
                ["=", "+", "-", "@", "\t", "\r"].choose(r).unwrap(),
                nasty(r, 4)
            ),
            _ => hostname(r),
        };
        if data.is_empty() {
            continue;
        }
        let module = if r.gen_bool(0.2) {
            nasty(r, 2) + "m"
        } else {
            "m".into()
        };
        out.push(Event::new(
            scan,
            "RAW_RIR_DATA",
            data,
            module,
            Some(&parent),
        ));
    }
    out
}

/// A plain RFC 4180 reader: records of fields, quotes doubled inside quotes.
fn read_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            } else {
                field.push(c);
            }
        } else {
            match c {
                '"' => quoted = true,
                ',' => row.push(std::mem::take(&mut field)),
                '\n' => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                _ => field.push(c),
            }
        }
    }
    assert!(!quoted, "the CSV ends inside a quoted field");
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

#[test]
fn csv_keeps_every_field_whole_and_never_starts_a_cell_with_a_formula() {
    let mut r = rng(8);
    for _ in 0..cases() / 3 {
        let scan = Uuid::new_v4();
        let events = hostile_events(&mut r, scan);
        let csv = render(Format::Csv, &scan_record(scan, "example.com"), &events, &[]);
        let rows = read_csv(&csv);
        assert_eq!(
            rows.len(),
            events.len() + 1,
            "a row per event and a header:\n{csv}"
        );
        let width = rows[0].len();
        for (row, ev) in rows[1..].iter().zip(&events) {
            assert_eq!(row.len(), width, "{:?} broke the columns", ev.data);
            let (kind, data, module) = (&row[1], &row[2], &row[3]);
            assert_eq!(kind, &ev.event_type);
            // A spreadsheet runs a cell that starts with one of these as a
            // formula. The export must not hand it one.
            for cell in [data, module] {
                assert!(
                    !cell.starts_with(['=', '@', '\t', '\r']),
                    "{:?} is exported as a formula: {cell:?}",
                    ev.data
                );
                if cell.starts_with(['+', '-']) {
                    assert!(
                        cell.chars()
                            .all(|c| c.is_ascii_digit() || "+-.() ".contains(c)),
                        "{:?} is exported as a formula: {cell:?}",
                        ev.data
                    );
                }
            }
            // Apart from that guard (a leading apostrophe), the data is whole.
            let plain = data.strip_prefix('\'').unwrap_or(data);
            assert!(
                data == &ev.data || plain == ev.data,
                "{:?} came back as {data:?}",
                ev.data
            );
        }
    }
}

#[test]
fn json_and_sarif_exports_are_valid_json_that_keeps_the_data() {
    let mut r = rng(9);
    for _ in 0..cases() / 3 {
        let scan = Uuid::new_v4();
        let events = hostile_events(&mut r, scan);
        let rec = scan_record(scan, "example.com");
        let doc: serde_json::Value =
            serde_json::from_str(&render(Format::Json, &rec, &events, &[])).expect("valid JSON");
        let back = doc["events"].as_array().unwrap();
        assert_eq!(back.len(), events.len());
        for (j, ev) in back.iter().zip(&events) {
            assert_eq!(j["data"].as_str().unwrap(), ev.data);
            assert_eq!(j["module"].as_str().unwrap(), ev.module);
        }
        let sarif: serde_json::Value =
            serde_json::from_str(&render(Format::Sarif, &rec, &events, &[])).expect("valid SARIF");
        assert_eq!(sarif["version"], "2.1.0");
    }
}

/// True if `text` is free of characters XML 1.0 does not allow at all.
fn xml_chars_ok(text: &str) -> Option<char> {
    text.chars().find(|&c| {
        !(c == '\t'
            || c == '\n'
            || c == '\r'
            || ('\u{20}'..='\u{d7ff}').contains(&c)
            || ('\u{e000}'..='\u{fffd}').contains(&c)
            || c >= '\u{10000}')
    })
}

#[test]
fn gexf_is_well_formed_whatever_the_data() {
    let mut r = rng(10);
    for _ in 0..cases() / 3 {
        let scan = Uuid::new_v4();
        let events = hostile_events(&mut r, scan);
        let xml = render(
            Format::Gexf,
            &scan_record(scan, "ex<am>&\"ple.com"),
            &events,
            &[],
        );
        if let Some(bad) = xml_chars_ok(&xml) {
            panic!(
                "GEXF contains U+{:04X}, which XML does not allow",
                bad as u32
            );
        }
        // Every & starts an entity, and no attribute value holds a raw < or ".
        let mut rest = xml.as_str();
        while let Some(at) = rest.find('&') {
            let tail = &rest[at..];
            assert!(
                ["&amp;", "&lt;", "&gt;", "&quot;", "&apos;", "&#"]
                    .iter()
                    .any(|e| tail.starts_with(e)),
                "a bare & in the GEXF: {:?}",
                &tail[..tail.len().min(40)]
            );
            rest = &tail[1..];
        }
        let mut nodes = 0;
        for tag in xml.split('<').skip(1) {
            let tag = tag.split('>').next().unwrap();
            // Attribute values are double-quoted, so quotes come in pairs.
            assert_eq!(
                tag.matches('"').count() % 2,
                0,
                "unbalanced quotes in <{tag}>"
            );
            if tag.starts_with("node ") {
                nodes += 1;
            }
        }
        assert_eq!(nodes, events.len(), "a node per event");
        assert!(xml.trim_end().ends_with("</gexf>"));
    }
}
