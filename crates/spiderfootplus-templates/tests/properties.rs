//! Property tests for template files, which users write and import from
//! public sets: a damaged file is refused with a reason or runs, and never
//! panics; a template that parses survives being written out and read back.
//!
//! Inputs come from a seeded generator, so a failure is repeatable. Set
//! `SFP_PROPTEST_CASES` to run more.

use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use spiderfootplus_core::http::HttpClient;
use spiderfootplus_core::GlobalConfig;
use spiderfootplus_templates::dsl::{self, Value};
use spiderfootplus_templates::import::convert;
use spiderfootplus_templates::{parse, run};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn cases() -> usize {
    std::env::var("SFP_PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4000)
}

fn template_files() -> Vec<(String, String)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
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
    v.extend(
        SAMPLES
            .iter()
            .enumerate()
            .map(|(i, src)| (format!("sample-{i}"), src.to_string())),
    );
    v
}

/// Templates in the shape public sets use, so the damage below also lands on
/// expressions, raw requests, variables and extractors; the bundled
/// templates have none of those.
const SAMPLES: &[&str] = &[
    r#"id: sample-version
info:
  name: Product older than 2.4.7
  severity: medium
  tags: cve,tech
variables:
  product: Product
  marker: "{{to_lower(product)}}"
http:
  - raw:
      - |
        GET /{{marker}}/version HTTP/1.1
        Host: {{Hostname}}
        Accept: application/json
    matchers-condition: and
    matchers:
      - type: dsl
        dsl:
          - 'status_code == 200 && contains(to_lower(body), marker)'
          - 'compare_versions(version, "< 2.4.7")'
        condition: and
      - type: word
        part: content_type
        words: ["json"]
        negative: true
    extractors:
      - type: regex
        name: version
        group: 1
        regex: ['version ([0-9.]+)']
"#,
    r#"id: sample-chain
info:
  name: Two requests compared
  severity: low
  tags: [misconfig]
http:
  - method: GET
    path:
      - "{{BaseURL}}/a"
      - "{{BaseURL}}/b?h={{Host}}&p={{Port}}"
    redirects: true
    stop-at-first-match: true
    matchers:
      - type: dsl
        dsl: ['status_code_1 == 200 && len(body_2) > 0 && !contains(all_headers_1, "X-Frame-Options")']
      - type: size
        part: body_1
        size: [1, 2, 3]
    extractors:
      - type: kval
        name: server
        kval: [server]
      - type: dsl
        dsl: ['concat(Scheme, "://", Hostname)']
"#,
    r#"id: sample-token
info:
  name: A token carried to a second request
  severity: info
stop-at-first-match: true
http:
  - path: ["/"]
    extractors:
      - type: regex
        name: build
        internal: true
        group: 1
        regex: ['\(build (\d+)\)']
  - method: POST
    path: ["/api?build={{build}}"]
    headers:
      X-Build: "{{build}}"
    body: '{"build":"{{url_encode(build)}}"}'
    matchers:
      - type: word
        encoding: hex
        words: ["737761676765"]
      - type: regex
        part: header
        regex: ['(?i)server: \S+']
"#,
];

fn junk(r: &mut StdRng, max: usize) -> String {
    const PIECES: &[&str] = &[
        "a",
        "0",
        " ",
        "  ",
        "\t",
        ":",
        ": ",
        "- ",
        "-",
        "[",
        "]",
        "{",
        "}",
        ",",
        "\"",
        "'",
        "|",
        ">",
        "&",
        "*",
        "!",
        "%",
        "@",
        "#",
        "?",
        "\\",
        "(",
        ")",
        "(?",
        "+",
        "{{",
        "}}",
        "~",
        "null",
        "true",
        "1e999",
        "-1",
        "99999999999999999999",
        "\u{0}",
        "\u{feff}",
        "é",
        "🕷",
        "type",
        "regex",
        "words",
        "status",
        "path",
        "matchers",
        "http",
        "id",
        "info",
        "&a",
        "*a",
        "<<",
        "---",
        "...",
        "dsl",
        "raw:",
        "body_1",
        "status_code",
        "contains(",
        "==",
        "&&",
        "{{Host}}",
        "GET /",
        "\n",
        "\n  ",
    ];
    (0..r.gen_range(0..=max))
        .map(|_| *PIECES.choose(r).unwrap())
        .collect()
}

/// `src` with one small random edit.
fn mutate(r: &mut StdRng, src: &str) -> String {
    let mut lines: Vec<String> = src.lines().map(str::to_string).collect();
    if lines.is_empty() {
        return junk(r, 8);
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
        3 => lines[at] = junk(r, 8),
        4 => {
            let trimmed = lines[at].trim_start().to_string();
            lines[at] = format!("{}{trimmed}", " ".repeat(r.gen_range(0..10)));
        }
        5 => {
            let chars: Vec<char> = lines[at].chars().collect();
            let cut = r.gen_range(0..=chars.len());
            lines[at] = chars[..cut].iter().collect::<String>() + &junk(r, 3);
        }
        _ => {
            let mut chars: Vec<char> = lines[at].chars().collect();
            let pos = r.gen_range(0..=chars.len());
            for (i, c) in junk(r, 3).chars().enumerate() {
                chars.insert((pos + i).min(chars.len()), c);
            }
            lines[at] = chars.into_iter().collect();
        }
    }
    lines.join("\n")
}

#[test]
fn a_damaged_template_is_refused_with_a_reason_or_parses() {
    let files = template_files();
    assert!(files.len() >= 50);
    let mut r = StdRng::seed_from_u64(11);
    let per_file = (cases() / files.len()).max(10);
    let (mut accepted, mut refused) = (0usize, 0usize);
    for (name, src) in &files {
        parse(src).unwrap_or_else(|e| panic!("{name}: {e}"));
        // The importer holds third-party sets to one more rule: no tag that
        // names an attack. A bundled check may carry one for what the
        // exposure leads to; nothing else may stop it importing.
        if let Err(why) = convert(src) {
            assert!(
                why.contains("may only observe"),
                "{name} does not import: {why}"
            );
        }
        for _ in 0..per_file {
            let mut damaged = mutate(&mut r, src);
            while r.gen_bool(0.3) {
                damaged = mutate(&mut r, &damaged);
            }
            match parse(&damaged) {
                Ok(_) => accepted += 1,
                Err(why) => {
                    refused += 1;
                    assert!(!why.trim().is_empty(), "{name}: refused without a reason");
                }
            }
            // The importer is stricter; it must still give a reason.
            if let Err(why) = convert(&damaged) {
                assert!(
                    !why.trim().is_empty(),
                    "{name}: import refused without a reason"
                );
            }
        }
    }
    // Both outcomes are exercised, or the edits are not doing their job.
    assert!(
        accepted > 100 && refused > 100,
        "{accepted} accepted, {refused} refused"
    );
    for _ in 0..cases() / 4 {
        let text = junk(&mut r, 40);
        let _ = parse(&text);
        let _ = convert(&text);
    }
}

#[test]
fn a_template_survives_being_written_out_and_read_back() {
    let mut r = StdRng::seed_from_u64(12);
    let files = template_files();
    let mut checked = 0;
    for (name, src) in &files {
        let mut variants = vec![src.clone()];
        for _ in 0..20 {
            variants.push(mutate(&mut r, src));
        }
        for v in variants {
            let Ok(t) = parse(&v) else { continue };
            let yaml =
                spiderfootplus_core::yaml::to_string(&t).unwrap_or_else(|e| panic!("{name}: {e}"));
            let back = parse(&yaml).unwrap_or_else(|e| panic!("{name}: written form: {e}\n{yaml}"));
            assert_eq!(
                serde_json::to_value(&t).unwrap(),
                serde_json::to_value(&back).unwrap(),
                "{name}: changed by a round trip"
            );
            checked += 1;
        }
    }
    assert!(checked > files.len());
}

/// A random expression: mostly well-formed pieces, in no particular order.
fn expression(r: &mut StdRng) -> String {
    const PIECES: &[&str] = &[
        "status_code",
        "body",
        "all_headers",
        "content_length",
        "missing",
        "body_1",
        " == ",
        " != ",
        " && ",
        " || ",
        " < ",
        " >= ",
        " =~ ",
        " !~ ",
        " + ",
        " - ",
        " * ",
        " / ",
        " % ",
        "!",
        "-",
        "(",
        ")",
        ",",
        "200",
        "0",
        "1.5",
        "true",
        "false",
        "\"a\"",
        "'Index of'",
        "'('",
        "'[0-9'",
        "`x`",
        "\"",
        "'",
        "contains(",
        "len(",
        "to_lower(",
        "regex(",
        "replace(",
        "replace_regex(",
        "compare_versions(",
        "base64_decode(",
        "hex_decode(",
        "url_decode(",
        "to_number(",
        "trim(",
        "concat(",
        "join(",
        "md5(",
        "rand_base(",
        "é",
        "\u{0}",
        "%zz",
        "#",
    ];
    (0..r.gen_range(1..=14))
        .map(|_| *PIECES.choose(r).unwrap())
        .collect()
}

#[test]
fn an_expression_is_refused_with_a_reason_or_evaluates_and_never_panics() {
    let vars = |name: &str| -> Option<Value> {
        Some(match name {
            "status_code" => Value::Num(200.0),
            "content_length" => Value::Num(31.0),
            "body" | "body_1" => Value::Str("<title>Index of /</title> v1.2.3 \u{e9}%".into()),
            "all_headers" => Value::Str("Server: t\nContent-Type: text/html".into()),
            _ => return None,
        })
    };
    let mut r = StdRng::seed_from_u64(14);
    let (mut compiled, mut refused, mut held) = (0usize, 0usize, 0usize);
    for _ in 0..cases() * 5 {
        let src = expression(&mut r);
        match dsl::compile(&src) {
            Err(why) => {
                refused += 1;
                assert!(!why.trim().is_empty(), "{src:?}: refused without a reason");
            }
            Ok(expr) => {
                compiled += 1;
                // Whatever it is, it has a value or a reason it has none.
                if let Err(why) = expr.eval(&vars) {
                    assert!(!why.trim().is_empty(), "{src:?}");
                }
                held += usize::from(expr.holds(&vars));
                for v in expr.variables() {
                    assert!(src.contains(v), "{src:?} does not read {v}");
                }
                // Evaluating twice gives the same answer.
                assert_eq!(expr.eval(&vars), expr.eval(&vars), "{src:?}");
            }
        }
    }
    assert!(
        compiled > 100 && refused > 100 && held > 10,
        "{compiled} compiled, {refused} refused, {held} held"
    );
}

/// A local server that answers every request with the same page.
async fn serve(body: &'static str) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let _ = s.read(&mut buf).await;
                let out = format!(
                    "HTTP/1.1 200 OK\r\nServer: t\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(out.as_bytes()).await;
            });
        }
    });
    base
}

#[tokio::test]
async fn a_damaged_template_that_still_parses_runs_without_panic() {
    // The body holds the words many templates look for, so matchers and
    // extractors are exercised on the damaged patterns too.
    let base = serve(
        "[core]\nrepositoryformatversion = 0\nAPP_KEY=x\nDB_PASSWORD=y\n<title>Index of /</title>\n\
         {\"swagger\": \"2.0\"} phpinfo() Grafana jenkins version 1.2.3 (build 9)\n",
    )
    .await;
    let http = HttpClient::new(&GlobalConfig {
        http_timeout_secs: 5,
        http_retries: 0,
        ..Default::default()
    })
    .unwrap();
    let mut r = StdRng::seed_from_u64(13);
    let files = template_files();
    let mut ran = 0;
    let want = (cases() / 20).max(100);
    while ran < want {
        let (name, src) = files.choose(&mut r).unwrap();
        let mut damaged = mutate(&mut r, src);
        if r.gen_bool(0.5) {
            damaged = mutate(&mut r, &damaged);
        }
        let Ok(t) = parse(&damaged) else { continue };
        // Only requests to the test server: a damaged path could name
        // another host.
        if t.requests
            .iter()
            .flat_map(|q| &q.path)
            .any(|p| p.contains("://"))
        {
            continue;
        }
        // Whatever the patterns became, running is a hit or no hit.
        for hit in run(&t, &base, &http).await {
            assert!(
                hit.matched_url.starts_with(&base),
                "{name}: {}",
                hit.matched_url
            );
        }
        ran += 1;
    }
}
