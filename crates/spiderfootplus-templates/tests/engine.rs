//! The template engine against a local HTTP server: what it sends, how
//! matchers and extractors read the answer, and that the bundled templates
//! are sound and stay quiet on sites that answer every path the same way.

use spiderfootplus_core::http::HttpClient;
use spiderfootplus_core::GlobalConfig;
use spiderfootplus_templates::{bundled, parse, run, Severity, Template};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A request as the server saw it.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    target: String,
    head: String,
    body: String,
}

/// What the server answers: status, extra header lines, body.
struct Answer {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: String,
}

fn answer(status: u16, body: impl Into<String>) -> Answer {
    Answer {
        status,
        headers: Vec::new(),
        body: body.into(),
    }
}

type Handler = dyn Fn(&Seen) -> Answer + Send + Sync;

/// A local server that answers each request with `handler`. Returns its base
/// URL and the requests it saw.
async fn serve(
    handler: impl Fn(&Seen) -> Answer + Send + Sync + 'static,
) -> (String, Arc<Mutex<Vec<Seen>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let handler: Arc<Handler> = Arc::new(handler);
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let (log, handler) = (log.clone(), handler.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                // Read the head, then as much body as Content-Length says.
                let (head, mut body) = loop {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..at]).into_owned();
                        break (head, buf[at + 4..].to_vec());
                    }
                };
                let want = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                while body.len() < want {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
                let mut first = head.lines().next().unwrap_or("").split_whitespace();
                let req = Seen {
                    method: first.next().unwrap_or("").to_string(),
                    target: first.next().unwrap_or("/").to_string(),
                    head: head.clone(),
                    body: String::from_utf8_lossy(&body).into_owned(),
                };
                let a = handler(&req);
                log.lock().unwrap().push(req);
                let mut out = format!(
                    "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                    a.status,
                    a.body.len()
                );
                for (k, v) in &a.headers {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str("\r\n");
                out.push_str(&a.body);
                let _ = s.write_all(out.as_bytes()).await;
            });
        }
    });
    (base, seen)
}

fn client() -> HttpClient {
    let cfg = GlobalConfig {
        http_timeout_secs: 5,
        http_retries: 0,
        ..Default::default()
    };
    HttpClient::new(&cfg).unwrap()
}

fn tpl(requests: &str) -> Template {
    let src = format!("id: t\ninfo:\n  name: Test\n  severity: high\nhttp:\n{requests}");
    parse(&src).unwrap_or_else(|e| panic!("{e}\n{src}"))
}

/// Does a template with these matchers fire on this answer?
async fn fires(matchers: &str, a: fn() -> Answer) -> bool {
    let (base, _) = serve(move |_| a()).await;
    let t = tpl(&format!("  - path: [\"/x\"]\n{matchers}"));
    !run(&t, &base, &client()).await.is_empty()
}

fn page() -> Answer {
    Answer {
        status: 200,
        headers: vec![
            ("Server", "TestServer/1.2".into()),
            ("X-Powered-By", "Express".into()),
        ],
        body: "<title>Admin Panel</title> version 4.5.6 build 77".into(),
    }
}

// ---- what is sent ---------------------------------------------------------

#[tokio::test]
async fn the_request_is_sent_as_written() {
    let (base, seen) = serve(|_| answer(200, "ok")).await;
    let t = tpl(r#"  - method: POST
    path: ["/graphql", "{{BaseURL}}/api/graphql", "plain"]
    headers:
      Content-Type: application/json
      X-Probe: "1"
    body: '{"query":"{__typename}"}'
    matchers:
      - type: status
        status: [200]
"#);
    let hits = run(&t, &base, &client()).await;
    assert_eq!(hits.len(), 3);
    let seen = seen.lock().unwrap().clone();
    let targets: Vec<_> = seen.iter().map(|s| s.target.as_str()).collect();
    assert_eq!(targets, ["/graphql", "/api/graphql", "/plain"]);
    for s in &seen {
        assert_eq!(s.method, "POST");
        assert_eq!(s.body, r#"{"query":"{__typename}"}"#);
        let head = s.head.to_lowercase();
        assert!(head.contains("content-type: application/json"), "{head}");
        assert!(head.contains("x-probe: 1"), "{head}");
    }
    assert_eq!(hits[0].template_id, "t");
    assert_eq!(hits[0].name, "Test");
    assert_eq!(hits[0].severity, Severity::High);
    assert_eq!(hits[1].matched_url, format!("{base}/api/graphql"));
}

#[tokio::test]
async fn the_method_defaults_to_get_and_a_trailing_slash_on_the_base_is_dropped() {
    let (base, seen) = serve(|_| answer(200, "ok")).await;
    let t = tpl("  - path: [\"/a\"]\n    matchers:\n      - type: status\n        status: [200]\n");
    assert_eq!(run(&t, &format!("{base}/"), &client()).await.len(), 1);
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0].method, "GET");
    assert_eq!(seen[0].target, "/a");
}

#[tokio::test]
async fn stop_at_first_match_skips_the_remaining_paths() {
    let (base, seen) = serve(|r| answer(if r.target == "/a" { 404 } else { 200 }, "")).await;
    let paths = "  - path: [\"/a\", \"/b\", \"/c\"]\n";
    let matcher = "    matchers:\n      - type: status\n        status: [200]\n";
    let t = tpl(&format!("{paths}    stop-at-first-match: true\n{matcher}"));
    let hits = run(&t, &base, &client()).await;
    assert_eq!(hits.len(), 1);
    assert!(hits[0].matched_url.ends_with("/b"));
    assert_eq!(seen.lock().unwrap().len(), 2, "/c is not requested");

    // Without it, every path that fires is a hit.
    seen.lock().unwrap().clear();
    let t = tpl(&format!("{paths}{matcher}"));
    assert_eq!(run(&t, &base, &client()).await.len(), 2);
    assert_eq!(seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn a_host_that_does_not_answer_is_no_hit_and_no_error() {
    // Bind, note the port, and close it again: nothing listens there.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    drop(l);
    let t = tpl(
        "  - path: [\"/a\", \"/b\"]\n    matchers:\n      - type: status\n        status: [200]\n",
    );
    assert!(run(&t, &base, &client()).await.is_empty());
}

#[tokio::test]
async fn a_template_with_several_requests_runs_each() {
    let (base, _) = serve(|r| answer(200, if r.target == "/one" { "alpha" } else { "beta" })).await;
    let t = tpl(r#"  - path: ["/one"]
    matchers:
      - type: word
        words: ["alpha"]
  - path: ["/two"]
    matchers:
      - type: word
        words: ["alpha"]
  - path: ["/three"]
    matchers:
      - type: word
        words: ["beta"]
"#);
    let hits = run(&t, &base, &client()).await;
    let urls: Vec<_> = hits.iter().map(|h| h.matched_url.clone()).collect();
    assert_eq!(urls, [format!("{base}/one"), format!("{base}/three")]);
}

// ---- matchers -------------------------------------------------------------

#[tokio::test]
async fn a_request_without_matchers_never_fires() {
    assert!(!fires("", page).await);
}

#[tokio::test]
async fn status_matchers_take_any_listed_code() {
    let m =
        |codes: &str| format!("    matchers:\n      - type: status\n        status: [{codes}]\n");
    assert!(fires(&m("200"), page).await);
    assert!(fires(&m("301, 200"), page).await);
    assert!(!fires(&m("404, 500"), page).await);
}

#[tokio::test]
async fn word_matchers_read_the_part_they_name() {
    let m = |part: &str, word: &str| {
        format!("    matchers:\n      - type: word\n        part: {part}\n        words: [\"{word}\"]\n")
    };
    assert!(fires(&m("body", "Admin Panel"), page).await);
    assert!(!fires(&m("body", "TestServer"), page).await);
    assert!(fires(&m("header", "TestServer"), page).await);
    assert!(!fires(&m("header", "Admin Panel"), page).await);
    // `all` is the status line, the headers and the body together.
    assert!(fires(&m("all", "TestServer"), page).await);
    assert!(fires(&m("all", "Admin Panel"), page).await);
    // The body is the default.
    let default = "    matchers:\n      - type: word\n        words: [\"Admin Panel\"]\n";
    assert!(fires(default, page).await);
}

#[tokio::test]
async fn words_are_case_sensitive_unless_asked() {
    let m = |extra: &str| {
        format!("    matchers:\n      - type: word\n        words: [\"admin panel\"]\n{extra}")
    };
    assert!(!fires(&m(""), page).await);
    assert!(fires(&m("        case_insensitive: true\n"), page).await);
}

#[tokio::test]
async fn words_and_regexes_combine_with_and_or_or() {
    let words = |cond: &str| {
        format!("    matchers:\n      - type: word\n        words: [\"Admin Panel\", \"absent\"]\n        condition: {cond}\n")
    };
    assert!(fires(&words("or"), page).await);
    assert!(!fires(&words("and"), page).await);
    let regex = |cond: &str| {
        format!("    matchers:\n      - type: regex\n        regex: ['version \\d+\\.\\d+', 'absent\\d']\n        condition: {cond}\n")
    };
    assert!(fires(&regex("or"), page).await);
    assert!(!fires(&regex("and"), page).await);
}

#[tokio::test]
async fn matchers_combine_with_and_or_or() {
    let m = |cond: &str| {
        format!(
            "{cond}    matchers:\n      - type: status\n        status: [200]\n      - type: word\n        words: [\"absent\"]\n"
        )
    };
    // The default is `or`.
    assert!(fires(&m(""), page).await);
    assert!(fires(&m("    matchers-condition: or\n"), page).await);
    assert!(!fires(&m("    matchers-condition: and\n"), page).await);
}

#[tokio::test]
async fn a_negative_matcher_fires_when_its_test_fails() {
    let m = |word: &str| {
        format!(
            "    matchers-condition: and\n    matchers:\n      - type: status\n        status: [200]\n      - type: word\n        words: [\"{word}\"]\n        negative: true\n"
        )
    };
    assert!(fires(&m("Access denied"), page).await);
    assert!(!fires(&m("Admin Panel"), page).await);
}

#[tokio::test]
async fn regex_matchers_search_the_part() {
    let m = |pat: &str, extra: &str| {
        format!("    matchers:\n      - type: regex\n        regex: ['{pat}']\n{extra}")
    };
    assert!(fires(&m(r"build \d{2}$", ""), page).await);
    assert!(!fires(&m(r"^version", ""), page).await);
    assert!(!fires(&m("ADMIN PANEL", ""), page).await);
    assert!(fires(&m("ADMIN PANEL", "        case_insensitive: true\n"), page).await);
    assert!(
        fires(
            &m(r"(?i)x-powered-by: express", "        part: header\n"),
            page
        )
        .await
    );
}

// ---- extractors -----------------------------------------------------------

#[tokio::test]
async fn extractors_pull_named_values_from_a_hit() {
    let (base, _) = serve(|_| page()).await;
    let t = tpl(r#"  - path: ["/x"]
    matchers:
      - type: status
        status: [200]
    extractors:
      - type: regex
        name: version
        regex: ['version (\d+\.\d+\.\d+)']
        group: 1
      - type: regex
        regex: ['build \d+']
      - type: regex
        name: server
        part: header
        regex: ['(?i)server: (\S+)']
        group: 1
      - type: regex
        name: nothing
        regex: ['absent']
"#);
    let hits = run(&t, &base, &client()).await;
    let got = &hits[0].extracted;
    assert_eq!(got["version"], ["4.5.6"]);
    // An unnamed extractor is named after its position.
    assert_eq!(got["match1"], ["build 77"]);
    assert_eq!(got["server"], ["TestServer/1.2"]);
    assert!(!got.contains_key("nothing"));
}

#[tokio::test]
async fn nothing_is_extracted_when_the_matchers_do_not_fire() {
    let (base, _) = serve(|_| page()).await;
    let t = tpl(r#"  - path: ["/x"]
    matchers:
      - type: status
        status: [500]
    extractors:
      - type: regex
        regex: ['version \S+']
"#);
    assert!(run(&t, &base, &client()).await.is_empty());
}

/// A JSON answer read by path: named values, every element of a list, a
/// value kept for the next request, and an answer that is not JSON.
#[tokio::test]
async fn json_extractors_read_paths_out_of_a_json_answer() {
    let (base, seen) = serve(|req| match req.target.as_str() {
        "/api/status" => answer(
            200,
            r#" {"build": {"version": "2.4.1", "commit": null},
                 "modules": [{"name": "auth", "on": true}, {"name": "billing", "on": false}],
                 "node": 7} "#,
        ),
        "/api/nodes/7" => answer(200, r#"{"role": "primary"}"#),
        _ => answer(200, "<html>not json</html>"),
    })
    .await;
    let t = tpl(r#"  - path: ["/api/status"]
    matchers:
      - type: status
        status: [200]
    extractors:
      - type: json
        name: version
        json: ['.build.version']
      - type: json
        name: modules
        json: ['.modules[] | .name', '.modules[0].on']
      - type: json
        name: node
        internal: true
        json: ['.node']
      - type: json
        name: commit
        json: ['.build.commit', '.missing.deeper']
  - path: ["/api/nodes/{{node}}"]
    matchers:
      - type: dsl
        dsl: ['compare_versions(version, "< 2.5.0")']
    extractors:
      - type: json
        name: role
        json: ['.role']
  - path: ["/page"]
    matchers:
      - type: status
        status: [200]
    extractors:
      - type: json
        name: nothing
        json: ['.a']
"#);
    let hits = run(&t, &base, &client()).await;
    assert_eq!(hits.len(), 3, "{hits:?}");
    let first = &hits[0].extracted;
    assert_eq!(first["version"], ["2.4.1"]);
    assert_eq!(first["modules"], ["auth", "billing", "true"]);
    // Kept for the next request, not reported; null and absent give nothing.
    assert!(!first.contains_key("node") && !first.contains_key("commit"));
    assert_eq!(hits[1].extracted["role"], ["primary"]);
    assert!(hits[2].extracted.is_empty());
    let targets: Vec<String> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.target.clone())
        .collect();
    assert_eq!(targets, ["/api/status", "/api/nodes/7", "/page"]);
}

// ---- expressions ----------------------------------------------------------

#[tokio::test]
async fn expression_matchers_read_the_status_the_body_and_the_headers() {
    let m = |exprs: &[&str], extra: &str| {
        let list: String = exprs
            .iter()
            .map(|e| format!("          - '{e}'\n"))
            .collect();
        format!("    matchers:\n      - type: dsl\n        dsl:\n{list}{extra}")
    };
    for expr in [
        r#"status_code == 200 && contains(body, "Admin Panel")"#,
        r#"contains(to_lower(all_headers), "x-powered-by: express")"#,
        r#"contains(server, "TestServer") && x_powered_by == "Express""#,
        r#"len(body) == 49 && content_length == 49"#,
        r#"regex("version [0-9.]+", body) && !contains(body, "Access denied")"#,
        r#"compare_versions(trim_prefix(server, "TestServer/"), ">= 1.0", "< 1.3")"#,
        r#"contains(raw, "TestServer") && contains(response, "Admin Panel")"#,
        r#"Host == "127.0.0.1" && starts_with(BaseURL, "http://127.0.0.1:")"#,
    ] {
        assert!(fires(&m(&[expr], ""), page).await, "{expr}");
    }
    for expr in [
        r#"status_code == 404"#,
        r#"contains(body, "Access denied")"#,
        r#"compare_versions(trim_prefix(server, "TestServer/"), "< 1.2")"#,
        // A header the answer does not have: not a match, in either sense.
        r#"contains(x_absent, "x")"#,
        r#"!contains(x_absent, "x")"#,
    ] {
        assert!(!fires(&m(&[expr], ""), page).await, "{expr}");
    }
    // Several expressions combine with `condition`, `or` by default.
    let pair = ["status_code == 200", "status_code == 500"];
    assert!(fires(&m(&pair, ""), page).await);
    assert!(!fires(&m(&pair, "        condition: and\n"), page).await);
    // `negative` inverts an expression that could be decided.
    assert!(
        fires(
            &m(&["status_code == 500"], "        negative: true\n"),
            page
        )
        .await
    );
    assert!(
        !fires(
            &m(&["status_code == 200"], "        negative: true\n"),
            page
        )
        .await
    );
}

#[tokio::test]
async fn size_matchers_and_named_header_parts() {
    assert!(
        fires(
            "    matchers:\n      - type: size\n        size: [49]\n",
            page
        )
        .await
    );
    assert!(
        !fires(
            "    matchers:\n      - type: size\n        size: [48, 50]\n",
            page
        )
        .await
    );
    let header = |part: &str, word: &str, extra: &str| {
        format!("    matchers:\n      - type: word\n        part: {part}\n        words: [\"{word}\"]\n{extra}")
    };
    assert!(fires(&header("server", "TestServer", ""), page).await);
    assert!(fires(&header("x_powered_by", "Express", ""), page).await);
    assert!(!fires(&header("server", "Express", ""), page).await);
    // A part the answer does not have never matches, negative or not.
    assert!(!fires(&header("x_absent", "x", ""), page).await);
    assert!(!fires(&header("x_absent", "x", "        negative: true\n"), page).await);
    // Words written as hex.
    let hex = "    matchers:\n      - type: word\n        encoding: hex\n        words: [\"41646d696e\"]\n";
    assert!(fires(hex, page).await);
}

#[tokio::test]
async fn a_hit_names_the_matchers_that_passed() {
    let (base, _) = serve(|_| page()).await;
    let t = tpl(r#"  - path: ["/x"]
    matchers:
      - type: word
        name: express
        part: header
        words: ["Express"]
      - type: word
        name: django
        words: ["csrfmiddlewaretoken"]
      - type: dsl
        name: admin
        dsl: ['contains(body, "Admin")']
      - type: status
        status: [200]
"#);
    let hits = run(&t, &base, &client()).await;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].matchers, ["express", "admin"]);
}

// ---- raw requests, placeholders and redirects -----------------------------

#[tokio::test]
async fn a_raw_request_is_sent_through_the_client() {
    let (base, seen) = serve(|_| answer(200, "ok")).await;
    let t = tpl(r#"  - raw:
      - |
        POST /api/v1/query?debug=1 HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/json
        X-Origin: {{RootURL}}
        Content-Length: 999

        {"host":"{{Host}}","port":{{Port}}}
      - |
        GET {{BaseURL}}/second HTTP/1.1
        Host: {{Hostname}}
    matchers:
      - type: status
        status: [200]
"#);
    let hits = run(&t, &base, &client()).await;
    assert_eq!(hits.len(), 2);
    let seen = seen.lock().unwrap().clone();
    let port = base.rsplit(':').next().unwrap();
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].target, "/api/v1/query?debug=1");
    assert_eq!(
        seen[0].body,
        format!(r#"{{"host":"127.0.0.1","port":{port}}}"#)
    );
    let head = seen[0].head.to_lowercase();
    assert!(head.contains("content-type: application/json"), "{head}");
    assert!(head.contains(&format!("x-origin: {base}")), "{head}");
    // The client writes the Host and the length, not the template.
    assert!(head.contains(&format!("host: 127.0.0.1:{port}")), "{head}");
    assert!(!head.contains("content-length: 999"), "{head}");
    assert_eq!(
        (seen[1].method.as_str(), seen[1].target.as_str()),
        ("GET", "/second")
    );
    assert_eq!(seen[1].body, "");
}

#[tokio::test]
async fn hostname_is_the_host_and_port_not_the_whole_url() {
    let (base, seen) = serve(|_| answer(200, "ok")).await;
    let t = tpl(
        r#"  - path: ["{{BaseURL}}/a?h={{Hostname}}&s={{Scheme}}&p={{Path}}"]
    headers:
      X-Forwarded-Host: "{{Host}}"
    matchers:
      - type: status
        status: [200]
"#,
    );
    assert_eq!(run(&t, &base, &client()).await.len(), 1);
    let seen = seen.lock().unwrap();
    let hostname = base.trim_start_matches("http://");
    assert_eq!(seen[0].target, format!("/a?h={hostname}&s=http&p="));
    assert!(seen[0]
        .head
        .to_lowercase()
        .contains("x-forwarded-host: 127.0.0.1"));
}

/// `/old` redirects to `/new`, which holds the page.
fn moved(r: &Seen) -> Answer {
    match r.target.as_str() {
        "/old" => Answer {
            status: 302,
            headers: vec![("Location", "/new".into())],
            body: "moved".into(),
        },
        "/new" => answer(200, "the new page"),
        _ => answer(404, ""),
    }
}

#[tokio::test]
async fn a_redirect_is_the_answer_unless_the_template_follows_it() {
    let m = "    matchers-condition: and\n    matchers:\n      - type: status\n        status: [302]\n      - type: word\n        part: location\n        words: [\"/new\"]\n";
    let (base, seen) = serve(moved).await;
    // By default the matchers see the redirect itself.
    let t = tpl(&format!("  - path: [\"/old\"]\n{m}"));
    let hits = run(&t, &base, &client()).await;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].matched_url, format!("{base}/old"));
    assert_eq!(seen.lock().unwrap().len(), 1, "/new is not requested");
    let t = tpl(&format!("  - path: [\"/old\"]\n    redirects: false\n{m}"));
    assert_eq!(run(&t, &base, &client()).await.len(), 1);

    // With `redirects: true` they see where it led.
    seen.lock().unwrap().clear();
    let t = tpl(&format!("  - path: [\"/old\"]\n    redirects: true\n{m}"));
    assert!(run(&t, &base, &client()).await.is_empty());
    let followed = "    redirects: true\n    matchers:\n      - type: word\n        words: [\"the new page\"]\n";
    let t = tpl(&format!("  - path: [\"/old\"]\n{followed}"));
    let hits = run(&t, &base, &client()).await;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].matched_url, format!("{base}/new"));
    let targets: Vec<_> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.target.clone())
        .collect();
    assert_eq!(targets, ["/old", "/new", "/old", "/new"]);
}

#[tokio::test]
async fn a_request_never_leaves_the_scan_target() {
    let (base, seen) = serve(|_| answer(200, "ok")).await;
    let (other, seen_other) = serve(|_| answer(200, "ok")).await;
    // A template built in code, as nothing that names another host parses.
    let mut t =
        tpl("  - path: [\"/here\"]\n    matchers:\n      - type: status\n        status: [200]\n");
    t.requests[0].path = vec![
        format!("{other}/elsewhere"),
        "/here".into(),
        format!(
            "{{{{Scheme}}}}://{}/built",
            other.trim_start_matches("http://")
        ),
    ];
    t.requests[0].raw = vec![format!("GET {other}/raw HTTP/1.1\nHost: x\n")];
    let hits = run(&t, &base, &client()).await;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].matched_url, format!("{base}/here"));
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(seen_other.lock().unwrap().is_empty());
    // Nor is a method sent that would change the remote side.
    t.requests[0].path = vec!["/here".into()];
    t.requests[0].raw = vec!["DELETE /here HTTP/1.1\nHost: x\n".into()];
    t.requests[0].method = "PUT".into();
    seen.lock().unwrap().clear();
    assert!(run(&t, &base, &client()).await.is_empty());
    assert!(seen.lock().unwrap().is_empty());
}

// ---- several requests -----------------------------------------------------

/// A product that shows its version on one page and its build on another.
fn product(r: &Seen) -> Answer {
    match r.target.as_str() {
        "/login" => Answer {
            status: 200,
            headers: vec![("X-Build", "b77".into())],
            body: "<input name=\"token\" value=\"t0k3n\"> Product 2.4.1".into(),
        },
        "/api/status?token=t0k3n" => answer(200, r#"{"ok":true,"edition":"community"}"#),
        "/api/status?token=" => answer(403, "no token"),
        _ => answer(404, "not found"),
    }
}

#[tokio::test]
async fn an_extract_feeds_the_next_request() {
    let (base, seen) = serve(product).await;
    let t = tpl(r#"  - path: ["/login"]
    extractors:
      - type: regex
        name: token
        internal: true
        group: 1
        regex: ['name="token" value="([a-z0-9]+)"']
      - type: regex
        name: version
        group: 1
        regex: ['Product ([0-9.]+)']
      - type: kval
        name: build
        kval: [x_build]
  - path: ["/api/status?token={{token}}"]
    matchers-condition: and
    matchers:
      - type: word
        words: ['"edition"']
      - type: dsl
        dsl: ['compare_versions(version, "< 2.5.0") && build == "b77"']
    extractors:
      - type: dsl
        name: summary
        dsl: ['concat(version, "/", build)']
"#);
    let hits = run(&t, &base, &client()).await;
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert_eq!(
        hits[0].matched_url,
        format!("{base}/api/status?token=t0k3n")
    );
    assert_eq!(hits[0].extracted["summary"], ["2.4.1/b77"]);
    // An internal extract is used, not reported.
    assert!(!hits[0].extracted.contains_key("token"));
    assert_eq!(seen.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_request_whose_placeholder_has_no_value_is_not_sent() {
    // The first page has no token here, so the second request has nothing
    // to put in its path.
    let (base, seen) = serve(|r| match r.target.as_str() {
        "/login" => answer(200, "sign in"),
        _ => answer(200, r#"{"edition":"community"}"#),
    })
    .await;
    let t = tpl(r#"  - path: ["/login"]
    extractors:
      - type: regex
        name: token
        internal: true
        group: 1
        regex: ['value="([a-z0-9]+)"']
  - path: ["/api/status?token={{token}}"]
    matchers:
      - type: word
        words: ['"edition"']
"#);
    assert!(run(&t, &base, &client()).await.is_empty());
    let targets: Vec<_> = seen
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.target.clone())
        .collect();
    assert_eq!(targets, ["/login"]);
}

#[tokio::test]
async fn matchers_can_compare_the_answers_to_several_requests() {
    let (base, seen) = serve(product).await;
    let block = |second: &str, matcher: &str| {
        tpl(&format!(
            "  - path: [\"/login\", \"{second}\"]\n    matchers:\n      - type: dsl\n        dsl: ['{matcher}']\n"
        ))
    };
    // Fires once, after the last request, with every answer in reach.
    let t = block(
        "/missing",
        r#"status_code_1 == 200 && status_code_2 == 404 && contains(body_1, "Product") && x_build_1 == "b77""#,
    );
    let hits = run(&t, &base, &client()).await;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].matched_url, format!("{base}/missing"));
    assert_eq!(seen.lock().unwrap().len(), 2);
    // The second answer does not fit: no hit.
    let t = block("/login", "status_code_1 == 200 && status_code_2 == 404");
    assert!(run(&t, &base, &client()).await.is_empty());
    // `req-condition` asks for the same without a numbered name.
    let t = tpl(r#"  - path: ["/login", "/missing"]
    req-condition: true
    matchers:
      - type: status
        status: [404]
"#);
    let hits = run(&t, &base, &client()).await;
    assert_eq!(hits.len(), 1, "one hit for the block, not one per path");
    // A numbered part of a word matcher.
    let t = tpl(r#"  - path: ["/login", "/missing"]
    matchers-condition: and
    matchers:
      - type: word
        part: body_1
        words: ["Product"]
      - type: word
        part: body_2
        words: ["not found"]
"#);
    assert_eq!(run(&t, &base, &client()).await.len(), 1);
}

#[tokio::test]
async fn when_matchers_need_every_answer_a_missing_one_is_no_hit() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    drop(l);
    let t = tpl(r#"  - path: ["/a", "/b"]
    matchers:
      - type: dsl
        dsl: ['status_code_1 != 200 || status_code_2 != 200']
"#);
    assert!(run(&t, &base, &client()).await.is_empty());
}

#[tokio::test]
async fn template_variables_fill_requests_and_expressions() {
    let (base, seen) = serve(|r| answer(200, format!("you asked for {}", r.target))).await;
    let src = r#"id: vars
info: { name: Vars, severity: info }
variables:
  product: Acme
  slug: "{{to_lower(product)}}-console"
  probe: "/{{slug}}/status"
stop-at-first-match: true
http:
  - path: ["{{probe}}?h={{md5(Host)}}"]
    matchers:
      - type: dsl
        dsl: ['contains(body, concat("/", slug, "/status")) && product == "Acme"']
  - path: ["/never"]
    matchers:
      - type: status
        status: [200]
"#;
    let t = parse(src).unwrap();
    let hits = run(&t, &base, &client()).await;
    assert_eq!(
        hits.len(),
        1,
        "the template stops at its first block that fires"
    );
    let seen = seen.lock().unwrap();
    assert_eq!(
        seen[0].target,
        "/acme-console/status?h=f528764d624db129b32c21fbca0cb8d6"
    );
    assert_eq!(seen.len(), 1);
}

// ---- the format -----------------------------------------------------------

#[test]
fn a_template_the_engine_cannot_run_in_full_is_refused_with_the_reason() {
    let with = |request: &str| format!("id: x\ninfo: {{ name: X }}\nhttp:\n{request}");
    let matcher = |m: &str| with(&format!("  - path: [\"/\"]\n    matchers:\n{m}"));
    for (src, want) in [
        // A pattern or expression that does not compile would never match.
        (matcher("      - type: regex\n        regex: ['(unclosed']\n"), "not a valid regular expression"),
        (matcher("      - type: dsl\n        dsl: ['status_code ==']\n"), "ends early"),
        (matcher("      - type: dsl\n        dsl: ['rand_int(1, 9) == 3']\n"), "function `rand_int` is not supported"),
        (matcher("      - type: word\n        encoding: hex\n        words: ['zz']\n"), "is not hex"),
        (matcher("      - type: word\n        encoding: base64\n        words: ['eA==']\n"), "encoding `base64` is not supported"),
        // A matcher with nothing to match fires on everything or on nothing.
        (matcher("      - type: word\n"), "needs `words`"),
        (matcher("      - type: word\n        words: ['']\n"), "empty word"),
        (matcher("      - type: regex\n"), "needs `regex`"),
        (matcher("      - type: status\n"), "needs `status`"),
        (matcher("      - type: dsl\n"), "needs `dsl`"),
        (matcher("      - type: size\n"), "needs `size`"),
        (matcher("      - type: word\n        words: [a]\n        condition: xor\n"), "`and` or `or`"),
        (matcher("      - type: word\n        words: [a]\n        part: 'the body'\n"), "not a part of a response"),
        // A field the engine does not know is not skipped over.
        (matcher("      - type: word\n        words: [a]\n        wrods: [b]\n"), "unknown field `wrods`"),
        (with("  - path: [\"/\"]\n    paylods: {}\n"), "unknown field `paylods`"),
        (with("  - path: [\"/\"]\n    matchers-condition: maybe\n"), "`and` or `or`"),
        ("id: x\ninfo: { name: X }\nhtpp: []\n".to_string(), "unknown field `htpp`"),
        // Templates observe.
        (with("  - method: DELETE\n    path: [\"/x\"]\n"), "method `DELETE` is not allowed"),
        (with("  - raw:\n      - \"PUT /x HTTP/1.1\\nHost: a\\n\"\n"), "method `PUT` is not allowed"),
        (with("  - raw: ['nonsense']\n"), "starts with a line like"),
        (with("  - path: [\"http://other.example/x\"]\n"), "names a host"),
        // A placeholder nothing fills in.
        (with("  - path: [\"/{{unknown}}\"]\n"), "uses `unknown`, which nothing sets"),
        (with("  - path: [\"/?q={{7*7}}\"]\n"), "nothing to fill in"),
        (with("  - path: [\"/\"]\n    body: '{{base64(}}'\n"), "ends early"),
        (with("  - path: [\"/\"]\n    headers:\n      X-A: '{{interactsh-url}}'\n"), "out-of-band"),
        ("id: x\ninfo: { name: X }\nvariables:\n  a: '{{b}}'\n  b: '{{a}}'\n".to_string(), "needs it back"),
        ("id: x\ninfo: { name: X }\nvariables:\n  Host: other\n".to_string(), "name of a built-in"),
        ("id: x\ninfo: { name: X }\nvariables:\n  a-b: c\n".to_string(), "is not a name"),
        // Extractors.
        (with("  - path: [\"/\"]\n    extractors:\n      - type: regex\n        regex: ['a(b)']\n        group: 2\n"), "has no group 2"),
        (with("  - path: [\"/\"]\n    extractors:\n      - type: kval\n"), "needs `kval`"),
        (with("  - path: [\"/\"]\n    extractors:\n      - type: xpath\n        xpath: ['/a']\n"), "unknown"),
        (with("  - path: [\"/\"]\n    extractors:\n      - type: json\n"), "needs `json`"),
        (with("  - path: [\"/\"]\n    extractors:\n      - type: json\n        json: ['.a | keys']\n"), "a json extractor reads a path"),
    ] {
        let err = parse(&src).expect_err(want);
        assert!(err.contains(want), "wanted {want:?}, got {err:?}\n{src}");
    }
}

#[test]
fn the_format_reads_what_public_templates_write() {
    let t = parse(
        r#"id: public-shape
info:
  name: Public shape
  author: someone,else
  severity: low
  description: |
    Two lines
    of text.
  reference: https://example.com/a
  tags: tech,panel , misc
  classification:
    cwe-id: CWE-200
  metadata:
    max-request: 2
http:
  - method: get
    path:
      - "{{BaseURL}}/"
    headers:
      X-Number: 1
      X-Flag: true
    matchers:
      - type: word
        words: [200, ok]
        case-insensitive: true
"#,
    )
    .unwrap();
    assert_eq!(t.info.tags, ["tech", "panel", "misc"]);
    assert_eq!(t.info.reference, ["https://example.com/a"]);
    assert_eq!(t.requests[0].headers["X-Number"], "1");
    assert_eq!(t.requests[0].headers["X-Flag"], "true");
    assert_eq!(t.requests[0].matchers[0].words, ["200", "ok"]);
    assert!(t.requests[0].matchers[0].case_insensitive);
    assert!(!t.requests[0].follow_redirects);
}

#[test]
fn a_template_that_is_not_one_is_refused_with_a_reason() {
    for (src, why) in [
        ("", "empty"),
        ("id: x", "no info"),
        ("info: { name: X }", "no id"),
        (
            "id: x\ninfo: { name: X, severity: catastrophic }",
            "unknown severity",
        ),
        (
            "id: x\ninfo: { name: X }\nhttp:\n  - path: [\"/\"]\n    matchers:\n      - type: telepathy\n",
            "unknown matcher type",
        ),
        ("id: [1, 2", "broken YAML"),
    ] {
        let err = parse(src).expect_err(why);
        assert!(!err.is_empty(), "{why}");
    }
    // `requests` is accepted as an older name for `http`, and severity
    // defaults to info.
    let t = parse("id: x\ninfo: { name: X }\nrequests:\n  - path: [\"/\"]\n").unwrap();
    assert_eq!(t.requests.len(), 1);
    assert_eq!(t.info.severity, Severity::Info);
    assert_eq!(t.requests[0].method, "GET");
}

#[test]
fn severities_map_to_event_types_and_risk_in_order() {
    let order = [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];
    assert!(order.windows(2).all(|w| w[0].risk() < w[1].risk()));
    assert_eq!(
        Severity::Critical.event_type(),
        "VULNERABILITY_CVE_CRITICAL"
    );
    assert_eq!(Severity::Info.event_type(), "VULNERABILITY_GENERAL");
    assert_eq!(Severity::Unknown.event_type(), "VULNERABILITY_GENERAL");
    let types = spiderfootplus_core::EventTypes::global();
    for s in order {
        assert!(types.get(s.event_type()).is_some(), "{:?}", s);
    }
}

// ---- the bundled templates ------------------------------------------------

fn template_files() -> Vec<(String, String)> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("yaml"))
        .map(|p| {
            (
                p.file_stem().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&p).unwrap(),
            )
        })
        .collect();
    v.sort();
    v
}

#[test]
fn every_bundled_template_is_sound() {
    let files = template_files();
    assert!(files.len() >= 50, "found {} template files", files.len());
    let mut ids = HashSet::new();
    for (stem, src) in &files {
        let t = parse(src).unwrap_or_else(|e| panic!("{stem}.yaml: {e}"));
        assert!(
            !t.id.is_empty()
                && t.id
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
            "{stem}.yaml: id {:?} is not a lowercase slug",
            t.id
        );
        assert!(ids.insert(t.id.clone()), "{stem}: duplicate id");
        assert!(!t.info.name.trim().is_empty(), "{stem}: no name");
        assert_ne!(t.info.severity, Severity::Unknown, "{stem}: no severity");
        assert!(!t.requests.is_empty(), "{stem}: no requests");
        for r in &t.requests {
            assert!(!r.path.is_empty(), "{stem}: a request without a path");
            assert!(!r.matchers.is_empty(), "{stem}: a request without matchers");
            // Detect-only: nothing that changes the remote side.
            assert!(
                matches!(r.method.to_uppercase().as_str(), "GET" | "HEAD" | "POST"),
                "{stem}: method {}",
                r.method
            );
            for p in &r.path {
                assert!(
                    p.starts_with('/') || p.starts_with("{{BaseURL}}"),
                    "{stem}: path {p:?} is not relative to the target"
                );
            }
            // An exposure check follows a redirect to where the file is.
            assert!(r.follow_redirects, "{stem}: redirects are not followed");
            for m in &r.matchers {
                assert!(
                    ["body", "header", "headers", "status", "all", "raw"]
                        .contains(&m.part.as_str()),
                    "{stem}: unknown part {:?}",
                    m.part
                );
                assert!(
                    ["and", "or"].contains(&m.condition.to_lowercase().as_str()),
                    "{stem}: condition {:?}",
                    m.condition
                );
                let empty = match m.kind {
                    spiderfootplus_templates::model::MatcherKind::Word => m.words.is_empty(),
                    spiderfootplus_templates::model::MatcherKind::Regex => m.regex.is_empty(),
                    spiderfootplus_templates::model::MatcherKind::Status => m.status.is_empty(),
                    spiderfootplus_templates::model::MatcherKind::Dsl => m.dsl.is_empty(),
                    spiderfootplus_templates::model::MatcherKind::Size => m.size.is_empty(),
                };
                assert!(!empty, "{stem}: a matcher with nothing to match");
                for w in &m.words {
                    assert!(!w.is_empty(), "{stem}: an empty word matches everything");
                }
                for p in &m.regex {
                    regex::Regex::new(p).unwrap_or_else(|e| panic!("{stem}: regex {p:?}: {e}"));
                }
            }
            for x in &r.extractors {
                for p in &x.regex {
                    let re = regex::Regex::new(p)
                        .unwrap_or_else(|e| panic!("{stem}: extractor {p:?}: {e}"));
                    assert!(
                        x.group < re.captures_len(),
                        "{stem}: extractor group {} of {p:?}",
                        x.group
                    );
                }
            }
        }
    }
    // The compiled-in set is the folder: none is dropped for failing to parse.
    let built: HashSet<String> = bundled().into_iter().map(|t| t.id).collect();
    assert_eq!(built, ids);
}

/// The bundled templates that fire against a server answering every request
/// with `handler`.
async fn firing(handler: impl Fn(&Seen) -> Answer + Send + Sync + 'static) -> Vec<String> {
    let (base, _) = serve(handler).await;
    let http = client();
    let mut fired = Vec::new();
    for t in bundled() {
        if !run(&t, &base, &http).await.is_empty() {
            fired.push(t.id);
        }
    }
    fired
}

/// A page that names the path it was asked for, as many error pages do.
fn echo(r: &Seen) -> String {
    format!(
        "<!doctype html><html><head><title>Example Site</title></head><body>\
         <h1>Welcome</h1><p>The page {} is not here. Try the <a href=\"/\">home page</a>.</p>\
         <script src=\"/static/app.js\"></script></body></html>",
        r.target
    )
}

#[tokio::test]
async fn bundled_templates_stay_quiet_on_a_site_that_answers_200_to_everything() {
    // A "soft 404": every path is a 200 with the same page. The most common
    // source of false positives in exposure checks.
    let fired = firing(|r| Answer {
        status: 200,
        headers: vec![("Content-Type", "text/html; charset=utf-8".into())],
        body: echo(r),
    })
    .await;
    assert!(fired.is_empty(), "fired on a catch-all page: {fired:?}");
}

#[tokio::test]
async fn bundled_templates_stay_quiet_on_error_pages() {
    for status in [401, 403, 404, 500, 503] {
        let fired = firing(move |r| answer(status, echo(r))).await;
        assert!(fired.is_empty(), "fired on a {status} page: {fired:?}");
    }
}

#[tokio::test]
async fn bundled_templates_stay_quiet_on_a_site_that_sends_everything_to_its_login() {
    let fired = firing(|r| {
        if r.target == "/signin" {
            return answer(
                200,
                "<html><title>Sign in</title><form><input name=user><input name=pass type=password></form></html>",
            );
        }
        Answer {
            status: 302,
            headers: vec![("Location", "/signin".into())],
            body: String::new(),
        }
    })
    .await;
    assert!(fired.is_empty(), "fired on a login redirect: {fired:?}");
}

#[tokio::test]
async fn bundled_templates_stay_quiet_on_an_empty_200_and_on_json_apis() {
    let fired = firing(|_| answer(200, "")).await;
    assert!(fired.is_empty(), "fired on an empty page: {fired:?}");
    let fired = firing(|r| Answer {
        status: 200,
        headers: vec![("Content-Type", "application/json".into())],
        body: format!(
            r#"{{"error":"not found","path":"{}","status":404}}"#,
            r.target
        ),
    })
    .await;
    assert!(fired.is_empty(), "fired on a JSON catch-all: {fired:?}");
}

#[tokio::test]
async fn bundled_templates_fire_on_the_real_thing() {
    // A few of the exposures, as the vulnerable server would answer.
    let fired = firing(|r| match r.target.as_str() {
        "/.git/config" => answer(
            200,
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = https://example.com/x.git\n",
        ),
        "/.env" => answer(200, "APP_ENV=production\nDB_PASSWORD=redacted\nAPP_KEY=base64:xxxx\n"),
        "/" => answer(
            200,
            "<html><head><title>Index of /</title></head><body><h1>Index of /</h1><a href=\"backup/\">backup/</a></body></html>",
        ),
        "/adminer.php" => answer(
            200,
            "<html><head><title>Login - Adminer</title></head><body><form></form></body></html>",
        ),
        "/phpmyadmin/" => answer(
            200,
            "<html><head><title>phpMyAdmin</title></head><body><input name=\"pma_username\"></body></html>",
        ),
        "/swagger.json" => answer(200, r#"{"swagger": "2.0", "info": {}, "paths": {}}"#),
        _ => answer(404, "not found"),
    })
    .await;
    for want in [
        "git-config-exposed",
        "env-file-exposed",
        "dir-listing-enabled",
        "adminer-login-exposed",
        "phpmyadmin-panel",
        "swagger-api-docs",
    ] {
        assert!(
            fired.iter().any(|id| id == want),
            "{want} did not fire: {fired:?}"
        );
    }
}
