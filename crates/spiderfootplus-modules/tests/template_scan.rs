//! The template scan module against a local web server: the bundled set, a
//! directory of the operator's own templates on top of it, and what a
//! finding says.

use spiderfootplus_core::{Event, GlobalConfig, ModuleCtx, Target};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A server with an exposed `.git/config` and a product that states its
/// version. Returns its base URL and the request targets it saw.
async fn serve() -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let log = log.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16384];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let target = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                log.lock().unwrap().push(target.clone());
                let (code, extra, body) = match target.as_str() {
                    "/.git/config" => (
                        200,
                        "",
                        "[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
                    ),
                    "/about" => (
                        200,
                        "X-Product: Widget\r\n",
                        "<html><body>Widget Console version 2.4.1</body></html>",
                    ),
                    "/old-about" => (302, "Location: /about\r\n", ""),
                    _ => (404, "", "not found"),
                };
                let resp = format!(
                    "HTTP/1.1 {code} X\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    (base, seen)
}

/// A fresh directory holding `files`.
fn dir_with(name: &str, files: &[(&str, &str)]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sfp-tplscan-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (file, text) in files {
        std::fs::write(dir.join(file), text).unwrap();
    }
    dir
}

/// Run `template_scan` on the root URL of `base`, as a scan would.
async fn scan(base: &str, opts: &[(&str, &str)]) -> (anyhow::Result<()>, Vec<String>) {
    let cfg = GlobalConfig {
        http_timeout_secs: 5,
        http_retries: 0,
        ..Default::default()
    };
    let http = spiderfootplus_core::http::HttpClient::new(&cfg).unwrap();
    let reg = spiderfootplus_modules::registry();
    let m = reg.get("template_scan").unwrap().clone();
    let mut o = m.meta().default_options();
    for (k, v) in opts {
        o.insert(k.to_string(), v.to_string());
    }
    let tgt = Target::parse("127.0.0.1").unwrap();
    let (ctx, mut rx) = ModuleCtx::standalone(tgt, "template_scan", o, http);
    if let Err(e) = m.setup(&ctx).await {
        return (Err(e), Vec::new());
    }
    let root = Event::root(ctx.scan_id, "127.0.0.1");
    let ev = Event::new(
        ctx.scan_id,
        "LINKED_URL_INTERNAL",
        format!("{base}/"),
        "test",
        Some(&root),
    );
    let res = tokio::time::timeout(Duration::from_secs(60), m.handle(&ev, &ctx))
        .await
        .expect("module finished within 60s");
    drop(ctx);
    let mut out = Vec::new();
    while let Some(e) = rx.recv().await {
        out.push(format!("{} {} risk={}", e.event_type, e.data, e.risk));
    }
    out.sort();
    (res, out)
}

const VERSION_CHECK: &str = r#"id: widget-console-outdated
info:
  name: Widget Console older than 2.5
  severity: high
  tags: tech,version
http:
  - raw:
      - |
        GET /about HTTP/1.1
        Host: {{Hostname}}
    matchers-condition: and
    matchers:
      - type: dsl
        name: outdated
        dsl:
          - 'status_code == 200 && x_product == "Widget"'
          - 'compare_versions(version, "< 2.5.0")'
        condition: and
    extractors:
      - type: regex
        name: version
        group: 1
        regex: ['version ([0-9.]+)']
"#;

#[tokio::test]
async fn the_bundled_templates_run_without_a_directory() {
    let (base, _) = serve().await;
    let (res, found) = scan(&base, &[]).await;
    res.unwrap();
    assert_eq!(
        found,
        [format!(
            "VULNERABILITY_CVE_MEDIUM [git-config-exposed] Exposed .git/config at {base}/.git/config risk=60"
        )]
    );
}

#[tokio::test]
async fn templates_from_a_directory_run_on_top_of_the_bundled_set() {
    let (base, seen) = serve().await;
    let dir = dir_with(
        "extra",
        &[
            ("widget.yaml", VERSION_CHECK),
            // The public default: the redirect is the answer.
            (
                "moved.yml",
                "id: about-moved\ninfo: {name: About page moved, severity: info}\nhttp:\n  - path: [\"/old-about\"]\n    matchers:\n      - type: word\n        part: location\n        words: [\"/about\"]\n",
            ),
            // Left out with a reason; the rest still load.
            ("dns.yaml", "id: d\ninfo: {name: D}\ndns:\n  - name: x\n"),
            ("broken.yaml", "id: [1, 2"),
            ("notes.txt", "not a template"),
        ],
    );
    let (res, found) = scan(&base, &[("templatedir", dir.to_str().unwrap())]).await;
    res.unwrap();
    assert_eq!(
        found,
        [
            format!("VULNERABILITY_CVE_HIGH [widget-console-outdated] Widget Console older than 2.5 at {base}/about (outdated) version=2.4.1 risk=85"),
            format!("VULNERABILITY_CVE_MEDIUM [git-config-exposed] Exposed .git/config at {base}/.git/config risk=60"),
            format!("VULNERABILITY_GENERAL [about-moved] About page moved at {base}/old-about risk=10"),
        ]
    );
    // The redirect was not followed: /about was asked for once, by the
    // version check.
    let about = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|t| *t == "/about")
        .count();
    assert_eq!(about, 1);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_template_with_the_id_of_a_bundled_one_replaces_it() {
    let (base, seen) = serve().await;
    let dir = dir_with(
        "override",
        &[(
            "git.yaml",
            "id: git-config-exposed\ninfo: {name: Git config (ours), severity: critical}\nhttp:\n  - path: [\"/.git/config\"]\n    matchers:\n      - type: word\n        words: [\"[core]\"]\n",
        )],
    );
    let (res, found) = scan(&base, &[("templatedir", dir.to_str().unwrap())]).await;
    res.unwrap();
    assert_eq!(
        found,
        [format!(
            "VULNERABILITY_CVE_CRITICAL [git-config-exposed] Git config (ours) at {base}/.git/config risk=100"
        )]
    );
    let asked = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|t| *t == "/.git/config")
        .count();
    assert_eq!(asked, 1, "the bundled check it replaces does not run");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_directory_that_cannot_be_used_stops_the_module_with_the_reason() {
    let (base, seen) = serve().await;
    let missing = std::env::temp_dir().join(format!("sfp-tplscan-absent-{}", std::process::id()));
    let (res, found) = scan(&base, &[("templatedir", missing.to_str().unwrap())]).await;
    let err = format!("{:#}", res.unwrap_err());
    assert!(err.contains("does not exist"), "{err}");
    assert!(found.is_empty());

    let dir = dir_with(
        "unusable",
        &[("dns.yaml", "id: d\ninfo: {name: D}\ndns:\n  - name: x\n")],
    );
    let (res, _) = scan(&base, &[("templatedir", dir.to_str().unwrap())]).await;
    let err = format!("{:#}", res.unwrap_err());
    assert!(
        err.contains("no template the engine can run") && err.contains("1 left out"),
        "{err}"
    );
    assert!(seen.lock().unwrap().is_empty(), "nothing was requested");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_finding_shows_a_bounded_amount_of_what_was_extracted() {
    let hit = spiderfootplus_templates::Hit {
        template_id: "t".into(),
        name: "T".into(),
        severity: spiderfootplus_templates::Severity::Low,
        matched_url: "http://a/x".into(),
        extracted: [
            ("long".to_string(), vec!["k".repeat(500)]),
            (
                "many".to_string(),
                (1..=9).map(|n| format!("v{n}")).collect(),
            ),
            ("lines".to_string(), vec!["a\r\nb\u{1b}[31m".to_string()]),
        ]
        .into(),
        matchers: vec!["first".into(), "second".into()],
    };
    let text = spiderfootplus_modules::templates::describe(&hit);
    assert!(
        text.starts_with("[t] T at http://a/x (first, second) "),
        "{text}"
    );
    assert!(
        text.contains(&format!(" long={}… ", "k".repeat(120))),
        "{text}"
    );
    assert!(text.contains(" many=v1,v2,v3,v4,v5,… (9 in all)"), "{text}");
    // Control characters from a response do not reach the finding.
    assert!(text.contains(" lines=ab[31m"), "{text}");
    assert!(!text.contains('\n') && !text.contains('\u{1b}'));
}
