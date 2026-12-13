//! Importer for existing public template sets. Those templates use a YAML
//! shape very close to ours, so import is validation plus a few field fixups
//! our parser does not accept verbatim.
//!
//! A template is refused, with the reason, when the engine cannot run all of
//! it (a protocol other than HTTP and DNS, payload lists, out-of-band
//! callbacks, a function the expression language does not have) or when it
//! does more than observe
//! (a method that changes the remote side, a tag that marks it intrusive).
//! Nothing is dropped without a reason, and nothing loads only to check
//! nothing.

use crate::model::{self, Template};
use serde_json::Value;

/// A YAML mapping, read: its keys are text.
type Mapping = serde_json::Map<String, Value>;
use std::path::{Path, PathBuf};

pub struct ImportReport {
    pub imported: usize,
    pub skipped: Vec<(String, String)>,
}

/// Directories deeper than this are not followed (a link loop ends here).
const MAX_DEPTH: usize = 32;
/// A template file larger than this is not read.
const MAX_FILE_BYTES: u64 = 1024 * 1024;

/// Every `*.yaml` / `*.yml` file under `dir` (or `dir` itself when it is a
/// file), in a stable order.
fn template_files(dir: &Path) -> Vec<PathBuf> {
    if dir.is_file() {
        return vec![dir.to_path_buf()];
    }
    let mut files = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                if depth < MAX_DEPTH {
                    stack.push((p, depth + 1));
                }
            } else if matches!(
                p.extension().and_then(|x| x.to_str()),
                Some("yaml") | Some("yml")
            ) {
                files.push(p);
            }
        }
    }
    files.sort();
    files
}

/// Import the templates under `dir`, returning the ones the engine can run.
/// The report gives the reason for each file left out.
pub fn import_dir(dir: &Path) -> (Vec<Template>, ImportReport) {
    let files = template_files(dir);
    let read_one = |p: &PathBuf| -> Result<Template, String> {
        let src = match std::fs::metadata(p) {
            Ok(m) if m.len() > MAX_FILE_BYTES => Err("larger than 1 MiB".to_string()),
            _ => std::fs::read_to_string(p).map_err(|e| format!("cannot be read: {e}")),
        }?;
        convert(&src)
    };
    // A public set is thousands of files, and checking one compiles its
    // patterns: spread the work, then put the results back in file order.
    let workers = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(8)
        .min(files.len().max(1));
    let per_worker = files.len().div_ceil(workers).max(1);
    let results: Vec<Result<Template, String>> = std::thread::scope(|scope| {
        let handles: Vec<_> = files
            .chunks(per_worker)
            .map(|chunk| scope.spawn(move || chunk.iter().map(read_one).collect::<Vec<_>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| match h.join() {
                Ok(done) => done,
                Err(panic) => std::panic::resume_unwind(panic),
            })
            .collect()
    });
    let mut out: Vec<Template> = Vec::new();
    let mut skipped = Vec::new();
    let mut ids = std::collections::HashSet::new();
    for (p, result) in files.iter().zip(results) {
        let name = p.display().to_string();
        match result {
            Ok(t) if !ids.insert(t.id.clone()) => {
                skipped.push((name, format!("another file already has the id `{}`", t.id)))
            }
            Ok(t) => out.push(t),
            Err(reason) => skipped.push((name, reason)),
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    let imported = out.len();
    (out, ImportReport { imported, skipped })
}

/// Top-level sections that are another protocol, or a way of running
/// templates the engine does not have.
const OTHER_PROTOCOLS: &[(&str, &str)] = &[
    ("tcp", "TCP protocol"),
    ("network", "network protocol"),
    ("ssl", "TLS protocol"),
    ("websocket", "WebSocket protocol"),
    ("whois", "WHOIS protocol"),
    ("file", "file protocol"),
    ("javascript", "javascript protocol"),
    ("code", "code protocol"),
    ("headless", "headless browser"),
    ("flow", "flow scripts"),
    ("workflows", "workflows"),
];

/// Tags a public set puts on templates that do more than observe: ones that
/// stress or change the target or guess credentials, and ones named after
/// the attack they carry out (their requests hold the payload). A template
/// that only looks for the vulnerable version carries none of these.
const INTRUSIVE_TAGS: &[&str] = &[
    "intrusive",
    "dos",
    "fuzz",
    "fuzzing",
    "brute-force",
    "bruteforce",
    "default-login",
    "rce",
    "cmdi",
    "command-injection",
    "injection",
    "sqli",
    "xss",
    "lfi",
    "lfr",
    "rfi",
    "file-read",
    "traversal",
    "path-traversal",
    "ssrf",
    "ssti",
    "xxe",
    "crlf",
    "deserialization",
    "file-upload",
    "fileupload",
    "redirect",
    "open-redirect",
    "auth-bypass",
];

/// Request fields the engine does not act on. Present and switched on, the
/// template is refused; `false` or empty is dropped.
const REFUSED: &[(&str, &str)] = &[
    ("payloads", "payload lists"),
    ("attack", "payload lists"),
    ("fuzzing", "fuzzing"),
    ("unsafe", "malformed (unsafe) requests"),
    ("race", "race-condition requests"),
    ("race_count", "race-condition requests"),
    ("pipeline", "HTTP pipelining"),
    ("cookie-reuse", "requests that share a session cookie"),
    ("pre-condition", "pre-conditions"),
    ("analyzer", "response analyzers"),
    ("digest-username", "digest authentication"),
    ("digest-password", "digest authentication"),
    ("signature", "signed requests"),
];

/// Request fields that tune how the public engine sends; ours has its own
/// limits, so they are dropped.
const TUNING: &[&str] = &[
    "max-size",
    "max-redirects",
    "threads",
    "read-all",
    "iterate-all",
    "skip-variables-check",
    "disable-path-automerge",
    "disable-cookie",
    "name",
    "id",
];

const REQUEST_FIELDS: &[&str] = &[
    "method",
    "path",
    "raw",
    "headers",
    "body",
    "matchers-condition",
    "matchers",
    "extractors",
    "stop-at-first-match",
    "redirects",
    "req-condition",
];

/// Whether a field is switched off: absent, null, `false`, or empty.
fn is_off(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => true,
        Some(Value::Array(s)) => s.is_empty(),
        Some(Value::Object(m)) => m.is_empty(),
        Some(Value::String(s)) => s.is_empty(),
        _ => false,
    }
}

fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_string()
}

/// The first tag that marks the template as doing more than observing.
fn intrusive_tag(top: &Mapping) -> Option<String> {
    let tags = top.get("info")?.as_object()?.get("tags")?;
    let list: Vec<String> = match tags {
        Value::String(s) => s.split(',').map(str::to_string).collect(),
        Value::Array(v) => v
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect(),
        _ => Vec::new(),
    };
    list.into_iter()
        .map(|t| t.trim().to_ascii_lowercase())
        .find(|t| INTRUSIVE_TAGS.contains(&t.as_str()))
}

/// Drop a matcher's or extractor's optional switch when it is off; refuse it
/// when it is on.
fn drop_switch(m: &mut Mapping, field: &str, what: &str) -> Result<(), String> {
    if is_off(m.get(field)) {
        m.remove(field);
        Ok(())
    } else {
        Err(format!("unsupported: {what} field `{field}`"))
    }
}

fn fix_request(r: &mut Mapping) -> Result<(), String> {
    for (field, why) in REFUSED {
        if !is_off(r.get(*field)) {
            return Err(format!("unsupported: {why}"));
        }
        r.remove(*field);
    }
    for field in TUNING {
        r.remove(*field);
    }
    // Following redirects on the same host only: the client keeps to the
    // scan scope, so this is `redirects`.
    if let Some(v) = r.remove("host-redirects") {
        if v == Value::Bool(true) {
            r.insert("redirects".into(), Value::Bool(true));
        }
    }
    for key in r.keys() {
        if !REQUEST_FIELDS.contains(&key.as_str()) {
            return Err(format!("unsupported: request field `{key}`"));
        }
    }
    fix_matchers(r)
}

const DNS_FIELDS: &[&str] = &[
    "name",
    "type",
    "matchers-condition",
    "matchers",
    "extractors",
];

/// A `dns` block of a public template: one question, asked the way our
/// resolver asks (class IN, with recursion).
fn fix_dns(r: &mut Mapping) -> Result<(), String> {
    for (field, why) in [
        ("payloads", "payload lists"),
        ("attack", "payload lists"),
        ("trace", "DNS traces"),
        ("resolvers", "a template's own resolvers"),
    ] {
        if !is_off(r.get(field)) {
            return Err(format!("unsupported: {why}"));
        }
        r.remove(field);
    }
    match r.remove("class") {
        None | Some(Value::Null) => {}
        Some(Value::String(c)) if ["inet", "in", ""].contains(&c.to_ascii_lowercase().as_str()) => {
        }
        Some(other) => {
            return Err(format!(
                "unsupported: DNS class {}",
                other.as_str().map_or(other.to_string(), str::to_string)
            ))
        }
    }
    if r.remove("recursion") == Some(Value::Bool(false)) {
        return Err("unsupported: DNS questions without recursion".into());
    }
    for field in ["retries", "threads", "trace-max-recursion", "id"] {
        r.remove(field);
    }
    for key in r.keys() {
        if !DNS_FIELDS.contains(&key.as_str()) {
            return Err(format!("unsupported: dns field `{key}`"));
        }
    }
    fix_matchers(r)
}

/// The matchers and extractors of a request or question.
fn fix_matchers(r: &mut Mapping) -> Result<(), String> {
    if let Some(Value::Array(matchers)) = r.get_mut("matchers") {
        for m in matchers.iter_mut().filter_map(Value::as_object_mut) {
            let kind = text(m.get("type"));
            if kind == "binary" || kind == "xpath" || !is_off(m.get("binary")) {
                return Err(format!(
                    "unsupported: {} matchers",
                    if kind == "xpath" { "xpath" } else { "binary" }
                ));
            }
            m.remove("binary");
            drop_switch(m, "internal", "matcher")?;
            drop_switch(m, "match-all", "matcher")?;
        }
    }
    if let Some(Value::Array(extractors)) = r.get_mut("extractors") {
        for x in extractors.iter_mut().filter_map(Value::as_object_mut) {
            let kind = text(x.get("type"));
            if kind == "xpath" {
                return Err("unsupported: xpath extractors".into());
            }
            drop_switch(x, "case-insensitive", "extractor")?;
        }
    }
    Ok(())
}

/// Validate + light-fixup a single external template.
pub fn convert(src: &str) -> Result<Template, String> {
    let mut doc: Value = spiderfootplus_core::yaml::from_str(src)?;
    let Some(top) = doc.as_object_mut() else {
        return Err("not a template: the file is not a YAML mapping".into());
    };
    for (section, why) in OTHER_PROTOCOLS {
        if top.contains_key(*section) {
            return Err(format!("unsupported: {why}"));
        }
    }
    if !is_off(top.get("self-contained")) {
        return Err(
            "unsupported: self-contained templates do not run against the scan target".into(),
        );
    }
    top.remove("self-contained");
    // Before the field checks, so the reason names the callback and not the
    // part or placeholder that carries it.
    if src.to_ascii_lowercase().contains("interactsh") {
        return Err("unsupported: out-of-band callbacks".into());
    }
    if let Some(tag) = intrusive_tag(top) {
        return Err(format!(
            "refused: tagged `{tag}`; an imported template may only observe"
        ));
    }
    let section = if top.contains_key("http") {
        "http"
    } else {
        "requests"
    };
    let mut blocks = 0;
    for (section, fix) in [
        (
            section,
            fix_request as fn(&mut Mapping) -> Result<(), String>,
        ),
        ("dns", fix_dns),
    ] {
        match top.get_mut(section) {
            Some(Value::Array(requests)) => {
                for r in requests {
                    let Some(r) = r.as_object_mut() else {
                        return Err("a request is not a YAML mapping".into());
                    };
                    fix(r)?;
                    blocks += 1;
                }
            }
            None | Some(Value::Null) => {}
            Some(_) => return Err(format!("`{section}` is not a list of requests")),
        }
    }
    if blocks == 0 {
        return Err("no http requests or dns questions".into());
    }
    let t = model::from_value(doc)?;
    if !t.requests.is_empty() && t.requests.iter().all(|r| r.matchers.is_empty()) {
        return Err("no matchers".into());
    }
    if t.requests
        .iter()
        .any(|r| r.path.is_empty() && r.raw.is_empty())
    {
        return Err("request without a path".into());
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn http(request: &str) -> String {
        format!("id: t\ninfo:\n  name: T\n  severity: low\nhttp:\n{request}")
    }

    const MATCH: &str = "    matchers:\n      - type: status\n        status: [200]\n";

    /// A template with one `dns` question about the host, `fields` added.
    fn dns(fields: &str) -> String {
        format!(
            "id: t\ninfo:\n  name: T\n  severity: info\ndns:\n  - name: \"{{{{FQDN}}}}\"\n{fields}    matchers:\n      - type: word\n        words: [\"v=spf1\"]\n"
        )
    }

    #[test]
    fn imports_dns_questions_and_json_extractors() {
        let src = r#"
id: spf-soft
info:
  name: SPF record
  author: someone
  severity: info
  tags: dns,spf
dns:
  - name: "{{FQDN}}"
    type: txt
    class: inet
    recursion: true
    retries: 3
    matchers:
      - type: word
        words: ["v=spf1"]
    extractors:
      - type: regex
        regex: ['v=spf1[^"]*']
"#;
        let t = convert(src).unwrap();
        assert!(t.requests.is_empty());
        assert_eq!(t.dns.len(), 1);
        assert_eq!(t.dns[0].kind, "txt");
        assert_eq!(t.dns[0].name, "{{FQDN}}");
        // A question about a name under the host, with defaults.
        let t = convert(&dns("")).unwrap();
        assert_eq!(t.dns[0].kind, "A");
        let under = dns("").replace("{{FQDN}}", "_dmarc.{{FQDN}}");
        assert_eq!(convert(&under).unwrap().dns[0].name, "_dmarc.{{FQDN}}");

        let t = convert(&http(&format!(
            "  - path: [\"/api/version\"]\n{MATCH}    extractors:\n      - type: json\n        name: version\n        json: ['.build.version', '.modules[].name']\n"
        )))
        .unwrap();
        assert_eq!(t.requests[0].extractors[0].json.len(), 2);
    }

    #[test]
    fn imports_plain_template() {
        let src = r#"
id: test-ext
info:
  name: External test
  author: someone
  severity: high
  tags: panel,login,test-ext
  reference:
    - https://example.com/advisory
  metadata:
    verified: true
    max-request: 1
http:
  - method: GET
    path: ["{{BaseURL}}/admin"]
    host-redirects: true
    max-redirects: 2
    matchers:
      - type: word
        words: ["Admin Panel"]
        case-insensitive: true
"#;
        let t = convert(src).unwrap();
        assert_eq!(t.id, "test-ext");
        assert_eq!(t.info.severity.event_type(), "VULNERABILITY_CVE_HIGH");
        assert_eq!(t.info.tags, ["panel", "login", "test-ext"]);
        assert_eq!(t.info.reference, ["https://example.com/advisory"]);
        assert!(t.requests[0].follow_redirects);
        assert!(t.requests[0].matchers[0].case_insensitive);
    }

    #[test]
    fn redirects_are_not_followed_unless_the_template_says_so() {
        let t = convert(&http(&format!("  - path: [\"/\"]\n{MATCH}"))).unwrap();
        assert!(!t.requests[0].follow_redirects);
        let t = convert(&http(&format!(
            "  - path: [\"/\"]\n    redirects: true\n{MATCH}"
        )))
        .unwrap();
        assert!(t.requests[0].follow_redirects);
    }

    #[test]
    fn imports_expressions_and_raw_requests() {
        let src = r#"
id: versioned
info: { name: Versioned, severity: medium, tags: "cve,tech" }
variables:
  marker: "{{to_lower(Host)}}"
  retries: 2
http:
  - raw:
      - |
        GET /version HTTP/1.1
        Host: {{Hostname}}
        Accept: application/json
    unsafe: false
    cookie-reuse: false
    matchers-condition: and
    matchers:
      - type: dsl
        dsl:
          - 'status_code == 200 && contains(content_type, "json")'
          - 'compare_versions(version, "< 2.4.7")'
        condition: and
    extractors:
      - type: regex
        name: version
        part: body
        internal: true
        group: 1
        regex: ['"version":"([0-9.]+)"']
"#;
        let t = convert(src).unwrap();
        assert_eq!(t.variables["retries"], "2");
        assert_eq!(t.requests[0].raw.len(), 1);
        assert_eq!(t.requests[0].matchers[0].dsl.len(), 2);
        assert!(t.requests[0].extractors[0].internal);
    }

    #[test]
    fn refuses_what_the_engine_cannot_run_and_says_why() {
        let with = |extra: &str| http(&format!("  - path: [\"/\"]\n{extra}{MATCH}"));
        for (src, want) in [
            ("id: x\ninfo: {name: X}\ndns:\n  - name: '{{FQDN}}'\n".to_string(), "a dns question needs `matchers`"),
            ("id: x\ninfo: {name: X}\ndns: []\n".to_string(), "no http requests"),
            (dns("    type: TXT\n    recursion: false\n"), "without recursion"),
            (dns("    type: TXT\n    class: chaos\n"), "DNS class chaos"),
            (dns("    type: TXT\n    trace: true\n"), "DNS traces"),
            (dns("    type: TXT\n    resolvers: [1.1.1.1]\n"), "own resolvers"),
            (dns("    type: AXFR\n"), "record type `AXFR` is not supported"),
            (dns("    type: TXT\n    made-up: 1\n"), "dns field `made-up`"),
            (
                "id: x\ninfo: {name: X}\ndns:\n  - name: 'other.example'\n    matchers:\n      - type: word\n        words: [a]\n".to_string(),
                "does not end with `{{FQDN}}`",
            ),
            (
                "id: x\ninfo: {name: X}\ndns:\n  - name: '{{RDN}}'\n    matchers:\n      - type: word\n        words: [a]\n".to_string(),
                "uses `RDN`, which nothing sets",
            ),
            (
                "id: x\ninfo: {name: X}\ndns:\n  - name: '{{FQDN}}'\n    matchers:\n      - type: word\n        part: question\n        words: [a]\n".to_string(),
                "part `question` is not a part of a DNS answer",
            ),
            (
                "id: x\ninfo: {name: X}\ndns:\n  - name: '{{FQDN}}'\n    matchers:\n      - type: status\n        status: [200]\n".to_string(),
                "a DNS answer has no status",
            ),
            ("id: x\ninfo: {name: X}\ntcp:\n  - host: ['{{Hostname}}']\n".to_string(), "TCP protocol"),
            ("id: x\ninfo: {name: X}\nheadless:\n  - steps: []\n".to_string(), "headless browser"),
            ("id: x\ninfo: {name: X}\nflow: http(1) && http(2)\nhttp: []\n".to_string(), "flow scripts"),
            ("id: x\ninfo: {name: X}\n".to_string(), "no http requests"),
            ("id: x\ninfo: {name: X}\nhttp: []\n".to_string(), "no http requests"),
            ("- a\n- b\n".to_string(), "not a YAML mapping"),
            (http("  - path: [\"/\"]\n"), "no matchers"),
            (http(&format!("  - method: GET\n{MATCH}")), "request without a path"),
            (with("    payloads:\n      user: [admin, root]\n    attack: clusterbomb\n"), "payload lists"),
            (with("    unsafe: true\n"), "unsafe"),
            (with("    race: true\n    race_count: 10\n"), "race-condition"),
            (with("    pipeline: true\n"), "pipelining"),
            (with("    cookie-reuse: true\n"), "session cookie"),
            (with("    fuzzing:\n      - part: query\n"), "fuzzing"),
            (with("    made-up-field: 1\n"), "request field `made-up-field`"),
            (
                http("  - path: [\"/\"]\n    matchers:\n      - type: binary\n        binary: [\"504b0304\"]\n"),
                "binary matchers",
            ),
            (
                http("  - path: [\"/\"]\n    matchers:\n      - type: xpath\n        xpath: [\"/html\"]\n"),
                "xpath matchers",
            ),
            (
                http(&format!("  - path: [\"/\"]\n{MATCH}    extractors:\n      - type: json\n        json: ['.items[] | select(.a)']\n")),
                "a json extractor reads a path",
            ),
            (
                http(&format!("  - path: [\"/\"]\n{MATCH}    extractors:\n      - type: xpath\n        xpath: ['/html']\n")),
                "xpath extractors",
            ),
            (
                http("  - path: [\"/\"]\n    matchers:\n      - type: word\n        part: interactsh_protocol\n        words: [dns]\n"),
                "out-of-band",
            ),
            (
                http("  - path: [\"/?u=https://{{interactsh-url}}\"]\n    matchers:\n      - type: status\n        status: [200]\n"),
                "out-of-band",
            ),
            (
                http("  - path: [\"/\"]\n    matchers:\n      - type: dsl\n        dsl: ['contains(body, rand_base(5))']\n"),
                "function `rand_base` is not supported",
            ),
            (
                http("  - path: [\"/\"]\n    matchers:\n      - type: dsl\n        dsl: ['duration >= 6']\n"),
                "response time is not measured",
            ),
            (
                http(&format!("  - path: [\"/{{{{randstr}}}}\"]\n{MATCH}")),
                "uses `randstr`, which nothing sets",
            ),
            (
                http(&format!("  - path: [\"https://other.example/x\"]\n{MATCH}")),
                "names a host",
            ),
        ] {
            let err = convert(&src).expect_err(want);
            assert!(err.contains(want), "wanted {want:?}, got {err:?}\n{src}");
        }
    }

    #[test]
    fn refuses_templates_that_do_more_than_observe() {
        for method in ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"] {
            let err = convert(&http(&format!(
                "  - method: {method}\n    path: [\"/x\"]\n{MATCH}"
            )))
            .unwrap_err();
            assert!(err.contains("is not allowed"), "{method}: {err}");
            let err = convert(&http(&format!(
                "  - raw:\n      - |\n        {method} /x HTTP/1.1\n        Host: {{{{Hostname}}}}\n{MATCH}"
            )))
            .unwrap_err();
            assert!(err.contains("is not allowed"), "raw {method}: {err}");
        }
        for tags in [
            "tags: cve,intrusive",
            "tags: [dos]",
            "tags: default-login,panel",
            "tags: [panel, Brute-Force]",
            "tags: fuzz",
            "tags: cve,cve2021,lfi",
            "tags: [cve, sqli]",
            "tags: xss, wordpress",
            "tags: cve,rce,kev",
            "tags: redirect",
        ] {
            let src =
                format!("id: t\ninfo:\n  name: T\n  {tags}\nhttp:\n  - path: [\"/\"]\n{MATCH}");
            let err = convert(&src).unwrap_err();
            assert!(err.contains("may only observe"), "{tags}: {err}");
        }
        // Tags that say what was found, not how, are fine.
        for tags in [
            "tags: cve,cve2021,panel",
            "tags: [exposure, unauth, misconfig, tech]",
        ] {
            let src = format!(
                "id: t
info:
  name: T
  {tags}
http:
  - path: [\"/\"]
{MATCH}"
            );
            convert(&src).unwrap_or_else(|e| panic!("{tags}: {e}"));
        }
    }

    #[test]
    fn a_directory_is_imported_with_a_reason_for_each_file_left_out() {
        let dir = std::env::temp_dir().join(format!("sfp-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("nested/deeper")).unwrap();
        let good =
            |id: &str| format!("id: {id}\ninfo: {{name: N}}\nhttp:\n  - path: [\"/\"]\n{MATCH}");
        std::fs::write(dir.join("b.yaml"), good("bravo")).unwrap();
        std::fs::write(dir.join("nested/a.yml"), good("alpha")).unwrap();
        std::fs::write(dir.join("nested/deeper/dup.yaml"), good("alpha")).unwrap();
        std::fs::write(
            dir.join("nested/tcp.yaml"),
            "id: d\ninfo: {name: D}\ntcp: []\n",
        )
        .unwrap();
        std::fs::write(dir.join("broken.yaml"), "id: [1, 2").unwrap();
        std::fs::write(dir.join("notes.txt"), "not a template").unwrap();
        let (templates, report) = import_dir(&dir);
        let ids: Vec<_> = templates.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["alpha", "bravo"]);
        assert_eq!(report.imported, 2);
        assert_eq!(report.skipped.len(), 3, "{:?}", report.skipped);
        let reason = |file: &str| {
            report
                .skipped
                .iter()
                .find(|(path, _)| path.ends_with(file))
                .map(|(_, why)| why.clone())
                .unwrap_or_default()
        };
        assert!(reason("dup.yaml").contains("already has the id `alpha`"));
        assert!(reason("tcp.yaml").contains("TCP protocol"));
        assert!(!reason("broken.yaml").is_empty());
        // One file can be named instead of a directory.
        let (one, _) = import_dir(&dir.join("b.yaml"));
        assert_eq!(one.len(), 1);
        // A directory that is not there imports nothing.
        let (none, report) = import_dir(&dir.join("absent"));
        assert!(none.is_empty() && report.skipped.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
