//! Importer for existing public template sets. Those templates already use a
//! YAML shape very close to ours, so import is mostly validation plus a few
//! field fixups our parser does not accept verbatim. Templates using features
//! we do not support yet (DSL expressions, raw requests, non-HTTP protocols)
//! are skipped and reported, not silently dropped.

use crate::model::{self, Template};
use std::path::Path;

pub struct ImportReport {
    pub imported: usize,
    pub skipped: Vec<(String, String)>,
}

/// Convert a directory of external templates in place of our own loader,
/// returning the templates we could use. `reason` explains each skip.
pub fn import_dir(dir: &Path) -> (Vec<Template>, ImportReport) {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            if !matches!(
                p.extension().and_then(|x| x.to_str()),
                Some("yaml") | Some("yml")
            ) {
                continue;
            }
            let name = p.display().to_string();
            let Ok(src) = std::fs::read_to_string(&p) else {
                continue;
            };
            match convert(&src) {
                Ok(t) => out.push(t),
                Err(reason) => skipped.push((name, reason)),
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    let imported = out.len();
    (out, ImportReport { imported, skipped })
}

/// Validate + light-fixup a single external template.
pub fn convert(src: &str) -> Result<Template, String> {
    // Reject features we do not execute, so a template never appears to run
    // but silently check nothing.
    let unsupported = [
        ("dsl", "DSL matcher expressions"),
        ("\nraw:", "raw HTTP requests"),
        ("payloads:", "fuzzing payloads"),
        ("dns:", "DNS protocol"),
        ("tcp:", "TCP protocol"),
        ("network:", "network protocol"),
        ("javascript:", "javascript protocol"),
        ("code:", "code protocol"),
        ("headless:", "headless browser"),
    ];
    for (needle, why) in unsupported {
        if src.contains(needle) {
            return Err(format!("unsupported: {why}"));
        }
    }
    let t = model::parse(src)?;
    if t.requests.is_empty() {
        return Err("no http requests".into());
    }
    if t.requests.iter().all(|r| r.matchers.is_empty()) {
        return Err("no matchers".into());
    }
    if t.requests.iter().any(|r| r.path.is_empty()) {
        return Err("request without a path".into());
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_plain_template() {
        let src = r#"
id: test-ext
info:
  name: External test
  severity: high
http:
  - method: GET
    path: ["{{BaseURL}}/admin"]
    matchers:
      - type: word
        words: ["Admin Panel"]
"#;
        let t = convert(src).unwrap();
        assert_eq!(t.id, "test-ext");
        assert_eq!(t.info.severity.event_type(), "VULNERABILITY_CVE_HIGH");
    }

    #[test]
    fn skips_unsupported_dsl() {
        let src = r#"
id: dsl-one
info: { name: DSL, severity: low }
http:
  - method: GET
    path: ["/"]
    matchers:
      - type: dsl
        dsl: ["status_code == 200"]
"#;
        assert!(convert(src).unwrap_err().contains("DSL"));
    }
}
