//! Template-driven vulnerability checks.
//!
//! The format is our own (see `model`), kept close enough to the common
//! public format that the `import` module can convert existing template sets
//! into it: path and raw requests, DNS questions, word, regex, status, size
//! and expression (`dsl`) matchers, extractors that feed later requests.
//! Templates load from a directory at runtime; a set of conservative
//! defaults is compiled in.

pub mod dns;
pub mod dsl;
pub mod engine;
pub mod import;
pub mod jsonpath;
pub mod model;

pub use dns::{DnsAnswer, DnsRecord, Resolver};
pub use engine::{run, run_dns, run_ssl, run_tcp, Hit};
pub use model::{parse, Severity, Template};

use std::path::Path;

/// Load every `*.yaml`/`*.yml` template under `dir` (recursively). Returns
/// the templates and a list of (path, error) for files that failed.
pub fn load_dir(dir: &Path) -> (Vec<Template>, Vec<(String, String)>) {
    let mut tpls = Vec::new();
    let mut errs = Vec::new();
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
            match p.extension().and_then(|x| x.to_str()) {
                Some("yaml") | Some("yml") => match std::fs::read_to_string(&p)
                    .map_err(|e| e.to_string())
                    .and_then(|s| model::parse(&s))
                {
                    Ok(t) => tpls.push(t),
                    Err(e) => errs.push((p.display().to_string(), e)),
                },
                _ => {}
            }
        }
    }
    tpls.sort_by(|a, b| a.id.cmp(&b.id));
    (tpls, errs)
}

/// Compiled-in default templates. Conservative: each one only fires on an
/// unambiguous signature.
pub fn bundled() -> Vec<Template> {
    BUNDLED
        .iter()
        .filter_map(|(_, s)| model::parse(s).ok())
        .collect()
}

/// `base` with `extra` on top: a template in `extra` replaces the one in
/// `base` that has its id, so a directory of your own can retune a bundled
/// check. Sorted by id.
pub fn with_extra(base: Vec<Template>, extra: Vec<Template>) -> Vec<Template> {
    let mut by_id: std::collections::BTreeMap<String, Template> =
        base.into_iter().map(|t| (t.id.clone(), t)).collect();
    for t in extra {
        by_id.insert(t.id.clone(), t);
    }
    by_id.into_values().collect()
}

include!(concat!(env!("OUT_DIR"), "/bundled_templates.rs"));

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundled_templates_parse() {
        let t = bundled();
        assert!(t.len() >= 15, "got {}", t.len());
        let git = t.iter().find(|t| t.id == "git-config-exposed").unwrap();
        assert_eq!(git.info.severity, Severity::Medium);
        assert_eq!(git.info.severity.event_type(), "VULNERABILITY_CVE_MEDIUM");
        assert_eq!(git.requests[0].path, vec!["/.git/config"]);
    }
}
