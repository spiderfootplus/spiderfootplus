//! Template execution against one base URL.

use crate::model::*;
use regex::Regex;
use spiderfootplus_core::http::{HttpClient, Response};
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct Hit {
    pub template_id: String,
    pub name: String,
    pub severity: Severity,
    pub matched_url: String,
    pub extracted: BTreeMap<String, Vec<String>>,
}

/// Run one template against `base` (e.g. "https://host"). Returns a hit per
/// request that fires. Network errors are swallowed (returns no hit).
pub async fn run(tpl: &Template, base: &str, http: &HttpClient) -> Vec<Hit> {
    let mut hits = Vec::new();
    for req in &tpl.requests {
        for raw_path in &req.path {
            let url = build_url(base, raw_path);
            let mut builder = http.raw().request(method(&req.method), &url);
            for (k, v) in &req.headers {
                builder = builder.header(k.as_str(), v.as_str());
            }
            if let Some(b) = &req.body {
                builder = builder.body(b.clone());
            }
            let resp = match http.send(builder).await {
                Ok(r) => r,
                Err(_) => continue,
            };
            if matches(req, &resp) {
                let extracted = extract(req, &resp);
                hits.push(Hit {
                    template_id: tpl.id.clone(),
                    name: tpl.info.name.clone(),
                    severity: tpl.info.severity,
                    matched_url: resp.final_url.clone(),
                    extracted,
                });
                if req.stop_at_first_match {
                    break;
                }
            }
        }
    }
    hits
}

fn method(m: &str) -> reqwest::Method {
    m.parse().unwrap_or(reqwest::Method::GET)
}

fn build_url(base: &str, path: &str) -> String {
    let base = base.trim_end_matches('/');
    let p = path
        .replace("{{BaseURL}}", base)
        .replace("{{Hostname}}", base);
    if p.starts_with("http://") || p.starts_with("https://") {
        p
    } else if let Some(rest) = p.strip_prefix('/') {
        format!("{base}/{rest}")
    } else if p.is_empty() {
        base.to_string()
    } else {
        format!("{base}/{p}")
    }
}

fn part_text(part: &str, resp: &Response) -> String {
    match part {
        "header" | "headers" => resp
            .headers
            .iter()
            .map(|(k, v)| format!("{k}: {v}"))
            .collect::<Vec<_>>()
            .join("\n"),
        "status" => resp.status.to_string(),
        "all" | "raw" => {
            let h: String = resp
                .headers
                .iter()
                .map(|(k, v)| format!("{k}: {v}\n"))
                .collect();
            format!("{}\n{h}\n{}", resp.status, resp.body)
        }
        _ => resp.body.clone(),
    }
}

fn matches(req: &Request, resp: &Response) -> bool {
    if req.matchers.is_empty() {
        return false;
    }
    let all = req.matchers_condition.eq_ignore_ascii_case("and");
    let mut any_true = false;
    for m in &req.matchers {
        let r = match_one(m, resp);
        if all && !r {
            return false;
        }
        any_true |= r;
    }
    if all {
        true
    } else {
        any_true
    }
}

fn match_one(m: &Matcher, resp: &Response) -> bool {
    let result = match m.kind {
        MatcherKind::Status => m.status.contains(&resp.status),
        MatcherKind::Word => {
            let mut hay = part_text(&m.part, resp);
            let all = m.condition.eq_ignore_ascii_case("and");
            if m.case_insensitive {
                hay = hay.to_lowercase();
            }
            let test = |w: &String| {
                let w = if m.case_insensitive {
                    w.to_lowercase()
                } else {
                    w.clone()
                };
                hay.contains(&w)
            };
            if all {
                m.words.iter().all(test)
            } else {
                m.words.iter().any(test)
            }
        }
        MatcherKind::Regex => {
            let hay = part_text(&m.part, resp);
            let all = m.condition.eq_ignore_ascii_case("and");
            let test = |p: &String| {
                let pat = if m.case_insensitive {
                    format!("(?i){p}")
                } else {
                    p.clone()
                };
                Regex::new(&pat)
                    .map(|re| re.is_match(&hay))
                    .unwrap_or(false)
            };
            if all {
                m.regex.iter().all(test)
            } else {
                m.regex.iter().any(test)
            }
        }
    };
    result != m.negative
}

fn extract(req: &Request, resp: &Response) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    for (i, ex) in req.extractors.iter().enumerate() {
        let hay = part_text(&ex.part, resp);
        let mut vals = Vec::new();
        for p in &ex.regex {
            if let Ok(re) = Regex::new(p) {
                for c in re.captures_iter(&hay) {
                    if let Some(m) = c.get(ex.group).or_else(|| c.get(0)) {
                        vals.push(m.as_str().to_string());
                    }
                }
            }
        }
        if !vals.is_empty() {
            let name = if ex.name.is_empty() {
                format!("match{i}")
            } else {
                ex.name.clone()
            };
            out.insert(name, vals);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_building() {
        assert_eq!(build_url("https://a.com/", "/x"), "https://a.com/x");
        assert_eq!(
            build_url("https://a.com", "{{BaseURL}}/y"),
            "https://a.com/y"
        );
        assert_eq!(build_url("https://a.com", ""), "https://a.com");
    }
}
