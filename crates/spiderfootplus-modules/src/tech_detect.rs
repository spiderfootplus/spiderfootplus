//! Technology fingerprinting: name the web server, language, framework,
//! CMS, JavaScript libraries, CDN/WAF and third-party services behind each
//! site, with versions where the site exposes them, and flag release
//! branches whose upstream support has ended.
//!
//! Signals come from the root page another module already fetched (the
//! shared client caches it), so this costs no extra request per host. The
//! fingerprint and support-window data live in `fingerprints/*.yaml`.

use crate::module_meta;
use async_trait::async_trait;
use chrono::NaiveDate;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::Deserialize;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::{BTreeMap, HashMap};

pub struct TechDetect;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "tech_detect",
        summary: "Identify web server, frameworks, CMS, JS libraries, CDN/WAF and services, with versions and support status",
        categories: ["Content Analysis"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["LINKED_URL_INTERNAL"],
        produced: ["SOFTWARE_USED", "SOFTWARE_END_OF_LIFE"],
        options: []
    }
});

const TECH_YAML: &str = include_str!("../fingerprints/technologies.yaml");
const LIFECYCLE_YAML: &str = include_str!("../fingerprints/lifecycle.yaml");

#[derive(Deserialize)]
struct RawTech {
    name: String,
    category: String,
    #[serde(default)]
    lifecycle: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    cookies: Vec<String>,
    #[serde(default)]
    meta: BTreeMap<String, String>,
    #[serde(default)]
    html: Vec<String>,
    #[serde(default)]
    scripts: Vec<String>,
    #[serde(default)]
    implies: Vec<String>,
}

struct Tech {
    name: String,
    category: String,
    lifecycle: Option<String>,
    headers: Vec<(String, Regex)>,
    cookies: Vec<Regex>,
    meta: Vec<(String, Regex)>,
    html: Vec<Regex>,
    scripts: Vec<Regex>,
    implies: Vec<String>,
}

fn compile(p: &str, tech: &str) -> Regex {
    Regex::new(p).unwrap_or_else(|e| panic!("bad fingerprint pattern for {tech}: {p}: {e}"))
}

static DB: Lazy<Vec<Tech>> = Lazy::new(|| {
    let raw: Vec<RawTech> = spiderfootplus_core::yaml::from_str(TECH_YAML)
        .expect("fingerprints/technologies.yaml is valid");
    raw.into_iter()
        .map(|r| Tech {
            headers: r
                .headers
                .iter()
                .map(|(k, p)| (k.to_ascii_lowercase(), compile(p, &r.name)))
                .collect(),
            cookies: r.cookies.iter().map(|p| compile(p, &r.name)).collect(),
            meta: r
                .meta
                .iter()
                .map(|(k, p)| (k.to_ascii_lowercase(), compile(p, &r.name)))
                .collect(),
            html: r.html.iter().map(|p| compile(p, &r.name)).collect(),
            scripts: r.scripts.iter().map(|p| compile(p, &r.name)).collect(),
            name: r.name,
            category: r.category,
            lifecycle: r.lifecycle,
            implies: r.implies,
        })
        .collect()
});

/// Branch -> support end, per product.
#[derive(Debug, Clone, PartialEq)]
pub enum Support {
    Active,
    Ended,
    Until(NaiveDate),
}

static LIFECYCLE: Lazy<HashMap<String, Vec<(String, Support)>>> = Lazy::new(|| {
    let raw: HashMap<String, BTreeMap<String, String>> =
        spiderfootplus_core::yaml::from_str(LIFECYCLE_YAML)
            .expect("fingerprints/lifecycle.yaml is valid");
    raw.into_iter()
        .map(|(product, branches)| {
            let v = branches
                .into_iter()
                .map(|(b, s)| {
                    let s = match s.as_str() {
                        "active" => Support::Active,
                        "ended" => Support::Ended,
                        d => Support::Until(
                            NaiveDate::parse_from_str(d, "%Y-%m-%d")
                                .unwrap_or_else(|_| panic!("bad date {d} for {product} {b}")),
                        ),
                    };
                    (b, s)
                })
                .collect();
            (product, v)
        })
        .collect()
});

static SCRIPT_SRC: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?is)<script[^>]+src\s*=\s*["']([^"']+)["']"#).unwrap());
static META_TAG: Lazy<Regex> = Lazy::new(|| Regex::new(r"(?is)<meta\s[^>]*>").unwrap());
static ATTR: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?is)([a-z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap());

/// One identified technology.
#[derive(Debug, Clone, PartialEq)]
pub struct Detection {
    pub name: String,
    pub category: String,
    pub version: Option<String>,
}

impl Detection {
    pub fn label(&self) -> String {
        match &self.version {
            Some(v) => format!("{} {v}", self.name),
            None => self.name.clone(),
        }
    }
}

/// Category of a technology name, for display.
pub fn category_of(name: &str) -> Option<&'static str> {
    DB.iter()
        .find(|t| t.name == name)
        .map(|t| t.category.as_str())
}

fn version_of(re: &Regex, hay: &str) -> Option<Option<String>> {
    let c = re.captures(hay)?;
    Some(c.name("v").map(|m| m.as_str().to_string()))
}

/// Identify technologies from response headers and the page body.
pub fn detect(headers: &[(String, String)], body: &str) -> Vec<Detection> {
    let hdr: Vec<(String, &str)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str()))
        .collect();
    let cookies: Vec<&str> = hdr
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .filter_map(|(_, v)| v.split('=').next().map(str::trim))
        .collect();
    let scripts: Vec<&str> = SCRIPT_SRC
        .captures_iter(body)
        .filter_map(|c| c.get(1).map(|m| m.as_str()))
        .collect();
    let metas: Vec<(String, String)> = META_TAG
        .find_iter(body)
        .filter_map(|m| {
            let mut name = None;
            let mut content = None;
            for a in ATTR.captures_iter(m.as_str()) {
                let val = a.get(2).or_else(|| a.get(3)).map(|x| x.as_str().trim());
                match a[1].to_ascii_lowercase().as_str() {
                    "name" | "property" => name = val.map(str::to_ascii_lowercase),
                    "content" => content = val.map(str::to_string),
                    _ => {}
                }
            }
            Some((name?, content?))
        })
        .collect();

    let mut found: Vec<Detection> = Vec::new();
    for t in DB.iter() {
        // Every signal is tried; the first one that carries a version wins.
        let mut hit = false;
        let mut version: Option<String> = None;
        let mut note = |v: Option<Option<String>>| {
            if let Some(v) = v {
                hit = true;
                if version.is_none() {
                    version = v;
                }
            }
        };
        for (name, re) in &t.headers {
            for (k, v) in &hdr {
                if k == name {
                    note(version_of(re, v));
                }
            }
        }
        for re in &t.cookies {
            for c in &cookies {
                note(version_of(re, c));
            }
        }
        for (name, re) in &t.meta {
            for (k, v) in &metas {
                if k == name {
                    note(version_of(re, v));
                }
            }
        }
        for re in &t.html {
            note(version_of(re, body));
        }
        for re in &t.scripts {
            for s in &scripts {
                note(version_of(re, s));
            }
        }
        if hit {
            found.push(Detection {
                name: t.name.clone(),
                category: t.category.clone(),
                version,
            });
        }
    }

    // Pull in implied technologies (transitively), without versions.
    let mut i = 0;
    while i < found.len() {
        let implied: Vec<String> = DB
            .iter()
            .find(|t| t.name == found[i].name)
            .map(|t| t.implies.clone())
            .unwrap_or_default();
        for name in implied {
            if !found.iter().any(|d| d.name == name) {
                if let Some(t) = DB.iter().find(|t| t.name == name) {
                    found.push(Detection {
                        name: t.name.clone(),
                        category: t.category.clone(),
                        version: None,
                    });
                }
            }
        }
        i += 1;
    }
    found
}

fn parts(v: &str) -> Vec<&str> {
    v.split('.').collect()
}

/// Match a version to the longest listed branch it belongs to. OpenSSL's
/// letter suffix ("1.0.2k") is ignored for matching.
fn branch_for(product: &str, version: &str) -> Option<(&'static str, &'static Support)> {
    let branches = LIFECYCLE.get(product)?;
    let v = version.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let vp = parts(v);
    branches
        .iter()
        .filter(|(b, _)| {
            let bp = parts(b);
            bp.len() <= vp.len() && bp.iter().zip(&vp).all(|(x, y)| x == y)
        })
        .max_by_key(|(b, _)| parts(b).len())
        .map(|(b, s)| (b.as_str(), s))
}

/// Support verdict for a detection on `today`: the branch and, when it has
/// ended, the date (None = ended with no published date).
pub fn unsupported(d: &Detection, today: NaiveDate) -> Option<(String, Option<NaiveDate>)> {
    let product = DB.iter().find(|t| t.name == d.name)?.lifecycle.as_deref()?;
    let (branch, s) = branch_for(product, d.version.as_deref()?)?;
    match s {
        Support::Active => None,
        Support::Ended => Some((branch.to_string(), None)),
        Support::Until(date) if *date < today => Some((branch.to_string(), Some(*date))),
        Support::Until(_) => None,
    }
}

/// Text of a SOFTWARE_END_OF_LIFE event.
pub fn eol_text(d: &Detection, branch: &str, since: Option<NaiveDate>) -> String {
    // "1" alone reads oddly; "1.x" says it's a whole major line.
    let branch = if branch.contains('.') {
        branch.to_string()
    } else {
        format!("{branch}.x")
    };
    match since {
        Some(date) => format!(
            "{}: {branch} branch unsupported since {}",
            d.label(),
            date.format("%Y-%m-%d")
        ),
        None => format!("{}: {branch} branch no longer supported", d.label()),
    }
}

#[async_trait]
impl Module for TechDetect {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        // Once per site root, like the template scanner.
        let Ok(u) = url::Url::parse(&event.data) else {
            return Ok(());
        };
        if u.path() != "/" || u.query().is_some() {
            return Ok(());
        }
        let resp = ctx.http.get_cached(&event.data).await?;
        let today = chrono::Utc::now().date_naive();
        for d in detect(&resp.headers, &resp.body) {
            ctx.emit("SOFTWARE_USED", d.label(), event).await;
            if let Some((branch, since)) = unsupported(&d, today) {
                let ev = Event::new(
                    ctx.scan_id,
                    "SOFTWARE_END_OF_LIFE",
                    eol_text(&d, &branch, since),
                    "tech_detect",
                    Some(event),
                )
                .with_risk(50);
                ctx.emit_event(ev).await;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn names(d: &[Detection]) -> Vec<String> {
        d.iter().map(|x| x.label()).collect()
    }

    #[test]
    fn database_loads() {
        assert!(DB.len() > 60);
        for t in DB.iter() {
            for i in &t.implies {
                assert!(
                    DB.iter().any(|x| &x.name == i),
                    "{} implies unknown {i}",
                    t.name
                );
            }
            if let Some(l) = &t.lifecycle {
                assert!(
                    LIFECYCLE.contains_key(l),
                    "{} has unknown lifecycle {l}",
                    t.name
                );
            }
        }
    }

    #[test]
    fn detects_stack_with_versions() {
        let headers = h(&[
            ("Server", "nginx/1.18.0 (Ubuntu)"),
            ("X-Powered-By", "PHP/7.4.3"),
            ("Set-Cookie", "PHPSESSID=abc; path=/"),
            ("CF-RAY", "8a1b2c3d4e-LHR"),
        ]);
        let body = r#"<html><head>
            <meta content="WordPress 6.4.2" name="generator">
            <script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
            <script src='https://cdn.example.net/bootstrap/3.3.7/js/bootstrap.min.js'></script>
            <script src="https://www.googletagmanager.com/gtm.js?id=GTM-XXXX"></script>
            </head><body><img src="/wp-content/uploads/a.png"></body></html>"#;
        let d = detect(&headers, body);
        let n = names(&d);
        for want in [
            "nginx 1.18.0",
            "PHP 7.4.3",
            "WordPress 6.4.2",
            "jQuery 3.7.1",
            "Bootstrap 3.3.7",
            "Cloudflare",
            "Google Tag Manager",
            "MySQL",
        ] {
            assert!(n.contains(&want.to_string()), "missing {want} in {n:?}");
        }
        // One entry per technology even when several signals fire.
        assert_eq!(n.iter().filter(|x| x.starts_with("PHP")).count(), 1);
    }

    #[test]
    fn detects_expanded_signatures() {
        let body = r#"<html><head>
            <meta name="generator" content="Craft CMS 4.5.0">
            <script src="https://cdn.tailwindcss.com"></script>
            <script src="https://browser.sentry-cdn.com/7.0/bundle.min.js"></script>
            <script src="https://js.stripe.com/v3/"></script>
            <script src="https://client.crisp.chat/l.js"></script>
            <script src="https://cdn.jsdelivr.net/npm/swiper@9.0.0/swiper-bundle.min.js"></script>
            <link rel="stylesheet" href="https://unpkg.com/bulma@0.9/css/bulma.min.css">
            </head><body>
            <div class="/wp-content/plugins/elementor/assets/x.css"></div>
            </body></html>"#;
        let n = names(&detect(&h(&[("Content-Type", "text/html")]), body));
        for want in [
            "Craft CMS 4.5.0",
            "Tailwind CSS",
            "Sentry",
            "Stripe",
            "Crisp",
            "Swiper 9.0.0",
            "Bulma",
            "jsDelivr",
            "Elementor",
            "WordPress", // implied by Elementor
        ] {
            assert!(n.iter().any(|x| x == want), "missing {want} in {n:?}");
        }
    }

    #[test]
    fn detects_infra_and_admin_panels() {
        // Header-based, with versions, feeding cve_lookup.
        let jenkins = detect(&h(&[("X-Jenkins", "2.426.1")]), "<html></html>");
        assert!(
            names(&jenkins).contains(&"Jenkins 2.426.1".to_string()),
            "{:?}",
            names(&jenkins)
        );
        let kibana = detect(
            &h(&[("kbn-version", "8.11.0"), ("kbn-name", "node-1")]),
            "<html></html>",
        );
        assert!(names(&kibana).contains(&"Kibana 8.11.0".to_string()));

        // Cookie / html based.
        let grafana = detect(
            &h(&[("Set-Cookie", "grafana_session=abc; Path=/")]),
            "<html><body>x</body></html>",
        );
        assert!(names(&grafana).contains(&"Grafana".to_string()));

        let pma = detect(
            &h(&[("Content-Type", "text/html")]),
            r#"<html><head><title>phpMyAdmin</title></head></html>"#,
        );
        let n = names(&pma);
        assert!(n.contains(&"phpMyAdmin".to_string()));
        assert!(n.contains(&"PHP".to_string()), "phpMyAdmin implies PHP");

        // Meta generator with version.
        let mw = detect(
            &h(&[("Content-Type", "text/html")]),
            r#"<html><head><meta name="generator" content="MediaWiki 1.41.0"></head></html>"#,
        );
        assert!(names(&mw).contains(&"MediaWiki 1.41.0".to_string()));

        // Hosting header.
        let vercel = detect(
            &h(&[("Server", "Vercel"), ("x-vercel-id", "abc")]),
            "<html></html>",
        );
        assert!(names(&vercel).contains(&"Vercel".to_string()));
    }

    #[test]
    fn no_false_positives_on_plain_page() {
        let d = detect(
            &h(&[("Content-Type", "text/html")]),
            "<html><head><title>Hi</title></head><body>hello</body></html>",
        );
        assert!(d.is_empty(), "{:?}", names(&d));
    }

    #[test]
    fn support_windows() {
        let day = NaiveDate::from_ymd_opt(2026, 10, 17).unwrap();
        let mk = |name: &str, v: &str| Detection {
            name: name.into(),
            category: String::new(),
            version: Some(v.into()),
        };
        let eol = |n: &str, v: &str| unsupported(&mk(n, v), day);

        assert_eq!(
            eol("nginx", "1.18.0"),
            Some(("1.18".into(), NaiveDate::from_ymd_opt(2021, 4, 20)))
        );
        assert_eq!(eol("nginx", "1.30.1"), None);
        assert_eq!(
            eol("nginx", "1.99.0"),
            None,
            "unknown branch is never flagged"
        );
        assert_eq!(
            eol("PHP", "8.2.10"),
            None,
            "ends 2026-12-31, still in window"
        );
        assert!(eol("PHP", "7.4.3").is_some());
        assert!(eol("OpenSSL", "1.0.2k").is_some(), "letter suffix ignored");
        assert_eq!(eol("OpenSSL", "3.5.1"), None);
        assert!(eol("OpenSSL", "3.0.13").is_some(), "3.0 ended 2026-09-07");
        assert_eq!(eol("jQuery", "1.12.4").map(|x| x.1), Some(None));
        assert_eq!(eol("WordPress", "6.4.2"), None);
        assert_eq!(eol("Drupal", "10"), None, "major-only can't pick a branch");
        assert!(eol("Drupal", "7").is_some());
        assert!(eol("Microsoft IIS", "8.5").is_some());
        assert_eq!(eol("Cloudflare", "1"), None, "no lifecycle data");
        // The same version flips once its end date passes.
        let earlier = NaiveDate::from_ymd_opt(2026, 9, 1).unwrap();
        assert_eq!(unsupported(&mk("OpenSSL", "3.0.13"), earlier), None);
    }

    #[test]
    fn eol_text_reads_well() {
        let d = Detection {
            name: "nginx".into(),
            category: String::new(),
            version: Some("1.18.0".into()),
        };
        assert_eq!(
            eol_text(&d, "1.18", NaiveDate::from_ymd_opt(2021, 4, 20)),
            "nginx 1.18.0: 1.18 branch unsupported since 2021-04-20"
        );
        let jq = Detection {
            name: "jQuery".into(),
            category: String::new(),
            version: Some("1.12.4".into()),
        };
        assert_eq!(
            eol_text(&jq, "1", None),
            "jQuery 1.12.4: 1.x branch no longer supported"
        );
    }
}
