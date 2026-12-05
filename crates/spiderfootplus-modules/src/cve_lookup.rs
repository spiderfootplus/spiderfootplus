//! Version → CVE enrichment. Spiderfootplus already fingerprints software and its
//! version ("nginx 1.18.0"); this module turns that into an actionable verdict —
//! the known CVEs for that exact version, each weighted by whether it is being
//! *actively exploited* (CISA KEV) and by its predicted exploitation probability
//! (FIRST EPSS). That KEV/EPSS context is the difference between "47 CVEs" and
//! "one CVE that is on the exploited list — fix this first".
//!
//! Detect-only and read-only: it looks software up against public vulnerability
//! data, it never probes the target for the vulnerability. All data sources are
//! free and need no key; an optional National Vulnerability Database key only
//! raises the request rate. KEV and EPSS corpora are fetched once per scan and
//! cached.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::OnceCell;

/// `product[ /]version` → (product lowercased, version). Handles both the
/// "nginx 1.18.0" shape of SOFTWARE_USED and the "nginx/1.18.0" shape of a
/// Server banner. A trailing build/distro suffix (e.g. "(Ubuntu)") is ignored.
static PV: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?i)^([a-z0-9 .+_-]+?)[ /]v?(\d+\.\d+(?:\.\d+){0,2})\b").unwrap());

pub fn parse_product_version(s: &str) -> Option<(String, String)> {
    let c = PV.captures(s.trim())?;
    let product = c.get(1)?.as_str().trim().to_lowercase();
    let version = c.get(2)?.as_str().to_string();
    if product.is_empty() {
        return None;
    }
    Some((product, version))
}

/// Vendor/product pairs where the CPE differs from the plain name. Everything
/// not listed falls back to vendor == product (correct for nginx, drupal,
/// joomla, jquery, grafana, jenkins, gitlab, redis, mongodb, postgresql, …)
/// when the name is a single clean token.
fn cpe_vendor_product(product: &str) -> Option<(String, String)> {
    let exact: &[(&str, &str, &str)] = &[
        ("apache", "apache", "http_server"),
        ("apache httpd", "apache", "http_server"),
        ("httpd", "apache", "http_server"),
        ("apache tomcat", "apache", "tomcat"),
        ("tomcat", "apache", "tomcat"),
        (
            "microsoft-iis",
            "microsoft",
            "internet_information_services",
        ),
        ("iis", "microsoft", "internet_information_services"),
        ("mysql", "oracle", "mysql"),
        ("openssh", "openbsd", "openssh"),
        ("ssh", "openbsd", "openssh"),
        ("node.js", "nodejs", "node.js"),
        ("nodejs", "nodejs", "node.js"),
        ("elasticsearch", "elastic", "elasticsearch"),
        ("bootstrap", "getbootstrap", "bootstrap"),
    ];
    if let Some((_, v, p)) = exact.iter().find(|(name, _, _)| *name == product) {
        return Some((v.to_string(), p.to_string()));
    }
    // Generic fallback: a single clean token is its own vendor and product.
    if product
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        return Some((product.to_string(), product.to_string()));
    }
    None
}

/// Every NVD vendor a product is filed under. NVD re-files a product when it
/// changes hands but leaves older CVEs under the old vendor, so both are
/// needed to see the full history.
fn vendors_for<'a>(vendor: &'a str, product: &str) -> Vec<&'a str> {
    match (vendor, product) {
        ("nginx", "nginx") => vec!["nginx", "f5"],
        _ => vec![vendor],
    }
}

/// Build the CPE 2.3 URI NVD matches a version against.
fn cpe_for(vendor: &str, product: &str, version: &str) -> String {
    format!("cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*")
}

/// One CVE pulled from an NVD 2.0 response item.
#[derive(Clone)]
struct Cve {
    id: String,
    score: f64,
    severity: Severity,
    summary: String,
    /// NVD tagged at least one reference as an "Exploit" — a public exploit or
    /// proof-of-concept is known to exist for this CVE.
    has_exploit: bool,
}

/// True when any NVD reference for this CVE is tagged "Exploit" — i.e. a public
/// exploit or PoC exists. This reads data already present in the response, so it
/// costs no extra request.
fn has_exploit_reference(cve: &Value) -> bool {
    cve.get("references")
        .and_then(Value::as_array)
        .is_some_and(|refs| {
            refs.iter()
                .filter_map(|r| r.get("tags").and_then(Value::as_array))
                .flatten()
                .any(|t| t.as_str() == Some("Exploit"))
        })
}

fn severity_from(label: &str, score: f64) -> Severity {
    match label.to_ascii_uppercase().as_str() {
        "CRITICAL" => Severity::Critical,
        "HIGH" => Severity::High,
        "MEDIUM" => Severity::Medium,
        "LOW" => Severity::Low,
        _ if score >= 9.0 => Severity::Critical,
        _ if score >= 7.0 => Severity::High,
        _ if score >= 4.0 => Severity::Medium,
        _ if score > 0.0 => Severity::Low,
        _ => Severity::Unknown,
    }
}

/// Pull (score, severity-label) from the best available CVSS metric: v3.1, then
/// v3.0, then v2 (which has no severity label, so derive it from the score).
fn cvss_of(metrics: &Value) -> (f64, String) {
    for key in ["cvssMetricV31", "cvssMetricV30"] {
        if let Some(m) = metrics.get(key).and_then(|a| a.get(0)) {
            let d = m.get("cvssData");
            let score = d
                .and_then(|d| d.get("baseScore"))
                .and_then(Value::as_f64)
                .unwrap_or(0.0);
            let sev = d
                .and_then(|d| d.get("baseSeverity"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if score > 0.0 {
                return (score, sev);
            }
        }
    }
    if let Some(m) = metrics.get("cvssMetricV2").and_then(|a| a.get(0)) {
        let score = m
            .get("cvssData")
            .and_then(|d| d.get("baseScore"))
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        return (score, String::new());
    }
    (0.0, String::new())
}

/// Compare two dotted version strings numerically (1.9.0 < 1.10.0), padding the
/// shorter with zeros. Non-numeric segments fall back to lexical comparison so a
/// stray pre-release tag never panics.
fn version_cmp(a: &str, b: &str) -> Ordering {
    let pa: Vec<&str> = a.split('.').collect();
    let pb: Vec<&str> = b.split('.').collect();
    for i in 0..pa.len().max(pb.len()) {
        let x = pa.get(i).copied().unwrap_or("0");
        let y = pb.get(i).copied().unwrap_or("0");
        let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(xi), Ok(yi)) => xi.cmp(&yi),
            _ => x.cmp(y),
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    Ordering::Equal
}

/// Does our detected `version` satisfy one NVD `cpeMatch` node for our product?
/// The node must be `vulnerable: true` and its criteria vendor:product must equal
/// ours; then the version is checked against the criteria's exact version or its
/// range bounds. A wildcard version with no bounds means "all versions affected".
fn cpe_match_applies(m: &Value, vendor: &str, product: &str, version: &str) -> bool {
    if m.get("vulnerable").and_then(Value::as_bool) != Some(true) {
        return false;
    }
    let Some(crit) = m.get("criteria").and_then(Value::as_str) else {
        return false;
    };
    // cpe:2.3:a:vendor:product:version:...  → indices 3, 4, 5
    let parts: Vec<&str> = crit.split(':').collect();
    if parts.len() < 6 {
        return false;
    }
    if !parts[3].eq_ignore_ascii_case(vendor) || !parts[4].eq_ignore_ascii_case(product) {
        return false;
    }
    let crit_ver = parts[5];
    // A version pinned in the criteria must match exactly.
    if crit_ver != "*" && crit_ver != "-" {
        return version_cmp(crit_ver, version) == Ordering::Equal;
    }
    // Wildcard version: honour whatever range bounds are present. Absent bounds
    // mean the whole product line is affected.
    let g = |k: &str| m.get(k).and_then(Value::as_str);
    if let Some(v) = g("versionStartIncluding") {
        if version_cmp(version, v) == Ordering::Less {
            return false;
        }
    }
    if let Some(v) = g("versionStartExcluding") {
        if version_cmp(version, v) != Ordering::Greater {
            return false;
        }
    }
    if let Some(v) = g("versionEndIncluding") {
        if version_cmp(version, v) == Ordering::Greater {
            return false;
        }
    }
    if let Some(v) = g("versionEndExcluding") {
        if version_cmp(version, v) != Ordering::Less {
            return false;
        }
    }
    true
}

/// A CVE applies to our product+version only if at least one `vulnerable: true`
/// cpeMatch for our vendor:product covers our version. NVD's `cpeName` search
/// also returns records where our product is merely a non-vulnerable "running-on"
/// component, or where the vulnerable range excludes our version; this drops those.
/// If a record carries no `configurations` (rare — reserved/awaiting-analysis) we
/// trust the server-side match rather than silently dropping it.
fn cve_applies(cve: &Value, vendor: &str, product: &str, version: &str) -> bool {
    let Some(configs) = cve.get("configurations").and_then(Value::as_array) else {
        return true;
    };
    if configs.is_empty() {
        return true;
    }
    configs
        .iter()
        .filter_map(|c| c.get("nodes").and_then(Value::as_array))
        .flatten()
        .filter_map(|n| n.get("cpeMatch").and_then(Value::as_array))
        .flatten()
        .any(|m| cpe_match_applies(m, vendor, product, version))
}

/// Parse NVD 2.0 `vulnerabilities[]` into CVEs, keeping only those that genuinely
/// apply to `vendor`/`product` at `version` (see `cve_applies`).
fn parse_nvd(body: &str, vendor: &str, product: &str, version: &str) -> Vec<Cve> {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let Some(items) = v.get("vulnerabilities").and_then(Value::as_array) else {
        return out;
    };
    for it in items {
        let cve = match it.get("cve") {
            Some(c) => c,
            None => continue,
        };
        let Some(id) = cve.get("id").and_then(Value::as_str) else {
            continue;
        };
        // Verify the match ourselves: NVD's cpeName search is permissive, so drop
        // CVEs where our product is only a non-vulnerable component or where the
        // affected range does not include our version.
        if !cve_applies(cve, vendor, product, version) {
            continue;
        }
        let (score, label) = cve
            .get("metrics")
            .map(cvss_of)
            .unwrap_or((0.0, String::new()));
        let summary = cve
            .get("descriptions")
            .and_then(Value::as_array)
            .and_then(|ds| {
                ds.iter()
                    .find(|d| d.get("lang").and_then(Value::as_str) == Some("en"))
            })
            .and_then(|d| d.get("value"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        out.push(Cve {
            id: id.to_string(),
            score,
            severity: severity_from(&label, score),
            summary,
            has_exploit: has_exploit_reference(cve),
        });
    }
    out
}

/// Fetch a URL once (for KEV), capped. Free function so the OnceCell init
/// closure does not capture `&ctx` and trip the borrow checker.
async fn fetch_once(ctx: &ModuleCtx, url: &str, maxbytes: usize) -> Option<String> {
    if url.is_empty() {
        return None;
    }
    match ctx.http.get_cached(url).await {
        Ok(r) if r.status < 400 => Some(r.body.chars().take(maxbytes).collect()),
        _ => None,
    }
}

/// The CISA Known-Exploited-Vulnerabilities set (CVE IDs), fetched once.
fn parse_kev(body: &str) -> HashSet<String> {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("vulnerabilities").and_then(Value::as_array).map(|a| {
                a.iter()
                    .filter_map(|e| e.get("cveID").and_then(Value::as_str).map(str::to_string))
                    .collect()
            })
        })
        .unwrap_or_default()
}

pub struct CveLookup {
    kev: Arc<OnceCell<HashSet<String>>>,
}

impl Default for CveLookup {
    fn default() -> Self {
        Self {
            kev: Arc::new(OnceCell::new()),
        }
    }
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "cve_lookup",
        summary: "Map detected software versions to known CVEs and flag the ones that are actively exploited (CISA KEV) or high-probability (EPSS)",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["slow"],
        watched: ["SOFTWARE_USED", "WEBSERVER_BANNER"],
        produced: ["VULNERABILITY_CVE_CRITICAL", "VULNERABILITY_CVE_HIGH", "VULNERABILITY_CVE_MEDIUM", "VULNERABILITY_CVE_LOW"],
        options: [
            ("api_key", "", "National Vulnerability Database API key (optional; raises the request rate)"),
            ("api_base", "https://services.nvd.nist.gov/rest/json/cves/2.0", "NVD CVE API 2.0 base URL"),
            ("kev_url", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "CISA Known-Exploited-Vulnerabilities JSON feed"),
            ("epss_base", "https://api.first.org/data/v1/epss", "FIRST EPSS API base URL (set empty to skip EPSS)"),
            ("max_software", "20", "Stop after looking up this many distinct software versions"),
            ("max_cves", "15", "Report at most this many CVEs per software (highest CVSS first)"),
            ("min_cvss", "0", "Only report CVEs with a CVSS base score at or above this (0-10)"),
            ("delay_ms", "6500", "Pause between NVD requests to respect its rate limit (lower is safe with an api_key)")
        ],
        source: "National Vulnerability Database, CISA KEV, FIRST EPSS"
    }
});

impl CveLookup {
    /// EPSS score (0..1) per CVE for a batch, in one request. Empty on any error.
    async fn epss(&self, ctx: &ModuleCtx, ids: &[String]) -> HashMap<String, f64> {
        let base = ctx.opt("epss_base").unwrap_or("");
        if base.is_empty() || ids.is_empty() {
            return HashMap::new();
        }
        let req = ctx.http.raw().get(base).query(&[("cve", ids.join(","))]);
        let Ok(resp) = ctx.http.send(req).await else {
            return HashMap::new();
        };
        if resp.status != 200 {
            return HashMap::new();
        }
        let mut out = HashMap::new();
        if let Ok(v) = serde_json::from_str::<Value>(&resp.body) {
            if let Some(rows) = v.get("data").and_then(Value::as_array) {
                for r in rows {
                    if let (Some(cve), Some(e)) = (
                        r.get("cve").and_then(Value::as_str),
                        r.get("epss").and_then(Value::as_str),
                    ) {
                        if let Ok(f) = e.parse::<f64>() {
                            out.insert(cve.to_string(), f);
                        }
                    }
                }
            }
        }
        out
    }

    async fn kev_set(&self, ctx: &ModuleCtx) -> &HashSet<String> {
        self.kev
            .get_or_init(|| async {
                match fetch_once(ctx, ctx.opt("kev_url").unwrap_or(""), 16_777_216).await {
                    Some(body) => parse_kev(&body),
                    None => HashSet::new(),
                }
            })
            .await
    }
}

#[async_trait]
impl Module for CveLookup {
    /// The NVD API allows a few requests per 30 seconds without a key.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Some((product, version)) = parse_product_version(&event.data) else {
            return Ok(());
        };
        let Some((vendor, cpe_product)) = cpe_vendor_product(&product) else {
            return Ok(());
        };
        let cpe = cpe_for(&vendor, &cpe_product, &version);

        // Cap total distinct lookups, and never query the same CPE twice.
        if !ctx.first_in_capped("", cpe.as_str(), ctx.opt_usize("max_software", 20)) {
            return Ok(());
        }

        let base = ctx
            .opt("api_base")
            .unwrap_or("https://services.nvd.nist.gov/rest/json/cves/2.0");
        let key = ctx.opt("api_key").unwrap_or("");
        let delay = ctx.opt_usize("delay_ms", 6500);
        let min_cvss: f64 = ctx.opt("min_cvss").unwrap_or("0").parse().unwrap_or(0.0);

        // A product can be filed under more than one vendor (nginx moved to
        // f5 in 2020): query each and merge, so neither era of CVEs is missed.
        let mut cves: Vec<Cve> = Vec::new();
        let mut ids = HashSet::new();
        for v in vendors_for(&vendor, &cpe_product) {
            // Respect the NVD rate limit before each query.
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay as u64)).await;
            }
            let cpe = cpe_for(v, &cpe_product, &version);
            let mut req = ctx
                .http
                .raw()
                .get(base)
                .query(&[("cpeName", cpe.as_str()), ("resultsPerPage", "100")]);
            if !key.is_empty() {
                req = req.header("apiKey", key);
            }
            let resp = ctx.http.send(req).await?;
            match resp.status {
                200 => {}
                // NVD answers 404 for a CPE name it has never seen.
                404 => continue,
                s => anyhow::bail!("NVD returned HTTP {s} for {cpe}"),
            }
            for c in parse_nvd(&resp.body, v, &cpe_product, &version) {
                if c.score >= min_cvss && ids.insert(c.id.clone()) {
                    cves.push(c);
                }
            }
        }
        if cves.is_empty() {
            return Ok(());
        }
        // Highest CVSS first, capped.
        cves.sort_by(|a, b| {
            b.score
                .partial_cmp(&a.score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        cves.truncate(ctx.opt_usize("max_cves", 15));

        let kev = self.kev_set(ctx).await;
        let ids: Vec<String> = cves.iter().map(|c| c.id.clone()).collect();
        let epss = self.epss(ctx, &ids).await;

        for c in cves {
            let exploited = kev.contains(&c.id);
            // Actively-exploited CVEs matter regardless of CVSS band — never
            // report a KEV finding below High.
            let sev =
                if exploited && (c.severity == Severity::Low || c.severity == Severity::Medium) {
                    Severity::High
                } else {
                    c.severity
                };
            let mut tags = format!("CVSS {:.1}", c.score);
            if exploited {
                tags.push_str(", actively exploited (KEV)");
            }
            if let Some(p) = epss.get(&c.id) {
                tags.push_str(&format!(", EPSS {:.0}%", p * 100.0));
            }
            // A public exploit/PoC exists (NVD "Exploit"-tagged reference), but it
            // is not on the actively-exploited list — still a prioritization signal.
            if c.has_exploit && !exploited {
                tags.push_str(", public exploit available");
            }
            let desc: String = c.summary.chars().take(140).collect();
            let msg = format!(
                "[cve_lookup] {product} {version}: {} ({tags}) — {desc}",
                c.id
            );
            let ev = Event::new(
                ctx.scan_id,
                sev.event_type(),
                msg,
                "cve_lookup",
                Some(event),
            )
            .with_risk(sev.risk());
            ctx.emit_event(ev).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_both_shapes() {
        assert_eq!(
            parse_product_version("nginx 1.18.0"),
            Some(("nginx".into(), "1.18.0".into()))
        );
        assert_eq!(
            parse_product_version("nginx/1.18.0"),
            Some(("nginx".into(), "1.18.0".into()))
        );
        assert_eq!(
            parse_product_version("Apache/2.4.41 (Ubuntu)"),
            Some(("apache".into(), "2.4.41".into()))
        );
        assert_eq!(
            parse_product_version("WordPress 6.2"),
            Some(("wordpress".into(), "6.2".into()))
        );
        // No version → nothing to look up.
        assert_eq!(parse_product_version("Amazon CloudFront"), None);
        assert_eq!(parse_product_version("cloudflare"), None);
    }

    #[test]
    fn maps_cpe_vendor_product() {
        assert_eq!(
            cpe_vendor_product("apache"),
            Some(("apache".into(), "http_server".into()))
        );
        assert_eq!(
            cpe_vendor_product("mysql"),
            Some(("oracle".into(), "mysql".into()))
        );
        // generic single-token fallback
        assert_eq!(
            cpe_vendor_product("nginx"),
            Some(("nginx".into(), "nginx".into()))
        );
        // nginx CVEs since 2020 are filed under f5, older ones under nginx
        assert_eq!(vendors_for("nginx", "nginx"), vec!["nginx", "f5"]);
        assert_eq!(vendors_for("apache", "http_server"), vec!["apache"]);
        // multi-word, unmapped → skip (avoid a garbage CPE)
        assert_eq!(cpe_vendor_product("google fonts"), None);
    }

    #[test]
    fn builds_cpe() {
        assert_eq!(
            cpe_for("nginx", "nginx", "1.18.0"),
            "cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"
        );
    }

    #[test]
    fn parses_nvd_and_kev() {
        let body = r#"{"vulnerabilities":[
          {"cve":{"id":"CVE-2021-23017","metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},
            "descriptions":[{"lang":"en","value":"A resolver bug in nginx."}]}},
          {"cve":{"id":"CVE-2019-9511","metrics":{"cvssMetricV2":[{"cvssData":{"baseScore":5.0}}]},
            "descriptions":[{"lang":"en","value":"HTTP/2 flood."}]}}
        ]}"#;
        // No configurations in these fixtures → trusted (kept).
        let cves = parse_nvd(body, "nginx", "nginx", "1.18.0");
        assert_eq!(cves.len(), 2);
        assert_eq!(cves[0].id, "CVE-2021-23017");
        assert_eq!(cves[0].severity, Severity::Critical);
        // v2-only score derives a severity band
        assert_eq!(cves[1].severity, Severity::Medium);

        let kev = parse_kev(r#"{"vulnerabilities":[{"cveID":"CVE-2021-23017"}]}"#);
        assert!(kev.contains("CVE-2021-23017"));
        assert!(!kev.contains("CVE-2019-9511"));
    }

    #[test]
    fn version_compare_is_numeric() {
        assert_eq!(version_cmp("1.9.0", "1.10.0"), Ordering::Less);
        assert_eq!(version_cmp("1.12.4", "1.12.4"), Ordering::Equal);
        assert_eq!(version_cmp("2.0", "1.99.99"), Ordering::Greater);
        // shorter string is zero-padded: 3.5 == 3.5.0
        assert_eq!(version_cmp("3.5", "3.5.0"), Ordering::Equal);
    }

    // Build one NVD vulnerability item with a single configuration node.
    fn vuln(id: &str, cpematch: &str) -> String {
        format!(
            r#"{{"cve":{{"id":"{id}","metrics":{{"cvssMetricV31":[{{"cvssData":{{"baseScore":7.5,"baseSeverity":"HIGH"}}}}]}},
            "descriptions":[{{"lang":"en","value":"x"}}],
            "configurations":[{{"nodes":[{{"operator":"OR","cpeMatch":[{cpematch}]}}]}}]}}}}"#
        )
    }

    #[test]
    fn drops_non_applicable_cves() {
        // jQuery 1.12.4: a range CVE that covers it, an out-of-range CVE, a
        // non-vulnerable "running-on" node, and a wrong-product node.
        let covers = vuln(
            "CVE-COVERS",
            r#"{"vulnerable":true,"criteria":"cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*","versionEndExcluding":"3.5.0"}"#,
        );
        let out_of_range = vuln(
            "CVE-OOR",
            r#"{"vulnerable":true,"criteria":"cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*","versionStartIncluding":"3.0.0"}"#,
        );
        let not_vuln = vuln(
            "CVE-RUNON",
            r#"{"vulnerable":false,"criteria":"cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*"}"#,
        );
        let wrong_product = vuln(
            "CVE-OTHER",
            r#"{"vulnerable":true,"criteria":"cpe:2.3:a:jquery:jquery-ui:*:*:*:*:*:*:*:*"}"#,
        );
        let body = format!(
            r#"{{"vulnerabilities":[{covers},{out_of_range},{not_vuln},{wrong_product}]}}"#
        );
        let cves = parse_nvd(&body, "jquery", "jquery", "1.12.4");
        let ids: Vec<&str> = cves.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["CVE-COVERS"]);
    }

    #[test]
    fn detects_exploit_tagged_reference() {
        let with = serde_json::json!({
            "references": [
                {"url": "https://a", "tags": ["Third Party Advisory"]},
                {"url": "https://b", "tags": ["Exploit", "Patch"]}
            ]
        });
        let without = serde_json::json!({
            "references": [{"url": "https://a", "tags": ["Vendor Advisory"]}]
        });
        assert!(has_exploit_reference(&with));
        assert!(!has_exploit_reference(&without));
        // Missing references array → no exploit flag, no panic.
        assert!(!has_exploit_reference(&serde_json::json!({})));
    }

    #[test]
    fn exact_version_pin_matches_only_that_version() {
        let pinned = vuln(
            "CVE-PIN",
            r#"{"vulnerable":true,"criteria":"cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"}"#,
        );
        let body = format!(r#"{{"vulnerabilities":[{pinned}]}}"#);
        assert_eq!(parse_nvd(&body, "nginx", "nginx", "1.18.0").len(), 1);
        assert_eq!(parse_nvd(&body, "nginx", "nginx", "1.20.0").len(), 0);
    }
}
