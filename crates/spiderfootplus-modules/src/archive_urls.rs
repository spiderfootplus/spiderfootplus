//! Historical URL and parameter discovery from web archives. Pulls every
//! archived URL under the target domain, keeps the ones with query
//! parameters, normalises their values away, and emits one URL_PARAMETER
//! per distinct (path, parameter set). Those are the injection points a
//! vulnerability scanner wants.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::BTreeSet;

pub struct ArchiveUrls;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "archive_urls",
        summary: "Historical URLs and query parameters for the target domain from web archives (Wayback Machine and Common Crawl)",
        categories: ["Search Engines"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: ["slow"],
        watched: ["DOMAIN_NAME"],
        produced: ["LINKED_URL_INTERNAL", "URL_PARAMETER", "INTERNET_NAME", "URL_STATIC_HISTORIC", "URL_JAVASCRIPT_HISTORIC", "INTERESTING_FILE_HISTORIC"],
        options: [
            ("maxurls", "20000", "Stop after this many archived URLs"),
            ("subdomains", "true", "Include subdomains (*.domain)"),
            ("placeholder", "FUZZ", "Value substituted for every query parameter"),
            ("skip_extensions", "png,jpg,jpeg,gif,svg,ico,css,woff,woff2,ttf,eot,mp4,mp3,pdf,zip", "Static file extensions to ignore"),
            ("sources", "wayback,commoncrawl", "Which archives to query, comma list"),
            ("retries", "2", "Retry a web archive this many times on a transient network error or 5xx"),
            ("timeout_secs", "12", "Give up on a single web-archive request after this long (archives throttle and hang)"),
            ("wayback_base", "https://web.archive.org", "Wayback Machine CDX base URL"),
            ("cc_base", "https://index.commoncrawl.org", "Common Crawl index base URL")
        ],
        source: "https://web.archive.org"
    }
});

/// Normalise a URL: drop fragment, sort parameters, replace values.
pub fn normalise(raw: &str, placeholder: &str) -> Option<(String, Option<String>, Vec<String>)> {
    let mut u = url::Url::parse(raw.trim()).ok()?;
    u.set_fragment(None);
    let host = u.host_str()?.to_lowercase();
    let params: BTreeSet<String> = u
        .query_pairs()
        .map(|(k, _)| k.into_owned())
        .filter(|k| !k.is_empty())
        .collect();
    let plain = {
        let mut p = u.clone();
        p.set_query(None);
        p.to_string()
    };
    if params.is_empty() {
        return Some((host, None, vec![]));
    }
    let q: Vec<String> = params
        .iter()
        .map(|k| format!("{k}={placeholder}"))
        .collect();
    let fuzzed = format!("{plain}?{}", q.join("&"));
    Some((host, Some(fuzzed), params.into_iter().collect()))
}

/// Pull every known original URL for `pattern` from a Wayback Machine CDX
/// endpoint. 429 and 5xx are real failures; anything else = no history.
async fn fetch_wayback(
    http: &spiderfootplus_core::http::HttpClient,
    base: &str,
    pattern: &str,
    max: usize,
) -> anyhow::Result<Vec<String>> {
    let url = format!(
        "{base}/cdx/search/cdx?url={pattern}&output=txt&fl=original&collapse=urlkey&filter=statuscode:200&limit={max}"
    );
    let resp = http.get(&url).await?;
    match resp.status {
        200 => Ok(resp
            .body
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .take(max)
            .collect()),
        s if s == 429 || s >= 500 => anyhow::bail!("index returned HTTP {s}"),
        _ => Ok(Vec::new()),
    }
}

/// Pull URLs for `pattern` from Common Crawl: read the newest collection from
/// `collinfo.json`, then query that collection's CDX index.
async fn fetch_commoncrawl(
    http: &spiderfootplus_core::http::HttpClient,
    base: &str,
    pattern: &str,
    max: usize,
) -> anyhow::Result<Vec<String>> {
    let info = http.get(&format!("{base}/collinfo.json")).await?;
    if info.status != 200 {
        anyhow::bail!("collinfo returned HTTP {}", info.status);
    }
    let cols: Vec<serde_json::Value> = serde_json::from_str(&info.body)?;
    let id = cols
        .first()
        .and_then(|c| c.get("id"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!("no collections listed"))?;
    let url =
        format!("{base}/{id}-index?url={pattern}&output=json&fl=url&filter=status:200&limit={max}");
    let resp = http.get(&url).await?;
    match resp.status {
        200 => {}
        // No captures for this domain in the collection.
        404 => return Ok(Vec::new()),
        s if s == 429 || s >= 500 => anyhow::bail!("index returned HTTP {s}"),
        s => {
            tracing::debug!("common crawl index returned {s}");
            return Ok(Vec::new());
        }
    }
    let mut out = Vec::new();
    for line in resp.body.lines().take(max) {
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            if let Some(u) = v.get("url").and_then(|x| x.as_str()) {
                out.push(u.to_string());
            }
        }
    }
    Ok(out)
}

/// Backoff between archive retries. Web archives throttle and drop
/// connections under load, so a transient failure often clears on retry.
const ARCH_BACKOFF: [u64; 3] = [2, 5, 10];

#[async_trait]
impl Module for ArchiveUrls {
    /// One archive service; keep its load low.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let domain = event.data.trim_end_matches('.').to_lowercase();
        let max = ctx.opt_usize("maxurls", 20000);
        let placeholder = ctx.opt("placeholder").unwrap_or("FUZZ").to_string();
        let skip: Vec<String> = ctx
            .opt("skip_extensions")
            .unwrap_or("")
            .split(',')
            .map(|s| format!(".{}", s.trim().to_lowercase()))
            .filter(|s| s.len() > 1)
            .collect();
        let pattern = if ctx.opt_bool("subdomains") {
            format!("*.{domain}/*")
        } else {
            format!("{domain}/*")
        };
        let sources = ctx.opt("sources").unwrap_or("wayback,commoncrawl");
        let want_wayback = sources.contains("wayback");
        let want_cc = sources.contains("commoncrawl") || sources.contains("cc");
        let wb_base = ctx
            .opt("wayback_base")
            .unwrap_or("https://web.archive.org")
            .trim_end_matches('/')
            .to_string();
        let cc_base = ctx
            .opt("cc_base")
            .unwrap_or("https://index.commoncrawl.org")
            .trim_end_matches('/')
            .to_string();

        // Query each enabled archive. One source failing is not fatal as long
        // as another answers, so a single archive's outage still yields URLs.
        let tries = ctx.opt_usize("retries", 2);
        let tmo = std::time::Duration::from_secs(ctx.opt_usize("timeout_secs", 12).max(1) as u64);
        let mut lines: Vec<String> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        let mut any_ok = false;
        if want_wayback {
            let mut attempt = 0;
            loop {
                let res = match tokio::time::timeout(
                    tmo,
                    fetch_wayback(&ctx.http, &wb_base, &pattern, max),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => Err(anyhow::anyhow!("timed out after {}s", tmo.as_secs())),
                };
                match res {
                    Ok(v) => {
                        any_ok = true;
                        lines.extend(v);
                        break;
                    }
                    Err(e) => {
                        if attempt < tries && !ctx.is_cancelled() {
                            let wait = ARCH_BACKOFF[attempt.min(ARCH_BACKOFF.len() - 1)];
                            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                            attempt += 1;
                            continue;
                        }
                        errors.push(format!("Wayback Machine: {e}"));
                        break;
                    }
                }
            }
        }
        if want_cc {
            let mut attempt = 0;
            loop {
                let res = match tokio::time::timeout(
                    tmo,
                    fetch_commoncrawl(&ctx.http, &cc_base, &pattern, max),
                )
                .await
                {
                    Ok(r) => r,
                    Err(_) => Err(anyhow::anyhow!("timed out after {}s", tmo.as_secs())),
                };
                match res {
                    Ok(v) => {
                        any_ok = true;
                        lines.extend(v);
                        break;
                    }
                    Err(e) => {
                        if attempt < tries && !ctx.is_cancelled() {
                            let wait = ARCH_BACKOFF[attempt.min(ARCH_BACKOFF.len() - 1)];
                            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                            attempt += 1;
                            continue;
                        }
                        errors.push(format!("Common Crawl: {e}"));
                        break;
                    }
                }
            }
        }
        if !any_ok {
            anyhow::bail!("no web archive returned results: {}", errors.join("; "));
        }
        if !errors.is_empty() {
            tracing::warn!(scan = %ctx.scan_id, "archive source degraded: {}", errors.join("; "));
        }

        let mut hosts = BTreeSet::new();
        let mut plain_urls = BTreeSet::new();
        let mut param_urls = BTreeSet::new();
        let mut js = BTreeSet::new();
        // Documents the site once served; they may be gone from it and
        // still be in the archive.
        let mut documents = BTreeSet::new();
        for line in lines.iter().take(max) {
            let Some((host, fuzzed, _params)) = normalise(line, &placeholder) else {
                continue;
            };
            if !ctx.is_on_target_host(&host) {
                continue;
            }
            hosts.insert(host);
            let lower = line.to_lowercase();
            let path_only = lower.split('?').next().unwrap_or("");
            if crate::file_meta::is_document(path_only) {
                documents.insert(line.trim().to_string());
                continue;
            }
            if skip.iter().any(|ext| path_only.ends_with(ext.as_str())) {
                continue;
            }
            if path_only.ends_with(".js") {
                js.insert(line.trim().to_string());
                continue;
            }
            match fuzzed {
                Some(f) => {
                    param_urls.insert(f);
                }
                None => {
                    plain_urls.insert(line.trim().to_string());
                }
            }
        }
        for h in hosts {
            if h != domain {
                ctx.emit("INTERNET_NAME", h, event).await;
            }
        }
        for u in plain_urls.into_iter().take(5000) {
            ctx.emit("URL_STATIC_HISTORIC", u, event).await;
        }
        for u in documents.into_iter().take(500) {
            ctx.emit("INTERESTING_FILE_HISTORIC", u, event).await;
        }
        for u in js {
            ctx.emit("URL_JAVASCRIPT_HISTORIC", u, event).await;
        }
        for u in param_urls {
            ctx.emit("URL_PARAMETER", u, event).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises_params() {
        let (h, f, p) = normalise(
            "https://Shop.Example.com/item?id=5&cat=books&id=7#x",
            "FUZZ",
        )
        .unwrap();
        assert_eq!(h, "shop.example.com");
        assert_eq!(
            f.as_deref(),
            Some("https://shop.example.com/item?cat=FUZZ&id=FUZZ")
        );
        assert_eq!(p, vec!["cat", "id"]);
        let (_, f, _) = normalise("https://example.com/about", "FUZZ").unwrap();
        assert!(f.is_none());
    }
}
