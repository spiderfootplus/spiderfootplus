//! Exposed JavaScript source maps. A production bundle is minified, but if its
//! `.map` file is left reachable, the original source tree comes right back —
//! internal file paths, comments, developer names, API routes, and sometimes the
//! secrets that were stripped from the shipped bundle. It amplifies every other web
//! check: the reconstructed sources are exactly what the secret and endpoint scanners
//! want to read.
//!
//! For each JavaScript URL the scan finds, this reads the script (cached, so if the
//! endpoint scanner already fetched it there is no new request), looks for a
//! `sourceMappingURL` pointer (comment or `SourceMap:` header), and — only when that
//! points at a real file, or as an optional conventional `<script>.js.map` guess —
//! fetches it and confirms it is a genuine source map before reporting it. Read-only:
//! plain GETs, nothing written, nothing altered.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;
use url::Url;

static MAP_REF: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?i)sourceMappingURL=([^\s'"*]+)"#).unwrap());

fn is_js(url: &str) -> bool {
    let Ok(u) = Url::parse(url) else {
        return false;
    };
    let p = u.path().to_ascii_lowercase();
    [".js", ".mjs", ".cjs"].iter().any(|e| p.ends_with(e))
}

/// The `sourceMappingURL` target referenced inside a script, if any. The real
/// pointer sits at the end of the file, so the LAST match wins (earlier hits can be
/// string literals). `data:` inline maps are ignored — they are already embedded, not
/// a separately reachable file.
pub fn sourcemap_ref(body: &str) -> Option<String> {
    let m = MAP_REF.captures_iter(body).last()?;
    let target = m.get(1)?.as_str().trim().to_string();
    if target.is_empty() || target.starts_with("data:") {
        return None;
    }
    Some(target)
}

/// If `body` is a genuine source map, the number of original source files it
/// reconstructs. A valid map has a numeric `version` and a `sources` (or
/// `sourcesContent`) array.
pub fn sourcemap_source_count(body: &str) -> Option<usize> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    v.get("version").and_then(|x| x.as_u64())?;
    let sources = v
        .get("sources")
        .and_then(|x| x.as_array())
        .map(|a| a.len())
        .or_else(|| {
            v.get("sourcesContent")
                .and_then(|x| x.as_array())
                .map(|a| a.len())
        })?;
    Some(sources)
}

#[derive(Default)]
pub struct SourcemapScan;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "sourcemap_scan",
        summary: "Reachable JavaScript source maps that reconstruct the original source tree",
        categories: ["Web"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["LINKED_URL_INTERNAL"],
        produced: ["VULNERABILITY_CVE_LOW"],
        options: [
            ("probe_convention", "true", "Also try <script>.map when the script has no sourceMappingURL pointer"),
            ("max_maps", "50", "Stop after reporting this many exposed source maps"),
            ("maxbytes", "4194304", "Max bytes to read from a map file")
        ],
        source: "HTTP"
    }
});

impl SourcemapScan {
    async fn report(&self, map_url: &str, sources: usize, ctx: &ModuleCtx, src: &Event) {
        let ev = Event::new(
            ctx.scan_id,
            Severity::Low.event_type(),
            format!(
                "[sourcemap_scan] exposed JavaScript source map at {map_url} — reconstructs {sources} original source file(s) (internal paths, comments, possibly secrets)"
            ),
            "sourcemap_scan",
            Some(src),
        )
        .with_risk(Severity::Low.risk());
        ctx.emit_event(ev).await;
    }
}

#[async_trait]
impl Module for SourcemapScan {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let js = event.data.trim();
        if !is_js(js) || !ctx.url_in_scope(js) {
            return Ok(());
        }
        if ctx.budget_used("found") >= ctx.opt_usize("max_maps", 50) {
            return Ok(());
        }
        let Ok(base) = Url::parse(js) else {
            return Ok(());
        };
        // One pass per script.
        if !ctx.first_time(js) {
            return Ok(());
        }

        let resp = match ctx.http.get_cached(js).await {
            Ok(r) if r.status < 400 => r,
            _ => return Ok(()),
        };

        // Where does the map live? Prefer an explicit pointer (header, then the
        // in-file comment); else optionally guess the conventional name.
        let pointer = resp
            .header("sourcemap")
            .or_else(|| resp.header("x-sourcemap"))
            .map(str::to_string)
            .filter(|s| !s.trim().is_empty() && !s.trim().starts_with("data:"))
            .or_else(|| sourcemap_ref(&resp.body));

        let candidate = match pointer {
            Some(p) => p,
            None if ctx.opt_bool("probe_convention") => format!("{js}.map"),
            None => return Ok(()),
        };

        let Ok(map_url) = base.join(&candidate) else {
            return Ok(());
        };
        if !ctx.url_in_scope(map_url.as_str()) {
            return Ok(());
        }

        let map_resp = match ctx.http.get_cached(map_url.as_str()).await {
            Ok(r) if r.status == 200 => r,
            _ => return Ok(()),
        };
        let maxbytes = ctx.opt_usize("maxbytes", 4_194_304);
        let body: String = map_resp.body.chars().take(maxbytes).collect();

        if let Some(sources) = sourcemap_source_count(&body) {
            // Count it; `found` is a tally here, checked at the top.
            ctx.take_budget("found", usize::MAX);
            self.report(map_url.as_str(), sources, ctx, event).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_map_pointer() {
        let js = "console.log(1)\n//# sourceMappingURL=app.min.js.map\n";
        assert_eq!(sourcemap_ref(js).as_deref(), Some("app.min.js.map"));
        // last wins over an earlier string-literal mention
        let js2 = "var x=\"sourceMappingURL=fake\";\n//# sourceMappingURL=real.js.map";
        assert_eq!(sourcemap_ref(js2).as_deref(), Some("real.js.map"));
    }

    #[test]
    fn ignores_inline_and_absent() {
        assert_eq!(
            sourcemap_ref("//# sourceMappingURL=data:application/json;base64,eyJ9"),
            None
        );
        assert_eq!(sourcemap_ref("just some code; no map here"), None);
    }

    #[test]
    fn validates_real_sourcemap() {
        let map = r#"{"version":3,"sources":["src/a.ts","src/b.ts"],"mappings":"AAAA"}"#;
        assert_eq!(sourcemap_source_count(map), Some(2));
        // sourcesContent fallback
        let map2 = r#"{"version":3,"sourcesContent":["x"],"mappings":""}"#;
        assert_eq!(sourcemap_source_count(map2), Some(1));
    }

    #[test]
    fn rejects_non_sourcemap() {
        assert_eq!(sourcemap_source_count(r#"{"hello":"world"}"#), None);
        assert_eq!(sourcemap_source_count("<html>404</html>"), None);
    }

    #[test]
    fn js_shape() {
        assert!(is_js("https://x.com/app.min.js"));
        assert!(!is_js("https://x.com/style.css"));
    }
}
