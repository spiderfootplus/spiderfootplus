//! WAF / CDN / edge-layer detection from HTTP response fingerprints. Knowing a site
//! sits behind Cloudflare, Akamai, Imperva and the like orients the rest of recon: it
//! explains why direct probes look uniform, flags that the real origin is hidden (the
//! lead-in to origin-IP discovery), and records the security layer in front of the app.
//!
//! Zero extra traffic — it reads the response headers `http_probe` already collected
//! (`WEBSERVER_HTTPHEADERS`, which includes the `set-cookie` lines), matches them
//! against a table of vendor fingerprints, and emits one `WAF_DETECTED` per distinct
//! product. Intel, not a finding: a WAF in front is a good thing, not a weakness.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

/// (product, &[case-insensitive substrings]). A product is detected if ANY of its
/// signatures appears anywhere in the lowercased header block. Signatures are chosen
/// to be high-precision — a header name unique to the vendor, or a server/via token.
const SIGNATURES: &[(&str, &[&str])] = &[
    (
        "Cloudflare",
        &[
            "cf-ray:",
            "server: cloudflare",
            "__cfduid",
            "cf-cache-status:",
        ],
    ),
    (
        "Akamai",
        &[
            "server: akamaighost",
            "x-akamai-transformed:",
            "akamai-grn:",
            "x-akamai-request-id:",
        ],
    ),
    (
        "Amazon CloudFront",
        &[
            "x-amz-cf-id:",
            "server: cloudfront",
            "x-amz-cf-pop:",
            ".cloudfront.net",
        ],
    ),
    ("AWS WAF", &["x-amzn-waf-"]),
    (
        "Fastly",
        &["x-served-by: cache-", "x-fastly-request-id:", "fastly-"],
    ),
    (
        "Imperva Incapsula",
        &["x-iinfo:", "x-cdn: incapsula", "incap_ses", "visid_incap"],
    ),
    (
        "Sucuri",
        &["server: sucuri", "x-sucuri-id:", "x-sucuri-cache:"],
    ),
    (
        "F5 BIG-IP",
        &["server: big-ip", "x-waf-event-info:", "bigipserver"],
    ),
    ("FortiWeb", &["fortiwafsid="]),
    ("Barracuda", &["barra_counter_session=", "barracuda"]),
    ("ModSecurity", &["mod_security", "modsecurity"]),
    ("Azure Front Door", &["x-azure-ref:"]),
    ("Varnish Cache", &["x-varnish:"]),
    ("StackPath", &["server: stackpath", "x-sp-"]),
];

/// All products whose fingerprints appear in the header block (already lowercased).
pub fn detect_wafs(lower_headers: &str) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (name, sigs) in SIGNATURES {
        if sigs.iter().any(|s| lower_headers.contains(s)) {
            out.push(*name);
        }
    }
    out
}

#[derive(Default)]
pub struct WafDetect;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "waf_detect",
        summary: "WAF / CDN / edge-layer detection from HTTP response fingerprints (no extra traffic)",
        categories: ["Web"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["WEBSERVER_HTTPHEADERS"],
        produced: ["WAF_DETECTED"],
        options: [],
        source: "HTTP response headers"
    }
});

#[async_trait]
impl Module for WafDetect {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let lower = event.data.to_ascii_lowercase();
        for product in detect_wafs(&lower) {
            if !ctx.first_time(product) {
                continue;
            }
            ctx.emit("WAF_DETECTED", product.to_string(), event).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_cloudflare() {
        let h = "server: cloudflare\ncf-ray: 7a1b2c3d4e5f-LHR\ncf-cache-status: DYNAMIC"
            .to_ascii_lowercase();
        assert_eq!(detect_wafs(&h), vec!["Cloudflare"]);
    }

    #[test]
    fn detects_incapsula_by_cookie() {
        let h = "set-cookie: incap_ses_123=abc; path=/\nx-iinfo: 1-2-3".to_ascii_lowercase();
        assert_eq!(detect_wafs(&h), vec!["Imperva Incapsula"]);
    }

    #[test]
    fn plain_server_detects_nothing() {
        let h =
            "server: nginx\ncontent-type: text/html\nx-powered-by: php/8.1".to_ascii_lowercase();
        assert!(detect_wafs(&h).is_empty());
    }

    #[test]
    fn detects_multiple() {
        let h = "server: cloudfront\nx-amz-cf-id: xyz\nfortiwafsid=abc".to_ascii_lowercase();
        let got = detect_wafs(&h);
        assert!(got.contains(&"Amazon CloudFront"));
        assert!(got.contains(&"FortiWeb"));
    }
}
