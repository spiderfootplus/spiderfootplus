//! Scan-database reverse pivot on favicon hash. A site's favicon is usually
//! served unchanged across all of an organisation's infrastructure — including
//! origin servers hidden behind a CDN and unrelated-looking staging, admin or
//! acquired hosts. This module takes the target's favicon hash (from
//! `favicon_hash`) and asks internet-wide scan databases which OTHER hosts serve
//! the same favicon, surfacing infrastructure that forward discovery (CT logs,
//! DNS, archives) never reaches.
//!
//! The scan databases require the operator's own API key, so the module is inert
//! unless one is configured — it adds nothing (and no noise) to a keyless scan.
//! It never contacts the target: all queries go to the configured provider, so
//! they ride whatever proxy the operator set. Providers sit behind one trait, so
//! adding another is a single impl.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

/// One host the scan database reports as serving the same favicon.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Hit {
    host: Option<String>,
    ip: Option<String>,
}

/// A searchable internet-wide scan database.
#[async_trait]
trait ScanDbProvider: Send + Sync {
    /// Hosts the provider reports for `favicon_hash` (Shodan/FOFA integer form).
    async fn pivot_favicon(&self, ctx: &ModuleCtx, favicon_hash: &str, max: usize) -> Vec<Hit>;
}

// ---- Shodan ---------------------------------------------------------------

struct Shodan {
    base: String,
    key: String,
}

fn parse_shodan(body: &str) -> Vec<Hit> {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    let Some(matches) = v.get("matches").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for m in matches {
        let ip = m.get("ip_str").and_then(Value::as_str).map(str::to_string);
        let hosts = m.get("hostnames").and_then(Value::as_array);
        match hosts {
            Some(hs) if !hs.is_empty() => {
                for h in hs.iter().filter_map(Value::as_str) {
                    out.push(Hit {
                        host: Some(h.to_string()),
                        ip: ip.clone(),
                    });
                }
            }
            _ => {
                if ip.is_some() {
                    out.push(Hit { host: None, ip });
                }
            }
        }
    }
    out
}

#[async_trait]
impl ScanDbProvider for Shodan {
    async fn pivot_favicon(&self, ctx: &ModuleCtx, favicon_hash: &str, max: usize) -> Vec<Hit> {
        let url = format!(
            "{}/shodan/host/search?key={}&query=http.favicon.hash:{}",
            self.base.trim_end_matches('/'),
            self.key,
            favicon_hash
        );
        match ctx.http.get(&url).await {
            Ok(r) if r.status == 200 => {
                let mut hits = parse_shodan(&r.body);
                hits.truncate(max);
                hits
            }
            _ => Vec::new(),
        }
    }
}

// ---- FOFA -----------------------------------------------------------------

struct Fofa {
    base: String,
    email: String,
    key: String,
}

/// Standard base64 (no line breaks) — FOFA wants the query as `qbase64`. Inline
/// to avoid taking a crate dependency for one short string.
fn b64_standard(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(T[(b0 >> 2) as usize] as char);
        out.push(T[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(b2 & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn parse_fofa(body: &str) -> Vec<Hit> {
    let Ok(v) = serde_json::from_str::<Value>(body) else {
        return Vec::new();
    };
    // FOFA echoes an "error": true object on failure.
    if v.get("error").and_then(Value::as_bool) == Some(true) {
        return Vec::new();
    }
    let Some(rows) = v.get("results").and_then(Value::as_array) else {
        return Vec::new();
    };
    // We request fields=host,ip, so each row is [host, ip].
    rows.iter()
        .filter_map(|row| row.as_array())
        .map(|cols| {
            let get = |i: usize| {
                cols.get(i)
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .filter(|s| !s.is_empty())
            };
            Hit {
                host: get(0),
                ip: get(1),
            }
        })
        .filter(|h| h.host.is_some() || h.ip.is_some())
        .collect()
}

#[async_trait]
impl ScanDbProvider for Fofa {
    async fn pivot_favicon(&self, ctx: &ModuleCtx, favicon_hash: &str, max: usize) -> Vec<Hit> {
        let query = format!("icon_hash=\"{favicon_hash}\"");
        let qbase64 = b64_standard(query.as_bytes());
        let url = format!(
            "{}/api/v1/search/all?email={}&key={}&qbase64={}&fields=host,ip&size={}",
            self.base.trim_end_matches('/'),
            self.email,
            self.key,
            qbase64,
            max
        );
        match ctx.http.get(&url).await {
            Ok(r) if r.status == 200 => parse_fofa(&r.body),
            _ => Vec::new(),
        }
    }
}

// ---- Module ---------------------------------------------------------------

#[derive(Default)]
pub struct ScandbPivot;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "scandb_pivot",
        summary: "Reverse-pivot on the target's favicon hash through internet-wide scan databases to find related hosts (origin behind CDN, sibling infra)",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["apikey", "slow"],
        watched: ["FAVICON_HASH"],
        produced: ["AFFILIATE_INTERNET_NAME", "IP_ADDRESS", "IPV6_ADDRESS"],
        options: [
            ("shodan_key", "", "Shodan API key (enables favicon pivot via Shodan)"),
            ("shodan_base", "https://api.shodan.io", "Shodan API base URL"),
            ("fofa_key", "", "FOFA API key (enables favicon pivot via FOFA)"),
            ("fofa_email", "", "FOFA account email (required with fofa_key)"),
            ("fofa_base", "https://fofa.info", "FOFA API base URL"),
            ("max_results", "50", "Maximum hosts to take from each provider")
        ],
        source: "Shodan, FOFA (operator-supplied keys)"
    }
});

impl ScandbPivot {
    /// Build the set of providers the operator has configured a key for.
    fn providers(&self, ctx: &ModuleCtx) -> Vec<Box<dyn ScanDbProvider>> {
        let mut out: Vec<Box<dyn ScanDbProvider>> = Vec::new();
        let opt = |k: &str| ctx.opt(k).map(str::trim).filter(|s| !s.is_empty());
        if let Some(key) = opt("shodan_key") {
            out.push(Box::new(Shodan {
                base: opt("shodan_base")
                    .unwrap_or("https://api.shodan.io")
                    .to_string(),
                key: key.to_string(),
            }));
        }
        if let (Some(key), Some(email)) = (opt("fofa_key"), opt("fofa_email")) {
            out.push(Box::new(Fofa {
                base: opt("fofa_base").unwrap_or("https://fofa.info").to_string(),
                email: email.to_string(),
                key: key.to_string(),
            }));
        }
        out
    }
}

#[async_trait]
impl Module for ScandbPivot {
    /// Shodan and FOFA rate-limit per key.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn setup(&self, ctx: &ModuleCtx) -> anyhow::Result<()> {
        if self.providers(ctx).is_empty() {
            anyhow::bail!("no scan-database key set (shodan_key or fofa_key+fofa_email)");
        }
        Ok(())
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let hash = event.data.trim();
        if hash.is_empty() {
            return Ok(());
        }
        let max = ctx.opt_usize("max_results", 50);
        for provider in self.providers(ctx) {
            if ctx.is_cancelled() {
                break;
            }
            for hit in provider.pivot_favicon(ctx, hash, max).await {
                // What a provider calls an address is checked before it
                // becomes one, and typed by its family.
                if let Some(ip) = hit.ip.as_deref().and_then(crate::net::public_ip) {
                    let ty = crate::net::address_event(&ip);
                    self.emit_unique(ty, &ip.to_string(), ctx, event).await;
                }
                if let Some(host) = hit.host.as_deref() {
                    self.emit_unique("AFFILIATE_INTERNET_NAME", host, ctx, event)
                        .await;
                }
            }
        }
        Ok(())
    }
}

impl ScandbPivot {
    async fn emit_unique(&self, ty: &str, data: &str, ctx: &ModuleCtx, src: &Event) {
        if !ctx.first_time(format!("{ty}|{data}")) {
            return;
        }
        ctx.emit(ty, data.to_string(), src).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_shodan_matches() {
        let body = r#"{"matches":[
            {"ip_str":"203.0.113.10","hostnames":["origin.example.com","www.example.com"]},
            {"ip_str":"203.0.113.11","hostnames":[]}
        ],"total":2}"#;
        let hits = parse_shodan(body);
        assert_eq!(
            hits,
            vec![
                Hit {
                    host: Some("origin.example.com".into()),
                    ip: Some("203.0.113.10".into())
                },
                Hit {
                    host: Some("www.example.com".into()),
                    ip: Some("203.0.113.10".into())
                },
                Hit {
                    host: None,
                    ip: Some("203.0.113.11".into())
                },
            ]
        );
    }

    #[test]
    fn shodan_junk_is_empty() {
        assert!(parse_shodan("not json").is_empty());
        assert!(parse_shodan(r#"{"error":"no information available"}"#).is_empty());
    }

    #[test]
    fn parses_fofa_rows() {
        let body = r#"{"error":false,"size":2,"results":[["origin.example.com","203.0.113.10"],["","203.0.113.11"]]}"#;
        let hits = parse_fofa(body);
        assert_eq!(
            hits,
            vec![
                Hit {
                    host: Some("origin.example.com".into()),
                    ip: Some("203.0.113.10".into())
                },
                Hit {
                    host: None,
                    ip: Some("203.0.113.11".into())
                },
            ]
        );
    }

    #[test]
    fn base64_standard_matches_reference() {
        assert_eq!(b64_standard(b""), "");
        assert_eq!(b64_standard(b"f"), "Zg==");
        assert_eq!(b64_standard(b"fo"), "Zm8=");
        assert_eq!(b64_standard(b"foo"), "Zm9v");
        assert_eq!(b64_standard(b"foob"), "Zm9vYg==");
        // The actual FOFA query shape.
        assert_eq!(
            b64_standard(b"icon_hash=\"116323821\""),
            "aWNvbl9oYXNoPSIxMTYzMjM4MjEi"
        );
    }

    #[test]
    fn fofa_error_is_empty() {
        assert!(parse_fofa(r#"{"error":true,"errmsg":"401 Unauthorized"}"#).is_empty());
        assert!(parse_fofa("nope").is_empty());
    }
}
