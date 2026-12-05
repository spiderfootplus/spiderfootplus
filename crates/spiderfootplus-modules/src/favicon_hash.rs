//! Favicon fingerprinting for cross-host pivoting. A site's favicon is usually the
//! same file everywhere that site's team deploys it — so its hash is a strong link
//! between hosts that otherwise look unrelated: the real origin hiding behind a CDN,
//! staging panels, and scattered org assets all serve the same icon. This computes the
//! hash exactly the way the big internet-scan search engines index it, so the operator
//! can take the number straight to a `http.favicon.hash:<n>` / `icon_hash="<n>"` search
//! and pull back every other host serving the same icon.
//!
//! The hash convention (match it exactly or the number is useless): MIME-base64 the
//! raw icon bytes (standard base64, a newline every 76 chars, trailing newline), then
//! a **signed 32-bit** MurmurHash3 (x86, seed 0) of that base64 text. Both are
//! implemented here so there is no dependency to drift.
//!
//! One extra GET of `/favicon.ico` per host (a normal public resource, never a probe
//! for a flaw), fetched as raw bytes because the icon is binary.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use url::Url;

/// MurmurHash3 x86_32 (seed 0 by default via caller) — the canonical algorithm.
fn murmur3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e2d51;
    const C2: u32 = 0x1b873593;
    let mut h1 = seed;
    let nblocks = data.len() / 4;
    for i in 0..nblocks {
        let k = u32::from_le_bytes([
            data[i * 4],
            data[i * 4 + 1],
            data[i * 4 + 2],
            data[i * 4 + 3],
        ]);
        let mut k1 = k.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = &data[nblocks * 4..];
    let mut k1 = 0u32;
    if tail.len() >= 3 {
        k1 ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k1 ^= (tail[1] as u32) << 8;
    }
    if !tail.is_empty() {
        k1 ^= tail[0] as u32;
        k1 = k1.wrapping_mul(C1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(C2);
        h1 ^= k1;
    }
    h1 ^= data.len() as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85eb_ca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2_ae35);
    h1 ^= h1 >> 16;
    h1
}

/// MIME base64 (matches Python `base64.encodebytes` / `codecs.encode(x,"base64")`):
/// standard alphabet with padding, a newline every 76 output chars plus a trailing
/// newline. Empty input → empty output.
fn b64_mime(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if data.is_empty() {
        return String::new();
    }
    let mut raw = Vec::with_capacity(data.len() / 3 * 4 + 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        raw.push(A[((n >> 18) & 63) as usize]);
        raw.push(A[((n >> 12) & 63) as usize]);
        raw.push(if chunk.len() > 1 {
            A[((n >> 6) & 63) as usize]
        } else {
            b'='
        });
        raw.push(if chunk.len() > 2 {
            A[(n & 63) as usize]
        } else {
            b'='
        });
    }
    let mut out = String::with_capacity(raw.len() + raw.len() / 76 + 1);
    for line in raw.chunks(76) {
        // line is ASCII base64 by construction.
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out
}

/// The signed favicon hash the way Shodan/FOFA compute it.
pub fn favicon_hash(icon: &[u8]) -> i32 {
    murmur3_32(b64_mime(icon).as_bytes(), 0) as i32
}

#[derive(Default)]
pub struct FaviconHash;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "favicon_hash",
        summary: "Favicon hash (Shodan/FOFA convention) for cross-host pivoting and origin discovery",
        categories: ["Web"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["LINKED_URL_INTERNAL"],
        produced: ["FAVICON_HASH"],
        options: [
            ("max_hosts", "100", "Stop after fetching favicons for this many hosts"),
            ("maxbytes", "1048576", "Max icon bytes to hash")
        ],
        source: "HTTP"
    }
});

#[async_trait]
impl Module for FaviconHash {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Ok(base) = Url::parse(event.data.trim()) else {
            return Ok(());
        };
        if !matches!(base.scheme(), "http" | "https") {
            return Ok(());
        }
        let Some(host) = base.host_str() else {
            return Ok(());
        };
        // One favicon per scheme+host(+port).
        let key = format!(
            "{}://{}:{}",
            base.scheme(),
            host,
            base.port_or_known_default().unwrap_or(0)
        );
        let max_hosts = ctx.opt_usize("max_hosts", 100);
        if !ctx.first_in_capped("", key, max_hosts) {
            return Ok(());
        }

        let Ok(fav_url) = base.join("/favicon.ico") else {
            return Ok(());
        };
        if !ctx.url_in_scope(fav_url.as_str()) {
            return Ok(());
        }

        // Fetch the RAW bytes — the icon is binary, so the String body path would
        // corrupt it and change the hash.
        let bytes = match ctx.http.get_bytes(fav_url.as_str()).await {
            Ok((200, b)) => b,
            _ => return Ok(()),
        };
        let maxbytes = ctx.opt_usize("maxbytes", 1_048_576);
        let icon: &[u8] = if bytes.len() > maxbytes {
            &bytes[..maxbytes]
        } else {
            &bytes
        };
        if icon.is_empty() {
            return Ok(());
        }

        let hash = favicon_hash(icon);
        ctx.emit("FAVICON_HASH", hash.to_string(), event).await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_matches_reference_vectors() {
        // Ground truth from Python mmh3 over codecs.encode(data,"base64").
        assert_eq!(favicon_hash(b"<<favicon-test-bytes>>"), 1642105835);
        assert_eq!(favicon_hash(b"abc"), -868969266); // negative → proves signed cast
        assert_eq!(favicon_hash(b"cloudflare-icon-xyz"), 454292865);
        assert_eq!(favicon_hash(b"\x89PNG\r\n\x1a\n"), 651593099);
        assert_eq!(favicon_hash(b"favicon-ico-data-0123456789"), -327754650);
    }

    #[test]
    fn b64_mime_matches_python() {
        assert_eq!(
            b64_mime(b"<<favicon-test-bytes>>"),
            "PDxmYXZpY29uLXRlc3QtYnl0ZXM+Pg==\n"
        );
        assert_eq!(b64_mime(b""), "");
    }

    #[test]
    fn murmur_empty_is_zero() {
        assert_eq!(murmur3_32(b"", 0), 0);
    }
}
