//! Gravatar profile enrichment for an email address. Gravatar keys a public profile
//! to the md5 of a lowercased email, so any address the scan discovers can be checked
//! against it with no key and no request to the target. A hit often reveals the
//! person's display name, linked social accounts and stated location — a strong pivot
//! from a bare inbox to a real identity.
//!
//! Fully passive, read-only: one public-API lookup per address, enrichment only
//! (no risk finding). Many addresses have no Gravatar — a miss is the norm and silent.

use crate::module_meta;
use async_trait::async_trait;
use serde_json::Value;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

/// Lower-case hex md5 of the bytes, used to key the Gravatar profile URL.
fn md5_hex(input: &str) -> String {
    let digest = md5_digest(input.as_bytes());
    let mut s = String::with_capacity(32);
    for b in digest {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// RFC 1321 md5. Self-contained so the crate needs no extra hashing dependency.
fn md5_digest(msg: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);

    let mut data = msg.to_vec();
    let bit_len = (msg.len() as u64).wrapping_mul(8);
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend_from_slice(&bit_len.to_le_bytes());

    // `data.len()` is now a multiple of 64, so each window is a full block.
    for off in (0..data.len()).step_by(64) {
        let chunk = &data[off..off + 64];
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            *word = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// A Gravatar profile, reduced to the fields worth surfacing.
#[derive(Debug, Default, PartialEq)]
pub struct Profile {
    pub name: String,
    pub location: String,
    /// (service label, url) for each linked account.
    pub accounts: Vec<(String, String)>,
}

/// Parse a `{hash}.json` response. None when the body is not a usable profile.
pub fn parse_profile(body: &str) -> Option<Profile> {
    let v: Value = serde_json::from_str(body).ok()?;
    let entry = v.get("entry").and_then(Value::as_array)?.first()?;

    let name = entry
        .get("displayName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            entry
                .get("name")
                .and_then(|n| n.get("formatted"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();

    let location = entry
        .get("currentLocation")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();

    let mut accounts = Vec::new();
    if let Some(list) = entry.get("accounts").and_then(Value::as_array) {
        for acc in list {
            let label = acc
                .get("shortname")
                .and_then(Value::as_str)
                .or_else(|| acc.get("name").and_then(Value::as_str))
                .unwrap_or("account")
                .to_string();
            let url = acc
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if !url.is_empty() {
                accounts.push((label, url));
            }
        }
    }

    if name.is_empty() && location.is_empty() && accounts.is_empty() {
        return None;
    }
    Some(Profile {
        name,
        location,
        accounts,
    })
}

#[derive(Default)]
pub struct Gravatar;

static META: once_cell::sync::Lazy<ModuleMeta> = once_cell::sync::Lazy::new(|| {
    module_meta! {
        name: "gravatar",
        summary: "Email-to-identity enrichment: resolves a Gravatar profile (name, linked social accounts, location) for discovered addresses",
        categories: ["Footprinting"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["EMAILADDR"],
        produced: ["HUMAN_NAME", "GEOINFO", "SOCIAL_MEDIA", "ACCOUNT_EXTERNAL_OWNED"],
        options: [
            ("api_base", "https://www.gravatar.com", "Gravatar profile API base URL"),
            ("max_lookups", "50", "Stop after this many address lookups")
        ],
        source: "Gravatar"
    }
});

#[async_trait]
impl Module for Gravatar {
    /// One third-party API.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let email = event.data.trim().to_ascii_lowercase();
        if !email.contains('@') {
            return Ok(());
        }
        if !ctx.first_in_capped("", email.as_str(), ctx.opt_usize("max_lookups", 50)) {
            return Ok(());
        }
        let base = ctx
            .opt("api_base")
            .unwrap_or("https://www.gravatar.com")
            .trim_end_matches('/');
        let url = format!("{base}/{}.json", md5_hex(&email));
        let req = ctx
            .http
            .raw()
            .get(&url)
            .header("User-Agent", "Mozilla/5.0 (compatible; spiderfootplus)");
        let resp = match ctx.http.send(req).await {
            Ok(r) if r.status == 200 => r,
            _ => return Ok(()),
        };
        let Some(profile) = parse_profile(&resp.body) else {
            return Ok(());
        };

        if !profile.name.is_empty() {
            ctx.emit("HUMAN_NAME", format!("{} ({email})", profile.name), event)
                .await;
        }
        if !profile.location.is_empty() {
            ctx.emit(
                "GEOINFO",
                format!("{} (Gravatar profile for {email})", profile.location),
                event,
            )
            .await;
        }
        for (label, link) in &profile.accounts {
            ctx.emit(
                "ACCOUNT_EXTERNAL_OWNED",
                format!("{email} → {label}: {link}"),
                event,
            )
            .await;
            ctx.emit("SOCIAL_MEDIA", format!("{label}: {link}"), event)
                .await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_known_vectors() {
        assert_eq!(md5_hex(""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex("The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
        // Gravatar's own documented example address.
        assert_eq!(
            md5_hex("MyEmailAddress@example.com ".trim().to_lowercase().as_str()),
            "0bc83cb571cd1c50ba6f3e8a78ef1346"
        );
    }

    #[test]
    fn parses_full_profile() {
        let body = r#"{"entry":[{
            "displayName":"Jane Doe",
            "currentLocation":"Berlin, Germany",
            "accounts":[
                {"shortname":"github","url":"https://github.com/janedoe","username":"janedoe"},
                {"name":"Twitter","url":"https://twitter.com/janedoe"}
            ]
        }]}"#;
        let p = parse_profile(body).unwrap();
        assert_eq!(p.name, "Jane Doe");
        assert_eq!(p.location, "Berlin, Germany");
        assert_eq!(p.accounts.len(), 2);
        assert_eq!(p.accounts[0].0, "github");
        assert_eq!(p.accounts[1].0, "Twitter");
    }

    #[test]
    fn falls_back_to_formatted_name() {
        let body = r#"{"entry":[{"name":{"formatted":"John Smith"}}]}"#;
        let p = parse_profile(body).unwrap();
        assert_eq!(p.name, "John Smith");
        assert!(p.accounts.is_empty());
    }

    #[test]
    fn empty_or_bad_profile_is_none() {
        assert_eq!(parse_profile(r#"{"entry":[]}"#), None);
        assert_eq!(parse_profile(r#"{"entry":[{}]}"#), None);
        assert_eq!(parse_profile("not json"), None);
        assert_eq!(parse_profile("<html>404</html>"), None);
    }
}
