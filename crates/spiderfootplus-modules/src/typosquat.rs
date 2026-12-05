//! Look-alike / typosquat domain discovery. Generates the domains an attacker
//! would register to impersonate the target — character typos, homoglyphs,
//! hyphenations, and alternate TLDs — then checks which ones actually resolve.
//!
//! A registered look-alike is real, actionable domain intel: it may be a phishing
//! site, a brand-abuse page, or a defensively-owned domain worth tracking. This is
//! pure generation + DNS resolution; it never contacts the look-alike's services.

use crate::module_meta;
use async_trait::async_trait;
use futures::stream::{self, StreamExt};
use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
use hickory_resolver::TokioAsyncResolver;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::OnceCell;

/// Adjacent keys on a QWERTY keyboard, for realistic fat-finger typos.
fn adjacent(c: char) -> &'static [char] {
    match c {
        'a' => &['q', 'w', 's', 'z'],
        'b' => &['v', 'g', 'h', 'n'],
        'c' => &['x', 'd', 'f', 'v'],
        'd' => &['s', 'e', 'f', 'c', 'x'],
        'e' => &['w', 'r', 'd', 's'],
        'f' => &['d', 'r', 'g', 'v', 'c'],
        'g' => &['f', 't', 'h', 'b', 'v'],
        'h' => &['g', 'y', 'j', 'n', 'b'],
        'i' => &['u', 'o', 'k', 'j'],
        'j' => &['h', 'u', 'k', 'm', 'n'],
        'k' => &['j', 'i', 'l', 'm'],
        'l' => &['k', 'o', 'p'],
        'm' => &['n', 'j', 'k'],
        'n' => &['b', 'h', 'j', 'm'],
        'o' => &['i', 'p', 'l', 'k'],
        'p' => &['o', 'l'],
        'q' => &['w', 'a'],
        'r' => &['e', 't', 'f', 'd'],
        's' => &['a', 'w', 'd', 'x', 'z'],
        't' => &['r', 'y', 'g', 'f'],
        'u' => &['y', 'i', 'j', 'h'],
        'v' => &['c', 'f', 'g', 'b'],
        'w' => &['q', 'e', 's', 'a'],
        'x' => &['z', 's', 'd', 'c'],
        'y' => &['t', 'u', 'h', 'g'],
        'z' => &['a', 's', 'x'],
        _ => &[],
    }
}

/// Visually-confusable substitutions (homoglyphs) an eye skips over.
fn homoglyphs(c: char) -> &'static [char] {
    match c {
        'o' => &['0'],
        '0' => &['o'],
        'l' => &['1', 'i'],
        'i' => &['1', 'l'],
        '1' => &['l', 'i'],
        'e' => &['3'],
        'a' => &['4'],
        's' => &['5'],
        'b' => &['6'],
        'g' => &['9'],
        _ => &[],
    }
}

/// Split a domain into its first label and the rest (the suffix we keep).
/// `osintverse.com` -> ("osintverse", "com"); `a.co.uk` -> ("a", "co.uk").
/// Multi-label public suffixes aren't resolved precisely (no suffix list), which
/// only affects the TLD-swap set, not the typo set.
fn split_label(domain: &str) -> Option<(String, String)> {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let (label, suffix) = d.split_once('.')?;
    if label.is_empty() || suffix.is_empty() {
        return None;
    }
    Some((label.to_string(), suffix.to_string()))
}

/// Generate the typo variants of a single label (no TLD applied yet).
fn label_variants(label: &str) -> BTreeSet<String> {
    let chars: Vec<char> = label.chars().collect();
    let n = chars.len();
    let mut out = BTreeSet::new();
    if n < 2 {
        return out;
    }

    // Omission: drop one character.
    for i in 0..n {
        let mut v = chars.clone();
        v.remove(i);
        out.insert(v.iter().collect());
    }
    // Repetition: double one character.
    for i in 0..n {
        let mut v = chars.clone();
        v.insert(i, chars[i]);
        out.insert(v.iter().collect());
    }
    // Transposition: swap two adjacent characters.
    for i in 0..n - 1 {
        let mut v = chars.clone();
        v.swap(i, i + 1);
        out.insert(v.iter().collect());
    }
    // Replacement: adjacent-key fat-finger.
    for i in 0..n {
        for &r in adjacent(chars[i]) {
            let mut v = chars.clone();
            v[i] = r;
            out.insert(v.iter().collect());
        }
    }
    // Insertion: an adjacent key slipped in beside a character.
    for i in 0..n {
        for &r in adjacent(chars[i]) {
            let mut v = chars.clone();
            v.insert(i, r);
            out.insert(v.iter().collect());
        }
    }
    // Homoglyph: visually-confusable substitution.
    for i in 0..n {
        for &r in homoglyphs(chars[i]) {
            let mut v = chars.clone();
            v[i] = r;
            out.insert(v.iter().collect());
        }
    }
    // Hyphenation: a hyphen inserted between two characters.
    for i in 1..n {
        let mut v = chars.clone();
        v.insert(i, '-');
        out.insert(v.iter().collect());
    }
    // "rn" looks like "m" and vice-versa.
    let s: String = chars.iter().collect();
    if s.contains('m') {
        out.insert(s.replacen('m', "rn", 1));
    }
    if s.contains("rn") {
        out.insert(s.replacen("rn", "m", 1));
    }

    out.remove(label);
    out
}

/// All candidate look-alike domains for `domain`: typo variants on the original
/// suffix, plus the original label under alternate TLDs.
pub fn candidates(domain: &str, tlds: &[String], cap: usize) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some((label, suffix)) = split_label(domain) else {
        return out;
    };
    for v in label_variants(&label) {
        out.insert(format!("{v}.{suffix}"));
    }
    for tld in tlds {
        let tld = tld.trim().trim_start_matches('.');
        if tld.is_empty() {
            continue;
        }
        let cand = format!("{label}.{tld}");
        if cand != domain {
            out.insert(cand);
        }
    }
    out.remove(domain);
    if out.len() > cap {
        // Keep a deterministic subset.
        out = out.into_iter().take(cap).collect();
    }
    out
}

pub struct Typosquat {
    resolver: Arc<OnceCell<TokioAsyncResolver>>,
}

impl Default for Typosquat {
    fn default() -> Self {
        Self {
            resolver: Arc::new(OnceCell::new()),
        }
    }
}

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "typosquat",
        summary: "Discover look-alike / typosquat domains that impersonate the target and check which are registered",
        categories: ["DNS"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: ["slow"],
        watched: ["DOMAIN_NAME"],
        produced: ["SIMILARDOMAIN", "AFFILIATE_DOMAIN_UNREGISTERED"],
        options: [
            ("tlds", "com,net,org,co,io,info,biz,app,dev,online,site,xyz,us,in,me,shop,live", "Alternate TLDs to try for the target's name"),
            ("maxcandidates", "500", "Cap on look-alike candidates to generate"),
            ("concurrency", "64", "Simultaneous DNS lookups"),
            ("unregistered", "false", "Also report look-alikes that are NOT registered (candidates to defensively register)")
        ],
        source: "Generated look-alikes resolved against public DNS"
    }
});

impl Typosquat {
    async fn resolver(&self) -> &TokioAsyncResolver {
        self.resolver
            .get_or_init(|| async {
                let ips: Vec<IpAddr> = vec![
                    "1.1.1.1".parse().unwrap(),
                    "8.8.8.8".parse().unwrap(),
                    "9.9.9.9".parse().unwrap(),
                ];
                let group = NameServerConfigGroup::from_ips_clear(&ips, 53, true);
                let cfg = ResolverConfig::from_parts(None, vec![], group);
                let mut opts = ResolverOpts::default();
                opts.timeout = std::time::Duration::from_secs(3);
                opts.attempts = 1;
                opts.cache_size = 8192;
                TokioAsyncResolver::tokio(cfg, opts)
            })
            .await
    }

    async fn is_registered(&self, host: &str) -> bool {
        // A name that resolves to an address is live; even parked look-alikes
        // usually answer. NXDOMAIN means it is unregistered (or has no A/AAAA).
        self.resolver()
            .await
            .lookup_ip(host)
            .await
            .map(|r| r.iter().next().is_some())
            .unwrap_or(false)
    }
}

#[async_trait]
impl Module for Typosquat {
    /// Each handler already resolves every look-alike at once.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        // Only permute the scan's own domain, not affiliate domains picked up
        // along the way (that would explode the candidate space).
        if !event.on_target {
            return Ok(());
        }
        let domain = event.data.trim().to_ascii_lowercase();

        let tlds: Vec<String> = ctx
            .opt("tlds")
            .unwrap_or("com,net,org")
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let cap = ctx.opt_usize("maxcandidates", 500);
        let concurrency = ctx.opt_usize("concurrency", 64).max(1);
        let report_unreg = ctx.opt_bool("unregistered");

        let cands = candidates(&domain, &tlds, cap);

        // Resolve candidates concurrently; collect (name, registered).
        let results: Vec<(String, bool)> = stream::iter(cands)
            .map(|cand| async move {
                let reg = self.is_registered(&cand).await;
                (cand, reg)
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;

        for (cand, registered) in results {
            if registered {
                ctx.emit("SIMILARDOMAIN", cand, event).await;
            } else if report_unreg {
                ctx.emit("AFFILIATE_DOMAIN_UNREGISTERED", cand, event).await;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_domain_label_and_suffix() {
        assert_eq!(
            split_label("osintverse.com"),
            Some(("osintverse".into(), "com".into()))
        );
        assert_eq!(split_label("a.co.uk"), Some(("a".into(), "co.uk".into())));
        assert_eq!(split_label("localhost"), None);
        assert_eq!(
            split_label("osintverse.com."),
            Some(("osintverse".into(), "com".into()))
        );
    }

    #[test]
    fn generates_realistic_typos() {
        let v = label_variants("osint");
        // omission
        assert!(v.contains("sint"));
        // repetition
        assert!(v.contains("oosint"));
        // transposition
        assert!(v.contains("osnit") || v.contains("soint"));
        // homoglyph o->0
        assert!(v.contains("0sint"));
        // hyphenation
        assert!(v.iter().any(|s| s.contains('-')));
        // never the original
        assert!(!v.contains("osint"));
    }

    #[test]
    fn rn_and_m_confusion() {
        assert!(label_variants("meta").contains("rneta"));
        assert!(label_variants("corner").contains("comer"));
    }

    #[test]
    fn candidates_cover_tlds_and_exclude_self() {
        let tlds = vec!["com".into(), "net".into(), "io".into()];
        let c = candidates("osintverse.com", &tlds, 1000);
        assert!(c.contains("osintverse.net"));
        assert!(c.contains("osintverse.io"));
        assert!(!c.contains("osintverse.com")); // never the target itself
                                                // a typo on the label under the original tld
        assert!(c
            .iter()
            .any(|d| d.ends_with(".com") && d != "osintverse.com"));
    }

    #[test]
    fn candidates_respect_cap() {
        let tlds = vec!["com".into()];
        let c = candidates("osintverse.com", &tlds, 10);
        assert!(c.len() <= 10);
    }

    #[test]
    fn short_or_invalid_names_are_safe() {
        assert!(label_variants("a").is_empty());
        assert!(candidates("localhost", &["com".into()], 100).is_empty());
    }
}
