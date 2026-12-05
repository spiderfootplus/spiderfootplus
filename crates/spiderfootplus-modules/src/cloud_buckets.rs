//! Discovers cloud storage buckets (AWS S3, Google Cloud Storage, DigitalOcean
//! Spaces, Firebase Realtime DB) that belong to or are named after the target, and
//! flags the ones left open to the Internet. Bucket names are guessed from the domain
//! with common suffixes, then probed across every configured provider: a listable
//! bucket (or a world-readable Firebase database) is a classic data-exposure finding.
//!
//! Defensive and read-only: it checks whether a bucket exists and whether it lists
//! its contents (HTTP status only). It never downloads, writes, or enumerates objects
//! beyond the bucket's own index. Name-matched hits are reported as LOW (they need
//! human verification that the bucket really belongs to the target).

use crate::module_meta;
use async_trait::async_trait;
use futures::stream::{self, StreamExt};
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::collections::HashSet;

/// Suffixes/prefixes that organisations routinely attach to bucket names.
const SUFFIXES: [&str; 34] = [
    "",
    "-assets",
    "-asset",
    "-backup",
    "-backups",
    "-dev",
    "-prod",
    "-production",
    "-staging",
    "-stage",
    "-static",
    "-media",
    "-uploads",
    "-upload",
    "-data",
    "-files",
    "-file",
    "-public",
    "-private",
    "-logs",
    "-log",
    "-db",
    "-database",
    "-cdn",
    "-images",
    "-img",
    "-www",
    "-web",
    "-app",
    "-api",
    "-test",
    "-bucket",
    "-store",
    "-archive",
];
const PREFIXES: [&str; 6] = ["assets-", "backup-", "static-", "cdn-", "media-", "files-"];

/// S3/GCS bucket names: 3–63 chars, lowercase letters, digits and hyphens, not
/// starting/ending with a hyphen. (Dotted names are skipped — they break TLS.)
fn valid_bucket_name(s: &str) -> bool {
    let n = s.len();
    (3..=63).contains(&n)
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Candidate bucket names for a domain label (e.g. "osintverse").
pub fn candidate_names(label: &str, cap: usize) -> Vec<String> {
    let label = label.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut push = |name: String| {
        if valid_bucket_name(&name) && seen.insert(name.clone()) {
            out.push(name);
        }
    };
    for suf in SUFFIXES {
        push(format!("{label}{suf}"));
    }
    for pre in PREFIXES {
        push(format!("{pre}{label}"));
    }
    out.truncate(cap);
    out
}

/// Fill a provider URL template's `{b}` with the bucket name.
fn bucket_url(template: &str, name: &str) -> String {
    template.replace("{b}", name)
}

/// What a probe told us about a candidate bucket.
#[derive(PartialEq, Debug, Clone, Copy)]
enum BucketState {
    Open,    // exists and lists its contents
    Private, // exists but access denied
    Missing, // no such bucket
}

fn classify(status: u16) -> BucketState {
    match status {
        200 => BucketState::Open,
        400 | 401 | 403 | 409 => BucketState::Private,
        _ => BucketState::Missing,
    }
}

#[derive(Default)]
pub struct CloudBuckets;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "cloud_buckets",
        summary: "Find cloud storage buckets (S3, GCS, DigitalOcean Spaces, Firebase) named after the target and flag open ones",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate, UseCase::Passive],
        flags: ["slow"],
        watched: ["DOMAIN_NAME"],
        produced: ["CLOUD_STORAGE_BUCKET", "CLOUD_STORAGE_BUCKET_OPEN"],
        options: [
            ("maxbuckets", "40", "Maximum candidate bucket names to probe"),
            ("concurrency", "8", "Simultaneous bucket probes"),
            ("s3_url", "https://{b}.s3.amazonaws.com/", "AWS S3 URL template ({b} = bucket name; empty to skip)"),
            ("gcs_url", "https://storage.googleapis.com/{b}/", "Google Cloud Storage URL template (empty to skip)"),
            ("spaces_url", "https://{b}.nyc3.digitaloceanspaces.com/", "DigitalOcean Spaces URL template (empty to skip)"),
            ("firebase_url", "https://{b}.firebaseio.com/.json", "Firebase Realtime DB URL template (empty to skip)")
        ],
        source: "AWS S3, Google Cloud Storage, DigitalOcean Spaces, Firebase"
    }
});

impl CloudBuckets {
    async fn emit_bucket(&self, url: &str, state: BucketState, ctx: &ModuleCtx, source: &Event) {
        if !ctx.first_time(url) {
            return;
        }
        // The bucket itself (entity), hung off the domain → name-matched, so the
        // correlation treats an open one as LOW (needs human verification).
        let bucket = Event::new(
            ctx.scan_id,
            "CLOUD_STORAGE_BUCKET",
            url.to_string(),
            "cloud_buckets",
            Some(source),
        );
        ctx.emit_event(bucket.clone()).await;
        if state == BucketState::Open {
            // Open descriptor as a child of the bucket, so cloud_bucket_open* fires.
            let open = Event::new(
                ctx.scan_id,
                "CLOUD_STORAGE_BUCKET_OPEN",
                url.to_string(),
                "cloud_buckets",
                Some(&bucket),
            )
            .with_risk(50);
            ctx.emit_event(open).await;
        }
    }
}

#[async_trait]
impl Module for CloudBuckets {
    /// Each handler already probes many bucket names at once.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        if !event.on_target {
            return Ok(());
        }
        let domain = event.data.trim().to_ascii_lowercase();
        let label = domain.split('.').next().unwrap_or(&domain);
        if label.len() < 3 {
            return Ok(());
        }

        let cap = ctx.opt_usize("maxbuckets", 40);
        let concurrency = ctx.opt_usize("concurrency", 8).max(1);

        // Every configured provider template (empty ones skipped). {b} = bucket name.
        let templates: Vec<String> = ["s3_url", "gcs_url", "spaces_url", "firebase_url"]
            .iter()
            .filter_map(|k| ctx.opt(k))
            .map(str::to_string)
            .filter(|u| u.contains("{b}"))
            .collect();

        // Build (bucket_name, probe_url) pairs across providers.
        let mut probes: Vec<(String, String)> = Vec::new();
        for name in candidate_names(label, cap) {
            for t in &templates {
                probes.push((name.clone(), bucket_url(t, &name)));
            }
        }

        let results: Vec<(String, BucketState)> = stream::iter(probes)
            .map(|(_name, url)| async move {
                match ctx.http.get_cached(&url).await {
                    Ok(r) => (url, classify(r.status)),
                    Err(_) => (url, BucketState::Missing),
                }
            })
            .buffer_unordered(concurrency)
            .collect()
            .await;

        for (url, state) in results {
            if state != BucketState::Missing {
                self.emit_bucket(&url, state, ctx, event).await;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_names() {
        assert!(valid_bucket_name("osintverse"));
        assert!(valid_bucket_name("osintverse-assets"));
        assert!(!valid_bucket_name("ab")); // too short
        assert!(!valid_bucket_name("-leading"));
        assert!(!valid_bucket_name("trailing-"));
        assert!(!valid_bucket_name("Has_Underscore"));
        assert!(!valid_bucket_name("UPPER"));
    }

    #[test]
    fn candidates_cover_patterns_and_cap() {
        let c = candidate_names("osintverse", 100);
        assert!(c.contains(&"osintverse".to_string()));
        assert!(c.contains(&"osintverse-backup".to_string()));
        assert!(c.contains(&"osintverse-assets".to_string()));
        assert!(c.contains(&"assets-osintverse".to_string()));
        assert!(candidate_names("osintverse", 5).len() <= 5);
    }

    #[test]
    fn url_templating() {
        assert_eq!(
            bucket_url("https://{b}.s3.amazonaws.com/", "acme-backup"),
            "https://acme-backup.s3.amazonaws.com/"
        );
        assert_eq!(
            bucket_url("https://storage.googleapis.com/{b}/", "acme"),
            "https://storage.googleapis.com/acme/"
        );
    }

    #[test]
    fn status_classification() {
        assert_eq!(classify(200), BucketState::Open);
        assert_eq!(classify(403), BucketState::Private);
        assert_eq!(classify(409), BucketState::Private);
        assert_eq!(classify(404), BucketState::Missing);
        assert_eq!(classify(500), BucketState::Missing);
    }
}
