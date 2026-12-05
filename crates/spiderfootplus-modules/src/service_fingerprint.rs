//! Structured service identification from port banners. `port_scan` grabs a raw
//! banner from each open TCP port; this reads that banner (nothing new is sent to the
//! target) and turns it into a named product and version — OpenSSH, vsftpd, Exim,
//! nginx, Redis, MariaDB and friends. The result is emitted as `SOFTWARE_USED`, which
//! flows straight into `cve_lookup`, so a bare SSH or mail banner becomes a concrete,
//! version-checked CVE surface that certificate/DNS recon can never reach.
//!
//! Purely passive: it classifies an already-collected banner, never probes. Banners it
//! can name but can't pin a version for are left alone (no CVE value without a version).

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use regex::Regex;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};

/// (compiled pattern, product label). Capture group 1 is the version. First match
/// wins, so more specific markers (MariaDB) come before generic ones (MySQL).
struct Sig {
    re: Regex,
    product: &'static str,
}

static SIGNATURES: Lazy<Vec<Sig>> = Lazy::new(|| {
    let raw: &[(&str, &str)] = &[
        // SSH
        (r"(?i)OpenSSH[_/]([0-9][0-9A-Za-z._-]*)", "OpenSSH"),
        // FTP
        (r"(?i)vsFTPd ([0-9][0-9.]*)", "vsftpd"),
        (r"(?i)ProFTPD ([0-9][0-9.]*)", "ProFTPD"),
        (
            r"(?i)FileZilla Server[^0-9]*([0-9][0-9.]*)",
            "FileZilla Server",
        ),
        // SMTP / mail
        (r"(?i)Exim ([0-9][0-9.]*)", "Exim"),
        (r"(?i)Sendmail ([0-9][0-9.]*)", "Sendmail"),
        // Web servers (raw banners port_scan sees that aren't HTTP header parsed)
        (r"(?i)nginx/([0-9][0-9.]*)", "nginx"),
        (r"(?i)Apache/([0-9][0-9.]*)", "Apache"),
        (r"(?i)Microsoft-IIS/([0-9][0-9.]*)", "Microsoft-IIS"),
        (r"(?i)lighttpd/([0-9][0-9.]*)", "lighttpd"),
        // Data stores
        (r"(?i)redis_version:([0-9][0-9.]*)", "redis"),
        (r"([0-9][0-9.]+)-MariaDB", "MariaDB"),
    ];
    raw.iter()
        .map(|(p, name)| Sig {
            re: Regex::new(p).unwrap(),
            product: name,
        })
        .collect()
});

/// MySQL's handshake carries the version first, followed by an auth-plugin marker.
/// Handle it on its own so a plain version string elsewhere isn't mistaken for MySQL.
static MYSQL: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?i)([0-9]+\.[0-9]+\.[0-9]+)[\s\S]*?(?:mysql_native_password|caching_sha2_password)",
    )
    .unwrap()
});

/// Classify a banner into (product, version). None when nothing recognizable with a
/// version is present.
pub fn classify(banner: &str) -> Option<(String, String)> {
    for sig in SIGNATURES.iter() {
        if let Some(c) = sig.re.captures(banner) {
            if let Some(v) = c.get(1) {
                return Some((sig.product.to_string(), v.as_str().to_string()));
            }
        }
    }
    if banner.to_ascii_lowercase().contains("mariadb") {
        return None; // already handled above; avoid MySQL misfire on MariaDB banner
    }
    if let Some(c) = MYSQL.captures(banner) {
        if let Some(v) = c.get(1) {
            return Some(("MySQL".to_string(), v.as_str().to_string()));
        }
    }
    None
}

/// Split a `ip:port banner` event payload into (endpoint, banner).
fn split_payload(data: &str) -> (&str, &str) {
    match data.split_once(' ') {
        Some((ep, rest)) => (ep, rest),
        None => (data, ""),
    }
}

pub struct ServiceFingerprint;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "service_fingerprint",
        summary: "Names the product and version behind each open-port banner and feeds it to CVE lookup",
        categories: ["Footprinting"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: [],
        watched: ["TCP_PORT_OPEN_BANNER"],
        produced: ["SOFTWARE_USED"],
        options: []
    }
});

#[async_trait]
impl Module for ServiceFingerprint {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let (endpoint, banner) = split_payload(event.data.trim());
        if banner.is_empty() {
            return Ok(());
        }
        if let Some((product, version)) = classify(banner) {
            // SOFTWARE_USED in the "product version" shape cve_lookup parses; the
            // endpoint is appended as context but kept after the version so the
            // parser still reads product+version from the front.
            ctx.emit(
                "SOFTWARE_USED",
                format!("{product} {version} (on {endpoint})"),
                event,
            )
            .await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ssh() {
        let (p, v) = classify("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1").unwrap();
        assert_eq!(p, "OpenSSH");
        assert_eq!(v, "8.9p1");
    }

    #[test]
    fn classifies_ftp_and_mail() {
        assert_eq!(
            classify("220 (vsFTPd 3.0.3)").unwrap(),
            ("vsftpd".into(), "3.0.3".into())
        );
        assert_eq!(
            classify("220 mail.example.com ESMTP Exim 4.94 Mon, 01 Jan 2026").unwrap(),
            ("Exim".into(), "4.94".into())
        );
    }

    #[test]
    fn classifies_web_banner() {
        assert_eq!(
            classify("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n").unwrap(),
            ("nginx".into(), "1.18.0".into())
        );
        assert_eq!(
            classify("Server: Apache/2.4.41 (Ubuntu)").unwrap(),
            ("Apache".into(), "2.4.41".into())
        );
    }

    #[test]
    fn classifies_databases() {
        assert_eq!(
            classify("redis_version:6.2.6").unwrap(),
            ("redis".into(), "6.2.6".into())
        );
        // MariaDB marker must win over the generic MySQL path.
        assert_eq!(
            classify("5.5.5-10.5.12-MariaDB-1:10.5.12+maria~focal").unwrap(),
            ("MariaDB".into(), "10.5.12".into())
        );
        // Genuine MySQL handshake.
        assert_eq!(
            classify("J\n5.7.42-0ubuntu0.18.04.1\x00\x00mysql_native_password\x00").unwrap(),
            ("MySQL".into(), "5.7.42".into())
        );
    }

    #[test]
    fn unknown_or_versionless_is_none() {
        assert_eq!(classify("220 ESMTP Postfix"), None); // no version
        assert_eq!(classify("hello world"), None);
        assert_eq!(classify(""), None);
    }

    #[test]
    fn splits_endpoint() {
        assert_eq!(
            split_payload("1.2.3.4:22 SSH-2.0-OpenSSH_8.9"),
            ("1.2.3.4:22", "SSH-2.0-OpenSSH_8.9")
        );
        assert_eq!(split_payload("1.2.3.4:22"), ("1.2.3.4:22", ""));
    }
}
