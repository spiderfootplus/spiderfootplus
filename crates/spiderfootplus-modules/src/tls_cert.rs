//! TLS certificate inspection on port 443: subject, issuer, validity,
//! hostname match, SANs (which are more hostnames to scan).

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use x509_parser::prelude::*;

pub struct TlsCert;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "tls_cert",
        summary: "Fetch and inspect the TLS certificate: issuer, expiry, hostname mismatch, alternative names",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["rawtcp"],
        watched: ["INTERNET_NAME"],
        produced: ["SSL_CERTIFICATE_ISSUED", "SSL_CERTIFICATE_ISSUER", "SSL_CERTIFICATE_EXPIRED", "SSL_CERTIFICATE_EXPIRING", "SSL_CERTIFICATE_MISMATCH", "SSL_CERTIFICATE_RAW", "INTERNET_NAME", "AFFILIATE_INTERNET_NAME"],
        options: [
            ("port", "443", "TLS port"),
            ("expiring_days", "30", "Warn when the certificate expires within this many days"),
            ("timeout_ms", "6000", "Connect + handshake timeout")
        ]
    }
});

/// Accept any certificate: we want to inspect it, not trust it.
#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

static CONNECTOR: Lazy<TlsConnector> = Lazy::new(|| {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
});

/// Fetch the leaf certificate (DER) presented by `host` at one of `addrs`.
pub async fn fetch_leaf(
    host: &str,
    addrs: &[std::net::SocketAddr],
    timeout: Duration,
) -> anyhow::Result<Vec<u8>> {
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(addrs)).await??;
    let name = ServerName::try_from(host.to_string())?;
    let tls = tokio::time::timeout(timeout, CONNECTOR.connect(name, tcp)).await??;
    let (_, conn) = tls.get_ref();
    let certs = conn
        .peer_certificates()
        .ok_or_else(|| anyhow::anyhow!("no certificate"))?;
    Ok(certs
        .first()
        .ok_or_else(|| anyhow::anyhow!("empty chain"))?
        .to_vec())
}

fn matches_host(pattern: &str, host: &str) -> bool {
    let p = pattern.to_lowercase();
    let h = host.to_lowercase();
    if let Some(rest) = p.strip_prefix("*.") {
        h.split_once('.')
            .map(|(_, tail)| tail == rest)
            .unwrap_or(false)
    } else {
        p == h
    }
}

#[async_trait]
impl Module for TlsCert {
    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let host = event.data.trim_end_matches('.').to_string();
        let port = ctx.opt_usize("port", 443) as u16;
        let timeout = Duration::from_millis(ctx.opt_usize("timeout_ms", 6000) as u64);
        // Resolved through the scan's client so out-of-scope addresses are refused.
        let addrs = match ctx.http.connect_addrs(&host, port).await {
            Ok(a) if !a.is_empty() => a,
            _ => return Ok(()),
        };
        let der = match fetch_leaf(&host, &addrs, timeout).await {
            Ok(d) => d,
            Err(_) => return Ok(()),
        };
        let (_, cert) = match X509Certificate::from_der(&der) {
            Ok(c) => c,
            Err(_) => return Ok(()),
        };
        let subject = cert.subject().to_string();
        let issuer = cert.issuer().to_string();
        let not_after = cert.validity().not_after.timestamp();
        let now = chrono::Utc::now().timestamp();
        let expires = chrono::DateTime::from_timestamp(not_after, 0)
            .map(|d| d.to_rfc3339())
            .unwrap_or_default();

        let issued = ctx.emit("SSL_CERTIFICATE_ISSUED", &subject, event).await;
        ctx.emit("SSL_CERTIFICATE_ISSUER", &issuer, &issued).await;
        ctx.emit(
            "SSL_CERTIFICATE_RAW",
            format!(
                "subject: {subject}\nissuer: {issuer}\nnot_after: {expires}\nserial: {}\nhost: {host}:{port}",
                cert.raw_serial_as_string()
            ),
            &issued,
        )
        .await;

        if not_after < now {
            ctx.emit(
                "SSL_CERTIFICATE_EXPIRED",
                format!("{host} expired {expires}"),
                &issued,
            )
            .await;
        } else {
            let days = (not_after - now) / 86_400;
            if days <= ctx.opt_usize("expiring_days", 30) as i64 {
                ctx.emit(
                    "SSL_CERTIFICATE_EXPIRING",
                    format!("{host} expires in {days} days ({expires})"),
                    &issued,
                )
                .await;
            }
        }

        let mut names: Vec<String> = Vec::new();
        if let Ok(Some(san)) = cert.subject_alternative_name() {
            for gn in &san.value.general_names {
                if let GeneralName::DNSName(n) = gn {
                    names.push(n.to_string());
                }
            }
        }
        for cn in cert.subject().iter_common_name() {
            if let Ok(s) = cn.as_str() {
                names.push(s.to_string());
            }
        }
        if !names.iter().any(|n| matches_host(n, &host)) {
            ctx.emit(
                "SSL_CERTIFICATE_MISMATCH",
                format!("{host} not covered by certificate ({})", names.join(", ")),
                &issued,
            )
            .await;
        }
        let mut seen = std::collections::BTreeSet::new();
        for n in names {
            let n = n.trim_start_matches("*.").to_lowercase();
            if n == host || n.contains(' ') || !seen.insert(n.clone()) {
                continue;
            }
            let t = if ctx.is_on_target_host(&n) {
                "INTERNET_NAME"
            } else {
                "AFFILIATE_INTERNET_NAME"
            };
            ctx.emit(t, n, &issued).await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn wildcard_matching() {
        use super::matches_host;
        assert!(matches_host("*.example.com", "www.example.com"));
        assert!(!matches_host("*.example.com", "a.b.example.com"));
        assert!(!matches_host("*.example.com", "example.com"));
        assert!(matches_host("Example.com", "example.com"));
    }
}
