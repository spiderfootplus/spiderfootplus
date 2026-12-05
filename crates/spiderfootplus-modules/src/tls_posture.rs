//! TLS protocol posture on port 443. `tls_cert`/`tls_health` look at the certificate;
//! this looks at the *protocol* the server is willing to negotiate. It asks the server,
//! with a modern client, whether it speaks TLS 1.3 and TLS 1.2, and flags two gaps:
//!   * no TLS 1.3 (the server tops out at 1.2) — a low posture gap.
//!   * neither 1.2 nor 1.3 on an open 443 — the server only negotiates legacy TLS
//!     (1.0/1.1) or isn't standard TLS at all — a medium finding.
//!
//! Note on scope: the TLS stack here speaks only 1.2/1.3, so this detects the *absence*
//! of modern TLS rather than enumerating every legacy cipher — but "open 443 that won't
//! do 1.2 or 1.3" reliably surfaces the deprecated-TLS case without a hand-rolled probe.
//! Read-only: TLS handshakes to the host's own 443, nothing written.

use crate::module_meta;
use async_trait::async_trait;
use once_cell::sync::Lazy;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use spiderfootplus_templates::Severity;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Accept any certificate — we are testing protocol negotiation, not trust.
#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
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

fn connector(versions: &[&'static rustls::SupportedProtocolVersion]) -> TlsConnector {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cfg = rustls::ClientConfig::builder_with_protocol_versions(versions)
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

static TLS13_ONLY: Lazy<TlsConnector> = Lazy::new(|| connector(&[&rustls::version::TLS13]));
static TLS12_ONLY: Lazy<TlsConnector> = Lazy::new(|| connector(&[&rustls::version::TLS12]));

#[derive(Default)]
pub struct TlsPosture;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "tls_posture",
        summary: "TLS protocol posture on 443: TLS 1.3/1.2 support, flags no-1.3 and legacy-only servers",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["rawtcp"],
        watched: ["INTERNET_NAME"],
        produced: ["VULNERABILITY_CVE_MEDIUM", "VULNERABILITY_CVE_LOW"],
        options: [
            ("port", "443", "TLS port"),
            ("timeout_ms", "6000", "Per-handshake timeout, milliseconds")
        ]
    }
});

impl TlsPosture {
    async fn negotiates(
        host: &str,
        addrs: &[std::net::SocketAddr],
        conn: &TlsConnector,
        timeout: Duration,
    ) -> bool {
        let Ok(name) = ServerName::try_from(host.to_string()) else {
            return false;
        };
        for addr in addrs.iter().take(2) {
            let r = tokio::time::timeout(timeout, async {
                let tcp = TcpStream::connect(addr).await.ok()?;
                conn.connect(name.clone(), tcp).await.ok()?;
                Some(())
            })
            .await;
            if matches!(r, Ok(Some(()))) {
                return true;
            }
        }
        false
    }

    async fn tcp_open(addrs: &[std::net::SocketAddr], timeout: Duration) -> bool {
        for addr in addrs.iter().take(2) {
            if let Ok(Ok(_)) = tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                return true;
            }
        }
        false
    }

    async fn finding(&self, sev: Severity, msg: String, ctx: &ModuleCtx, src: &Event) {
        let ev = Event::new(ctx.scan_id, sev.event_type(), msg, "tls_posture", Some(src))
            .with_risk(sev.risk());
        ctx.emit_event(ev).await;
    }
}

#[async_trait]
impl Module for TlsPosture {
    /// Raw connections outside the per-host limit.
    fn concurrency(&self) -> usize {
        2
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let host = event.data.trim().trim_end_matches('.').to_lowercase();
        if host.is_empty() || !host.contains('.') {
            return Ok(());
        }
        if !ctx.first_time(host.clone()) {
            return Ok(());
        }
        let port = ctx.opt_usize("port", 443) as u16;
        let timeout = Duration::from_millis(ctx.opt_usize("timeout_ms", 6000) as u64);
        let addrs = match ctx.http.connect_addrs(&host, port).await {
            Ok(a) if !a.is_empty() => a,
            _ => return Ok(()),
        };
        // Only judge a port that is actually open.
        if !Self::tcp_open(&addrs, timeout).await {
            return Ok(());
        }

        let v13 = Self::negotiates(&host, &addrs, &TLS13_ONLY, timeout).await;
        let v12 = Self::negotiates(&host, &addrs, &TLS12_ONLY, timeout).await;

        if !v13 && !v12 {
            self.finding(
                Severity::Medium,
                format!("[tls_posture] {host}:{port} is open but negotiates neither TLS 1.2 nor TLS 1.3 — it serves only legacy TLS (1.0/1.1) or a non-standard TLS service"),
                ctx,
                event,
            )
            .await;
        } else if !v13 {
            self.finding(
                Severity::Low,
                format!("[tls_posture] {host}:{port} does not support TLS 1.3 (tops out at TLS 1.2) — enable 1.3 for modern forward secrecy"),
                ctx,
                event,
            )
            .await;
        }
        Ok(())
    }
}
