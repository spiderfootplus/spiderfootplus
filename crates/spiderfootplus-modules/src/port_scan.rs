//! Async TCP connect scan. One bounded set of concurrent connects instead of
//! a thread per port, a global rate limit so large ranges stay polite, named
//! port profiles (top100 / top1000 / full / a custom list), service naming
//! from a small well-known table, and protocol-aware banner probing.
//!
//! The connect scan works everywhere without privileges. `method=syn` (Linux,
//! root or `CAP_NET_RAW`) finds the open ports with a half-open scan first
//! (see `syn.rs`) and connects only to those, for their banners; where a SYN
//! scan cannot run, the connect scan is used instead.

use crate::module_meta;
use async_trait::async_trait;
use futures::stream::{self, StreamExt};
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

pub struct PortScan;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "port_scan",
        summary: "TCP connect scan (or SYN scan on Linux) with rate limiting, port profiles, service naming and banner grab",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["invasive", "rawtcp"],
        watched: ["IP_ADDRESS", "IPV6_ADDRESS"],
        produced: ["TCP_PORT_OPEN", "TCP_PORT_OPEN_BANNER"],
        options: [
            ("method", "connect", "connect | syn (half-open scan: Linux only, needs root or CAP_NET_RAW; falls back to connect)"),
            ("ports", "top1000", "top100 | top1000 | full (1-65535) | a comma list / ranges like 80,443,8000-8100"),
            ("timeout_ms", "1200", "Connect timeout per port"),
            ("concurrency", "512", "Simultaneous connects per host"),
            ("rate", "2000", "Max connection attempts (or SYN packets) per second (0 = unlimited)"),
            ("banner", "true", "Probe the service and read its banner"),
            ("retries", "0", "Retry a timed-out port this many times"),
            ("skip_cdn", "true", "Skip addresses on CDN edge networks (Cloudflare, Fastly): their open ports belong to the CDN, not the target")
        ]
    }
});

// Top 100 TCP ports by observed frequency (nmap-style, abbreviated set).
const TOP100: &[u16] = &[
    7, 20, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144,
    179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873,
    990, 993, 995, 1025, 1026, 1027, 1433, 1521, 1720, 1723, 1900, 2000, 2001, 2049, 2121, 2717,
    3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666,
    5800, 5900, 6000, 6001, 6379, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9200,
    9999, 10000, 27017, 32768, 49152, 49154, 11211, 1883, 2375, 5985,
];

fn service(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 | 465 | 587 => "smtp",
        53 => "dns",
        80 | 8080 | 8000 | 8008 | 8081 => "http",
        110 => "pop3",
        111 => "rpcbind",
        135 => "msrpc",
        139 | 445 => "smb",
        143 | 993 => "imap",
        389 => "ldap",
        443 | 8443 => "https",
        1433 => "mssql",
        1521 => "oracle",
        2049 => "nfs",
        2375 => "docker",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgres",
        5900 | 5800 => "vnc",
        5985 => "winrm",
        6379 => "redis",
        9200 => "elasticsearch",
        11211 => "memcached",
        1883 => "mqtt",
        27017 => "mongodb",
        _ => return None,
    })
}

fn parse_ports(spec: &str) -> Vec<u16> {
    match spec.trim() {
        "full" | "all" => (1..=65535).collect(),
        "top100" => TOP100.to_vec(),
        "top1000" => {
            // top100 plus every port up to 1024 (covers the common 1000 set well enough).
            let mut v: Vec<u16> = (1..=1024).collect();
            for &p in TOP100 {
                if p > 1024 {
                    v.push(p);
                }
            }
            v.sort_unstable();
            v.dedup();
            v
        }
        list => {
            let mut v = Vec::new();
            for part in list.split(',') {
                let part = part.trim();
                if let Some((a, b)) = part.split_once('-') {
                    if let (Ok(a), Ok(b)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                        v.extend(a.min(b)..=a.max(b));
                    }
                } else if let Ok(p) = part.parse::<u16>() {
                    v.push(p);
                }
            }
            v.sort_unstable();
            v.dedup();
            v
        }
    }
}

/// Send the smallest nudge likely to make a service talk, then read.
async fn grab_banner(s: &mut TcpStream, port: u16, host: &str) -> Option<String> {
    let probe: Option<Vec<u8>> = match service(port) {
        Some("http") => Some(format!("GET / HTTP/1.0\r\nHost: {host}\r\n\r\n").into_bytes()),
        Some("redis") => Some(b"PING\r\n".to_vec()),
        Some("memcached") => Some(b"version\r\n".to_vec()),
        _ => None, // ftp/ssh/smtp/etc. greet first
    };
    if let Some(p) = probe {
        let _ = tokio::time::timeout(Duration::from_millis(500), s.write_all(&p)).await;
    }
    let mut buf = [0u8; 512];
    match tokio::time::timeout(Duration::from_millis(900), s.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let text = String::from_utf8_lossy(&buf[..n]);
            let first = text.lines().next().unwrap_or("").trim();
            if first.is_empty() {
                None
            } else {
                Some(first.chars().take(200).collect())
            }
        }
        _ => None,
    }
}

#[async_trait]
impl Module for PortScan {
    /// Each handler already sweeps many ports at once.
    fn concurrency(&self) -> usize {
        1
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let ip: IpAddr = match event.data.parse() {
            Ok(i) => i,
            Err(_) => return Ok(()),
        };
        if ctx.opt_bool("skip_cdn") && crate::cdn::edge_provider(ip).is_some() {
            return Ok(());
        }
        let ports = parse_ports(ctx.opt("ports").unwrap_or("top1000"));
        if ports.is_empty() {
            return Ok(());
        }
        let timeout = Duration::from_millis(ctx.opt_usize("timeout_ms", 1200) as u64);
        let conc = ctx.opt_usize("concurrency", 512).max(1);
        let grab = ctx.opt_bool("banner");
        let retries = ctx.opt_usize("retries", 0);
        let rate = ctx.opt_usize("rate", 2000);

        // A SYN scan finds the open ports; the connects below then go to
        // those alone.
        let mut ports = ports;
        if ctx.opt("method").unwrap_or("connect").trim() == "syn" {
            match syn_sweep(ip, ports.clone(), timeout, rate, retries, ctx).await {
                Ok(open) if grab => ports = open,
                Ok(open) => {
                    emit_open(ctx, event, ip, open.into_iter().map(|p| (p, None))).await;
                    return Ok(());
                }
                Err(why) => {
                    // Said once, not for every address of a scan.
                    if !SYN_WARNED.swap(true, Ordering::Relaxed) {
                        tracing::warn!("port_scan: {why}; using the connect scan");
                    }
                }
            }
            if ports.is_empty() || ctx.is_cancelled() {
                return Ok(());
            }
        }

        // Token-bucket rate limiter: refill `rate` permits each second.
        let limiter = rate.gt(&0).then(|| Arc::new(Semaphore::new(rate)));
        if let Some(l) = &limiter {
            let l = l.clone();
            let cancel = ctx.cancel_token();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(1));
                loop {
                    tick.tick().await;
                    if cancel.is_cancelled() {
                        break;
                    }
                    let missing = rate.saturating_sub(l.available_permits());
                    l.add_permits(missing);
                }
            });
        }
        let host = ip.to_string();

        let results = stream::iter(ports)
            .map(|port| {
                let limiter = limiter.clone();
                let host = host.clone();
                async move {
                    if let Some(l) = &limiter {
                        let _ = l.acquire().await.ok()?.forget();
                    }
                    for attempt in 0..=retries {
                        let addr = SocketAddr::new(ip, port);
                        match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                            Ok(Ok(mut s)) => {
                                let banner = if grab {
                                    grab_banner(&mut s, port, &host).await
                                } else {
                                    None
                                };
                                return Some((port, banner));
                            }
                            Ok(Err(_)) => return None, // refused: definitely closed
                            Err(_) => {
                                if attempt == retries {
                                    return None;
                                }
                            }
                        }
                    }
                    None
                }
            })
            .buffer_unordered(conc)
            .filter_map(|r| async move { r })
            .collect::<Vec<_>>()
            .await;

        let mut results = results;
        results.sort_by_key(|(p, _)| *p);
        emit_open(ctx, event, ip, results).await;
        Ok(())
    }
}

static SYN_WARNED: AtomicBool = AtomicBool::new(false);

/// The open ports of `ip` by SYN scan, or why one cannot run here.
async fn syn_sweep(
    ip: IpAddr,
    ports: Vec<u16>,
    timeout: Duration,
    rate: usize,
    retries: usize,
    ctx: &ModuleCtx,
) -> Result<Vec<u16>, String> {
    if let Some(why) = crate::syn::unavailable() {
        return Err(why);
    }
    let settings = crate::syn::Settings {
        timeout,
        rate,
        retries,
    };
    let cancel = ctx.cancel_token();
    tokio::task::spawn_blocking(move || {
        crate::syn::sweep(ip, &ports, &settings, &|| cancel.is_cancelled())
    })
    .await
    .map_err(|e| format!("the SYN scan stopped: {e}"))?
    .map_err(|e| format!("the SYN scan of {ip} failed: {e}"))
}

async fn emit_open(
    ctx: &ModuleCtx,
    event: &Event,
    ip: IpAddr,
    open: impl IntoIterator<Item = (u16, Option<String>)>,
) {
    for (port, banner) in open {
        if ctx.is_cancelled() {
            break;
        }
        // An IPv6 address goes in brackets in front of a port.
        let at = crate::net::with_port(&ip, port);
        let label = match service(port) {
            Some(svc) => format!("{at} ({svc})"),
            None => at.clone(),
        };
        let open = ctx.emit("TCP_PORT_OPEN", label, event).await;
        if let Some(b) = banner {
            if !b.is_empty() {
                ctx.emit("TCP_PORT_OPEN_BANNER", format!("{at} {b}"), &open)
                    .await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_specs() {
        assert_eq!(parse_ports("80,443,22").len(), 3);
        assert_eq!(parse_ports("8000-8100").len(), 101);
        assert_eq!(parse_ports("full").len(), 65535);
        assert!(parse_ports("top100").contains(&443));
        assert!(parse_ports("top1000").contains(&3306));
        let mixed = parse_ports("80,80,443,1000-1002");
        assert_eq!(mixed, vec![80, 443, 1000, 1001, 1002]);
    }

    #[test]
    fn names_services() {
        assert_eq!(service(443), Some("https"));
        assert_eq!(service(3306), Some("mysql"));
        assert_eq!(service(12345), None);
    }
}
