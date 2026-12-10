//! Which UDP services answer. A UDP port that is open says nothing unless it
//! is asked the right question, so each service gets one small, valid request
//! of its own protocol (a DNS question, an NTP time request, an SNMP read of
//! the system description, ...). A reply means the port is open and says what
//! is behind it; silence means nothing and is not reported.
//!
//! Every request is a read. Nothing is changed on the host, and nothing is
//! sent that a normal client of the service would not send.

use crate::module_meta;
use async_trait::async_trait;
use futures::future::join_all;
use once_cell::sync::Lazy;
use spiderfootplus_core::{Event, Module, ModuleCtx, ModuleMeta, UseCase};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

pub struct UdpProbe;

static META: Lazy<ModuleMeta> = Lazy::new(|| {
    module_meta! {
        name: "udp_probe",
        summary: "Ask the common UDP services (DNS, NTP, NetBIOS, SNMP, SSDP, SIP, mDNS, memcached) a question of their own protocol and report the ones that answer",
        categories: ["Crawling and Scanning"],
        use_cases: [UseCase::Footprint, UseCase::Investigate],
        flags: ["invasive", "rawtcp"],
        watched: ["IP_ADDRESS", "IPV6_ADDRESS"],
        produced: ["UDP_PORT_OPEN", "UDP_PORT_OPEN_INFO"],
        options: [
            ("ports", "53,123,137,161,1900,5060,5353,11211", "Ports to ask, comma list. A service on another port is written service:port (dns, ntp, netbios, snmp, ssdp, sip, mdns, memcached), e.g. dns:5353"),
            ("timeout_ms", "1500", "Wait this long for each answer"),
            ("retries", "1", "Ask again this many times when nothing answers (UDP packets get lost)"),
            ("max_ips", "64", "Stop after this many addresses"),
            ("skip_cdn", "true", "Skip addresses on CDN edge networks: what answers there belongs to the CDN, not the target")
        ]
    }
});

/// One service: its usual port, the request to send, and how to read a reply.
/// `read` gives a description of the service when the reply is one of this
/// protocol's.
struct Service {
    name: &'static str,
    port: u16,
    request: fn(u16, &str) -> Vec<u8>,
    read: fn(&[u8], u16) -> Option<String>,
}

const SERVICES: &[Service] = &[
    Service {
        name: "dns",
        port: 53,
        request: dns_request,
        read: dns_read,
    },
    Service {
        name: "ntp",
        port: 123,
        request: ntp_request,
        read: ntp_read,
    },
    Service {
        name: "netbios",
        port: 137,
        request: netbios_request,
        read: netbios_read,
    },
    Service {
        name: "snmp",
        port: 161,
        request: snmp_request,
        read: snmp_read,
    },
    Service {
        name: "ssdp",
        port: 1900,
        request: ssdp_request,
        read: ssdp_read,
    },
    Service {
        name: "sip",
        port: 5060,
        request: sip_request,
        read: sip_read,
    },
    Service {
        name: "mdns",
        port: 5353,
        request: mdns_request,
        read: mdns_read,
    },
    Service {
        name: "memcached",
        port: 11211,
        request: memcached_request,
        read: memcached_read,
    },
];

/// The (service, port) pairs a `ports` option asks for. A bare number is the
/// service that normally lives there; `service:port` puts it elsewhere.
fn plan(spec: &str) -> Vec<(&'static Service, u16)> {
    let mut out: Vec<(&'static Service, u16)> = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let found = match part.split_once(':') {
            Some((name, port)) => SERVICES
                .iter()
                .find(|s| s.name.eq_ignore_ascii_case(name.trim()))
                .zip(port.trim().parse::<u16>().ok()),
            None => part
                .parse::<u16>()
                .ok()
                .and_then(|p| SERVICES.iter().find(|s| s.port == p).map(|s| (s, p))),
        };
        if let Some((s, p)) = found {
            if p != 0 && !out.iter().any(|(o, q)| o.name == s.name && *q == p) {
                out.push((s, p));
            }
        }
    }
    out
}

// ---------------------------------------------------------------- DNS, mDNS

/// A DNS question for `labels`, of this type and class.
fn dns_question(id: u16, flags: u16, labels: &[&str], qtype: u16, qclass: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(48);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&flags.to_be_bytes());
    p.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for l in labels {
        p.push(l.len() as u8);
        p.extend_from_slice(l.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&qtype.to_be_bytes());
    p.extend_from_slice(&qclass.to_be_bytes());
    p
}

/// `version.bind` TXT in the CHAOS class: what name-server software says
/// about itself. Recursion is asked for, to learn whether it is offered.
fn dns_request(id: u16, _host: &str) -> Vec<u8> {
    dns_question(id, 0x0100, &["version", "bind"], 16, 3)
}

/// Which services the host announces (`_services._dns-sd._udp.local`), with
/// the bit that asks for the answer to be sent back to us alone.
fn mdns_request(id: u16, _host: &str) -> Vec<u8> {
    dns_question(
        id,
        0,
        &["_services", "_dns-sd", "_udp", "local"],
        12,
        0x8001,
    )
}

/// A name at `pos`, following compression pointers. Gives the name and the
/// position after it in the record being read.
fn dns_name(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut after = None;
    for _ in 0..64 {
        let len = usize::from(*buf.get(pos)?);
        if len == 0 {
            return Some((name, after.unwrap_or(pos + 1)));
        }
        if len & 0xc0 == 0xc0 {
            let to = ((len & 0x3f) << 8) | usize::from(*buf.get(pos + 1)?);
            after.get_or_insert(pos + 2);
            pos = to;
            continue;
        }
        let label = buf.get(pos + 1..pos + 1 + len)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
        pos += 1 + len;
    }
    None
}

struct DnsReply {
    id: u16,
    recursion: bool,
    /// (record type, its text): the string of a TXT record, the name a PTR
    /// record points to.
    answers: Vec<(u16, String)>,
}

fn dns_reply(buf: &[u8]) -> Option<DnsReply> {
    if buf.len() < 12 || buf[2] & 0x80 == 0 {
        return None;
    }
    let count = |at: usize| usize::from(u16::from_be_bytes([buf[at], buf[at + 1]]));
    let mut pos = 12;
    for _ in 0..count(4) {
        pos = dns_name(buf, pos)?.1 + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..count(6).min(32) {
        let Some((_, at)) = dns_name(buf, pos) else {
            break;
        };
        let Some(head) = buf.get(at..at + 10) else {
            break;
        };
        let ty = u16::from_be_bytes([head[0], head[1]]);
        let len = usize::from(u16::from_be_bytes([head[8], head[9]]));
        let data = at + 10;
        let Some(rdata) = buf.get(data..data + len) else {
            break;
        };
        match ty {
            16 => {
                if let Some(text) = rdata.get(1..1 + usize::from(*rdata.first().unwrap_or(&0))) {
                    answers.push((ty, String::from_utf8_lossy(text).into_owned()));
                }
            }
            12 => {
                if let Some((name, _)) = dns_name(buf, data) {
                    answers.push((ty, name));
                }
            }
            _ => {}
        }
        pos = data + len;
    }
    Some(DnsReply {
        id: u16::from_be_bytes([buf[0], buf[1]]),
        recursion: buf[3] & 0x80 != 0,
        answers,
    })
}

fn dns_read(buf: &[u8], id: u16) -> Option<String> {
    let r = dns_reply(buf).filter(|r| r.id == id)?;
    let mut out = String::from("DNS server");
    if let Some((_, version)) = r.answers.iter().find(|(ty, _)| *ty == 16) {
        out.push_str(&format!(", version \"{version}\""));
    }
    if r.recursion {
        out.push_str(", offers recursion");
    }
    Some(out)
}

fn mdns_read(buf: &[u8], _id: u16) -> Option<String> {
    let r = dns_reply(buf)?;
    let mut services: Vec<String> = r
        .answers
        .into_iter()
        .filter(|(ty, _)| *ty == 12)
        .map(|(_, name)| name)
        .collect();
    services.sort();
    services.dedup();
    Some(if services.is_empty() {
        "mDNS answers a question from outside the local network".to_string()
    } else {
        format!(
            "mDNS answers a question from outside the local network; announces {}",
            services.join(", ")
        )
    })
}

// ----------------------------------------------------------------------- NTP

/// A client time request, NTP version 4.
fn ntp_request(_id: u16, _host: &str) -> Vec<u8> {
    let mut p = vec![0u8; 48];
    p[0] = 0x23;
    p
}

fn ntp_read(buf: &[u8], _id: u16) -> Option<String> {
    // Mode 4 is a server's answer.
    if buf.len() < 48 || buf[0] & 7 != 4 {
        return None;
    }
    let version = (buf[0] >> 3) & 7;
    let stratum = buf[1];
    let id = &buf[12..16];
    // A stratum-1 server names its clock in ASCII; the others name the
    // server they follow by address.
    let reference = if stratum <= 1 {
        String::from_utf8_lossy(id)
            .trim_end_matches('\0')
            .to_string()
    } else {
        format!("{}.{}.{}.{}", id[0], id[1], id[2], id[3])
    };
    Some(format!(
        "NTP version {version}, stratum {stratum}, reference {reference}"
    ))
}

// ------------------------------------------------------------------- NetBIOS

/// A node status request: the names the host has registered.
fn netbios_request(id: u16, _host: &str) -> Vec<u8> {
    let mut p = Vec::with_capacity(50);
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20]);
    // The wildcard name `*`, in NetBIOS encoding.
    p.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
    p.extend_from_slice(&[0, 0, 0x21, 0, 1]);
    p
}

fn netbios_read(buf: &[u8], id: u16) -> Option<String> {
    if buf.len() < 57 || buf[..2] != id.to_be_bytes() || buf[2] & 0x80 == 0 {
        return None;
    }
    let mut names: Vec<String> = Vec::new();
    for i in 0..usize::from(buf[56]) {
        let Some(entry) = buf.get(57 + i * 18..57 + i * 18 + 18) else {
            break;
        };
        let name = String::from_utf8_lossy(&entry[..15]).trim().to_string();
        if !name.is_empty() && name.chars().all(|c| c.is_ascii_graphic()) && !names.contains(&name)
        {
            names.push(name);
        }
    }
    Some(if names.is_empty() {
        "NetBIOS name service".to_string()
    } else {
        format!("NetBIOS name service; names {}", names.join(", "))
    })
}

// ---------------------------------------------------------------------- SNMP

/// 1.3.6.1.2.1.1.1.0, the system description.
const SYS_DESCR: [u8; 8] = [0x2b, 6, 1, 2, 1, 1, 1, 0];

/// An SNMP version 1 read of the system description with the community
/// `public`, the read-only default. One question, never a list of guesses.
fn snmp_request(id: u16, _host: &str) -> Vec<u8> {
    let mut p = vec![
        0x30, 0x29, 0x02, 0x01, 0x00, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0, 0x1c,
        0x02, 0x04, 0x00, 0x00,
    ];
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&[
        0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c, 0x06, 0x08,
    ]);
    p.extend_from_slice(&SYS_DESCR);
    p.extend_from_slice(&[0x05, 0x00]);
    p
}

fn snmp_read(buf: &[u8], _id: u16) -> Option<String> {
    // A message is a sequence, and an answer carries a GetResponse (0xa2).
    if buf.first() != Some(&0x30) || !buf.contains(&0xa2) {
        return None;
    }
    let described = buf
        .windows(SYS_DESCR.len())
        .position(|w| w == SYS_DESCR)
        .and_then(|at| {
            let value = buf.get(at + SYS_DESCR.len()..)?;
            if *value.first()? != 0x04 {
                return None;
            }
            // A length is one byte, or 0x81 / 0x82 and then one or two bytes.
            let (len, start) = match *value.get(1)? {
                0x81 => (usize::from(*value.get(2)?), 3),
                0x82 => (
                    usize::from(u16::from_be_bytes([*value.get(2)?, *value.get(3)?])),
                    4,
                ),
                n if n < 0x80 => (usize::from(n), 2),
                _ => return None,
            };
            let text = value.get(start..start + len)?;
            Some(String::from_utf8_lossy(text).into_owned())
        });
    Some(match described {
        Some(d) if !d.trim().is_empty() => {
            format!("SNMP answers the default community \"public\": {d}")
        }
        _ => "SNMP answers the default community \"public\"".to_string(),
    })
}

// ---------------------------------------------------------------- SSDP, SIP

/// A search for the root device only, so that one answer comes back.
fn ssdp_request(_id: u16, _host: &str) -> Vec<u8> {
    b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n".to_vec()
}

/// The value of a header in a text reply (HTTP-like: SSDP and SIP).
fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then_some(v.trim())
            .filter(|v| !v.is_empty())
    })
}

fn ssdp_read(buf: &[u8], _id: u16) -> Option<String> {
    let text = String::from_utf8_lossy(buf);
    if !text.starts_with("HTTP/1.") {
        return None;
    }
    let mut out = String::from("UPnP device discovery (SSDP)");
    if let Some(server) = header(&text, "server") {
        out.push_str(&format!("; {server}"));
    }
    if let Some(location) = header(&text, "location") {
        out.push_str(&format!("; description at {location}"));
    }
    Some(out)
}

/// OPTIONS: "what do you support", the request SIP defines for asking a
/// server about itself. It starts no call.
fn sip_request(id: u16, host: &str) -> Vec<u8> {
    format!(
        "OPTIONS sip:probe@{host} SIP/2.0\r\nVia: SIP/2.0/UDP {host};branch=z9hG4bK{id:04x}\r\nMax-Forwards: 70\r\nFrom: <sip:probe@{host}>;tag={id:04x}\r\nTo: <sip:probe@{host}>\r\nCall-ID: {id:04x}@spiderfootplus\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

fn sip_read(buf: &[u8], _id: u16) -> Option<String> {
    let text = String::from_utf8_lossy(buf);
    if !text.starts_with("SIP/2.0") {
        return None;
    }
    let mut out = format!("SIP server ({})", text.lines().next().unwrap_or("").trim());
    if let Some(agent) = header(&text, "server").or_else(|| header(&text, "user-agent")) {
        out.push_str(&format!("; {agent}"));
    }
    Some(out)
}

// ----------------------------------------------------------------- memcached

/// `version`, behind the 8-byte frame header memcached uses over UDP.
fn memcached_request(id: u16, _host: &str) -> Vec<u8> {
    let mut p = id.to_be_bytes().to_vec();
    p.extend_from_slice(&[0, 0, 0, 1, 0, 0]);
    p.extend_from_slice(b"version\r\n");
    p
}

fn memcached_read(buf: &[u8], _id: u16) -> Option<String> {
    let text = String::from_utf8_lossy(buf.get(8..)?);
    let version = text.strip_prefix("VERSION ")?.trim();
    Some(format!(
        "memcached {version}, answering over UDP without authentication"
    ))
}

// --------------------------------------------------------------------- probe

/// Keep a description to one printable line of a sensible length.
fn tidy(s: &str) -> String {
    let line: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
    line.chars().take(300).collect()
}

/// Ask one service on one port. `None` when nothing came back: the port is
/// closed, filtered, or holds something that does not speak this protocol.
/// `Some(None)` is a reply that is not this protocol's.
async fn ask(
    ip: IpAddr,
    service: &Service,
    port: u16,
    wait: Duration,
    retries: usize,
) -> Option<Option<String>> {
    let local: SocketAddr = match ip {
        IpAddr::V4(_) => ([0, 0, 0, 0], 0).into(),
        IpAddr::V6(_) => ([0u16; 8], 0).into(),
    };
    let socket = UdpSocket::bind(local).await.ok()?;
    // Connected, so only this host's replies are read, and a refusal from
    // it ends the wait.
    socket.connect(SocketAddr::new(ip, port)).await.ok()?;
    // Only has to tell this request's answer from a stray packet.
    let id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0x5346, |d| d.subsec_nanos() as u16 ^ port);
    let request = (service.request)(id, &crate::net::url_host(&ip));
    let mut buf = [0u8; 2048];
    for _ in 0..=retries {
        socket.send(&request).await.ok()?;
        match tokio::time::timeout(wait, socket.recv(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => return Some((service.read)(&buf[..n], id).map(|s| tidy(&s))),
            // Refused (the host said the port is closed).
            Ok(_) => return None,
            Err(_) => {}
        }
    }
    None
}

#[async_trait]
impl Module for UdpProbe {
    fn concurrency(&self) -> usize {
        4
    }

    fn meta(&self) -> &ModuleMeta {
        &META
    }

    async fn handle(&self, event: &Event, ctx: &ModuleCtx) -> anyhow::Result<()> {
        let Ok(ip) = event.data.trim().parse::<IpAddr>() else {
            return Ok(());
        };
        if ctx.opt_bool("skip_cdn") && crate::cdn::edge_provider(ip).is_some() {
            return Ok(());
        }
        let services = plan(ctx.opt("ports").unwrap_or_default());
        if services.is_empty()
            || !ctx.first_in_capped("ip", ip.to_string(), ctx.opt_usize("max_ips", 64))
        {
            return Ok(());
        }
        let wait = Duration::from_millis(ctx.opt_usize("timeout_ms", 1500).max(100) as u64);
        let retries = ctx.opt_usize("retries", 1).min(5);

        let answers = join_all(services.iter().map(|(service, port)| async move {
            (*port, ask(ip, service, *port, wait, retries).await)
        }))
        .await;
        for (port, answer) in answers {
            let Some(info) = answer else {
                continue;
            };
            let open = ctx
                .emit("UDP_PORT_OPEN", crate::net::with_port(&ip, port), event)
                .await;
            if let Some(info) = info {
                ctx.emit("UDP_PORT_OPEN_INFO", info, &open).await;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_ports_and_moved_services() {
        let p = plan("53, 161,dns:5353,9,ntp:0,bogus:7,53");
        let got: Vec<(&str, u16)> = p.iter().map(|(s, port)| (s.name, *port)).collect();
        assert_eq!(got, vec![("dns", 53), ("snmp", 161), ("dns", 5353)]);
        assert_eq!(plan(META.default_options()["ports"].as_str()).len(), 8);
    }

    #[test]
    fn reads_a_dns_version_answer() {
        let mut reply = dns_request(7, "");
        reply[2] = 0x81;
        reply[3] = 0x80;
        reply[7] = 1;
        // The answer: a pointer to the question's name, TXT, CHAOS, "9.18.1".
        reply.extend_from_slice(&[0xc0, 12, 0, 16, 0, 3, 0, 0, 0, 0, 0, 7, 6]);
        reply.extend_from_slice(b"9.18.1");
        assert_eq!(
            dns_read(&reply, 7).unwrap(),
            "DNS server, version \"9.18.1\", offers recursion"
        );
        // Someone else's answer, a question, and a cut-off packet.
        assert!(dns_read(&reply, 8).is_none());
        assert!(dns_read(&dns_request(7, ""), 7).is_none());
        assert_eq!(
            dns_read(&reply[..reply.len() - 3], 7).unwrap(),
            "DNS server, offers recursion"
        );
    }

    #[test]
    fn a_name_that_points_at_itself_ends() {
        let mut buf = vec![0u8; 12];
        buf.extend_from_slice(&[0xc0, 12]);
        assert!(dns_name(&buf, 12).is_none());
    }

    #[test]
    fn reads_mdns_services() {
        let mut reply = mdns_request(0, "");
        reply[2] = 0x84;
        reply[7] = 1;
        reply.extend_from_slice(&[0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 10, 0, 8]);
        // `_ipp._tcp` followed by a pointer to `local` in the question.
        let local = 12 + 10 + 8 + 5;
        reply.extend_from_slice(&[4, b'_', b'i', b'p', b'p', 0xc0, local as u8]);
        reply.push(0);
        let got = mdns_read(&reply, 0).unwrap();
        assert!(got.ends_with("announces _ipp.local"), "{got}");
    }

    #[test]
    fn reads_ntp_netbios_snmp_and_text_replies() {
        let mut ntp = vec![0u8; 48];
        ntp[0] = 0x24;
        ntp[1] = 2;
        ntp[12..16].copy_from_slice(&[192, 0, 2, 1]);
        assert_eq!(
            ntp_read(&ntp, 0).unwrap(),
            "NTP version 4, stratum 2, reference 192.0.2.1"
        );
        ntp[1] = 1;
        ntp[12..16].copy_from_slice(b"GPS\0");
        assert!(ntp_read(&ntp, 0).unwrap().ends_with("reference GPS"));
        assert!(ntp_read(&ntp_request(0, ""), 0).is_none());

        let mut nb = netbios_request(9, "");
        nb[2] = 0x84;
        nb.truncate(46);
        nb.extend_from_slice(&[0, 0x21, 0, 1, 0, 0, 0, 0, 0, 0, 2]);
        for name in ["FILESRV", "WORKGROUP"] {
            nb.extend_from_slice(format!("{name:<15}").as_bytes());
            nb.extend_from_slice(&[0, 4, 0]);
        }
        assert_eq!(
            netbios_read(&nb, 9).unwrap(),
            "NetBIOS name service; names FILESRV, WORKGROUP"
        );
        assert!(netbios_read(&nb, 10).is_none());

        let mut snmp = snmp_request(1, "");
        assert_eq!(snmp.len(), 43);
        assert!(snmp_read(&snmp, 1).is_none());
        snmp[13] = 0xa2;
        snmp.truncate(41);
        snmp.extend_from_slice(&[0x04, 0x05]);
        snmp.extend_from_slice(b"Linux");
        assert_eq!(
            snmp_read(&snmp, 1).unwrap(),
            "SNMP answers the default community \"public\": Linux"
        );

        let ssdp = b"HTTP/1.1 200 OK\r\nSERVER: Linux UPnP/1.0 router\r\nLOCATION: http://192.0.2.1:49152/desc.xml\r\n\r\n";
        assert_eq!(
            ssdp_read(ssdp, 0).unwrap(),
            "UPnP device discovery (SSDP); Linux UPnP/1.0 router; description at http://192.0.2.1:49152/desc.xml"
        );
        let sip = b"SIP/2.0 200 OK\r\nUser-Agent: Asterisk PBX 18\r\n\r\n";
        assert_eq!(
            sip_read(sip, 0).unwrap(),
            "SIP server (SIP/2.0 200 OK); Asterisk PBX 18"
        );
        assert!(sip_read(ssdp, 0).is_none());

        let mut mc = memcached_request(3, "");
        mc.truncate(8);
        mc.extend_from_slice(b"VERSION 1.6.21\r\n");
        assert!(memcached_read(&mc, 3)
            .unwrap()
            .starts_with("memcached 1.6.21,"));
        assert!(memcached_read(b"12345678ERROR\r\n", 3).is_none());
    }
}
