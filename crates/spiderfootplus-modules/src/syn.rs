//! TCP SYN ("half-open") port scan, on Linux.
//!
//! A connect scan asks the operating system to open each connection, which
//! takes a socket per port and a full handshake. A SYN scan sends the first
//! packet of the handshake itself and reads the answer: SYN-ACK means the
//! port is open, RST means it is closed, silence means something in between
//! drops the packet. No connection is ever completed, so nothing is sent to
//! the service behind an open port.
//!
//! It needs a raw socket: root, or the `CAP_NET_RAW` capability. Packets go
//! straight to the network, never through `--proxy`.
//!
//! The packet format and the reading of answers are plain functions, tested
//! everywhere. Only [`sweep`] touches the network, and only Linux lets it.

use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use std::collections::hash_map::RandomState;
use std::collections::HashSet;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// What an answer says about a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Open,
    Closed,
}

/// The Internet checksum of a TCP segment, with the pseudo-header TCP adds:
/// both addresses, the protocol number and the segment's length.
pub fn checksum(src: IpAddr, dst: IpAddr, segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut add = |bytes: &[u8]| {
        for pair in bytes.chunks(2) {
            let word = u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]);
            sum += u32::from(word);
        }
    };
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            add(&s.octets());
            add(&d.octets());
            add(&[0, 6]);
            add(&(segment.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            add(&s.octets());
            add(&d.octets());
            add(&(segment.len() as u32).to_be_bytes());
            add(&[0, 0, 0, 6]);
        }
        // Two families never share a packet; the sum of nothing is harmless.
        _ => {}
    }
    add(segment);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// A SYN segment: a 20-byte header and one option, the largest segment we
/// would accept, as a real connection attempt carries.
pub fn syn_segment(src: SocketAddr, dst: SocketAddr, seq: u32) -> [u8; 24] {
    let mut p = [0u8; 24];
    p[0..2].copy_from_slice(&src.port().to_be_bytes());
    p[2..4].copy_from_slice(&dst.port().to_be_bytes());
    p[4..8].copy_from_slice(&seq.to_be_bytes());
    // Bytes 8..12: acknowledgement number, zero.
    p[12] = 6 << 4; // header length in 32-bit words
    p[13] = SYN;
    p[14..16].copy_from_slice(&64240u16.to_be_bytes()); // window
                                                        // Bytes 16..18: checksum, filled in below. 18..20: urgent pointer, zero.
    p[20] = 2; // option: maximum segment size
    p[21] = 4;
    p[22..24].copy_from_slice(&1460u16.to_be_bytes());
    let sum = checksum(src.ip(), dst.ip(), &p);
    p[16..18].copy_from_slice(&sum.to_be_bytes());
    p
}

/// The TCP segment inside what a raw socket hands over: an IPv4 socket gives
/// the IP header too, an IPv6 one does not.
pub fn segment_of(packet: &[u8], ipv4: bool) -> Option<&[u8]> {
    if !ipv4 {
        return Some(packet);
    }
    let first = *packet.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let header = usize::from(first & 0x0f) * 4;
    if header < 20 {
        return None;
    }
    packet.get(header..)
}

/// What a segment says, if it answers one of our SYNs: it must come to our
/// port and acknowledge the sequence number we sent to the port it is from.
/// Anything else on the wire (other connections, our own outgoing packets on
/// the loopback interface) is `None`.
pub fn read_answer(
    segment: &[u8],
    our_port: u16,
    seq_for: impl Fn(u16) -> u32,
) -> Option<(u16, State)> {
    if segment.len() < 20 {
        return None;
    }
    let from = u16::from_be_bytes([segment[0], segment[1]]);
    let to = u16::from_be_bytes([segment[2], segment[3]]);
    let ack = u32::from_be_bytes([segment[8], segment[9], segment[10], segment[11]]);
    let flags = segment[13];
    if to != our_port || flags & ACK == 0 || ack != seq_for(from).wrapping_add(1) {
        return None;
    }
    if flags & RST != 0 {
        Some((from, State::Closed))
    } else if flags & SYN != 0 && flags & FIN == 0 {
        Some((from, State::Open))
    } else {
        None
    }
}

/// How a sweep is paced.
#[derive(Debug, Clone, Copy)]
pub struct Settings {
    /// How long to wait for answers after the last packet of a round.
    pub timeout: Duration,
    /// Packets per second; 0 for no limit.
    pub rate: usize,
    /// Extra rounds for ports that did not answer.
    pub retries: usize,
}

/// Why a SYN scan cannot run here, if it cannot.
pub fn unavailable() -> Option<String> {
    if !cfg!(target_os = "linux") {
        return Some("a SYN scan is available on Linux only".into());
    }
    match Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::TCP)) {
        Ok(_) => None,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            Some("a SYN scan needs root or the CAP_NET_RAW capability".into())
        }
        Err(e) => Some(format!("a raw socket could not be opened: {e}")),
    }
}

/// The address this machine would use to reach `target`.
fn local_address(target: IpAddr) -> io::Result<IpAddr> {
    let any: SocketAddr = match target {
        IpAddr::V4(_) => "0.0.0.0:0".parse().expect("a literal address"),
        IpAddr::V6(_) => "[::]:0".parse().expect("a literal address"),
    };
    // Connecting a UDP socket sends nothing; it only picks the route.
    let probe = UdpSocket::bind(any)?;
    probe.connect(SocketAddr::new(target, 9))?;
    Ok(probe.local_addr()?.ip())
}

/// Send a SYN to each port of `target` and return the ports that answered
/// SYN-ACK, in order. Blocks; run it off the async runtime. `stop` is asked
/// between packets and ends the sweep early with what it has.
pub fn sweep(
    target: IpAddr,
    ports: &[u16],
    settings: &Settings,
    stop: &dyn Fn() -> bool,
) -> io::Result<Vec<u16>> {
    if !cfg!(target_os = "linux") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "a SYN scan is available on Linux only",
        ));
    }
    let local = local_address(target)?;
    let (domain, ipv4) = match target {
        IpAddr::V4(_) => (Domain::IPV4, true),
        IpAddr::V6(_) => (Domain::IPV6, false),
    };
    // Hold a port for the length of the sweep, so no other program on this
    // machine is given it and has its packets mixed with ours. The socket
    // never connects; the kernel answers each SYN-ACK with RST, which is
    // what ends a half-open scan.
    let held = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    held.bind(&SockAddr::from(SocketAddr::new(local, 0)))?;
    let our_port = held
        .local_addr()?
        .as_socket()
        .map(|a| a.port())
        .ok_or_else(|| io::Error::other("no local port"))?;
    let src = SocketAddr::new(local, our_port);

    let raw = Socket::new(domain, Type::RAW, Some(Protocol::TCP))?;
    raw.bind(&SockAddr::from(SocketAddr::new(local, 0)))?;
    // A connected raw socket sends to, and is handed packets from, this one
    // address only.
    raw.connect(&SockAddr::from(SocketAddr::new(target, 0)))?;
    raw.set_nonblocking(true)?;

    // A sequence number per port that only this sweep can know, so an answer
    // can be told from stray or forged packets.
    let keys = RandomState::new();
    let seq_for = |port: u16| -> u32 {
        let mut h = keys.build_hasher();
        h.write_u16(port);
        h.finish() as u32
    };

    let gap = match settings.rate {
        0 => Duration::ZERO,
        rate => Duration::from_secs(1) / rate as u32,
    };
    let mut waiting: Vec<u16> = ports.to_vec();
    let mut open: HashSet<u16> = HashSet::new();
    let mut answered: HashSet<u16> = HashSet::new();
    let mut buf = [0u8; 2048];
    let mut drain = |open: &mut HashSet<u16>, answered: &mut HashSet<u16>| loop {
        match (&raw).read(&mut buf) {
            Ok(n) => {
                let Some(segment) = segment_of(&buf[..n], ipv4) else {
                    continue;
                };
                if let Some((port, state)) = read_answer(segment, our_port, seq_for) {
                    answered.insert(port);
                    if state == State::Open {
                        open.insert(port);
                    }
                }
            }
            // Nothing more for now (or an error on one packet): go on.
            Err(_) => return,
        }
    };

    for _round in 0..=settings.retries {
        if waiting.is_empty() || stop() {
            break;
        }
        let mut next = Instant::now();
        for &port in &waiting {
            if stop() {
                break;
            }
            let now = Instant::now();
            if next > now {
                std::thread::sleep(next - now);
            }
            next += gap;
            let packet = syn_segment(src, SocketAddr::new(target, port), seq_for(port));
            match raw.send(&packet) {
                Ok(_) => {}
                // The send buffer is full: let it empty, and leave this port
                // for the next round.
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return Err(e),
                // Unreachable network, a local firewall rule: no answer will
                // come for this port either way.
                Err(_) => {}
            }
            drain(&mut open, &mut answered);
        }
        let until = Instant::now() + settings.timeout;
        while Instant::now() < until && !stop() {
            drain(&mut open, &mut answered);
            if waiting.iter().all(|p| answered.contains(p)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        waiting.retain(|p| !answered.contains(p));
    }
    drop(held);
    let mut open: Vec<u16> = open.into_iter().collect();
    open.sort_unstable();
    Ok(open)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: &str) -> SocketAddr {
        a.parse().unwrap()
    }

    /// A checksum is right when summing the segment with it in place gives
    /// zero.
    fn verifies(src: IpAddr, dst: IpAddr, segment: &[u8]) -> bool {
        checksum(src, dst, segment) == 0
    }

    #[test]
    fn a_syn_segment_is_well_formed() {
        let (src, dst) = (v4("192.0.2.1:40000"), v4("198.51.100.7:443"));
        let p = syn_segment(src, dst, 0x0102_0304);
        assert_eq!(&p[0..2], &40000u16.to_be_bytes());
        assert_eq!(&p[2..4], &443u16.to_be_bytes());
        assert_eq!(&p[4..8], &[1, 2, 3, 4]);
        assert_eq!(p[12] >> 4, 6, "header of 24 bytes");
        assert_eq!(p[13], SYN);
        assert!(verifies(src.ip(), dst.ip(), &p));
        // One flipped bit and it no longer does.
        let mut bad = p;
        bad[5] ^= 1;
        assert!(!verifies(src.ip(), dst.ip(), &bad));

        let (src, dst) = (v4("[2001:db8::1]:40000"), v4("[2001:db8::2]:22"));
        let p = syn_segment(src, dst, 7);
        assert!(verifies(src.ip(), dst.ip(), &p));
    }

    #[test]
    fn the_checksum_matches_a_known_packet() {
        // RFC 1071's example words:
        // 0x0001 + 0xf203 + 0xf4f5 + 0xf6f7 = 0x2ddf0, folded to 0xddf2.
        let words = [0x00u8, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        let zero: IpAddr = "0.0.0.0".parse().unwrap();
        // Pseudo-header adds protocol 6 and length 8.
        let expect = !(0xddf2u16 + 6 + 8);
        assert_eq!(checksum(zero, zero, &words), expect);
        // An odd length is padded with a zero byte.
        assert_eq!(checksum(zero, zero, &[0xab]), !(0xab00u16 + 6 + 1));
    }

    fn answer(from: u16, to: u16, ack: u32, flags: u8) -> [u8; 20] {
        let mut s = [0u8; 20];
        s[0..2].copy_from_slice(&from.to_be_bytes());
        s[2..4].copy_from_slice(&to.to_be_bytes());
        s[8..12].copy_from_slice(&ack.to_be_bytes());
        s[12] = 5 << 4;
        s[13] = flags;
        s
    }

    #[test]
    fn answers_are_read_and_everything_else_is_ignored() {
        let seq = |port: u16| 1000 + u32::from(port);
        let read = |s: &[u8]| read_answer(s, 40000, seq);
        assert_eq!(
            read(&answer(443, 40000, 1444, SYN | ACK)),
            Some((443, State::Open))
        );
        assert_eq!(
            read(&answer(81, 40000, 1082, RST | ACK)),
            Some((81, State::Closed))
        );
        // To another port of ours, or acknowledging a number we never sent.
        assert_eq!(read(&answer(443, 40001, 1444, SYN | ACK)), None);
        assert_eq!(read(&answer(443, 40000, 9999, SYN | ACK)), None);
        // Our own SYN, seen again on the loopback interface.
        assert_eq!(read(&answer(40000, 443, 0, SYN)), None);
        // An established connection's traffic.
        assert_eq!(read(&answer(443, 40000, 1444, ACK)), None);
        // Too short to be a TCP header.
        assert_eq!(read(&[0u8; 12]), None);
        // The sequence number wraps.
        assert_eq!(
            read_answer(&answer(1, 40000, 0, SYN | ACK), 40000, |_| u32::MAX),
            Some((1, State::Open))
        );
    }

    #[test]
    fn an_ipv4_packet_is_stripped_of_its_header() {
        let mut packet = vec![0x45u8; 1];
        packet.extend([0u8; 19]);
        packet.extend([1, 2, 3]);
        assert_eq!(segment_of(&packet, true), Some(&[1u8, 2, 3][..]));
        // Options make the header longer.
        let mut packet = vec![0x46u8; 1];
        packet.extend([0u8; 23]);
        packet.extend([9]);
        assert_eq!(segment_of(&packet, true), Some(&[9u8][..]));
        // Not IPv4, a header shorter than the minimum, or cut short.
        assert_eq!(segment_of(&[0x60, 0, 0, 0], true), None);
        assert_eq!(segment_of(&[0x44; 24], true), None);
        assert_eq!(segment_of(&[0x45, 0, 0], true), None);
        assert_eq!(segment_of(&[], true), None);
        // IPv6 raw sockets hand over the segment alone.
        assert_eq!(segment_of(&[1, 2], false), Some(&[1u8, 2][..]));
    }

    /// The real thing, against this machine: one port that listens and one
    /// that does not, over IPv4 and IPv6. CI runs it under sudo.
    #[test]
    #[ignore = "needs a raw socket: Linux, as root"]
    fn a_syn_scan_of_this_machine_finds_the_listening_port() {
        use std::net::TcpListener;
        assert_eq!(unavailable(), None);
        for local in ["127.0.0.1", "::1"] {
            let Ok(listener) = TcpListener::bind((local, 0)) else {
                assert_ne!(local, "127.0.0.1", "no loopback address");
                continue; // a machine without IPv6
            };
            let open = listener.local_addr().unwrap().port();
            // A port that was free a moment ago: nothing listens on it.
            let closed = TcpListener::bind((local, 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port();
            let settings = Settings {
                timeout: Duration::from_secs(2),
                rate: 0,
                retries: 1,
            };
            let found = sweep(local.parse().unwrap(), &[open, closed], &settings, &|| {
                false
            });
            assert_eq!(found.unwrap(), vec![open], "{local}");
            // Half-open: the listener was never handed a connection.
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err(), "{local}");
        }
    }

    #[test]
    fn it_says_why_it_cannot_run() {
        if !cfg!(target_os = "linux") {
            assert!(unavailable().unwrap().contains("Linux"));
            let none = sweep(
                "127.0.0.1".parse().unwrap(),
                &[80],
                &Settings {
                    timeout: Duration::from_millis(10),
                    rate: 0,
                    retries: 0,
                },
                &|| false,
            );
            assert_eq!(none.unwrap_err().kind(), io::ErrorKind::Unsupported);
        }
    }
}
