//! Link, network and transport headers: Ethernet (with 802.1Q/QinQ tags),
//! Linux cooked capture v1/v2, BSD loopback, raw IP; IPv4 and IPv6 (extension
//! headers skipped); TCP and UDP.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A decoded TCP segment or UDP datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment<'a> {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub sport: u16,
    pub dport: u16,
    pub transport: Transport,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp { seq: u32, flags: u8 },
    Udp,
}

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_ACK: u8 = 0x10;

fn strip_vlan(mut et: u16, mut rest: &[u8]) -> Option<&[u8]> {
    while et == 0x8100 || et == 0x88a8 || et == 0x9100 {
        et = u16::from_be_bytes([*rest.get(2)?, *rest.get(3)?]);
        rest = rest.get(4..)?;
    }
    (et == 0x0800 || et == 0x86dd).then_some(rest)
}

/// Decodes one captured frame of link type `linktype`.
pub fn decode(linktype: u32, frame: &[u8]) -> Option<Segment<'_>> {
    let ip = match linktype {
        // LINKTYPE_ETHERNET
        1 => {
            let et = u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]);
            strip_vlan(et, frame.get(14..)?)?
        }
        // LINKTYPE_LINUX_SLL
        113 => {
            let et = u16::from_be_bytes([*frame.get(14)?, *frame.get(15)?]);
            strip_vlan(et, frame.get(16..)?)?
        }
        // LINKTYPE_LINUX_SLL2
        276 => {
            let et = u16::from_be_bytes([*frame.first()?, *frame.get(1)?]);
            strip_vlan(et, frame.get(20..)?)?
        }
        // LINKTYPE_NULL, LINKTYPE_LOOP: a 4-byte address family.
        0 | 108 => frame.get(4..)?,
        // LINKTYPE_RAW, DLT_RAW variants, LINKTYPE_IPV4, LINKTYPE_IPV6
        101 | 12 | 14 | 228 | 229 => frame,
        _ => return None,
    };
    match ip.first()? >> 4 {
        4 => ipv4(ip),
        6 => ipv6(ip),
        _ => None,
    }
}

fn ipv4(b: &[u8]) -> Option<Segment<'_>> {
    let ihl = usize::from(b.first()? & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([*b.get(2)?, *b.get(3)?]));
    // Later fragments carry no transport header.
    let frag = u16::from_be_bytes([*b.get(6)?, *b.get(7)?]);
    if frag & 0x1fff != 0 || ihl < 20 {
        return None;
    }
    let proto = *b.get(9)?;
    let a: [u8; 8] = b.get(12..20)?.try_into().ok()?;
    let src = IpAddr::V4(Ipv4Addr::new(a[0], a[1], a[2], a[3]));
    let dst = IpAddr::V4(Ipv4Addr::new(a[4], a[5], a[6], a[7]));
    // Trailing link-layer padding is not payload; TSO captures may report 0.
    let end = if total >= ihl && total <= b.len() {
        total
    } else {
        b.len()
    };
    transport(proto, src, dst, b.get(ihl..end)?)
}

fn ipv6(b: &[u8]) -> Option<Segment<'_>> {
    let plen = usize::from(u16::from_be_bytes([*b.get(4)?, *b.get(5)?]));
    let mut next = *b.get(6)?;
    let addr = |o: usize| -> Option<IpAddr> {
        let a: [u8; 16] = b.get(o..o + 16)?.try_into().ok()?;
        Some(IpAddr::V6(Ipv6Addr::from(a)))
    };
    let (src, dst) = (addr(8)?, addr(24)?);
    let end = if plen > 0 && 40 + plen <= b.len() {
        40 + plen
    } else {
        b.len()
    };
    let mut p = 40;
    for _ in 0..8 {
        match next {
            // Hop-by-hop, routing, destination options.
            0 | 43 | 60 => {
                next = *b.get(p)?;
                p += (usize::from(*b.get(p + 1)?) + 1) * 8;
            }
            // Fragment header: only the first fragment carries the transport header.
            44 => {
                let off = u16::from_be_bytes([*b.get(p + 2)?, *b.get(p + 3)?]) >> 3;
                if off != 0 {
                    return None;
                }
                next = *b.get(p)?;
                p += 8;
            }
            _ => break,
        }
    }
    transport(next, src, dst, b.get(p..end)?)
}

fn transport(proto: u8, src: IpAddr, dst: IpAddr, b: &[u8]) -> Option<Segment<'_>> {
    let port = |o: usize| Some(u16::from_be_bytes([*b.get(o)?, *b.get(o + 1)?]));
    match proto {
        6 => {
            let off = usize::from(b.get(12)? >> 4) * 4;
            if off < 20 {
                return None;
            }
            Some(Segment {
                src,
                dst,
                sport: port(0)?,
                dport: port(2)?,
                transport: Transport::Tcp {
                    seq: u32::from_be_bytes(b.get(4..8)?.try_into().ok()?),
                    flags: *b.get(13)?,
                },
                payload: b.get(off..).unwrap_or(&[]),
            })
        }
        17 => {
            let len = usize::from(port(4)?);
            let end = if len >= 8 && len <= b.len() {
                len
            } else {
                b.len()
            };
            Some(Segment {
                src,
                dst,
                sport: port(0)?,
                dport: port(2)?,
                transport: Transport::Udp,
                payload: b.get(8..end)?,
            })
        }
        _ => None,
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// Builds an Ethernet/IPv4 frame around a TCP segment.
    pub fn tcp_frame(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut tcp = Vec::new();
        tcp.extend(sport.to_be_bytes());
        tcp.extend(dport.to_be_bytes());
        tcp.extend(seq.to_be_bytes());
        tcp.extend(0u32.to_be_bytes());
        tcp.extend([0x50, flags]);
        tcp.extend([0xff, 0xff, 0, 0, 0, 0]);
        tcp.extend(payload);
        ip4_frame(src, dst, 6, &tcp)
    }

    /// Builds an Ethernet/IPv4 frame around a UDP datagram.
    pub fn udp_frame(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut udp = Vec::new();
        udp.extend(sport.to_be_bytes());
        udp.extend(dport.to_be_bytes());
        udp.extend(((payload.len() + 8) as u16).to_be_bytes());
        udp.extend([0, 0]);
        udp.extend(payload);
        ip4_frame(src, dst, 17, &udp)
    }

    fn ip4_frame(src: [u8; 4], dst: [u8; 4], proto: u8, body: &[u8]) -> Vec<u8> {
        let mut f = vec![0x02, 0, 0, 0, 0, 1, 0x02, 0, 0, 0, 0, 2, 0x08, 0x00];
        f.extend([0x45, 0]);
        f.extend(((body.len() + 20) as u16).to_be_bytes());
        f.extend([0, 0, 0x40, 0, 64, proto, 0, 0]);
        f.extend(src);
        f.extend(dst);
        f.extend(body);
        f
    }

    #[test]
    fn decodes_ethernet_vlan_ipv4_tcp_and_udp() {
        let f = tcp_frame([10, 0, 0, 1], [10, 0, 0, 2], 50000, 443, 7, TCP_SYN, b"");
        let s = decode(1, &f).unwrap();
        assert_eq!((s.sport, s.dport), (50000, 443));
        assert_eq!(
            s.transport,
            Transport::Tcp {
                seq: 7,
                flags: TCP_SYN
            }
        );
        // The same frame behind a VLAN tag.
        let mut v = f[..12].to_vec();
        v.extend([0x81, 0x00, 0x00, 0x64]);
        v.extend(&f[12..]);
        assert_eq!(decode(1, &v).unwrap().dport, 443);
        let mut padded = udp_frame([1, 1, 1, 1], [2, 2, 2, 2], 5353, 443, b"quic");
        padded.extend([0; 6]); // Ethernet minimum-size padding
        let s = decode(1, &padded).unwrap();
        assert_eq!((s.transport, s.payload), (Transport::Udp, &b"quic"[..]));
        assert!(decode(1, &f[..30]).is_none(), "truncated");
    }

    #[test]
    fn decodes_raw_ipv6_with_extension_headers_and_sll() {
        let mut ip = vec![0x60, 0, 0, 0];
        let mut tcp = vec![
            0x01, 0xbb, 0xc3, 0x50, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, TCP_ACK,
        ];
        tcp.extend([0; 6]);
        tcp.extend(b"\x16\x03\x01");
        let hbh = [6u8, 0, 0, 0, 0, 0, 0, 0]; // hop-by-hop options, next = TCP
        ip.extend(((hbh.len() + tcp.len()) as u16).to_be_bytes());
        ip.extend([0, 64]); // next header: hop-by-hop
        ip.extend([0xfd; 16]);
        ip.extend([0xfe; 16]);
        ip.extend(hbh);
        ip.extend(&tcp);
        let s = decode(101, &ip).unwrap();
        assert_eq!((s.sport, s.dport), (443, 50000));
        assert_eq!(s.payload, b"\x16\x03\x01");
        let mut sll = vec![0u8; 16];
        sll[14..16].copy_from_slice(&[0x86, 0xdd]);
        sll.extend(&ip);
        assert_eq!(decode(113, &sll).unwrap().sport, 443);
        assert!(decode(999, &ip).is_none(), "unknown link type");
    }
}
