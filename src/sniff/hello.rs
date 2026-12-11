//! Passive parsing of the plaintext part of TLS handshakes: ClientHello,
//! ServerHello / HelloRetryRequest and the TLS 1.2 ServerKeyExchange group.

use crate::probe::tls::HRR_RANDOM;

/// What a client offered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHello {
    pub legacy_version: u16,
    /// supported_versions (GREASE removed); empty for pre-TLS 1.3 clients.
    pub versions: Vec<u16>,
    pub suites: Vec<u16>,
    /// supported_groups (GREASE removed).
    pub groups: Vec<u16>,
    /// Groups of the key_share entries (GREASE removed).
    pub shares: Vec<u16>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    /// Size of the handshake message in bytes.
    pub len: usize,
}

/// What a server chose.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerHello {
    /// Negotiated version (supported_versions, else legacy_version).
    pub version: u16,
    pub cipher: u16,
    /// TLS 1.3 key_share group (the group asked for, in a HelloRetryRequest).
    pub group: Option<u16>,
    pub retry: bool,
}

pub fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

fn be16(b: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]))
}

fn u16_list(b: &[u8]) -> Vec<u16> {
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .filter(|v| !is_grease(*v))
        .collect()
}

/// Extensions of a hello message body starting at `p`: (type, value).
fn extensions(b: &[u8], mut p: usize) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    let Some(total) = be16(b, p) else { return out };
    p += 2;
    let end = (p + total as usize).min(b.len());
    while p + 4 <= end {
        let (Some(t), Some(l)) = (be16(b, p), be16(b, p + 2)) else {
            break;
        };
        let Some(v) = b.get(p + 4..p + 4 + l as usize) else {
            break;
        };
        out.push((t, v));
        p += 4 + l as usize;
    }
    out
}

/// Parses a complete ClientHello handshake message (with its 4-byte header).
pub fn parse_client_hello(msg: &[u8]) -> Option<ClientHello> {
    if *msg.first()? != 1 {
        return None;
    }
    let b = msg.get(4..)?;
    let mut ch = ClientHello {
        legacy_version: be16(b, 0)?,
        len: msg.len(),
        ..Default::default()
    };
    if ch.legacy_version >> 8 != 3 {
        return None;
    }
    let mut p = 34;
    p += 1 + usize::from(*b.get(p)?);
    let sl = usize::from(be16(b, p)?);
    ch.suites = u16_list(b.get(p + 2..p + 2 + sl)?);
    p += 2 + sl;
    p += 1 + usize::from(*b.get(p)?);
    for (t, v) in extensions(b, p) {
        match t {
            0x0000 => {
                // server_name_list: list length, then (type 0, name).
                if v.len() > 5 && v[2] == 0 {
                    let n = usize::from(be16(v, 3).unwrap_or(0));
                    ch.sni = v
                        .get(5..5 + n)
                        .and_then(|s| std::str::from_utf8(s).ok())
                        .map(str::to_string);
                }
            }
            0x000a if v.len() >= 2 => ch.groups = u16_list(&v[2..]),
            0x0010 if v.len() >= 2 => {
                let mut q = 2;
                while let Some(&n) = v.get(q) {
                    if let Some(s) = v.get(q + 1..q + 1 + n as usize) {
                        ch.alpn.push(String::from_utf8_lossy(s).into_owned());
                    }
                    q += 1 + n as usize;
                }
            }
            0x002b if !v.is_empty() => ch.versions = u16_list(&v[1..]),
            0x0033 if v.len() >= 2 => {
                let mut q = 2;
                while let (Some(g), Some(l)) = (be16(v, q), be16(v, q + 2)) {
                    if !is_grease(g) {
                        ch.shares.push(g);
                    }
                    q += 4 + l as usize;
                }
            }
            _ => {}
        }
    }
    Some(ch)
}

/// Parses a ServerHello or HelloRetryRequest message (with its header).
pub fn parse_server_hello(msg: &[u8]) -> Option<ServerHello> {
    if *msg.first()? != 2 {
        return None;
    }
    let b = msg.get(4..)?;
    let mut sh = ServerHello {
        version: be16(b, 0)?,
        retry: b.get(2..34)? == HRR_RANDOM,
        ..Default::default()
    };
    let mut p = 35 + usize::from(*b.get(34)?);
    sh.cipher = be16(b, p)?;
    p += 3;
    for (t, v) in extensions(b, p) {
        match t {
            0x002b if v.len() >= 2 => sh.version = be16(v, 0)?,
            0x0033 if v.len() >= 2 => sh.group = be16(v, 0),
            _ => {}
        }
    }
    Some(sh)
}

/// Named group of a TLS 1.2 ECDHE ServerKeyExchange (`named_curve` only).
pub fn ske_group(msg: &[u8]) -> Option<u16> {
    if *msg.first()? != 12 || *msg.get(4)? != 3 {
        return None;
    }
    be16(msg, 5)
}

/// Splits complete handshake messages (header included) off `buf`.
pub fn take_messages(buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let len = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]) as usize;
        if buf.len() < 4 + len {
            break;
        }
        out.push(buf.drain(..4 + len).collect());
    }
    out
}

/// Handshake messages in the plaintext TLS records at the start of `stream`.
/// Parsing stops at the first record that is not a handshake record, except
/// ChangeCipherSpec records when `skip_ccs` is set (TLS 1.3 sends one in
/// middlebox-compatibility mode before or after a HelloRetryRequest).
pub fn record_messages(stream: &[u8], skip_ccs: bool) -> Vec<Vec<u8>> {
    record_messages_until(stream, skip_ccs).0
}

/// [`record_messages`], and the content type of the record parsing stopped
/// at (`None`: the data ran out).
pub fn record_messages_until(stream: &[u8], skip_ccs: bool) -> (Vec<Vec<u8>>, Option<u8>) {
    let mut buf = Vec::new();
    let mut out = Vec::new();
    let mut p = 0;
    while p + 5 <= stream.len() {
        let typ = stream[p];
        let len = usize::from(u16::from_be_bytes([stream[p + 3], stream[p + 4]]));
        if stream[p + 1] != 3 {
            return (out, Some(typ));
        }
        let Some(body) = stream.get(p + 5..p + 5 + len) else {
            break;
        };
        match typ {
            0x16 => {
                buf.extend_from_slice(body);
                out.extend(take_messages(&mut buf));
            }
            0x14 if skip_ccs => {}
            _ => return (out, Some(typ)),
        }
        p += 5 + len;
    }
    (out, None)
}

/// Offset of the first plausible TLS handshake record carrying a message of
/// type `hs` (1 ClientHello, 2 ServerHello) within the first `limit` bytes —
/// after a STARTTLS exchange or a PostgreSQL SSLRequest.
pub fn find_handshake(stream: &[u8], hs: u8, limit: usize) -> Option<usize> {
    let end = stream.len().min(limit);
    (0..end).find(|&i| {
        stream.get(i..i + 6).is_some_and(|h| {
            h[0] == 0x16
                && h[1] == 3
                && h[2] <= 4
                && u16::from_be_bytes([h[3], h[4]]) >= 4
                && h[5] == hs
                && stream.get(i + 6..i + 9).is_some_and(|l| {
                    let ml = u32::from_be_bytes([0, l[0], l[1], l[2]]) as usize;
                    (38..=1 << 16).contains(&ml)
                })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::tls::{Hello, client_hello};

    #[test]
    fn parses_a_client_hello_built_by_the_probe() {
        let shares = [(0x11ec, vec![7u8; 1216]), (0x001d, vec![9u8; 32])];
        let rec = client_hello(&Hello {
            version: 0x0303,
            versions: &[0x0304, 0x0303],
            suites: &[0x1301, 0x1302, 0x0a0a],
            groups: &[0x11ec, 0x001d, 0x0017],
            shares: &shares,
            sni: Some("api.example.com"),
            alpn: &["h2", "http/1.1"],
            ..Default::default()
        });
        let msgs = record_messages(&rec, false);
        assert_eq!(msgs.len(), 1);
        let ch = parse_client_hello(&msgs[0]).unwrap();
        assert_eq!(ch.groups, [0x11ec, 0x001d, 0x0017]);
        assert_eq!(ch.shares, [0x11ec, 0x001d]);
        assert_eq!(ch.versions, [0x0304, 0x0303]);
        assert_eq!(ch.suites, [0x1301, 0x1302, 0x00ff], "GREASE removed");
        assert_eq!(ch.sni.as_deref(), Some("api.example.com"));
        assert_eq!(ch.alpn, ["h2", "http/1.1"]);
        assert_eq!(ch.len, rec.len() - 5);
        // The same hello after an SMTP STARTTLS exchange.
        let mut s = b"EHLO x\r\nSTARTTLS\r\n".to_vec();
        let at = s.len();
        s.extend(&rec);
        assert_eq!(find_handshake(&s, 1, 4096), Some(at));
        assert_eq!(find_handshake(&s, 2, 4096), None);
    }

    #[test]
    fn parses_server_hello_hrr_and_ske() {
        // ServerHello: TLS 1.3, TLS_AES_128_GCM_SHA256, key_share X25519MLKEM768.
        let mut body = vec![3, 3];
        body.extend([0x42; 32]);
        body.push(0);
        body.extend([0x13, 0x01, 0]);
        let ks: Vec<u8> = [
            &[0x00, 0x33][..],
            &[0x00, 0x06],
            &[0x11, 0xec],
            &[0x00, 0x02],
            &[1, 2],
        ]
        .concat();
        let sv = [0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];
        let exts = [&ks[..], &sv[..]].concat();
        body.extend((exts.len() as u16).to_be_bytes());
        body.extend(exts);
        let mut msg = vec![2, 0, 0, body.len() as u8];
        msg.extend(&body);
        let sh = parse_server_hello(&msg).unwrap();
        assert_eq!(
            (sh.version, sh.cipher, sh.group, sh.retry),
            (0x0304, 0x1301, Some(0x11ec), false)
        );
        msg[6..38].copy_from_slice(&HRR_RANDOM);
        assert!(parse_server_hello(&msg).unwrap().retry);
        // TLS 1.2 ECDHE ServerKeyExchange for secp256r1.
        assert_eq!(ske_group(&[12, 0, 0, 8, 3, 0x00, 0x17, 65]), Some(0x0017));
        assert_eq!(ske_group(&[12, 0, 0, 8, 1, 0x00, 0x17, 65]), None);
        assert!(is_grease(0x2a2a) && !is_grease(0x11ec));
    }
}
