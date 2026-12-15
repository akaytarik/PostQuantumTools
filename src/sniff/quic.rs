//! QUIC Initial packets (RFC 9000, RFC 9001 §5, QUIC version 2 RFC 9369).
//!
//! Initial packets are encrypted with keys anyone can derive from the
//! client's first Destination Connection ID, so a passive observer can read
//! the CRYPTO frames that carry the TLS ClientHello and ServerHello — and see
//! whether an HTTP/3 connection negotiated a post-quantum key exchange.

use crate::probe::tls13::Hash;
use aes_gcm::aead::{Aead, Payload};

pub const V1: u32 = 0x0000_0001;
pub const V2: u32 = 0x6b33_43cf;
const SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const SALT_V2: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Packet protection keys for one direction of the Initial space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Keys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

/// Initial keys of `version` for the client's original Destination
/// Connection ID (client or server direction).
pub fn initial_keys(version: u32, dcid: &[u8], server: bool) -> Option<Keys> {
    let (salt, prefix) = match version {
        V1 => (&SALT_V1, "quic"),
        V2 => (&SALT_V2, "quicv2"),
        _ => return None,
    };
    let h = Hash::Sha256;
    let initial = h.extract(salt, dcid);
    let label = if server { "server in" } else { "client in" };
    let secret = h.expand_label(&initial, label, &[], 32);
    let key: [u8; 16] = h
        .expand_label(&secret, &format!("{prefix} key"), &[], 16)
        .try_into()
        .ok()?;
    let iv: [u8; 12] = h
        .expand_label(&secret, &format!("{prefix} iv"), &[], 12)
        .try_into()
        .ok()?;
    let hp: [u8; 16] = h
        .expand_label(&secret, &format!("{prefix} hp"), &[], 16)
        .try_into()
        .ok()?;
    Some(Keys { key, iv, hp })
}

/// A long-header Initial packet inside a UDP datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Initial<'a> {
    pub version: u32,
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    /// The whole packet, header included.
    pub packet: &'a [u8],
    /// Offset of the (protected) packet number.
    pub pn_offset: usize,
}

/// QUIC variable-length integer at `p`: (value, length).
pub fn varint(b: &[u8], p: usize) -> Option<(u64, usize)> {
    let first = *b.get(p)?;
    let len = 1usize << (first >> 6);
    let mut v = u64::from(first & 0x3f);
    for i in 1..len {
        v = (v << 8) | u64::from(*b.get(p.checked_add(i)?)?);
    }
    Some((v, len))
}

/// Initial packets of a datagram (coalesced packets are followed; other
/// long-header packets are skipped over, short-header data ends the walk).
pub fn initials(d: &[u8]) -> Vec<Initial<'_>> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 7 <= d.len() && d[p] & 0x80 != 0 {
        let Some(packet) = long_packet(&d[p..]) else {
            break;
        };
        let (len, initial) = packet;
        if let Some(i) = initial {
            out.push(i);
        }
        let Some(next) = p.checked_add(len) else {
            break;
        };
        p = next;
    }
    out
}

/// Parses one long-header packet: (its length, the Initial if it is one).
fn long_packet(d: &[u8]) -> Option<(usize, Option<Initial<'_>>)> {
    let version = u32::from_be_bytes(d.get(1..5)?.try_into().ok()?);
    let ptype = (d[0] >> 4) & 0x03;
    let (initial, retry) = match version {
        V1 => (ptype == 0, ptype == 3),
        V2 => (ptype == 1, ptype == 0),
        // Version negotiation or an unknown version: nothing to read.
        _ => return None,
    };
    if retry || d[0] & 0x40 == 0 {
        return None;
    }
    let dl = usize::from(*d.get(5)?);
    let d_end = 6usize.checked_add(dl)?;
    let dcid = d.get(6..d_end)?;
    let mut p = d_end;
    let sl = usize::from(*d.get(p)?);
    let s_start = p + 1;
    let s_end = s_start.checked_add(sl)?;
    let scid = d.get(s_start..s_end)?;
    p = s_end;
    if initial {
        let (tl, n) = varint(d, p)?;
        p = p.checked_add(n)?.checked_add(usize::try_from(tl).ok()?)?;
    }
    let (len, n) = varint(d, p)?;
    p = p.checked_add(n)?;
    let end = p.checked_add(usize::try_from(len).ok()?)?;
    let packet = d.get(..end)?;
    Some((
        end,
        initial.then_some(Initial {
            version,
            dcid,
            scid,
            packet,
            pn_offset: p,
        }),
    ))
}

/// Removes header protection and decrypts an Initial packet: its frames.
pub fn decrypt(i: &Initial<'_>, keys: &Keys) -> Option<Vec<u8>> {
    use aes::cipher::{BlockCipherEncrypt, KeyInit as _};
    let pkt = i.packet;
    let s_start = i.pn_offset.checked_add(4)?;
    let s_end = i.pn_offset.checked_add(20)?;
    let sample: [u8; 16] = pkt.get(s_start..s_end)?.try_into().ok()?;
    let hp = aes::Aes128::new_from_slice(&keys.hp).ok()?;
    let mut mask = aes::cipher::Array::from(sample);
    hp.encrypt_block(&mut mask);
    let first = pkt[0] ^ (mask[0] & 0x0f);
    let pn_len = usize::from(first & 0x03) + 1;
    let hd_end = i.pn_offset.checked_add(pn_len)?;
    let mut header = pkt.get(..hd_end)?.to_vec();
    header[0] = first;
    let mut pn: u64 = 0;
    for k in 0..pn_len {
        header[i.pn_offset + k] ^= mask[1 + k];
        pn = (pn << 8) | u64::from(header[i.pn_offset + k]);
    }
    // Initial packet numbers are small: the truncated number is the number.
    let mut nonce = keys.iv;
    for (b, x) in nonce[4..].iter_mut().zip(pn.to_be_bytes()) {
        *b ^= x;
    }
    let aead = aes_gcm::Aes128Gcm::new_from_slice(&keys.key).ok()?;
    aead.decrypt(
        &nonce.into(),
        Payload {
            msg: pkt.get(hd_end..)?,
            aad: &header,
        },
    )
    .ok()
}

/// CRYPTO frames of a decrypted Initial payload: (stream offset, data).
pub fn crypto_frames(f: &[u8]) -> Vec<(u64, &[u8])> {
    let mut out = Vec::new();
    let mut p = 0;
    let next = |p: &mut usize| -> Option<u64> {
        let (v, n) = varint(f, *p)?;
        *p = p.checked_add(n)?;
        Some(v)
    };
    while p < f.len() {
        let Some(t) = next(&mut p) else { break };
        let ok = match t {
            0x00 | 0x01 => Some(()), // PADDING, PING
            0x02 | 0x03 => (|| {
                // ACK: largest, delay, range count, first range, ranges, [ECN].
                next(&mut p)?;
                next(&mut p)?;
                let n = next(&mut p)?;
                if n > 1024 {
                    return None;
                }
                next(&mut p)?;
                for _ in 0..n * 2 {
                    next(&mut p)?;
                }
                if t == 0x03 {
                    for _ in 0..3 {
                        next(&mut p)?;
                    }
                }
                Some(())
            })(),
            0x06 => (|| {
                let off = next(&mut p)?;
                let len = usize::try_from(next(&mut p)?).ok()?;
                let end = p.checked_add(len)?;
                out.push((off, f.get(p..end)?));
                p = end;
                Some(())
            })(),
            0x1c | 0x1d => (|| {
                next(&mut p)?;
                if t == 0x1c {
                    next(&mut p)?;
                }
                let len = usize::try_from(next(&mut p)?).ok()?;
                p = p.checked_add(len)?;
                (p <= f.len()).then_some(())
            })(),
            _ => None,
        };
        if ok.is_none() {
            break;
        }
    }
    out
}

/// Contiguous bytes of a CRYPTO stream from offset 0, given its frames.
pub fn reassemble(frames: &std::collections::BTreeMap<u64, Vec<u8>>) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    for (&off, data) in frames {
        let Ok(off) = usize::try_from(off) else { break };
        if off > out.len() {
            break;
        }
        let end = off + data.len();
        if end > out.len() {
            out.extend_from_slice(&data[out.len() - off..]);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 9001 Appendix A.2 / A.3 and RFC 9369 Appendix A.2 / A.3.
    const V1_CLIENT: &str = include_str!("testdata/quic_v1_client_initial.hex");
    const V1_SERVER: &str = include_str!("testdata/quic_v1_server_initial.hex");
    const V2_CLIENT: &str = include_str!("testdata/quic_v2_client_initial.hex");
    const V2_SERVER: &str = include_str!("testdata/quic_v2_server_initial.hex");
    const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

    #[test]
    fn initial_keys_match_rfc9001() {
        let c = initial_keys(V1, &DCID, false).unwrap();
        assert_eq!(hex::encode(c.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex::encode(c.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex::encode(c.hp), "9f50449e04a0e810283a1e9933adedd2");
        let s = initial_keys(V1, &DCID, true).unwrap();
        assert_eq!(hex::encode(s.key), "cf3a5331653c364c88f0f379b6067e37");
        assert_eq!(hex::encode(s.hp), "c206b8d9b9f0f37644430b490eeaa314");
        assert!(initial_keys(0xff00_001d, &DCID, false).is_none());
    }

    #[test]
    fn decrypts_rfc_client_and_server_initials() {
        for (version, client, server) in [(V1, V1_CLIENT, V1_SERVER), (V2, V2_CLIENT, V2_SERVER)] {
            let d = hex::decode(client.trim()).unwrap();
            assert_eq!(d.len(), 1200);
            let pk = initials(&d);
            assert_eq!(pk.len(), 1);
            assert_eq!((pk[0].version, pk[0].dcid), (version, &DCID[..]));
            let keys = initial_keys(version, pk[0].dcid, false).unwrap();
            let frames = decrypt(&pk[0], &keys).expect("client Initial decrypts");
            let cf = crypto_frames(&frames);
            assert_eq!(cf.len(), 1);
            assert_eq!(cf[0].0, 0);
            let ch = super::super::hello::parse_client_hello(cf[0].1).unwrap();
            assert_eq!(ch.sni.as_deref(), Some("example.com"));
            assert_eq!(ch.shares, [0x001d]);
            // Wrong keys fail the AEAD check.
            let wrong = initial_keys(version, b"other", false).unwrap();
            assert!(decrypt(&pk[0], &wrong).is_none());

            let d = hex::decode(server.trim()).unwrap();
            let pk = initials(&d);
            let keys = initial_keys(version, &DCID, true).unwrap();
            let frames = decrypt(&pk[0], &keys).expect("server Initial decrypts");
            let cf = crypto_frames(&frames);
            let sh = super::super::hello::parse_server_hello(cf[0].1).unwrap();
            assert_eq!((sh.version, sh.group), (0x0304, Some(0x001d)));
        }
    }

    #[test]
    fn reassembles_out_of_order_crypto_frames() {
        let mut m = std::collections::BTreeMap::new();
        m.insert(5u64, b"56789".to_vec());
        m.insert(0u64, b"012345".to_vec());
        m.insert(20u64, b"gap".to_vec());
        assert_eq!(reassemble(&m), b"0123456789");
        assert_eq!(varint(&[0x7b, 0xbd], 0), Some((15293, 2)));
        assert_eq!(varint(&[0x25], 0), Some((37, 1)));
    }
}
