//! Minimal TLS 1.3 client handshake (RFC 8446), only far enough to read what a
//! TLS 1.3 server sends encrypted: EncryptedExtensions (ALPN), Certificate and
//! CertificateVerify (the signature scheme the server really uses).
//!
//! Key shares: X25519, or P-256 / P-384 after a HelloRetryRequest. Records: AES-128-GCM,
//! AES-256-GCM and ChaCha20-Poly1305. Nothing the server sends is verified and the
//! client never sends Finished: the connection is dropped once the chain is read.
//! The probe's key material is ephemeral and protects nothing.

use super::tls::{HRR_RANDOM, Hello, client_hello, pseudo_random};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use std::io::{self, Read, Write};

const X25519: u16 = 0x001d;
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;

/// Transcript hash and HKDF of a TLS 1.3 cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    pub fn for_suite(suite: u16) -> Option<Hash> {
        match suite {
            0x1301 | 0x1303 => Some(Hash::Sha256),
            0x1302 => Some(Hash::Sha384),
            _ => None,
        }
    }

    pub fn output_len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
        }
    }

    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        match self {
            Hash::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Hash::Sha384 => sha2::Sha384::digest(data).to_vec(),
        }
    }

    fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha256 => hkdf::Hkdf::<sha2::Sha256>::extract(Some(salt), ikm)
                .0
                .to_vec(),
            Hash::Sha384 => hkdf::Hkdf::<sha2::Sha384>::extract(Some(salt), ikm)
                .0
                .to_vec(),
        }
    }

    /// HKDF-Expand-Label (RFC 8446 §7.1).
    pub fn expand_label(self, secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
        let full = format!("tls13 {label}");
        let mut info = Vec::with_capacity(4 + full.len() + context.len());
        info.extend((len as u16).to_be_bytes());
        info.push(full.len() as u8);
        info.extend_from_slice(full.as_bytes());
        info.push(context.len() as u8);
        info.extend_from_slice(context);
        let mut out = vec![0u8; len];
        let ok = match self {
            Hash::Sha256 => hkdf::Hkdf::<sha2::Sha256>::from_prk(secret)
                .ok()
                .and_then(|h| h.expand(&info, &mut out).ok()),
            Hash::Sha384 => hkdf::Hkdf::<sha2::Sha384>::from_prk(secret)
                .ok()
                .and_then(|h| h.expand(&info, &mut out).ok()),
        };
        debug_assert!(ok.is_some(), "HKDF output lengths are fixed and valid");
        out
    }
}

/// Record protection keys for one direction.
pub struct Keys {
    suite: u16,
    key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
}

impl Keys {
    fn from_secret(suite: u16, hash: Hash, secret: &[u8]) -> Keys {
        let key_len = if suite == 0x1301 { 16 } else { 32 };
        let key = hash.expand_label(secret, "key", &[], key_len);
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&hash.expand_label(secret, "iv", &[], 12));
        Keys {
            suite,
            key,
            iv,
            seq: 0,
        }
    }

    fn nonce(&mut self) -> [u8; 12] {
        let mut n = self.iv;
        for (b, s) in n[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *b ^= s;
        }
        self.seq += 1;
        n
    }

    fn aead(&self, nonce: [u8; 12], aad: &[u8], data: &[u8], seal: bool) -> Option<Vec<u8>> {
        let payload = Payload { msg: data, aad };
        macro_rules! run {
            ($c:ty) => {{
                let c = <$c>::new_from_slice(&self.key).ok()?;
                let n = nonce.into();
                if seal {
                    c.encrypt(&n, payload).ok()
                } else {
                    c.decrypt(&n, payload).ok()
                }
            }};
        }
        match self.suite {
            0x1301 => run!(aes_gcm::Aes128Gcm),
            0x1302 => run!(aes_gcm::Aes256Gcm),
            0x1303 => run!(chacha20poly1305::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// Decrypts one application_data record: (inner content type, content).
    pub fn open(&mut self, header: &[u8], ciphertext: &[u8]) -> Option<(u8, Vec<u8>)> {
        let n = self.nonce();
        let mut plain = self.aead(n, header, ciphertext, false)?;
        while plain.last() == Some(&0) {
            plain.pop();
        }
        let typ = plain.pop()?;
        Some((typ, plain))
    }

    /// Encrypts `content` of `typ` into a complete record (used by the test server).
    #[cfg(test)]
    pub fn seal(&mut self, typ: u8, content: &[u8]) -> Vec<u8> {
        let mut inner = content.to_vec();
        inner.push(typ);
        let len = (inner.len() + 16) as u16;
        let mut rec = vec![0x17, 0x03, 0x03];
        rec.extend(len.to_be_bytes());
        let n = self.nonce();
        let ct = self.aead(n, &rec, &inner, true).expect("valid key");
        rec.extend(ct);
        rec
    }
}

/// Handshake traffic keys (client, server) from the (EC)DHE secret and the
/// transcript hash up to ServerHello.
pub fn handshake_keys(suite: u16, shared: &[u8], transcript: &[u8]) -> Option<(Keys, Keys)> {
    let h = Hash::for_suite(suite)?;
    let zero = vec![0u8; h.output_len()];
    let early = h.extract(&zero, &zero);
    let derived = h.expand_label(&early, "derived", &h.digest(&[]), h.output_len());
    let hs = h.extract(&derived, shared);
    let th = h.digest(transcript);
    let c = h.expand_label(&hs, "c hs traffic", &th, h.output_len());
    let s = h.expand_label(&hs, "s hs traffic", &th, h.output_len());
    Some((
        Keys::from_secret(suite, h, &c),
        Keys::from_secret(suite, h, &s),
    ))
}

/// An ephemeral key share.
pub enum KeyShare {
    X25519(x25519_dalek::StaticSecret),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
}

impl KeyShare {
    pub fn new(group: u16) -> Option<KeyShare> {
        match group {
            X25519 => {
                let mut b = [0u8; 32];
                b.copy_from_slice(&pseudo_random(32));
                Some(KeyShare::X25519(x25519_dalek::StaticSecret::from(b)))
            }
            SECP256R1 => (0..8).find_map(|_| {
                let b = pseudo_random(32);
                p256::SecretKey::from_slice(&b).ok().map(KeyShare::P256)
            }),
            SECP384R1 => (0..8).find_map(|_| {
                let b = pseudo_random(48);
                p384::SecretKey::from_slice(&b).ok().map(KeyShare::P384)
            }),
            _ => None,
        }
    }

    pub fn group(&self) -> u16 {
        match self {
            KeyShare::X25519(_) => X25519,
            KeyShare::P256(_) => SECP256R1,
            KeyShare::P384(_) => SECP384R1,
        }
    }

    pub fn public(&self) -> Vec<u8> {
        match self {
            KeyShare::X25519(s) => x25519_dalek::PublicKey::from(s).as_bytes().to_vec(),
            KeyShare::P256(s) => s.public_key().to_sec1_bytes().to_vec(),
            KeyShare::P384(s) => s.public_key().to_sec1_bytes().to_vec(),
        }
    }

    pub fn shared(&self, peer: &[u8]) -> Option<Vec<u8>> {
        match self {
            KeyShare::X25519(s) => {
                let p: [u8; 32] = peer.try_into().ok()?;
                let out = s.diffie_hellman(&x25519_dalek::PublicKey::from(p));
                // An all-zero result means a low-order point (RFC 8446 §7.4.2).
                out.was_contributory().then(|| out.as_bytes().to_vec())
            }
            KeyShare::P256(s) => {
                let p = p256::PublicKey::from_sec1_bytes(peer).ok()?;
                Some(s.diffie_hellman(&p).raw_secret_bytes().to_vec())
            }
            KeyShare::P384(s) => {
                let p = p384::PublicKey::from_sec1_bytes(peer).ok()?;
                Some(s.diffie_hellman(&p).raw_secret_bytes().to_vec())
            }
        }
    }
}

/// What the encrypted part of a TLS 1.3 handshake revealed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tls13Info {
    pub cipher: u16,
    pub group: u16,
    pub alpn: Option<String>,
    /// DER certificates, leaf first.
    pub certificates: Vec<Vec<u8>>,
    /// SignatureScheme of CertificateVerify.
    pub signature_scheme: Option<u16>,
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// Reads one record: (header, body).
fn read_record(r: &mut impl Read) -> io::Result<([u8; 5], Vec<u8>)> {
    let mut h = [0u8; 5];
    r.read_exact(&mut h)?;
    let len = u16::from_be_bytes([h[3], h[4]]) as usize;
    if len > 16384 + 256 {
        return Err(invalid("oversized TLS record"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok((h, body))
}

/// Splits complete handshake messages off the front of `buf`.
fn take_messages(buf: &mut Vec<u8>) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    loop {
        if buf.len() < 4 {
            break;
        }
        let len = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]) as usize;
        if buf.len() < 4 + len {
            break;
        }
        let msg: Vec<u8> = buf.drain(..4 + len).collect();
        out.push((msg[0], msg));
    }
    out
}

/// ServerHello / HelloRetryRequest fields.
#[derive(Debug, Default)]
struct ServerHello {
    retry: bool,
    version: u16,
    cipher: u16,
    group: Option<u16>,
    share: Vec<u8>,
    cookie: Option<Vec<u8>>,
}

fn parse_server_hello(m: &[u8]) -> Option<ServerHello> {
    let b = m.get(4..)?;
    let mut sh = ServerHello {
        version: u16::from_be_bytes([*b.first()?, *b.get(1)?]),
        retry: b.get(2..34)? == HRR_RANDOM,
        ..Default::default()
    };
    let mut p = 35 + *b.get(34)? as usize;
    sh.cipher = u16::from_be_bytes(b.get(p..p + 2)?.try_into().ok()?);
    p += 3;
    let el = u16::from_be_bytes(b.get(p..p + 2)?.try_into().ok()?) as usize;
    p += 2;
    let end = (p + el).min(b.len());
    while p + 4 <= end {
        let et = u16::from_be_bytes([b[p], b[p + 1]]);
        let len = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        let v = b.get(p + 4..p + 4 + len)?;
        match et {
            0x002b if v.len() >= 2 => sh.version = u16::from_be_bytes([v[0], v[1]]),
            0x0033 if v.len() >= 2 => {
                sh.group = Some(u16::from_be_bytes([v[0], v[1]]));
                if v.len() >= 4 {
                    let kl = u16::from_be_bytes([v[2], v[3]]) as usize;
                    sh.share = v.get(4..4 + kl).unwrap_or(&[]).to_vec();
                }
            }
            0x002c if v.len() >= 2 => sh.cookie = Some(v[2..].to_vec()),
            _ => {}
        }
        p += 4 + len;
    }
    Some(sh)
}

/// Reads plaintext records until a ServerHello (or HRR) message is complete.
fn read_server_hello(s: &mut impl Read) -> io::Result<(ServerHello, Vec<u8>)> {
    let mut buf = Vec::new();
    for _ in 0..16 {
        let (h, body) = read_record(s)?;
        match h[0] {
            0x15 => return Err(invalid(&format!("alert {}", body.get(1).unwrap_or(&0)))),
            0x16 => buf.extend(body),
            0x14 => continue,
            _ => return Err(invalid("unexpected record before ServerHello")),
        }
        if let Some((2, msg)) = take_messages(&mut buf).into_iter().next() {
            let sh = parse_server_hello(&msg).ok_or_else(|| invalid("malformed ServerHello"))?;
            return Ok((sh, msg));
        }
    }
    Err(invalid("no ServerHello"))
}

/// Parses EncryptedExtensions for the selected ALPN protocol.
fn alpn_of(ee: &[u8]) -> Option<String> {
    let b = ee.get(4..)?;
    let total = u16::from_be_bytes([*b.first()?, *b.get(1)?]) as usize;
    let mut p = 2;
    while p + 4 <= (2 + total).min(b.len()) {
        let et = u16::from_be_bytes([b[p], b[p + 1]]);
        let len = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        if et == 0x0010 {
            let v = b.get(p + 4..p + 4 + len)?;
            let n = *v.get(2)? as usize;
            return String::from_utf8(v.get(3..3 + n)?.to_vec()).ok();
        }
        p += 4 + len;
    }
    None
}

/// TLS 1.3 Certificate message: certificate_request_context, then entries
/// of (cert_data<1..2^24-1>, extensions<0..2^16-1>).
pub fn certificates_of(msg: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Some(b) = msg.get(4..) else { return out };
    let Some(&ctx_len) = b.first() else {
        return out;
    };
    let mut p = 1 + ctx_len as usize;
    let Some(l) = b.get(p..p + 3) else { return out };
    let end = (p + 3 + u32::from_be_bytes([0, l[0], l[1], l[2]]) as usize).min(b.len());
    p += 3;
    while p + 3 <= end {
        let cl = u32::from_be_bytes([0, b[p], b[p + 1], b[p + 2]]) as usize;
        let Some(c) = b.get(p + 3..p + 3 + cl) else {
            break;
        };
        out.push(c.to_vec());
        p += 3 + cl;
        let Some(e) = b.get(p..p + 2) else { break };
        p += 2 + u16::from_be_bytes([e[0], e[1]]) as usize;
    }
    out
}

/// Runs the handshake on a connected stream (after any STARTTLS upgrade).
pub fn handshake<S: Read + Write>(
    s: &mut S,
    sni: Option<&str>,
    suites: &[u16],
    alpn: &[&str],
) -> io::Result<Tls13Info> {
    let groups = [X25519, SECP256R1, SECP384R1];
    let mut share = KeyShare::new(X25519).ok_or_else(|| invalid("key generation failed"))?;
    let hello = |share: &KeyShare, cookie: Option<&[u8]>| {
        let shares = [(share.group(), share.public())];
        client_hello(&Hello {
            version: 0x0303,
            versions: &[0x0304],
            suites,
            groups: &groups,
            shares: &shares,
            sni,
            alpn,
            cookie,
        })
    };
    let ch1 = hello(&share, None);
    s.write_all(&ch1)?;
    let mut transcript = ch1[5..].to_vec();
    let (mut sh, mut sh_msg) = read_server_hello(s)?;
    if sh.retry {
        let hash = Hash::for_suite(sh.cipher).ok_or_else(|| invalid("unknown cipher suite"))?;
        let group = sh
            .group
            .ok_or_else(|| invalid("HelloRetryRequest without group"))?;
        share =
            KeyShare::new(group).ok_or_else(|| invalid("unsupported HelloRetryRequest group"))?;
        // Transcript: message_hash(ClientHello1) || HelloRetryRequest || ClientHello2.
        let mut t = vec![254, 0, 0, hash.output_len() as u8];
        t.extend(hash.digest(&transcript));
        t.extend(&sh_msg);
        let ch2 = hello(&share, sh.cookie.as_deref());
        s.write_all(&ch2)?;
        t.extend(&ch2[5..]);
        transcript = t;
        (sh, sh_msg) = read_server_hello(s)?;
        if sh.retry {
            return Err(invalid("second HelloRetryRequest"));
        }
    }
    if sh.version != 0x0304 {
        return Err(invalid("server did not negotiate TLS 1.3"));
    }
    if sh.group != Some(share.group()) {
        return Err(invalid("key share for an unexpected group"));
    }
    transcript.extend(&sh_msg);
    let shared = share
        .shared(&sh.share)
        .ok_or_else(|| invalid("invalid server key share"))?;
    let (_, mut server) = handshake_keys(sh.cipher, &shared, &transcript)
        .ok_or_else(|| invalid("unknown cipher suite"))?;
    let mut info = Tls13Info {
        cipher: sh.cipher,
        group: share.group(),
        ..Default::default()
    };
    let mut buf = Vec::new();
    for _ in 0..64 {
        let (h, body) = read_record(s)?;
        let (typ, content) = match h[0] {
            0x14 => continue, // middlebox-compatibility ChangeCipherSpec
            0x15 => return Err(invalid("alert during handshake")),
            0x17 => server
                .open(&h, &body)
                .ok_or_else(|| invalid("record decryption failed"))?,
            _ => return Err(invalid("unexpected record type")),
        };
        if typ == 0x15 {
            return Err(invalid("encrypted alert during handshake"));
        }
        if typ != 0x16 {
            continue;
        }
        buf.extend(content);
        for (mt, msg) in take_messages(&mut buf) {
            match mt {
                8 => info.alpn = alpn_of(&msg),
                11 => info.certificates = certificates_of(&msg),
                15 => {
                    info.signature_scheme = msg.get(4..6).map(|v| u16::from_be_bytes([v[0], v[1]]));
                    return Ok(info);
                }
                20 => return Ok(info),
                _ => {}
            }
        }
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8448 §3 (simple 1-RTT handshake): server handshake traffic key and IV.
    #[test]
    fn key_schedule_matches_rfc8448() {
        let h = Hash::Sha256;
        let shared =
            hex::decode("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d")
                .unwrap();
        let zero = vec![0u8; 32];
        let early = h.extract(&zero, &zero);
        assert_eq!(
            hex::encode(&early),
            "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
        );
        let derived = h.expand_label(&early, "derived", &h.digest(&[]), 32);
        let hs = h.extract(&derived, &shared);
        assert_eq!(
            hex::encode(&hs),
            "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"
        );
        // Transcript hash of ClientHello || ServerHello from RFC 8448.
        let th = hex::decode("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8")
            .unwrap();
        let s = h.expand_label(&hs, "s hs traffic", &th, 32);
        assert_eq!(
            hex::encode(&s),
            "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"
        );
        assert_eq!(
            hex::encode(h.expand_label(&s, "key", &[], 16)),
            "3fce516009c21727d0f2e4e86ee403bc"
        );
        assert_eq!(
            hex::encode(h.expand_label(&s, "iv", &[], 12)),
            "5d313eb2671276ee13000b30"
        );
    }

    #[test]
    fn records_round_trip_for_every_suite() {
        for suite in [0x1301, 0x1302, 0x1303] {
            let (mut c, _) = handshake_keys(suite, &[7; 32], b"transcript").unwrap();
            let (mut d, _) = handshake_keys(suite, &[7; 32], b"transcript").unwrap();
            let rec = c.seal(0x16, b"hello");
            let (typ, plain) = d.open(&rec[..5], &rec[5..]).unwrap();
            assert_eq!((typ, plain.as_slice()), (0x16, &b"hello"[..]));
            // Replayed sequence numbers fail authentication.
            assert!(d.open(&rec[..5], &rec[5..]).is_none());
        }
    }

    #[test]
    fn key_shares_agree() {
        for g in [X25519, SECP256R1, SECP384R1] {
            let a = KeyShare::new(g).unwrap();
            let b = KeyShare::new(g).unwrap();
            assert_eq!(a.shared(&b.public()), b.shared(&a.public()));
            assert!(a.shared(&[1, 2, 3]).is_none());
        }
    }
}
