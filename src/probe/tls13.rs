//! Minimal TLS 1.3 client handshake (RFC 8446), only far enough to read what a
//! TLS 1.3 server sends encrypted: EncryptedExtensions (ALPN), Certificate,
//! CertificateVerify (the signature scheme the server really uses) and Finished.
//!
//! Key shares: X25519, P-256, P-384 and the RFC 10024 hybrids X25519MLKEM768,
//! SecP256r1MLKEM768 and SecP384r1MLKEM1024, with a real ML-KEM key pair, so a
//! hybrid handshake is proven, not inferred from the group the server names:
//! the server's ML-KEM ciphertext is decapsulated, its encrypted flight
//! decrypts (AEAD tags check) and its Finished MAC matches the transcript.
//! Records: AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305. The certificate
//! chain is not validated and the client never sends Finished: the connection
//! is dropped once the server's flight is read. The probe's key material is
//! ephemeral and protects nothing.

use super::tls::{
    HRR_RANDOM, Hello, SECP256R1MLKEM768, SECP384R1MLKEM1024, X25519MLKEM768, client_hello,
    random_bytes,
};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use ml_kem::{Decapsulate, FromSeed, KeyExport, MlKem768, MlKem1024};
use std::fmt;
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

    pub fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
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

/// Client and server handshake traffic secrets (RFC 8446 §7.1) from the
/// (EC)DHE or hybrid shared secret and the transcript up to ServerHello.
pub fn handshake_secrets(
    suite: u16,
    shared: &[u8],
    transcript: &[u8],
) -> Option<(Hash, Vec<u8>, Vec<u8>)> {
    let h = Hash::for_suite(suite)?;
    let zero = vec![0u8; h.output_len()];
    let early = h.extract(&zero, &zero);
    let derived = h.expand_label(&early, "derived", &h.digest(&[]), h.output_len());
    let hs = h.extract(&derived, shared);
    let th = h.digest(transcript);
    let c = h.expand_label(&hs, "c hs traffic", &th, h.output_len());
    let s = h.expand_label(&hs, "s hs traffic", &th, h.output_len());
    Some((h, c, s))
}

/// Handshake traffic keys (client, server) from the shared secret and the
/// transcript hash up to ServerHello.
pub fn handshake_keys(suite: u16, shared: &[u8], transcript: &[u8]) -> Option<(Keys, Keys)> {
    let (h, c, s) = handshake_secrets(suite, shared, transcript)?;
    Some((
        Keys::from_secret(suite, h, &c),
        Keys::from_secret(suite, h, &s),
    ))
}

/// Finished verify_data (RFC 8446 §4.4.4): HMAC over the transcript hash
/// with the finished key of a handshake traffic secret.
pub fn finished_mac(h: Hash, secret: &[u8], transcript: &[u8]) -> Vec<u8> {
    use hmac::{KeyInit as _, Mac};
    let key = h.expand_label(secret, "finished", &[], h.output_len());
    let th = h.digest(transcript);
    match h {
        Hash::Sha256 => {
            let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key).expect("any key size");
            m.update(&th);
            m.finalize().into_bytes().to_vec()
        }
        Hash::Sha384 => {
            let mut m = hmac::Hmac::<sha2::Sha384>::new_from_slice(&key).expect("any key size");
            m.update(&th);
            m.finalize().into_bytes().to_vec()
        }
    }
}

/// ML-KEM decapsulation key of a hybrid share.
pub enum MlKemKey {
    K768(Box<ml_kem::DecapsulationKey<MlKem768>>),
    K1024(Box<ml_kem::DecapsulationKey<MlKem1024>>),
}

impl MlKemKey {
    /// A fresh key pair from 64 bytes of OS randomness (the FIPS 203 seed d ‖ z).
    fn new(k1024: bool) -> Option<MlKemKey> {
        let seed = ml_kem::Seed::try_from(random_bytes(64).as_slice()).ok()?;
        Some(if k1024 {
            MlKemKey::K1024(Box::new(MlKem1024::from_seed(&seed).0))
        } else {
            MlKemKey::K768(Box::new(MlKem768::from_seed(&seed).0))
        })
    }

    /// Encapsulation key (1184 or 1568 bytes).
    fn public(&self) -> Vec<u8> {
        match self {
            MlKemKey::K768(dk) => dk.encapsulation_key().to_bytes().to_vec(),
            MlKemKey::K1024(dk) => dk.encapsulation_key().to_bytes().to_vec(),
        }
    }

    /// Ciphertext size (1088 or 1568 bytes).
    fn ciphertext_len(&self) -> usize {
        match self {
            MlKemKey::K768(_) => 1088,
            MlKemKey::K1024(_) => 1568,
        }
    }

    /// The 32-byte shared secret. ML-KEM decapsulation never fails: a forged
    /// ciphertext yields an unrelated (implicit-rejection) secret, which the
    /// handshake then exposes when the server's records do not decrypt.
    fn decapsulate(&self, ct: &[u8]) -> Option<Vec<u8>> {
        match self {
            MlKemKey::K768(dk) => dk.decapsulate_slice(ct).ok().map(|k| k.to_vec()),
            MlKemKey::K1024(dk) => dk.decapsulate_slice(ct).ok().map(|k| k.to_vec()),
        }
    }
}

/// An ephemeral key share.
pub enum KeyShare {
    X25519(x25519_dalek::StaticSecret),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    /// RFC 10024 hybrid: an ECDHE share and an ML-KEM key pair.
    Hybrid {
        group: u16,
        ecdhe: Box<KeyShare>,
        mlkem: MlKemKey,
    },
}

impl KeyShare {
    pub fn new(group: u16) -> Option<KeyShare> {
        match group {
            X25519 => {
                let mut b = [0u8; 32];
                b.copy_from_slice(&random_bytes(32));
                Some(KeyShare::X25519(x25519_dalek::StaticSecret::from(b)))
            }
            SECP256R1 => (0..8).find_map(|_| {
                let b = random_bytes(32);
                p256::SecretKey::from_slice(&b).ok().map(KeyShare::P256)
            }),
            SECP384R1 => (0..8).find_map(|_| {
                let b = random_bytes(48);
                p384::SecretKey::from_slice(&b).ok().map(KeyShare::P384)
            }),
            X25519MLKEM768 | SECP256R1MLKEM768 | SECP384R1MLKEM1024 => {
                let (classical, k1024) = hybrid_parts(group)?;
                Some(KeyShare::Hybrid {
                    group,
                    ecdhe: Box::new(KeyShare::new(classical)?),
                    mlkem: MlKemKey::new(k1024)?,
                })
            }
            _ => None,
        }
    }

    pub fn group(&self) -> u16 {
        match self {
            KeyShare::X25519(_) => X25519,
            KeyShare::P256(_) => SECP256R1,
            KeyShare::P384(_) => SECP384R1,
            KeyShare::Hybrid { group, .. } => *group,
        }
    }

    /// The key_exchange value of the share. Hybrids concatenate as RFC 10024
    /// §3.1 says: ML-KEM first for X25519MLKEM768, the ECDHE point first for
    /// the NIST-curve hybrids (1216, 1249 and 1665 bytes).
    pub fn public(&self) -> Vec<u8> {
        match self {
            KeyShare::X25519(s) => x25519_dalek::PublicKey::from(s).as_bytes().to_vec(),
            KeyShare::P256(s) => s.public_key().to_sec1_bytes().to_vec(),
            KeyShare::P384(s) => s.public_key().to_sec1_bytes().to_vec(),
            KeyShare::Hybrid {
                group,
                ecdhe,
                mlkem,
            } => {
                let (e, m) = (ecdhe.public(), mlkem.public());
                if *group == X25519MLKEM768 {
                    [m, e].concat()
                } else {
                    [e, m].concat()
                }
            }
        }
    }

    /// The shared secret for the server's share, or `None` for a share of the
    /// wrong size or an invalid point. Hybrids: the concatenation of the
    /// ML-KEM and ECDHE secrets in the same order as the shares (RFC 10024 §3.2).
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
            KeyShare::Hybrid {
                group,
                ecdhe,
                mlkem,
            } => {
                let ct_len = mlkem.ciphertext_len();
                if peer.len() != ct_len + ecdhe.public().len() {
                    return None;
                }
                if *group == X25519MLKEM768 {
                    let (ct, e) = peer.split_at(ct_len);
                    Some([mlkem.decapsulate(ct)?, ecdhe.shared(e)?].concat())
                } else {
                    let (e, ct) = peer.split_at(peer.len() - ct_len);
                    Some([ecdhe.shared(e)?, mlkem.decapsulate(ct)?].concat())
                }
            }
        }
    }

    /// Size of the server's key share for this group.
    pub fn server_share_len(&self) -> usize {
        match self {
            KeyShare::Hybrid { ecdhe, mlkem, .. } => ecdhe.public().len() + mlkem.ciphertext_len(),
            other => other.public().len(),
        }
    }
}

/// (ECDHE group, ML-KEM-1024?) of a hybrid group.
fn hybrid_parts(group: u16) -> Option<(u16, bool)> {
    match group {
        X25519MLKEM768 => Some((X25519, false)),
        SECP256R1MLKEM768 => Some((SECP256R1, false)),
        SECP384R1MLKEM1024 => Some((SECP384R1, true)),
        _ => None,
    }
}

/// Server side of a hybrid key exchange, for the test server: encapsulates
/// to the client's ML-KEM key and answers its ECDHE share. Returns the server
/// share and the shared secret, or `None` for a malformed client share.
#[cfg(test)]
pub fn hybrid_server_share(group: u16, client: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use ml_kem::TryKeyInit;
    let (classical, k1024) = hybrid_parts(group)?;
    let ecdhe = KeyShare::new(classical)?;
    let e_len = ecdhe.public().len();
    let ek_len = if k1024 { 1568 } else { 1184 };
    if client.len() != e_len + ek_len {
        return None;
    }
    let (ek, e) = if group == X25519MLKEM768 {
        client.split_at(ek_len)
    } else {
        let (e, ek) = client.split_at(e_len);
        (ek, e)
    };
    let m = ml_kem::B32::try_from(random_bytes(32).as_slice()).ok()?;
    let (ct, k) = if k1024 {
        let ek = ml_kem::EncapsulationKey::<MlKem1024>::new_from_slice(ek).ok()?;
        let (c, k) = ek.encapsulate_deterministic(&m);
        (c.to_vec(), k.to_vec())
    } else {
        let ek = ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(ek).ok()?;
        let (c, k) = ek.encapsulate_deterministic(&m);
        (c.to_vec(), k.to_vec())
    };
    let ss = ecdhe.shared(e)?;
    Some(if group == X25519MLKEM768 {
        ([ct, ecdhe.public()].concat(), [k, ss].concat())
    } else {
        ([ecdhe.public(), ct].concat(), [ss, k].concat())
    })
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
    /// The server's Finished MAC matched the transcript: both sides derived
    /// the same handshake secret from the same messages.
    pub finished_verified: bool,
    /// The server asked for another key share first (HelloRetryRequest).
    pub retried: bool,
}

/// Why a handshake stopped, for callers that classify the failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// Plaintext or encrypted alert (description code).
    Alert(u8),
    /// The server selected another group than the share sent.
    OtherGroup(u16),
    /// The server's share has the wrong size or is not a valid point.
    BadShare(usize),
    /// Records under the derived keys do not decrypt: the server did not
    /// derive the same (hybrid) secret.
    Decrypt,
    /// The server's Finished MAC does not match the transcript.
    Finished,
    /// Anything else that breaks the protocol.
    Protocol(&'static str),
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Alert(d) => write!(f, "TLS alert {d}"),
            Failure::OtherGroup(g) => write!(f, "server chose group 0x{g:04x}"),
            Failure::BadShare(n) => write!(f, "invalid {n}-byte server key share"),
            Failure::Decrypt => f.write_str("record decryption failed"),
            Failure::Finished => f.write_str("server Finished MAC does not verify"),
            Failure::Protocol(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for Failure {}

/// The [`Failure`] behind an error from [`handshake_with`], if it was a
/// protocol failure rather than a transport error.
pub fn failure_of(e: &io::Error) -> Option<&Failure> {
    e.get_ref().and_then(|x| x.downcast_ref::<Failure>())
}

fn fail(f: Failure) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, f)
}

fn invalid(msg: &'static str) -> io::Error {
    fail(Failure::Protocol(msg))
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
    let mut ccs = 0usize;
    for _ in 0..16 {
        let (h, body) = read_record(s)?;
        match h[0] {
            0x15 => {
                if body.len() >= 2 && body[0] == 1 && body[1] != 0 {
                    continue;
                }
                return Err(fail(Failure::Alert(*body.get(1).unwrap_or(&0))));
            }
            0x16 => buf.extend(body),
            0x14 => {
                ccs += 1;
                if ccs > 2 {
                    return Err(invalid("too many ChangeCipherSpec records"));
                }
                continue;
            }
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

/// What the client offers in a TLS 1.3 handshake.
pub struct Offer<'a> {
    pub sni: Option<&'a str>,
    pub suites: &'a [u16],
    pub alpn: &'a [&'a str],
    /// supported_groups, in preference order.
    pub groups: &'a [u16],
    /// Group of the key share in the first ClientHello.
    pub share: u16,
    /// Send the first ClientHello in two writes, split after this many bytes,
    /// as a large hello crosses a real network in two TCP segments.
    pub split: Option<usize>,
}

/// Runs the handshake on a connected stream (after any STARTTLS upgrade),
/// offering X25519, P-256 and P-384 with an X25519 share.
pub fn handshake<S: Read + Write>(
    s: &mut S,
    sni: Option<&str>,
    suites: &[u16],
    alpn: &[&str],
) -> io::Result<Tls13Info> {
    handshake_with(
        s,
        &Offer {
            sni,
            suites,
            alpn,
            groups: &[X25519, SECP256R1, SECP384R1],
            share: X25519,
            split: None,
        },
    )
}

/// Runs a TLS 1.3 handshake as `offer` describes and reads the server's
/// flight up to Finished, verifying it. Protocol failures carry a [`Failure`]
/// (see [`failure_of`]); transport errors are passed through.
pub fn handshake_with<S: Read + Write>(s: &mut S, offer: &Offer<'_>) -> io::Result<Tls13Info> {
    let mut share = KeyShare::new(offer.share).ok_or_else(|| invalid("key generation failed"))?;
    let mut rnd = [0u8; 32];
    rnd.copy_from_slice(&random_bytes(32));
    let mut sid = [0u8; 32];
    sid.copy_from_slice(&random_bytes(32));
    let hello = |share: &KeyShare, cookie: Option<&[u8]>| {
        let shares = [(share.group(), share.public())];
        client_hello(&Hello {
            version: 0x0303,
            versions: &[0x0304],
            suites: offer.suites,
            groups: offer.groups,
            shares: &shares,
            sni: offer.sni,
            alpn: offer.alpn,
            cookie,
            random: Some(rnd),
            session_id: Some(sid),
        })
    };
    let ch1 = hello(&share, None);
    match offer.split {
        Some(cut) if cut < ch1.len() => {
            s.write_all(&ch1[..cut])?;
            s.flush()?;
            std::thread::sleep(std::time::Duration::from_millis(15));
            s.write_all(&ch1[cut..])?;
        }
        _ => s.write_all(&ch1)?,
    }
    s.flush()?;
    let mut transcript = ch1[5..].to_vec();
    let (mut sh, mut sh_msg) = read_server_hello(s)?;
    let mut info = Tls13Info::default();
    if sh.retry {
        info.retried = true;
        let hrr_cipher = sh.cipher;
        let hash = Hash::for_suite(hrr_cipher).ok_or_else(|| invalid("unknown cipher suite"))?;
        if let Some(group) = sh.group {
            if !offer.groups.contains(&group) {
                return Err(fail(Failure::OtherGroup(group)));
            }
            share = KeyShare::new(group)
                .ok_or_else(|| invalid("unsupported HelloRetryRequest group"))?;
        } else if sh.cookie.is_none() {
            return Err(invalid("HelloRetryRequest without group or cookie"));
        }
        // Transcript: message_hash(ClientHello1) || HelloRetryRequest || ClientHello2.
        let mut t = vec![254, 0, 0, hash.output_len() as u8];
        t.extend(hash.digest(&transcript));
        t.extend(&sh_msg);
        let ch2 = hello(&share, sh.cookie.as_deref());
        s.write_all(&ch2)?;
        s.flush()?;
        t.extend(&ch2[5..]);
        transcript = t;
        (sh, sh_msg) = read_server_hello(s)?;
        if sh.retry {
            return Err(invalid("second HelloRetryRequest"));
        }
        if sh.cipher != hrr_cipher {
            return Err(invalid(
                "ServerHello changed cipher suite after HelloRetryRequest",
            ));
        }
    }
    if sh.version != 0x0304 {
        return Err(invalid("server did not negotiate TLS 1.3"));
    }
    match sh.group {
        Some(g) if g == share.group() => {}
        Some(g) => return Err(fail(Failure::OtherGroup(g))),
        None => return Err(invalid("ServerHello without a key share")),
    }
    transcript.extend(&sh_msg);
    let shared = share
        .shared(&sh.share)
        .ok_or_else(|| fail(Failure::BadShare(sh.share.len())))?;
    let (hash, _, server_secret) = handshake_secrets(sh.cipher, &shared, &transcript)
        .ok_or_else(|| invalid("unknown cipher suite"))?;
    let mut server = Keys::from_secret(sh.cipher, hash, &server_secret);
    info.cipher = sh.cipher;
    info.group = share.group();
    let mut buf = Vec::new();
    let mut ccs = 0usize;
    for _ in 0..64 {
        let (h, body) = match read_record(s) {
            Ok(r) => r,
            // The chain is read: a server that closes before Finished still
            // told the probe what it needs.
            Err(_) if info.signature_scheme.is_some() => return Ok(info),
            Err(e) => return Err(e),
        };
        let (typ, content) = match h[0] {
            0x14 => {
                ccs += 1;
                if ccs > 2 {
                    return Err(invalid("too many ChangeCipherSpec records"));
                }
                continue; // middlebox-compatibility ChangeCipherSpec
            }
            0x15 => {
                if body.len() >= 2 && body[0] == 1 && body[1] != 0 {
                    continue;
                }
                return Err(fail(Failure::Alert(*body.get(1).unwrap_or(&0))));
            }
            0x17 => server
                .open(&h, &body)
                .ok_or_else(|| fail(Failure::Decrypt))?,
            _ => return Err(invalid("unexpected record type")),
        };
        if typ == 0x15 {
            if content.len() >= 2 && content[0] == 1 && content[1] != 0 {
                continue;
            }
            return Err(fail(Failure::Alert(*content.get(1).unwrap_or(&0))));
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
                    info.signature_scheme = msg.get(4..6).map(|v| u16::from_be_bytes([v[0], v[1]]))
                }
                20 => {
                    if msg.get(4..) != Some(&finished_mac(hash, &server_secret, &transcript)[..]) {
                        return Err(fail(Failure::Finished));
                    }
                    info.finished_verified = true;
                    return Ok(info);
                }
                _ => {}
            }
            transcript.extend(&msg);
        }
    }
    Err(invalid("handshake did not reach Finished"))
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
    fn hybrid_shares_follow_rfc10024_and_agree() {
        for (group, client, server, secret) in [
            (X25519MLKEM768, 1216, 1120, 64),
            (SECP256R1MLKEM768, 1249, 1153, 64),
            (SECP384R1MLKEM1024, 1665, 1665, 80),
        ] {
            let ks = KeyShare::new(group).unwrap();
            assert_eq!(ks.group(), group);
            let public = ks.public();
            assert_eq!(public.len(), client, "client share of 0x{group:04x}");
            assert_eq!(ks.server_share_len(), server);
            let (reply, expected) = hybrid_server_share(group, &public).unwrap();
            assert_eq!(reply.len(), server);
            let shared = ks.shared(&reply).unwrap();
            assert_eq!(shared.len(), secret);
            assert_eq!(shared, expected, "both sides derive the same secret");
            // A forged ciphertext decapsulates (implicit rejection) to another secret.
            let mut forged = reply.clone();
            let i = if group == X25519MLKEM768 {
                0
            } else {
                reply.len() - 1
            };
            forged[i] ^= 1;
            assert_ne!(ks.shared(&forged).unwrap(), expected);
            assert!(ks.shared(&reply[1..]).is_none(), "wrong size");
        }
        // X25519MLKEM768 puts the ML-KEM key first: a valid FIPS 203 key.
        use ml_kem::TryKeyInit;
        let p = KeyShare::new(X25519MLKEM768).unwrap().public();
        assert!(ml_kem::EncapsulationKey::<MlKem768>::new_from_slice(&p[..1184]).is_ok());
    }

    /// RFC 8448 §3: the server Finished of the simple 1-RTT handshake.
    #[test]
    fn finished_mac_matches_rfc8448() {
        let secret =
            hex::decode("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
                .unwrap();
        // CH, SH, EE, Certificate, CertificateVerify from RFC 8448 §3 hash to:
        let th = "edb7725fa7a3473b031ec8ef65a2485493900138a2b91291407d7951a06110ed";
        // finished_mac hashes the transcript itself; check the HMAC step
        // against the published value with a pre-hashed transcript instead.
        let key = Hash::Sha256.expand_label(&secret, "finished", &[], 32);
        assert_eq!(
            hex::encode(&key),
            "008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8"
        );
        use hmac::{KeyInit as _, Mac};
        let mut m = hmac::Hmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
        m.update(&hex::decode(th).unwrap());
        assert_eq!(
            hex::encode(m.finalize().into_bytes()),
            "9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718"
        );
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
