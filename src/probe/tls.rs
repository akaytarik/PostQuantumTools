//! TLS probe. Detects hybrid and pure post-quantum key exchange without
//! implementing ML-KEM: a TLS 1.3 ClientHello that offers groups but sends *no*
//! key share forces the server to answer with a HelloRetryRequest naming the
//! group (and cipher suite) it wants (RFC 8446 §4.1.4). The certificate chain of
//! a TLS 1.3 server is read with a minimal X25519/P-256 handshake (see
//! [`super::tls13`]); TLS 1.2 and older are probed with plain hellos.

use super::{ProbeOptions, Target, net_finding, net_finding_with_bits, tls13};
use crate::i18n::t as tr;
use crate::kb::tls::{self as ktls, Kex};
use crate::model::{EndpointAsset, Operation, Primitive, QuantumStatus, ScanIssue, ScanReport};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const X25519MLKEM768: u16 = 0x11ec;
pub const SECP256R1MLKEM768: u16 = 0x11eb;
pub const SECP384R1MLKEM1024: u16 = 0x11ed;
pub const MLKEM512: u16 = 0x0200;
pub const MLKEM768: u16 = 0x0201;
pub const MLKEM1024: u16 = 0x0202;
pub const X25519KYBER768_DRAFT: u16 = 0x6399;
pub const SECP256R1KYBER768_DRAFT: u16 = 0x639a;
/// Standardised ML-KEM groups: hybrids (draft-ietf-tls-ecdhe-mlkem) and pure
/// ML-KEM (draft-ietf-tls-mlkem), in the order offered.
pub const STANDARD_PQ_GROUPS: &[u16] = &[
    X25519MLKEM768,
    SECP256R1MLKEM768,
    SECP384R1MLKEM1024,
    MLKEM768,
    MLKEM1024,
    MLKEM512,
];
/// Pre-standard Kyber drafts: deprecated, not interoperable with ML-KEM.
pub const DRAFT_PQ_GROUPS: &[u16] = &[X25519KYBER768_DRAFT, SECP256R1KYBER768_DRAFT];
const CLASSICAL_GROUPS: &[u16] = &[0x001d, 0x0017, 0x0018, 0x0019, 0x001e, 0x0100, 0x0101];
const X25519: u16 = 0x001d;

pub const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

pub const TLS13_SUITES: &[u16] = &[0x1301, 0x1302, 0x1303];
const AES_256_GCM_SHA384: u16 = 0x1302;
const TLS12_SUITES: &[u16] = &[
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x009e, 0x009f,
    0x0033, 0x0039, 0x009c, 0x009d, 0x002f, 0x0035, 0xc012, 0x000a,
];
const STATIC_RSA_SUITES: &[u16] = &[0x009c, 0x009d, 0x003c, 0x003d, 0x002f, 0x0035, 0x000a];
const SIG_ALGS: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808, 0x0904,
    0x0905, 0x0906, 0x0203, 0x0201,
];
const ALPN: &[&str] = &["h2", "http/1.1"];

/// Random bytes for hello randoms, padding and the probe's ephemeral key
/// shares, from the operating system's CSPRNG. Only if that is unavailable
/// (it never is on supported platforms) does it fall back to SHA-256 over
/// time, process id and a global counter: unique per call, but predictable,
/// so the fallback is never preferred.
pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    if getrandom::fill(&mut out).is_ok() {
        return out;
    }
    fallback_random(len)
}

fn fallback_random(len: usize) -> Vec<u8> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let call = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut out = Vec::with_capacity(len);
    let mut block = 0u32;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(seed.to_le_bytes());
        h.update(call.to_le_bytes());
        h.update(block.to_le_bytes());
        h.update(std::process::id().to_le_bytes());
        out.extend_from_slice(&h.finalize());
        block += 1;
    }
    out.truncate(len);
    out
}

fn u16b(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

fn ext(out: &mut Vec<u8>, typ: u16, body: &[u8]) {
    out.extend(u16b(typ));
    out.extend(u16b(body.len() as u16));
    out.extend_from_slice(body);
}

/// What a ClientHello offers.
#[derive(Debug, Clone, Default)]
pub struct Hello<'a> {
    /// `legacy_version` (0x0303 for TLS 1.2/1.3 hellos).
    pub version: u16,
    /// TLS 1.3 `supported_versions`; empty = no extension (TLS ≤ 1.2 hello).
    pub versions: &'a [u16],
    pub suites: &'a [u16],
    pub groups: &'a [u16],
    /// Key shares (group, public key); empty forces a HelloRetryRequest.
    pub shares: &'a [(u16, Vec<u8>)],
    pub sni: Option<&'a str>,
    /// ALPN protocols offered.
    pub alpn: &'a [&'a str],
    /// Cookie echoed from a HelloRetryRequest.
    pub cookie: Option<&'a [u8]>,
    /// Explicit ClientHello.random (used to keep random fixed across HRR).
    pub random: Option<[u8; 32]>,
    /// Explicit legacy_session_id (used to keep session id fixed across HRR).
    pub session_id: Option<[u8; 32]>,
}

/// Serialises a ClientHello record.
pub fn client_hello(h: &Hello<'_>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(u16b(h.version));
    match h.random {
        Some(r) => body.extend(r),
        None => body.extend(random_bytes(32)),
    }
    body.push(32);
    match h.session_id {
        Some(s) => body.extend(s),
        None => body.extend(random_bytes(32)),
    }
    let mut suites: Vec<u16> = h.suites.to_vec();
    suites.push(0x00ff); // TLS_EMPTY_RENEGOTIATION_INFO_SCSV
    body.extend(u16b((suites.len() * 2) as u16));
    for s in suites {
        body.extend(u16b(s));
    }
    body.extend([1, 0]); // compression: null
    let mut exts = Vec::new();
    if let Some(sni) = h
        .sni
        .filter(|s| s.parse::<std::net::IpAddr>().is_err() && !s.is_empty())
    {
        let name = sni.as_bytes();
        let mut b = Vec::new();
        b.extend(u16b((name.len() + 3) as u16));
        b.push(0);
        b.extend(u16b(name.len() as u16));
        b.extend_from_slice(name);
        ext(&mut exts, 0x0000, &b);
    }
    let mut g = Vec::new();
    g.extend(u16b((h.groups.len() * 2) as u16));
    for x in h.groups {
        g.extend(u16b(*x));
    }
    ext(&mut exts, 0x000a, &g);
    ext(&mut exts, 0x000b, &[1, 0]);
    let mut s = Vec::new();
    s.extend(u16b((SIG_ALGS.len() * 2) as u16));
    for x in SIG_ALGS {
        s.extend(u16b(*x));
    }
    ext(&mut exts, 0x000d, &s);
    if !h.alpn.is_empty() {
        let mut list = Vec::new();
        for p in h.alpn {
            list.push(p.len() as u8);
            list.extend_from_slice(p.as_bytes());
        }
        let mut a = u16b(list.len() as u16).to_vec();
        a.extend(list);
        ext(&mut exts, 0x0010, &a);
    }
    ext(&mut exts, 0x0017, &[]); // extended_master_secret
    ext(&mut exts, 0xff01, &[0]); // renegotiation_info
    if !h.versions.is_empty() {
        let mut v = vec![(h.versions.len() * 2) as u8];
        for x in h.versions {
            v.extend(u16b(*x));
        }
        ext(&mut exts, 0x002b, &v);
        ext(&mut exts, 0x002d, &[1, 1]); // psk_key_exchange_modes: psk_dhe_ke
        if let Some(c) = h.cookie {
            let mut b = u16b(c.len() as u16).to_vec();
            b.extend_from_slice(c);
            ext(&mut exts, 0x002c, &b);
        }
        let mut shares = Vec::new();
        for (grp, key) in h.shares {
            shares.extend(u16b(*grp));
            shares.extend(u16b(key.len() as u16));
            shares.extend_from_slice(key);
        }
        let mut ks = Vec::new();
        ks.extend(u16b(shares.len() as u16));
        ks.extend(shares);
        ext(&mut exts, 0x0033, &ks);
    }
    body.extend(u16b(exts.len() as u16));
    body.extend(exts);
    let mut hs = vec![0x01];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![0x16];
    rec.extend(u16b(if h.version >= 0x0303 {
        0x0301
    } else {
        h.version
    }));
    rec.extend(u16b(hs.len() as u16));
    rec.extend(hs);
    rec
}

/// Parsed server response.
#[derive(Debug, Clone, Default)]
pub struct ServerResponse {
    pub alert: Option<(u8, u8)>,
    pub hello: bool,
    pub retry: bool,
    pub version: u16,
    pub cipher: u16,
    /// Group from key_share (ServerHello / HelloRetryRequest) or ServerKeyExchange.
    pub group: Option<u16>,
    /// ALPN protocol selected in a TLS ≤ 1.2 ServerHello.
    pub alpn: Option<String>,
    /// Length of the server's key share (TLS 1.3 ServerHello, not HRR).
    pub share_len: Option<usize>,
    pub certificates: Vec<Vec<u8>>,
}

/// Parses handshake records until the server's first flight is complete.
pub fn parse_response(data: &[u8]) -> ServerResponse {
    let mut r = ServerResponse::default();
    let mut hs = Vec::new();
    let mut p = 0;
    while p + 5 <= data.len() {
        let typ = data[p];
        let len = u16::from_be_bytes([data[p + 3], data[p + 4]]) as usize;
        let Some(body) = data.get(p + 5..p + 5 + len) else {
            break;
        };
        match typ {
            0x15 if body.len() >= 2 => {
                // Warning alerts other than close_notify (1, 0) are non-fatal.
                if body[0] != 1 || body[1] == 0 {
                    r.alert = Some((body[0], body[1]));
                    break;
                }
            }
            0x16 => hs.extend_from_slice(body),
            _ => break, // ChangeCipherSpec / encrypted data: TLS 1.3 flight is opaque
        }
        p += 5 + len;
    }
    let mut q = 0;
    while q + 4 <= hs.len() {
        let mt = hs[q];
        let ml = u32::from_be_bytes([0, hs[q + 1], hs[q + 2], hs[q + 3]]) as usize;
        let Some(m) = hs.get(q + 4..q + 4 + ml) else {
            break;
        };
        match mt {
            0x02 => parse_server_hello(m, &mut r),
            0x0b => {
                // Certificate (TLS 1.2): certificate_list<0..2^24-1>
                if m.len() >= 3 {
                    let total = u32::from_be_bytes([0, m[0], m[1], m[2]]) as usize;
                    let mut c = 3;
                    while c + 3 <= m.len().min(3 + total) {
                        let cl = u32::from_be_bytes([0, m[c], m[c + 1], m[c + 2]]) as usize;
                        if let Some(der) = m.get(c + 3..c + 3 + cl) {
                            r.certificates.push(der.to_vec());
                        }
                        c += 3 + cl;
                    }
                }
            }
            // ServerKeyExchange: ECDHE named_curve (only for ECDHE suites)
            0x0c if m.len() >= 3
                && m[0] == 0x03
                && ktls::suite_name(r.cipher)
                    .is_some_and(|n| ktls::parse_suite(n).kex == Kex::Ecdhe) =>
            {
                r.group = Some(u16::from_be_bytes([m[1], m[2]]));
            }
            _ => {}
        }
        q += 4 + ml;
    }
    r
}

fn parse_server_hello(m: &[u8], r: &mut ServerResponse) {
    if m.len() < 38 {
        return;
    }
    r.hello = true;
    r.version = u16::from_be_bytes([m[0], m[1]]);
    r.retry = m[2..34] == HRR_RANDOM;
    let sid = m[34] as usize;
    let mut p = 35 + sid;
    let Some(c) = m.get(p..p + 2) else { return };
    r.cipher = u16::from_be_bytes([c[0], c[1]]);
    p += 3; // cipher + compression
    let Some(el) = m.get(p..p + 2) else { return };
    let end = (p + 2 + u16::from_be_bytes([el[0], el[1]]) as usize).min(m.len());
    p += 2;
    while p + 4 <= end {
        let et = u16::from_be_bytes([m[p], m[p + 1]]);
        let len = u16::from_be_bytes([m[p + 2], m[p + 3]]) as usize;
        let Some(b) = m.get(p + 4..p + 4 + len) else {
            break;
        };
        match et {
            0x002b if b.len() >= 2 => r.version = u16::from_be_bytes([b[0], b[1]]),
            0x0033 if b.len() >= 2 => {
                r.group = Some(u16::from_be_bytes([b[0], b[1]]));
                // ServerHello: group + key_exchange<1..2^16-1>; HRR: group only.
                if b.len() >= 4 {
                    r.share_len = Some(u16::from_be_bytes([b[2], b[3]]) as usize);
                }
            }
            0x0010 if b.len() >= 3 => {
                let n = b[2] as usize;
                r.alpn = b
                    .get(3..3 + n)
                    .and_then(|x| String::from_utf8(x.to_vec()).ok());
            }
            _ => {}
        }
        p += 4 + len;
    }
}

/// Sends one ClientHello on a fresh connection and parses the reply.
pub fn exchange(
    t: &Target,
    opts: &ProbeOptions,
    hello: &Hello<'_>,
) -> std::io::Result<ServerResponse> {
    let mut pinned = None;
    exchange_pinned(t, opts, &mut pinned, hello)
}

fn exchange_pinned(
    t: &Target,
    opts: &ProbeOptions,
    pinned: &mut Option<SocketAddr>,
    hello: &Hello<'_>,
) -> std::io::Result<ServerResponse> {
    let mut s = opts.open_pinned(t, pinned)?;
    s.write_all(&client_hello(hello))?;
    read_flight(&mut s, opts)
}

/// Reads the server's first flight (until it is complete, the peer closes or
/// the timeout passes) and parses it.
fn read_flight(s: &mut impl Read, opts: &ProbeOptions) -> std::io::Result<ServerResponse> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16384];
    let deadline = std::time::Instant::now() + opts.timeout;
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if flight_complete(&buf) || buf.len() > 256 * 1024 {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if buf.is_empty() => return Err(e),
            Err(_) => break,
        }
        if std::time::Instant::now() > deadline {
            break;
        }
    }
    Ok(parse_response(&buf))
}

/// True once we have seen a fatal alert/close_notify, an HRR / TLS 1.3 ServerHello, or ServerHelloDone.
fn flight_complete(buf: &[u8]) -> bool {
    let r = parse_response(buf);
    if r.alert.is_some() || r.retry || (r.hello && r.version == 0x0304) {
        return true;
    }
    // ServerHelloDone (type 14) or non-handshake record after the hello
    let mut p = 0;
    let mut hs = Vec::new();
    while p + 5 <= buf.len() {
        let typ = buf[p];
        let len = u16::from_be_bytes([buf[p + 3], buf[p + 4]]) as usize;
        let Some(body) = buf.get(p + 5..p + 5 + len) else {
            return false;
        };
        if typ == 0x15 && body.len() >= 2 && body[0] == 1 && body[1] != 0 {
            p += 5 + len;
            continue;
        }
        if typ != 0x16 {
            return true;
        }
        hs.extend_from_slice(body);
        p += 5 + len;
    }
    let mut q = 0;
    while q + 4 <= hs.len() {
        let ml = u32::from_be_bytes([0, hs[q + 1], hs[q + 2], hs[q + 3]]) as usize;
        if hs[q] == 0x0e {
            return true;
        }
        q += 4 + ml;
    }
    false
}

fn group_name(code: u16) -> String {
    ktls::group_by_code(code)
        .map(|g| g.name.to_string())
        .unwrap_or_else(|| format!("0x{code:04x}"))
}

fn group_alg(code: u16) -> (&'static str, Option<&'static str>) {
    ktls::group_by_code(code)
        .map(|g| (g.algorithm, g.param))
        .unwrap_or(("ecdh", None))
}

fn suite_name(code: u16) -> String {
    ktls::suite_name(code)
        .map(String::from)
        .unwrap_or_else(|| format!("0x{code:04x}"))
}

fn scheme_name(code: u16) -> String {
    ktls::SIG_SCHEMES
        .iter()
        .find(|s| s.code == code)
        .map(|s| s.name.to_string())
        .unwrap_or_else(|| format!("0x{code:04x}"))
}

/// Size of the client key share of a standard hybrid group (RFC 10024 §3.1).
fn hybrid_share_len(group: u16) -> Option<usize> {
    match group {
        X25519MLKEM768 => Some(1184 + 32),
        SECP256R1MLKEM768 => Some(65 + 1184),
        SECP384R1MLKEM1024 => Some(97 + 1568),
        _ => None,
    }
}

/// Result of a first-flight hybrid handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstFlight {
    /// The hybrid handshake completed cryptographically: the server's ML-KEM
    /// ciphertext was decapsulated, its encrypted flight decrypted and its
    /// Finished MAC verified. `retried`: after a HelloRetryRequest for the
    /// same group (stateless retry with a cookie).
    Verified { retried: bool },
    /// ServerHello for the hybrid group and a decryptable flight, but the
    /// server closed before its Finished could be checked.
    Accepted,
    /// The server selected the hybrid group but the secret it derived does not
    /// match the client's: records do not decrypt or Finished does not verify.
    /// Real post-quantum clients cannot connect.
    Mismatch(String),
    /// Reset, timeout, alert, another group or a malformed share.
    Failed(String),
}

/// Runs a complete hybrid TLS 1.3 handshake the way browsers start one: a
/// ClientHello carrying a real-size key share (~1.3-1.8 KB) sent in two TCP
/// segments (MSS ≈ 1460 bytes), with a real ML-KEM key pair. Servers, load
/// balancers and middleboxes that only read the first segment or choke on
/// large key shares fail here although they pass the HelloRetryRequest test;
/// servers whose hybrid key agreement is broken fail the decryption and
/// Finished checks. Returns the outcome and the ClientHello size in bytes.
pub fn first_flight(
    t: &Target,
    opts: &ProbeOptions,
    sni: Option<&str>,
    group: u16,
) -> Option<(FirstFlight, usize)> {
    let mut pinned = None;
    first_flight_with_info(t, opts, &mut pinned, sni, group).map(|(r, size, _)| (r, size))
}

fn first_flight_with_info(
    t: &Target,
    opts: &ProbeOptions,
    pinned: &mut Option<SocketAddr>,
    sni: Option<&str>,
    group: u16,
) -> Option<(FirstFlight, usize, Option<tls13::Tls13Info>)> {
    let len = hybrid_share_len(group)?;
    // Same parameters as the real hello, to report its size even on failure.
    let size = client_hello(&Hello {
        version: 0x0303,
        versions: &[0x0304],
        suites: TLS13_SUITES,
        groups: &[group],
        shares: &[(group, vec![0; len])],
        sni,
        alpn: ALPN,
        ..Default::default()
    })
    .len();
    let mut attempt = || -> std::io::Result<tls13::Tls13Info> {
        let mut s = opts.open_pinned(t, pinned)?;
        let _ = s.set_nodelay(true);
        tls13::handshake_with(
            &mut s,
            &tls13::Offer {
                sni,
                suites: TLS13_SUITES,
                alpn: ALPN,
                groups: &[group],
                share: group,
                split: Some(1000),
            },
        )
    };
    // One retry for transport errors, so a single dropped connection is not
    // reported as a broken deployment; protocol failures are deterministic.
    let r = attempt().or_else(|e| match tls13::failure_of(&e) {
        Some(_) => Err(e),
        None => attempt(),
    });
    let mut info_out = None;
    let outcome = match r {
        Ok(info) => {
            let outcome = if info.finished_verified {
                FirstFlight::Verified {
                    retried: info.retried,
                }
            } else {
                FirstFlight::Accepted
            };
            info_out = Some(info);
            outcome
        }
        Err(e) => match tls13::failure_of(&e) {
            Some(f @ (tls13::Failure::Decrypt | tls13::Failure::Finished)) => {
                FirstFlight::Mismatch(f.to_string())
            }
            Some(tls13::Failure::OtherGroup(g)) => {
                FirstFlight::Failed(format!("server chose {}", group_name(*g)))
            }
            Some(f) => FirstFlight::Failed(f.to_string()),
            None if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                FirstFlight::Failed("connection closed without a ServerHello".into())
            }
            None => FirstFlight::Failed(e.to_string()),
        },
    };
    Some((outcome, size, info_out))
}

/// Does the server accept `group` for TLS 1.3 (HelloRetryRequest naming it)?
fn accepts_group(
    t: &Target,
    opts: &ProbeOptions,
    pinned: &mut Option<SocketAddr>,
    sni: Option<&str>,
    group: u16,
) -> bool {
    exchange_pinned(
        t,
        opts,
        pinned,
        &Hello {
            version: 0x0303,
            versions: &[0x0304],
            suites: TLS13_SUITES,
            groups: &[group],
            sni,
            ..Default::default()
        },
    )
    .is_ok_and(|r| r.retry && r.group == Some(group))
}

/// Does the server accept the TLS 1.3 cipher `suite` (named in its HelloRetryRequest)?
fn accepts_suite(
    t: &Target,
    opts: &ProbeOptions,
    pinned: &mut Option<SocketAddr>,
    sni: Option<&str>,
    suite: u16,
    groups: &[u16],
) -> bool {
    exchange_pinned(
        t,
        opts,
        pinned,
        &Hello {
            version: 0x0303,
            versions: &[0x0304],
            suites: &[suite],
            groups,
            sni,
            ..Default::default()
        },
    )
    .is_ok_and(|r| r.hello && r.cipher == suite)
}

/// Probes one TLS endpoint.
pub fn probe(t: &Target, opts: &ProbeOptions) -> ScanReport {
    let mut report = ScanReport::new();
    let endpoint = t.display();
    let scheme = opts.starttls.map(|s| s.name()).unwrap_or("tls");
    report.scan.targets.push(format!("{scheme}://{endpoint}"));
    let lang = opts.lang;
    let sni = opts.sni.as_deref().or(Some(t.host.as_str()));
    let mut ep = EndpointAsset {
        id: format!("tls:{endpoint}"),
        host: t.host.clone(),
        port: t.port,
        protocol: "tls".into(),
        starttls: opts.starttls.map(|s| s.name().to_string()),
        ..Default::default()
    };
    let mut pinned: Option<SocketAddr> = None;
    let mut all_groups: Vec<u16> = STANDARD_PQ_GROUPS.to_vec();
    all_groups.extend_from_slice(DRAFT_PQ_GROUPS);
    all_groups.extend_from_slice(CLASSICAL_GROUPS);
    let suites13: Vec<u16> = TLS13_SUITES.iter().chain(TLS12_SUITES).copied().collect();

    // 1. Which group does the server pick when everything is offered?
    let first = exchange_pinned(
        t,
        opts,
        &mut pinned,
        &Hello {
            version: 0x0303,
            versions: &[0x0304, 0x0303],
            suites: &suites13,
            groups: &all_groups,
            sni,
            alpn: ALPN,
            ..Default::default()
        },
    );
    let first = match first {
        Ok(r) => r,
        Err(e) => {
            ep.error = Some(e.to_string());
            report.issues.push(ScanIssue {
                target: endpoint.clone(),
                message: format!("{}: {e}", tr(lang, "probe.connection-failed")),
            });
            report.endpoints.push(ep);
            return report;
        }
    };
    ep.reachable = true;
    let mut tls13 = first.version == 0x0304;
    let mut preferred = first.group.filter(|_| first.retry || tls13);
    let mut confirmed_suite =
        (first.hello && tls13 && TLS13_SUITES.contains(&first.cipher)).then_some(first.cipher);
    if !first.hello && first.alert.is_some() {
        // Some servers reject an empty key_share; retry with an X25519 share.
        let fake = [(X25519, random_bytes(32))];
        if let Ok(r) = exchange_pinned(
            t,
            opts,
            &mut pinned,
            &Hello {
                version: 0x0303,
                versions: &[0x0304, 0x0303],
                suites: &suites13,
                groups: &all_groups,
                shares: &fake,
                sni,
                ..Default::default()
            },
        ) {
            tls13 = r.version == 0x0304;
            if tls13 {
                preferred = r.group;
                ep.negotiated_cipher = ktls::suite_name(r.cipher).map(String::from);
                if TLS13_SUITES.contains(&r.cipher) {
                    confirmed_suite = Some(r.cipher);
                }
            }
        }
    } else if first.hello {
        ep.negotiated_cipher = ktls::suite_name(first.cipher).map(String::from);
    }
    // 2. Which post-quantum groups (standard and draft) does it accept?
    let mut pq_standard: Vec<u16> = Vec::new();
    let mut pq_draft: Vec<u16> = Vec::new();
    if tls13 {
        for &g in STANDARD_PQ_GROUPS.iter().chain(DRAFT_PQ_GROUPS) {
            if preferred == Some(g) || accepts_group(t, opts, &mut pinned, sni, g) {
                if DRAFT_PQ_GROUPS.contains(&g) {
                    pq_draft.push(g);
                } else {
                    pq_standard.push(g);
                }
            }
        }
    }
    // 2b. A real-size hybrid key share in the first flight, as browsers send it.
    let mut flight_info: Option<tls13::Tls13Info> = None;
    let flight = [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024]
        .into_iter()
        .find(|g| pq_standard.contains(g))
        .and_then(|g| {
            let (r, size, info) = first_flight_with_info(t, opts, &mut pinned, sni, g)?;
            flight_info = info;
            Some((g, r, size))
        });
    if let Some(info) = &flight_info
        && confirmed_suite.is_none()
    {
        confirmed_suite = Some(info.cipher);
    }
    // 3. TLS 1.3 cipher suites, then the encrypted part of a real handshake:
    //    certificate chain, ALPN and the CertificateVerify signature scheme.
    let mut suites_ok: Vec<u16> = Vec::new();
    let mut certs: Vec<Vec<u8>> = Vec::new();
    let mut tls13_error = None;
    if tls13 {
        let mut suite_groups: Vec<u16> = Vec::new();
        for g in preferred
            .into_iter()
            .chain(pq_standard.iter().copied())
            .chain([X25519, 0x0017, 0x0018])
        {
            if !suite_groups.contains(&g) {
                suite_groups.push(g);
            }
        }
        suites_ok = TLS13_SUITES
            .iter()
            .copied()
            .filter(|&s| {
                confirmed_suite == Some(s)
                    || accepts_suite(t, opts, &mut pinned, sni, s, &suite_groups)
            })
            .collect();
        let hs = if let Some(info) = flight_info {
            Ok(info)
        } else {
            let share = preferred
                .filter(|&g| tls13::KeyShare::new(g).is_some())
                .unwrap_or(X25519);
            opts.open_pinned(t, &mut pinned).and_then(|mut s| {
                tls13::handshake_with(
                    &mut s,
                    &tls13::Offer {
                        sni,
                        suites: TLS13_SUITES,
                        alpn: ALPN,
                        groups: &suite_groups,
                        share,
                        split: None,
                    },
                )
            })
        };
        match hs {
            Ok(info) => {
                certs = info.certificates;
                ep.alpn = info.alpn;
                ep.signature_scheme = info.signature_scheme.map(scheme_name);
                ep.negotiated_cipher = Some(suite_name(info.cipher));
            }
            Err(e) => tls13_error = Some(e.to_string()),
        }
    }
    ep.cipher_suites = suites_ok.iter().map(|&s| suite_name(s)).collect();
    // 4. TLS 1.2 (certificates, ECDHE group, ALPN), 1.1, 1.0, static RSA.
    let mut versions = Vec::new();
    if tls13 {
        versions.push("TLS 1.3".to_string());
    }
    let classical: &[u16] = &[X25519, 0x0017, 0x0018, 0x0019];
    if let Ok(r) = exchange_pinned(
        t,
        opts,
        &mut pinned,
        &Hello {
            version: 0x0303,
            suites: TLS12_SUITES,
            groups: classical,
            sni,
            alpn: ALPN,
            ..Default::default()
        },
    ) && r.hello
        && r.version == 0x0303
    {
        versions.push("TLS 1.2".into());
        if certs.is_empty() {
            certs = r.certificates.clone();
        }
        if ep.alpn.is_none() {
            ep.alpn = r.alpn.clone();
        }
        if !tls13 {
            preferred = r.group;
            ep.negotiated_cipher = ktls::suite_name(r.cipher).map(String::from);
        }
    }
    for (v, name) in [(0x0302u16, "TLS 1.1"), (0x0301u16, "TLS 1.0")] {
        if let Ok(r) = exchange_pinned(
            t,
            opts,
            &mut pinned,
            &Hello {
                version: v,
                suites: TLS12_SUITES,
                groups: classical,
                sni,
                ..Default::default()
            },
        ) && r.hello
            && r.version == v
        {
            versions.push(name.into());
            if certs.is_empty() {
                certs = r.certificates.clone();
            }
        }
    }
    let static_rsa = exchange_pinned(
        t,
        opts,
        &mut pinned,
        &Hello {
            version: 0x0303,
            suites: STATIC_RSA_SUITES,
            groups: classical,
            sni,
            ..Default::default()
        },
    )
    .ok()
    .filter(|r| {
        r.hello && ktls::suite_name(r.cipher).is_some_and(|n| ktls::parse_suite(n).kex == Kex::Rsa)
    });

    ep.versions = versions.clone();
    ep.negotiated_version = versions.first().cloned();
    ep.negotiated_group = preferred.map(group_name);
    let pq_all: Vec<u16> = pq_standard.iter().chain(&pq_draft).copied().collect();
    ep.pq_groups = pq_all.iter().map(|g| group_name(*g)).collect();
    // Preferred group first, then every post-quantum group, each listed once.
    let mut seen = std::collections::HashSet::new();
    ep.groups = preferred
        .into_iter()
        .chain(pq_all.iter().copied())
        .filter(|g| seen.insert(*g))
        .map(group_name)
        .collect();
    // Only standardised ML-KEM counts: the Kyber drafts are being withdrawn.
    ep.pq_ready = !pq_standard.is_empty();
    let flight_failed = matches!(
        flight,
        Some((_, FirstFlight::Failed(_) | FirstFlight::Mismatch(_), _))
    );
    if let Some((_, r, size)) = &flight {
        ep.hybrid_first_flight = Some(!flight_failed);
        ep.pq_verified = Some(matches!(r, FirstFlight::Verified { .. }));
        ep.client_hello_bytes = Some(*size);
    }
    if flight_failed {
        // Real post-quantum clients fail or fall back to classical key exchange.
        ep.pq_ready = false;
    }

    // --- findings ---
    let f = &mut report.findings;
    let pref_pq = preferred.is_some_and(|x| STANDARD_PQ_GROUPS.contains(&x));
    if let Some(&g) = preferred
        .filter(|_| pref_pq)
        .as_ref()
        .or(pq_standard.first())
    {
        let (a, p) = group_alg(g);
        let hybrid = ktls::group_by_code(g).is_some_and(|x| x.algorithm != "ml-kem");
        f.push(net_finding(
            "tls.pq-kex",
            &endpoint,
            a,
            p,
            Operation::Negotiation,
            hybrid.then_some(QuantumStatus::Hybrid),
            Some(Primitive::Kem),
            &[
                ("group", group_name(g)),
                ("pq_groups", ep.pq_groups.join(", ")),
                (
                    "detail",
                    tr(
                        lang,
                        if pref_pq {
                            "probe.pq-preferred"
                        } else {
                            "probe.pq-not-preferred"
                        },
                    ),
                ),
            ],
            lang,
        ));
        if let (
            Some(last),
            Some((fg, r @ (FirstFlight::Verified { .. } | FirstFlight::Accepted), size)),
        ) = (f.last_mut(), &flight)
        {
            let detail = match r {
                FirstFlight::Verified { retried: false } => {
                    format!(
                        "verified: {} handshake completed, ML-KEM ciphertext decapsulated, server Finished MAC checked ({size}-byte ClientHello)",
                        group_name(*fg)
                    )
                }
                FirstFlight::Verified { retried: true } => {
                    format!(
                        "verified after a HelloRetryRequest: {} handshake completed, ML-KEM ciphertext decapsulated, server Finished MAC checked ({size}-byte ClientHello)",
                        group_name(*fg)
                    )
                }
                _ => format!("accepted ({size}-byte ClientHello)"),
            };
            last.context.insert("first_flight".into(), detail);
        }
        if let Some((fg, FirstFlight::Mismatch(reason), size)) = &flight {
            let (a, p) = group_alg(*fg);
            f.push(net_finding(
                "tls.pq-key-agreement-broken",
                &endpoint,
                a,
                p,
                Operation::Negotiation,
                Some(QuantumStatus::Vulnerable),
                Some(Primitive::Kem),
                &[
                    ("group", group_name(*fg)),
                    ("size", size.to_string()),
                    ("reason", reason.clone()),
                ],
                lang,
            ));
        }
        if let Some((fg, FirstFlight::Failed(reason), size)) = &flight {
            let c = preferred
                .filter(|g| !STANDARD_PQ_GROUPS.contains(g) && !DRAFT_PQ_GROUPS.contains(g))
                .unwrap_or(X25519);
            let (a, p) = group_alg(c);
            let share = hybrid_share_len(*fg).unwrap_or(0);
            f.push(net_finding(
                "tls.pq-first-flight-failed",
                &endpoint,
                a,
                p,
                Operation::Negotiation,
                Some(QuantumStatus::Vulnerable),
                Some(Primitive::KeyAgree),
                &[
                    ("group", group_name(*fg)),
                    ("share", share.to_string()),
                    ("size", size.to_string()),
                    ("reason", reason.clone()),
                ],
                lang,
            ));
        }
        if !pref_pq {
            // Clients that send a classical key share first get classical key exchange.
            let c = preferred.unwrap_or(X25519);
            let (a, p) = group_alg(c);
            f.push(net_finding(
                "tls.pq-not-preferred",
                &endpoint,
                a,
                p,
                Operation::Negotiation,
                Some(QuantumStatus::Weak),
                Some(Primitive::KeyAgree),
                &[("group", group_name(c)), ("pq_group", group_name(g))],
                lang,
            ));
        }
    } else {
        let g = preferred
            .filter(|g| !DRAFT_PQ_GROUPS.contains(g))
            .unwrap_or(X25519);
        let (a, p) = group_alg(g);
        let rule = if tls13 {
            "tls.no-pq-kex"
        } else {
            "tls.no-tls13"
        };
        f.push(net_finding(
            rule,
            &endpoint,
            a,
            p,
            Operation::Negotiation,
            Some(QuantumStatus::Vulnerable),
            Some(Primitive::KeyAgree),
            &[("group", group_name(g)), ("versions", versions.join(", "))],
            lang,
        ));
    }
    for &g in &pq_draft {
        let (a, p) = group_alg(g);
        f.push(net_finding(
            "tls.pq-kex-draft",
            &endpoint,
            a,
            p,
            Operation::Negotiation,
            Some(QuantumStatus::Weak),
            Some(Primitive::Kem),
            &[("group", group_name(g))],
            lang,
        ));
    }
    if tls13 && !suites_ok.is_empty() && !suites_ok.contains(&AES_256_GCM_SHA384) {
        // Fine for NIST (AES-128 keeps 64-bit post-quantum security) but CNSA 2.0
        // requires AES-256: the compliance profile decides the status.
        f.push(net_finding_with_bits(
            "tls.no-aes256-suite",
            &endpoint,
            "aes",
            None,
            Some(128),
            Operation::Negotiation,
            None,
            Some(Primitive::Ae),
            &[("suites", ep.cipher_suites.join(", "))],
            lang,
        ));
    }
    for v in versions
        .iter()
        .filter(|v| *v == "TLS 1.0" || *v == "TLS 1.1")
    {
        let param = v.trim_start_matches("TLS ");
        f.push(net_finding(
            "tls.legacy-version",
            &endpoint,
            "tls",
            Some(param),
            Operation::Negotiation,
            None,
            Some(Primitive::Protocol),
            &[("versions", versions.join(", "))],
            lang,
        ));
    }
    if let Some(r) = static_rsa {
        let name = ktls::suite_name(r.cipher)
            .unwrap_or("TLS_RSA_*")
            .to_string();
        f.push(net_finding(
            "tls.static-rsa",
            &endpoint,
            "rsa",
            None,
            Operation::KeyAgreement,
            Some(QuantumStatus::Vulnerable),
            Some(Primitive::Pke),
            &[("suite", name)],
            lang,
        ));
    }
    for finding in f.iter_mut() {
        finding.asset = Some(ep.id.clone());
    }
    // Certificates (leaf first).
    for (i, der) in certs.iter().enumerate() {
        let out = crate::scan::keys::certificate_findings(der, "tls", &endpoint, lang);
        for mut finding in out.findings {
            finding.category = crate::model::Category::Network;
            finding
                .context
                .insert("chain_position".into(), i.to_string());
            if i == 0
                && let Some(s) = &ep.signature_scheme
            {
                finding.context.insert("signature_scheme".into(), s.clone());
            }
            report.findings.push(finding);
        }
        for c in out.certificates {
            ep.certificates.push(c.id.clone());
            report.certificates.push(c);
        }
    }
    if tls13 && certs.is_empty() {
        let mut message = tr(lang, "probe.tls13-chain-unread");
        if let Some(e) = tls13_error {
            message.push_str(&format!(" ({e})"));
        }
        report.issues.push(ScanIssue {
            target: endpoint.clone(),
            message,
        });
    }
    report.endpoints.push(ep);
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_share_randomness_comes_from_the_os() {
        let a = random_bytes(32);
        let b = random_bytes(32);
        assert_eq!((a.len(), b.len()), (32, 32));
        assert_ne!(a, b);
        assert_eq!(random_bytes(48).len(), 48);
        assert_eq!(fallback_random(70).len(), 70);
    }

    #[test]
    fn hello_roundtrip_shape() {
        let h = client_hello(&Hello {
            version: 0x0303,
            versions: &[0x0304],
            suites: TLS13_SUITES,
            groups: &[X25519MLKEM768],
            sni: Some("example.com"),
            alpn: ALPN,
            ..Default::default()
        });
        assert_eq!(h[0], 0x16);
        assert_eq!(u16::from_be_bytes([h[3], h[4]]) as usize, h.len() - 5);
        assert_eq!(h[5], 0x01);
        // groups extension contains 0x11ec
        assert!(h.windows(2).any(|w| w == [0x11, 0xec]));
    }

    #[test]
    fn parses_hello_retry_request() {
        // HRR selecting X25519MLKEM768 with TLS 1.3
        let mut sh = Vec::new();
        sh.extend([0x03, 0x03]);
        sh.extend(HRR_RANDOM);
        sh.push(0);
        sh.extend([0x13, 0x01, 0x00]);
        let exts = [
            0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33, 0x00, 0x02, 0x11, 0xec,
        ];
        sh.extend((exts.len() as u16).to_be_bytes());
        sh.extend(exts);
        let mut hs = vec![0x02];
        hs.extend(&(sh.len() as u32).to_be_bytes()[1..]);
        hs.extend(sh);
        let mut rec = vec![0x16, 0x03, 0x03];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        let r = parse_response(&rec);
        assert!(r.hello && r.retry);
        assert_eq!(r.version, 0x0304);
        assert_eq!(r.group, Some(X25519MLKEM768));
        assert_eq!(r.cipher, 0x1301);
        assert!(flight_complete(&rec));
    }

    // ---- offline integration tests against the localhost mock server ----

    use crate::i18n::Lang;
    use crate::probe::mock::{TlsPersona, serve_tls};
    use crate::probe::{Protocol, StartTls};
    use base64::Engine as _;
    use std::time::Duration;

    fn leaf() -> Vec<u8> {
        let pem = include_str!("../../tests/fixtures/keystores/rsa-pss-sha256.crt");
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap()
    }

    fn modern() -> TlsPersona {
        TlsPersona {
            tls13: true,
            groups: vec![X25519MLKEM768, X25519],
            suites13: vec![0x1302, 0x1301, 0x1303],
            tls12: true,
            cert: leaf(),
            alpn: Some("h2"),
            ..Default::default()
        }
    }

    fn run_mock(p: TlsPersona, starttls: Option<StartTls>) -> ScanReport {
        let addr = serve_tls(p);
        let t = Target {
            host: "127.0.0.1".into(),
            port: addr.port(),
        };
        let mut opts = ProbeOptions::new(Protocol::Tls, vec![t.clone()], Lang::En);
        opts.timeout = Duration::from_secs(5);
        opts.starttls = starttls;
        probe(&t, &opts)
    }

    fn rules(r: &ScanReport) -> Vec<&str> {
        r.findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn mock_tls13_hybrid_with_certificate_chain() {
        let r = run_mock(modern(), None);
        let ep = &r.endpoints[0];
        assert!(ep.reachable && ep.pq_ready, "{ep:?}");
        assert_eq!(ep.negotiated_group.as_deref(), Some("X25519MLKEM768"));
        assert_eq!(ep.versions, ["TLS 1.3", "TLS 1.2"]);
        assert_eq!(ep.alpn.as_deref(), Some("h2"));
        assert_eq!(
            ep.signature_scheme.as_deref(),
            Some("ecdsa_secp256r1_sha256")
        );
        assert_eq!(ep.cipher_suites.len(), 3);
        assert_eq!(r.certificates.len(), 1, "{:?}", r.issues);
        assert!(r.issues.is_empty(), "{:?}", r.issues);
        let ids = rules(&r);
        assert!(ids.contains(&"tls.pq-kex"), "{ids:?}");
        for absent in [
            "tls.pq-not-preferred",
            "tls.no-pq-kex",
            "tls.no-aes256-suite",
            "tls.legacy-version",
            "tls.static-rsa",
        ] {
            assert!(!ids.contains(&absent), "{absent} in {ids:?}");
        }
        let pq = r
            .findings
            .iter()
            .find(|f| f.rule_id == "tls.pq-kex")
            .unwrap();
        assert_eq!(pq.status, QuantumStatus::Hybrid);
    }

    #[test]
    fn hybrid_share_sizes_follow_rfc10024() {
        assert_eq!(hybrid_share_len(X25519MLKEM768), Some(1216));
        assert_eq!(hybrid_share_len(SECP256R1MLKEM768), Some(1249));
        assert_eq!(hybrid_share_len(SECP384R1MLKEM1024), Some(1665));
        assert_eq!(hybrid_share_len(X25519), None);
    }

    #[test]
    fn mock_first_flight_with_a_real_size_hybrid_share() {
        let r = run_mock(modern(), None);
        let ep = &r.endpoints[0];
        assert_eq!(ep.hybrid_first_flight, Some(true), "{ep:?}");
        assert!(
            ep.client_hello_bytes.unwrap() > 1216,
            "the full share is on the wire"
        );
        assert!(ep.pq_ready);
        let pq = r
            .findings
            .iter()
            .find(|f| f.rule_id == "tls.pq-kex")
            .unwrap();
        assert!(
            pq.context["first_flight"].starts_with("verified: X25519MLKEM768"),
            "{:?}",
            pq.context
        );
        assert_eq!(
            ep.pq_verified,
            Some(true),
            "ML-KEM decapsulated, Finished checked"
        );
        assert!(!rules(&r).contains(&"tls.pq-first-flight-failed"));
        assert!(!rules(&r).contains(&"tls.pq-key-agreement-broken"));
    }

    #[test]
    fn mock_nist_curve_hybrids_verify_too() {
        for (group, name) in [
            (SECP256R1MLKEM768, "SecP256r1MLKEM768"),
            (SECP384R1MLKEM1024, "SecP384r1MLKEM1024"),
        ] {
            let r = run_mock(
                TlsPersona {
                    groups: vec![group, X25519],
                    ..modern()
                },
                None,
            );
            let ep = &r.endpoints[0];
            assert_eq!(ep.pq_verified, Some(true), "{name}: {ep:?}");
            let pq = r
                .findings
                .iter()
                .find(|f| f.rule_id == "tls.pq-kex")
                .unwrap();
            assert!(
                pq.context["first_flight"].contains(name),
                "{:?}",
                pq.context
            );
        }
    }

    #[test]
    fn mock_broken_hybrid_key_agreement_is_caught() {
        // The server names X25519MLKEM768 with a right-size share, which is all
        // a group-only check sees, but its secret does not match the client's.
        let r = run_mock(
            TlsPersona {
                broken_hybrid: true,
                ..modern()
            },
            None,
        );
        let ep = &r.endpoints[0];
        assert_eq!(ep.pq_verified, Some(false));
        assert_eq!(ep.hybrid_first_flight, Some(false));
        assert!(!ep.pq_ready, "post-quantum clients cannot connect");
        let f = r
            .findings
            .iter()
            .find(|f| f.rule_id == "tls.pq-key-agreement-broken")
            .expect("broken key agreement finding");
        assert!(f.status.needs_action());
        assert!(f.title.contains("record decryption failed"), "{}", f.title);
    }

    #[test]
    fn mock_wrong_finished_mac_is_caught() {
        let r = run_mock(
            TlsPersona {
                bad_finished: true,
                ..modern()
            },
            None,
        );
        let f = r
            .findings
            .iter()
            .find(|f| f.rule_id == "tls.pq-key-agreement-broken")
            .expect("Finished mismatch finding");
        assert!(f.title.contains("Finished"), "{}", f.title);
    }

    #[test]
    fn mock_middlebox_dropping_large_client_hellos() {
        // Passes the HelloRetryRequest test, breaks real post-quantum clients.
        let r = run_mock(
            TlsPersona {
                max_hello: Some(1024),
                ..modern()
            },
            None,
        );
        let ep = &r.endpoints[0];
        assert!(ep.reachable);
        assert_eq!(
            ep.pq_groups.first().map(String::as_str),
            Some("X25519MLKEM768")
        );
        assert_eq!(ep.hybrid_first_flight, Some(false));
        assert!(!ep.pq_ready, "a PQ client cannot connect");
        let f = r
            .findings
            .iter()
            .find(|f| f.rule_id == "tls.pq-first-flight-failed")
            .expect("first-flight finding");
        assert!(f.status.needs_action());
        assert_eq!(f.context["share"], "1216");
        assert!(f.title.contains("X25519MLKEM768"), "{}", f.title);
    }

    #[test]
    fn mock_group_list_names_each_group_once() {
        // The server prefers a PQ group that is not first in the probe's PQ list.
        let r = run_mock(
            TlsPersona {
                groups: vec![SECP256R1MLKEM768, X25519MLKEM768, X25519],
                ..modern()
            },
            None,
        );
        let ep = &r.endpoints[0];
        assert_eq!(ep.negotiated_group.as_deref(), Some("SecP256r1MLKEM768"));
        let mut unique = ep.groups.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), ep.groups.len(), "{:?}", ep.groups);
        assert_eq!(ep.groups[0], "SecP256r1MLKEM768");
    }

    #[test]
    fn mock_hello_retry_to_p256_reads_chain() {
        // The server only takes P-256: the handshake has to follow the HRR,
        // rebuild the transcript and decrypt with AES-128/ChaCha20.
        let r = run_mock(
            TlsPersona {
                groups: vec![0x0017],
                suites13: vec![0x1303, 0x1301],
                tls12: false,
                alpn: None,
                ..modern()
            },
            None,
        );
        let ep = &r.endpoints[0];
        assert_eq!(ep.negotiated_group.as_deref(), Some("secp256r1"));
        assert_eq!(ep.versions, ["TLS 1.3"]);
        assert!(!ep.pq_ready);
        assert_eq!(
            ep.negotiated_cipher.as_deref(),
            Some("TLS_CHACHA20_POLY1305_SHA256")
        );
        assert_eq!(r.certificates.len(), 1, "{:?}", r.issues);
        let ids = rules(&r);
        assert!(ids.contains(&"tls.no-pq-kex"), "{ids:?}");
        assert!(ids.contains(&"tls.no-aes256-suite"), "{ids:?}");
    }

    #[test]
    fn mock_pq_supported_but_not_preferred_and_drafts() {
        let r = run_mock(
            TlsPersona {
                groups: vec![X25519, X25519KYBER768_DRAFT, MLKEM768],
                ..modern()
            },
            None,
        );
        let ep = &r.endpoints[0];
        assert_eq!(ep.negotiated_group.as_deref(), Some("x25519"));
        assert!(ep.pq_ready);
        let ids = rules(&r);
        for want in ["tls.pq-kex", "tls.pq-not-preferred", "tls.pq-kex-draft"] {
            assert!(ids.contains(&want), "{want} missing from {ids:?}");
        }
        // Pure ML-KEM is not a hybrid.
        let pq = r
            .findings
            .iter()
            .find(|f| f.rule_id == "tls.pq-kex")
            .unwrap();
        assert_ne!(pq.status, QuantumStatus::Hybrid);

        // Only the Kyber draft: not post-quantum ready.
        let r = run_mock(
            TlsPersona {
                groups: vec![X25519KYBER768_DRAFT, X25519],
                ..modern()
            },
            None,
        );
        assert!(!r.endpoints[0].pq_ready);
        let ids = rules(&r);
        assert!(ids.contains(&"tls.pq-kex-draft"), "{ids:?}");
        assert!(ids.contains(&"tls.no-pq-kex"), "{ids:?}");
    }

    #[test]
    fn mock_legacy_tls12_tls10_static_rsa() {
        let r = run_mock(
            TlsPersona {
                tls13: false,
                tls12: true,
                tls10: true,
                static_rsa: true,
                cert: leaf(),
                alpn: Some("http/1.1"),
                ..Default::default()
            },
            None,
        );
        let ep = &r.endpoints[0];
        assert_eq!(ep.versions, ["TLS 1.2", "TLS 1.0"]);
        assert_eq!(ep.alpn.as_deref(), Some("http/1.1"));
        assert_eq!(ep.negotiated_group.as_deref(), Some("x25519"));
        assert_eq!(r.certificates.len(), 1);
        let ids = rules(&r);
        for want in ["tls.no-tls13", "tls.legacy-version", "tls.static-rsa"] {
            assert!(ids.contains(&want), "{want} missing from {ids:?}");
        }
        assert!(r.issues.is_empty(), "{:?}", r.issues);
    }

    #[test]
    fn mock_smtp_starttls() {
        let r = run_mock(
            TlsPersona {
                smtp_starttls: true,
                ..modern()
            },
            Some(StartTls::Smtp),
        );
        let ep = &r.endpoints[0];
        assert_eq!(ep.starttls.as_deref(), Some("smtp"));
        assert!(ep.pq_ready);
        assert_eq!(r.certificates.len(), 1, "{:?}", r.issues);
        assert!(r.scan.targets[0].starts_with("smtp://"));

        // Without the STARTTLS preamble the plaintext server is unreachable as TLS.
        let r = run_mock(
            TlsPersona {
                smtp_starttls: true,
                ..modern()
            },
            None,
        );
        assert!(!r.endpoints[0].pq_ready);
    }

    #[test]
    fn mock_unreachable_endpoint_reports_issue() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let t = Target {
            host: "127.0.0.1".into(),
            port,
        };
        let opts = ProbeOptions::new(Protocol::Tls, vec![t.clone()], Lang::Tr);
        let r = probe(&t, &opts);
        assert!(!r.endpoints[0].reachable);
        assert!(r.endpoints[0].error.is_some());
        assert_eq!(r.issues.len(), 1);
        assert!(
            r.issues[0]
                .message
                .starts_with(&tr(Lang::Tr, "probe.connection-failed"))
        );
    }

    #[test]
    fn parses_alert() {
        let r = parse_response(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
        assert_eq!(r.alert, Some((2, 40)));
    }
}
