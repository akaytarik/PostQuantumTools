//! Offline test servers on localhost: a scriptable TLS server (HelloRetryRequest,
//! a real TLS 1.3 handshake up to Finished with X25519, P-256, P-384 or an
//! RFC 10024 hybrid share (real ML-KEM encapsulation), TLS 1.2/1.1/1.0 hellos, static
//! RSA, SMTP STARTTLS) and an SSH server that sends a banner, optional
//! IGNORE/DEBUG packets, its KEXINIT and an ECDH reply with a host key.

use super::tls::{HRR_RANDOM, random_bytes};
use super::tls13::{
    KeyShare, finished_mac, handshake_keys, handshake_secrets, hybrid_server_share,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;

/// Behaviour of the mock TLS server.
#[derive(Clone, Default)]
pub struct TlsPersona {
    /// Accept TLS 1.3 (`supported_versions`).
    pub tls13: bool,
    /// TLS 1.3 groups in server preference order.
    pub groups: Vec<u16>,
    /// TLS 1.3 cipher suites in server preference order.
    pub suites13: Vec<u16>,
    pub tls12: bool,
    pub tls11: bool,
    pub tls10: bool,
    /// Accept static RSA key exchange suites.
    pub static_rsa: bool,
    /// Leaf certificate (DER).
    pub cert: Vec<u8>,
    pub alpn: Option<&'static str>,
    /// Speak SMTP and wait for STARTTLS first.
    pub smtp_starttls: bool,
    /// Behave like a broken middlebox: drop the connection when a ClientHello
    /// is larger than this many bytes (large post-quantum key shares).
    pub max_hello: Option<usize>,
    /// Answer hybrid key shares with a right-size share but a secret the
    /// client cannot derive (a broken ML-KEM implementation).
    pub broken_hybrid: bool,
    /// Send a wrong Finished MAC.
    pub bad_finished: bool,
}

/// Starts a server on 127.0.0.1; each connection is handled on its own thread.
fn serve(handler: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind localhost");
    let addr = l.local_addr().expect("local address");
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let h = Arc::clone(&handler);
            std::thread::spawn(move || h(s));
        }
    });
    addr
}

pub fn serve_tls(p: TlsPersona) -> SocketAddr {
    serve(move |s| {
        let _ = tls_session(&p, s);
    })
}

// ------------------------------------------------------------------ TLS

#[derive(Default, Debug)]
struct ClientHello {
    version: u16,
    session_id: Vec<u8>,
    suites: Vec<u16>,
    versions: Vec<u16>,
    groups: Vec<u16>,
    shares: Vec<(u16, Vec<u8>)>,
    alpn: Vec<String>,
}

fn u16s(b: &[u8]) -> Vec<u16> {
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect()
}

fn parse_client_hello(msg: &[u8]) -> Option<ClientHello> {
    let b = msg.get(4..)?;
    let mut ch = ClientHello {
        version: u16::from_be_bytes([b[0], b[1]]),
        ..Default::default()
    };
    let mut p = 34;
    let sl = *b.get(p)? as usize;
    ch.session_id = b.get(p + 1..p + 1 + sl)?.to_vec();
    p += 1 + sl;
    let cl = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    ch.suites = u16s(b.get(p + 2..p + 2 + cl)?);
    p += 2 + cl;
    p += 1 + *b.get(p)? as usize;
    let el = u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]) as usize;
    p += 2;
    let end = p + el;
    while p + 4 <= end {
        let t = u16::from_be_bytes([b[p], b[p + 1]]);
        let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        let v = b.get(p + 4..p + 4 + l)?;
        match t {
            0x002b => ch.versions = u16s(&v[1..]),
            0x000a => ch.groups = u16s(&v[2..]),
            0x0033 => {
                let mut q = 2;
                while q + 4 <= v.len() {
                    let g = u16::from_be_bytes([v[q], v[q + 1]]);
                    let kl = u16::from_be_bytes([v[q + 2], v[q + 3]]) as usize;
                    ch.shares.push((g, v[q + 4..q + 4 + kl].to_vec()));
                    q += 4 + kl;
                }
            }
            0x0010 => {
                let mut q = 2;
                while q < v.len() {
                    let n = v[q] as usize;
                    ch.alpn
                        .push(String::from_utf8_lossy(&v[q + 1..q + 1 + n]).into_owned());
                    q += 1 + n;
                }
            }
            _ => {}
        }
        p += 4 + l;
    }
    Some(ch)
}

fn read_handshake_message(s: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    loop {
        let mut h = [0u8; 5];
        s.read_exact(&mut h)?;
        let mut body = vec![0u8; u16::from_be_bytes([h[3], h[4]]) as usize];
        s.read_exact(&mut body)?;
        if h[0] != 0x16 {
            continue;
        }
        buf.extend(body);
        if buf.len() >= 4 {
            let len = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]) as usize;
            if buf.len() >= 4 + len {
                buf.truncate(4 + len);
                return Ok(buf);
            }
        }
    }
}

fn record(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut r = vec![typ, 0x03, 0x03];
    r.extend((body.len() as u16).to_be_bytes());
    r.extend_from_slice(body);
    r
}

fn handshake_msg(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![typ];
    m.extend(&(body.len() as u32).to_be_bytes()[1..]);
    m.extend_from_slice(body);
    m
}

fn alert(s: &mut TcpStream, desc: u8) {
    let _ = s.write_all(&record(0x15, &[2, desc]));
}

fn server_hello(
    version: u16,
    random: &[u8],
    session_id: &[u8],
    suite: u16,
    exts: &[u8],
) -> Vec<u8> {
    let mut b = version.to_be_bytes().to_vec();
    b.extend_from_slice(random);
    b.push(session_id.len() as u8);
    b.extend_from_slice(session_id);
    b.extend(suite.to_be_bytes());
    b.push(0);
    b.extend((exts.len() as u16).to_be_bytes());
    b.extend_from_slice(exts);
    handshake_msg(2, &b)
}

fn ext(t: u16, v: &[u8]) -> Vec<u8> {
    let mut e = t.to_be_bytes().to_vec();
    e.extend((v.len() as u16).to_be_bytes());
    e.extend_from_slice(v);
    e
}

fn alpn_ext(p: &TlsPersona, ch: &ClientHello) -> Vec<u8> {
    match p.alpn.filter(|a| ch.alpn.iter().any(|x| x == a)) {
        Some(a) => {
            let mut v = ((a.len() + 1) as u16).to_be_bytes().to_vec();
            v.push(a.len() as u8);
            v.extend_from_slice(a.as_bytes());
            ext(0x0010, &v)
        }
        None => Vec::new(),
    }
}

fn smtp_preamble(s: &mut TcpStream) -> std::io::Result<()> {
    s.write_all(b"220 mock ESMTP\r\n")?;
    let mut r = BufReader::new(s.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    s.write_all(b"250-mock\r\n250 STARTTLS\r\n")?;
    line.clear();
    r.read_line(&mut line)?;
    if !line.starts_with("STARTTLS") {
        return Err(std::io::Error::other("expected STARTTLS"));
    }
    s.write_all(b"220 ready\r\n")
}

/// (client, server) key share sizes of the standard hybrid groups.
fn hybrid_share_sizes(group: u16) -> Option<(usize, usize)> {
    match group {
        0x11ec => Some((1184 + 32, 1088 + 32)),
        0x11eb => Some((65 + 1184, 65 + 1088)),
        0x11ed => Some((97 + 1568, 97 + 1568)),
        _ => None,
    }
}

fn tls_session(p: &TlsPersona, mut s: TcpStream) -> std::io::Result<()> {
    if p.smtp_starttls {
        smtp_preamble(&mut s)?;
    }
    let mut transcript: Vec<u8> = Vec::new();
    loop {
        let msg = read_handshake_message(&mut s)?;
        if p.max_hello.is_some_and(|max| msg.len() > max) {
            return Ok(());
        }
        let ch = parse_client_hello(&msg).ok_or_else(|| std::io::Error::other("bad hello"))?;
        if p.tls13 && ch.versions.contains(&0x0304) {
            let Some(&suite) = p.suites13.iter().find(|x| ch.suites.contains(x)) else {
                alert(&mut s, 40);
                return Ok(());
            };
            let Some(&group) = p.groups.iter().find(|g| ch.groups.contains(g)) else {
                alert(&mut s, 40);
                return Ok(());
            };
            let share = ch.shares.iter().find(|(g, _)| *g == group);
            let Some((_, client_pub)) = share else {
                // HelloRetryRequest naming the group the server wants.
                let exts = [
                    ext(0x002b, &[0x03, 0x04]),
                    ext(0x0033, &group.to_be_bytes()),
                ]
                .concat();
                let hrr = server_hello(0x0303, &HRR_RANDOM, &ch.session_id, suite, &exts);
                s.write_all(&record(0x16, &hrr))?;
                let h = super::tls13::Hash::for_suite(suite).expect("TLS 1.3 suite");
                let mut t = vec![254, 0, 0, h.output_len() as u8];
                t.extend(h.digest(&msg));
                t.extend(&hrr);
                transcript = t;
                continue;
            };
            transcript.extend(&msg);
            let (public, shared) = if hybrid_share_sizes(group).is_some() {
                // Hybrid groups: encapsulate to the client's ML-KEM key.
                let Some((public, shared)) = hybrid_server_share(group, client_pub) else {
                    alert(&mut s, 47);
                    return Ok(());
                };
                if p.broken_hybrid {
                    // A buggy implementation: right-size share, wrong secret.
                    (vec![0x5a; public.len()], random_bytes(shared.len()))
                } else {
                    (public, shared)
                }
            } else {
                let ks = KeyShare::new(group).ok_or_else(|| std::io::Error::other("group"))?;
                let shared = ks
                    .shared(client_pub)
                    .ok_or_else(|| std::io::Error::other("share"))?;
                (ks.public(), shared)
            };
            let mut ks_ext = group.to_be_bytes().to_vec();
            ks_ext.extend((public.len() as u16).to_be_bytes());
            ks_ext.extend(public);
            let exts = [ext(0x002b, &[0x03, 0x04]), ext(0x0033, &ks_ext)].concat();
            let sh = server_hello(0x0303, &[0x42; 32], &ch.session_id, suite, &exts);
            transcript.extend(&sh);
            let (_, mut keys) = handshake_keys(suite, &shared, &transcript).expect("TLS 1.3 suite");
            let (hash, _, secret) =
                handshake_secrets(suite, &shared, &transcript).expect("TLS 1.3 suite");
            s.write_all(&record(0x16, &sh))?;
            s.write_all(&record(0x14, &[1]))?;
            let ee = alpn_ext(p, &ch);
            let mut ee_body = (ee.len() as u16).to_be_bytes().to_vec();
            ee_body.extend(ee);
            let mut entry = (p.cert.len() as u32).to_be_bytes()[1..].to_vec();
            entry.extend(&p.cert);
            entry.extend([0, 0]);
            let mut cert_body = vec![0];
            cert_body.extend(&(entry.len() as u32).to_be_bytes()[1..]);
            cert_body.extend(entry);
            let mut cv = vec![0x04, 0x03, 0x00, 0x04];
            cv.extend([0xaa; 4]);
            let (ee_msg, cert_msg, cv_msg) = (
                handshake_msg(8, &ee_body),
                handshake_msg(11, &cert_body),
                handshake_msg(15, &cv),
            );
            for m in [&ee_msg, &cert_msg, &cv_msg] {
                transcript.extend(m);
            }
            let mut fin = finished_mac(hash, &secret, &transcript);
            if p.bad_finished {
                fin[0] ^= 1;
            }
            // EncryptedExtensions and Certificate in one record, the rest separately.
            s.write_all(&keys.seal(0x16, &[ee_msg, cert_msg].concat()))?;
            s.write_all(&keys.seal(0x16, &cv_msg))?;
            s.write_all(&keys.seal(0x16, &handshake_msg(20, &fin)))?;
            // Hold the connection until the client goes away.
            let mut sink = [0u8; 64];
            while s.read(&mut sink).is_ok_and(|n| n > 0) {}
            return Ok(());
        }
        // TLS 1.2 and older.
        let accepted = match ch.version {
            0x0303 => p.tls12,
            0x0302 => p.tls11,
            0x0301 => p.tls10,
            _ => false,
        };
        if !accepted {
            alert(&mut s, 70);
            return Ok(());
        }
        let ecdhe = [0xc02f, 0xc02b, 0xc030, 0xc02c, 0xc013, 0xc009];
        let rsa = [0x009c, 0x009d, 0x002f, 0x0035];
        let suite = ch
            .suites
            .iter()
            .copied()
            .find(|c| ecdhe.contains(c) || (p.static_rsa && rsa.contains(c)));
        let Some(suite) = suite else {
            alert(&mut s, 40);
            return Ok(());
        };
        let sh = server_hello(ch.version, &[0x24; 32], &[], suite, &alpn_ext(p, &ch));
        let mut list = (p.cert.len() as u32).to_be_bytes()[1..].to_vec();
        list.extend(&p.cert);
        let mut cert = (list.len() as u32).to_be_bytes()[1..].to_vec();
        cert.extend(list);
        let mut flight = [sh, handshake_msg(11, &cert)].concat();
        if ecdhe.contains(&suite) {
            let mut ske = vec![0x03, 0x00, 0x1d, 32];
            ske.extend([0x11; 32]);
            ske.extend([0x04, 0x01, 0x00, 0x02, 0xbb, 0xbb]);
            flight.extend(handshake_msg(12, &ske));
        }
        flight.extend(handshake_msg(14, &[]));
        s.write_all(&record(0x16, &flight))?;
        return Ok(());
    }
}

// ------------------------------------------------------------------ SSH

/// Behaviour of the mock SSH server.
#[derive(Clone, Default)]
pub struct SshPersona {
    pub banner: &'static str,
    /// Lines sent before the banner (allowed by RFC 4253 §4.2).
    pub pre_banner: Vec<&'static str>,
    /// Send SSH_MSG_IGNORE and SSH_MSG_DEBUG before KEXINIT.
    pub noise: bool,
    pub kex: &'static str,
    pub host_keys: &'static str,
    pub ciphers_c2s: &'static str,
    pub ciphers_s2c: &'static str,
    pub macs_c2s: &'static str,
    pub macs_s2c: &'static str,
    /// Host key blob sent in the key exchange reply (empty: close after KEXINIT).
    pub host_key_blob: Vec<u8>,
}

fn name_list(v: &str) -> Vec<u8> {
    let mut b = (v.len() as u32).to_be_bytes().to_vec();
    b.extend(v.as_bytes());
    b
}

pub fn ssh_packet(payload: &[u8]) -> Vec<u8> {
    super::ssh::packet(payload)
}

pub fn kexinit_payload(p: &SshPersona) -> Vec<u8> {
    let mut k = vec![20];
    k.extend([7u8; 16]);
    for l in [
        p.kex,
        p.host_keys,
        p.ciphers_c2s,
        p.ciphers_s2c,
        p.macs_c2s,
        p.macs_s2c,
        "none",
        "none",
        "",
        "",
    ] {
        k.extend(name_list(l));
    }
    k.extend([0, 0, 0, 0, 0]);
    k
}

pub fn serve_ssh(p: SshPersona) -> SocketAddr {
    serve(move |s| {
        let _ = ssh_session(&p, s);
    })
}

fn ssh_session(p: &SshPersona, mut s: TcpStream) -> std::io::Result<()> {
    for l in &p.pre_banner {
        s.write_all(format!("{l}\r\n").as_bytes())?;
    }
    s.write_all(format!("{}\r\n", p.banner).as_bytes())?;
    if p.noise {
        let mut ignore = vec![2];
        ignore.extend(name_list("padding"));
        s.write_all(&ssh_packet(&ignore))?;
        let mut debug = vec![4, 0];
        debug.extend(name_list("hello"));
        debug.extend(name_list(""));
        s.write_all(&ssh_packet(&debug))?;
    }
    s.write_all(&ssh_packet(&kexinit_payload(p)))?;
    if p.host_key_blob.is_empty() {
        return Ok(());
    }
    // Client banner, KEXINIT and its ECDH/KEM init; then the reply with the host key.
    let mut r = BufReader::new(s.try_clone()?);
    let mut line = String::new();
    r.read_line(&mut line)?;
    for _ in 0..2 {
        let mut h = [0u8; 4];
        r.read_exact(&mut h)?;
        let mut rest = vec![0u8; u32::from_be_bytes(h) as usize];
        r.read_exact(&mut rest)?;
    }
    let mut reply = vec![31];
    reply.extend(name_list_bytes(&p.host_key_blob));
    reply.extend(name_list_bytes(&[9; 32]));
    reply.extend(name_list_bytes(&[8; 64]));
    s.write_all(&ssh_packet(&reply))?;
    let mut sink = [0u8; 64];
    while s.read(&mut sink).is_ok_and(|n| n > 0) {}
    Ok(())
}

fn name_list_bytes(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}
