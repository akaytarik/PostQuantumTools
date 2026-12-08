//! TLS probe. Detects hybrid post-quantum key exchange without implementing ML-KEM:
//! a TLS 1.3 ClientHello that offers groups but sends *no* key share forces the
//! server to answer with a HelloRetryRequest naming the group it wants (RFC 8446 §4.1.4).

use super::{ProbeOptions, Target, net_finding};
use crate::kb::tls::{self as ktls, Kex};
use crate::model::{EndpointAsset, Operation, Primitive, QuantumStatus, ScanIssue, ScanReport};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const X25519MLKEM768: u16 = 0x11ec;
pub const SECP256R1MLKEM768: u16 = 0x11eb;
pub const SECP384R1MLKEM1024: u16 = 0x11ed;
pub const X25519KYBER768_DRAFT: u16 = 0x6399;
const PQ_GROUPS: &[u16] = &[
    X25519MLKEM768,
    SECP256R1MLKEM768,
    SECP384R1MLKEM1024,
    X25519KYBER768_DRAFT,
];
const CLASSICAL_GROUPS: &[u16] = &[0x001d, 0x0017, 0x0018, 0x0019, 0x001e, 0x0100, 0x0101];

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

const TLS13_SUITES: &[u16] = &[0x1301, 0x1302, 0x1303];
const TLS12_SUITES: &[u16] = &[
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0x009e, 0x009f,
    0x0033, 0x0039, 0x009c, 0x009d, 0x002f, 0x0035, 0xc012, 0x000a,
];
const STATIC_RSA_SUITES: &[u16] = &[0x009c, 0x009d, 0x003c, 0x003d, 0x002f, 0x0035, 0x000a];
const SIG_ALGS: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808, 0x0904,
    0x0905, 0x0906, 0x0203, 0x0201,
];

fn pseudo_random(len: usize) -> Vec<u8> {
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut out = Vec::with_capacity(len);
    let mut ctr = 0u32;
    while out.len() < len {
        let mut h = Sha256::new();
        h.update(seed.to_le_bytes());
        h.update(ctr.to_le_bytes());
        h.update(std::process::id().to_le_bytes());
        out.extend_from_slice(&h.finalize());
        ctr += 1;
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
#[derive(Debug, Clone)]
pub struct Hello<'a> {
    /// `legacy_version` (0x0303 for TLS 1.2/1.3 hellos).
    pub version: u16,
    /// TLS 1.3 `supported_versions`; empty = no extension (TLS ≤ 1.2 hello).
    pub versions: &'a [u16],
    pub suites: &'a [u16],
    pub groups: &'a [u16],
    /// Groups to send key shares for (only X25519 supported; others are skipped).
    pub key_shares: &'a [u16],
    pub sni: Option<&'a str>,
}

/// Serialises a ClientHello record.
pub fn client_hello(h: &Hello<'_>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(u16b(h.version));
    body.extend(pseudo_random(32));
    body.push(32);
    body.extend(pseudo_random(32));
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
    ext(&mut exts, 0x0017, &[]); // extended_master_secret
    ext(&mut exts, 0xff01, &[0]); // renegotiation_info
    if !h.versions.is_empty() {
        let mut v = vec![(h.versions.len() * 2) as u8];
        for x in h.versions {
            v.extend(u16b(*x));
        }
        ext(&mut exts, 0x002b, &v);
        ext(&mut exts, 0x002d, &[1, 1]); // psk_key_exchange_modes: psk_dhe_ke
        let mut shares = Vec::new();
        for &grp in h.key_shares {
            if grp == 0x001d {
                shares.extend(u16b(grp));
                shares.extend(u16b(32));
                shares.extend(pseudo_random(32));
            }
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
                r.alert = Some((body[0], body[1]));
                break;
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
            // ServerKeyExchange: ECDHE named_curve
            0x0c if m.len() >= 3 && m[0] == 0x03 => {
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
            0x0033 if b.len() >= 2 => r.group = Some(u16::from_be_bytes([b[0], b[1]])),
            _ => {}
        }
        p += 4 + len;
    }
}

/// Sends one ClientHello and parses the reply.
pub fn exchange(
    t: &Target,
    timeout: Duration,
    hello: &Hello<'_>,
) -> std::io::Result<ServerResponse> {
    let mut s = t.connect(timeout)?;
    s.write_all(&client_hello(hello))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16384];
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if flight_complete(&buf) || buf.len() > 256 * 1024 {
                    break;
                }
            }
            Err(e) if buf.is_empty() => return Err(e),
            Err(_) => break,
        }
        if std::time::Instant::now() > deadline {
            break;
        }
    }
    Ok(parse_response(&buf))
}

/// True once we have seen an alert, an HRR / TLS 1.3 ServerHello, or ServerHelloDone.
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

/// Probes one TLS endpoint.
pub fn probe(t: &Target, opts: &ProbeOptions) -> ScanReport {
    let mut report = ScanReport::new();
    let endpoint = t.display();
    report.scan.targets.push(format!("tls://{endpoint}"));
    let lang = opts.lang;
    let sni = opts.sni.as_deref().or(Some(t.host.as_str()));
    let timeout = opts.timeout;
    let mut ep = EndpointAsset {
        id: format!("tls:{endpoint}"),
        host: t.host.clone(),
        port: t.port,
        protocol: "tls".into(),
        ..Default::default()
    };
    let mut all_groups: Vec<u16> = PQ_GROUPS.to_vec();
    all_groups.extend_from_slice(CLASSICAL_GROUPS);
    let suites13: Vec<u16> = TLS13_SUITES.iter().chain(TLS12_SUITES).copied().collect();

    // 1. Which group does the server pick when everything is offered?
    let first = exchange(
        t,
        timeout,
        &Hello {
            version: 0x0303,
            versions: &[0x0304, 0x0303],
            suites: &suites13,
            groups: &all_groups,
            key_shares: &[],
            sni,
        },
    );
    let first = match first {
        Ok(r) => r,
        Err(e) => {
            ep.error = Some(e.to_string());
            report.issues.push(ScanIssue {
                target: endpoint.clone(),
                message: format!("connection failed: {e}"),
            });
            report.endpoints.push(ep);
            return report;
        }
    };
    ep.reachable = true;
    let mut tls13 = first.version == 0x0304;
    let mut preferred = first.group.filter(|_| first.retry || tls13);
    if !first.hello && first.alert.is_some() {
        // Some servers reject an empty key_share; retry with an X25519 share.
        if let Ok(r) = exchange(
            t,
            timeout,
            &Hello {
                version: 0x0303,
                versions: &[0x0304, 0x0303],
                suites: &suites13,
                groups: &all_groups,
                key_shares: &[0x001d],
                sni,
            },
        ) {
            tls13 = r.version == 0x0304;
            if tls13 {
                preferred = r.group;
                ep.negotiated_cipher = ktls::suite_name(r.cipher).map(String::from);
            }
        }
    } else if first.hello {
        ep.negotiated_cipher = ktls::suite_name(first.cipher).map(String::from);
    }
    // 2. Does it accept a hybrid group at all?
    let mut pq_supported: Vec<u16> = Vec::new();
    if tls13 {
        if let Some(g) = preferred.filter(|g| PQ_GROUPS.contains(g)) {
            pq_supported.push(g);
        }
        for &g in &[X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024] {
            if pq_supported.contains(&g) {
                continue;
            }
            if let Ok(r) = exchange(
                t,
                timeout,
                &Hello {
                    version: 0x0303,
                    versions: &[0x0304],
                    suites: TLS13_SUITES,
                    groups: &[g],
                    key_shares: &[],
                    sni,
                },
            ) && r.retry
                && r.group == Some(g)
            {
                pq_supported.push(g);
            }
        }
    }
    // 3. TLS 1.2 (certificates, ECDHE group), 1.1, 1.0, static RSA.
    let mut versions = Vec::new();
    if tls13 {
        versions.push("TLS 1.3".to_string());
    }
    let mut certs: Vec<Vec<u8>> = Vec::new();
    let classical: &[u16] = &[0x001d, 0x0017, 0x0018, 0x0019];
    if let Ok(r) = exchange(
        t,
        timeout,
        &Hello {
            version: 0x0303,
            versions: &[],
            suites: TLS12_SUITES,
            groups: classical,
            key_shares: &[],
            sni,
        },
    ) && r.hello
        && r.version == 0x0303
    {
        versions.push("TLS 1.2".into());
        certs = r.certificates.clone();
        if !tls13 {
            preferred = r.group;
            ep.negotiated_cipher = ktls::suite_name(r.cipher).map(String::from);
        }
    }
    for (v, name) in [(0x0302u16, "TLS 1.1"), (0x0301u16, "TLS 1.0")] {
        if let Ok(r) = exchange(
            t,
            timeout,
            &Hello {
                version: v,
                versions: &[],
                suites: TLS12_SUITES,
                groups: classical,
                key_shares: &[],
                sni,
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
    let static_rsa = exchange(
        t,
        timeout,
        &Hello {
            version: 0x0303,
            versions: &[],
            suites: STATIC_RSA_SUITES,
            groups: classical,
            key_shares: &[],
            sni,
        },
    )
    .ok()
    .filter(|r| {
        r.hello && ktls::suite_name(r.cipher).is_some_and(|n| ktls::parse_suite(n).kex == Kex::Rsa)
    });

    ep.versions = versions.clone();
    ep.negotiated_version = versions.first().cloned();
    ep.negotiated_group = preferred.map(group_name);
    ep.pq_groups = pq_supported.iter().map(|g| group_name(*g)).collect();
    ep.groups = preferred
        .into_iter()
        .chain(pq_supported.iter().copied())
        .map(group_name)
        .collect();
    ep.groups.dedup();
    ep.pq_ready = !pq_supported.is_empty();

    // --- findings ---
    let f = &mut report.findings;
    if let Some(&g) = pq_supported.first() {
        let (a, p) = group_alg(g);
        let pref_pq = preferred.is_some_and(|x| PQ_GROUPS.contains(&x));
        f.push(net_finding(
            "tls.pq-kex",
            &endpoint,
            a,
            p,
            Operation::Negotiation,
            Some(QuantumStatus::Hybrid),
            Some(Primitive::Kem),
            &[
                ("group", group_name(g)),
                ("pq_groups", ep.pq_groups.join(", ")),
                (
                    "detail",
                    if pref_pq {
                        "preferred".into()
                    } else {
                        "supported, not preferred".into()
                    },
                ),
            ],
            lang,
        ));
    } else {
        let g = preferred.unwrap_or(0x001d);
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
    // Certificates (leaf first).
    for (i, der) in certs.iter().enumerate() {
        let out = crate::scan::keys::certificate_findings(der, "tls", &endpoint, lang);
        for mut finding in out.findings {
            finding.category = crate::model::Category::Network;
            finding
                .context
                .insert("chain_position".into(), i.to_string());
            report.findings.push(finding);
        }
        for c in out.certificates {
            ep.certificates.push(c.id.clone());
            report.certificates.push(c);
        }
    }
    if tls13 && certs.is_empty() {
        report.issues.push(ScanIssue {
            target: endpoint.clone(),
            message: "TLS 1.3-only endpoint: certificate chain is encrypted and was not inspected"
                .into(),
        });
    }
    report.endpoints.push(ep);
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_roundtrip_shape() {
        let h = client_hello(&Hello {
            version: 0x0303,
            versions: &[0x0304],
            suites: TLS13_SUITES,
            groups: &[X25519MLKEM768],
            key_shares: &[],
            sni: Some("example.com"),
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

    #[test]
    fn parses_alert() {
        let r = parse_response(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
        assert_eq!(r.alert, Some((2, 40)));
    }
}
