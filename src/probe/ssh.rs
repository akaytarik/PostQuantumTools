//! SSH probe: reads the server banner and its KEXINIT (sent unencrypted before
//! key exchange), then runs the first half of an (EC)DH key exchange to read the
//! server's host key blob from its reply (RSA modulus size). No session keys
//! are derived and nothing is authenticated.

use super::tls13::KeyShare;
use super::{ProbeOptions, Target, net_finding, net_finding_with_bits};
use crate::i18n::{t as tr, tf};
use crate::kb::ssh::{self, SshKind};
use crate::model::{
    AlgorithmRef, EndpointAsset, Operation, Primitive, QuantumStatus, ScanIssue, ScanReport,
};
use std::io::{BufRead, BufReader, Read, Write};

const MSG_DISCONNECT: u8 = 1;
const MSG_IGNORE: u8 = 2;
const MSG_UNIMPLEMENTED: u8 = 3;
const MSG_DEBUG: u8 = 4;
const MSG_KEXINIT: u8 = 20;
const MSG_KEX_ECDH_INIT: u8 = 30;
const MSG_KEX_ECDH_REPLY: u8 = 31;
/// Server side of OpenSSH's strict key exchange (Terrapin countermeasure).
pub const STRICT_KEX_SERVER: &str = "kex-strict-s-v00@openssh.com";
/// Key exchanges the probe can start (TLS named-group code of the curve).
const ECDH_KEX: &[(&str, u16)] = &[
    ("curve25519-sha256", 0x001d),
    ("curve25519-sha256@libssh.org", 0x001d),
    ("ecdh-sha2-nistp256", 0x0017),
    ("ecdh-sha2-nistp384", 0x0018),
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
    pub ciphers_c2s: Vec<String>,
    pub ciphers_s2c: Vec<String>,
    pub macs_c2s: Vec<String>,
    pub macs_s2c: Vec<String>,
    /// Ciphers offered in either direction (client-to-server first).
    pub ciphers: Vec<String>,
    /// MACs offered in either direction (client-to-server first).
    pub macs: Vec<String>,
    /// The ten raw name-lists, in wire order.
    pub lists: Vec<String>,
}

impl KexInit {
    /// Server announces strict key exchange (CVE-2023-48795 countermeasure).
    pub fn strict_kex(&self) -> bool {
        self.kex.iter().any(|k| k == STRICT_KEX_SERVER)
    }

    /// Modes the Terrapin prefix-truncation attack works against:
    /// ChaCha20-Poly1305 and CBC ciphers with Encrypt-then-MAC in the same direction.
    pub fn terrapin_modes(&self) -> Vec<String> {
        let mut out = Vec::new();
        for c in &self.ciphers {
            if c.as_str() == "chacha20-poly1305@openssh.com" && !out.contains(c) {
                out.push(c.clone());
            }
        }
        for (cs, ms) in [
            (&self.ciphers_c2s, &self.macs_c2s),
            (&self.ciphers_s2c, &self.macs_s2c),
        ] {
            let cbc = cs.iter().find(|c| c.contains("-cbc"));
            let etm = ms.iter().find(|m| m.ends_with("-etm@openssh.com"));
            if let (Some(c), Some(m)) = (cbc, etm) {
                let mode = format!("{c} + {m}");
                if !out.contains(&mode) {
                    out.push(mode);
                }
            }
        }
        out
    }
}

fn union(a: &[String], b: &[String]) -> Vec<String> {
    let mut out = a.to_vec();
    for x in b {
        if !out.contains(x) {
            out.push(x.clone());
        }
    }
    out
}

/// Parses an SSH_MSG_KEXINIT payload (starting with the message number 20).
pub fn parse_kexinit(payload: &[u8]) -> Option<KexInit> {
    if payload.first() != Some(&MSG_KEXINIT) || payload.len() < 17 {
        return None;
    }
    let mut p = 17usize;
    let mut raw = Vec::with_capacity(10);
    for _ in 0..10 {
        let start = p.checked_add(4)?;
        let len = u32::from_be_bytes(payload.get(p..start)?.try_into().ok()?) as usize;
        let end = start.checked_add(len)?;
        raw.push(std::str::from_utf8(payload.get(start..end)?).ok()?);
        p = end;
    }
    let lists: Vec<Vec<String>> = raw
        .iter()
        .map(|s| {
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(String::from)
                .collect()
        })
        .collect();
    Some(KexInit {
        kex: lists[0].clone(),
        host_keys: lists[1].clone(),
        ciphers_c2s: lists[2].clone(),
        ciphers_s2c: lists[3].clone(),
        macs_c2s: lists[4].clone(),
        macs_s2c: lists[5].clone(),
        ciphers: union(&lists[2], &lists[3]),
        macs: union(&lists[4], &lists[5]),
        lists: raw.iter().map(|s| s.to_string()).collect(),
    })
}

fn invalid(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string())
}

/// Reads one unencrypted binary packet and returns its payload.
fn read_packet(r: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let pad = hdr[4] as usize;
    let payload_len = len
        .checked_sub(1)
        .and_then(|n| n.checked_sub(pad))
        .filter(|_| (5..=256 * 1024).contains(&len))
        .ok_or_else(|| invalid("invalid SSH packet"))?;
    let mut rest = vec![0u8; len - 1];
    r.read_exact(&mut rest)?;
    rest.truncate(payload_len);
    Ok(rest)
}

/// Reads the next packet that is not SSH_MSG_IGNORE, DEBUG or UNIMPLEMENTED
/// (servers may send those at any time, also before KEXINIT).
fn read_message(r: &mut impl Read) -> std::io::Result<Vec<u8>> {
    for _ in 0..64 {
        let p = read_packet(r)?;
        match p.first() {
            Some(&MSG_IGNORE | &MSG_DEBUG | &MSG_UNIMPLEMENTED) => continue,
            Some(&MSG_DISCONNECT) => return Err(invalid("server sent SSH_MSG_DISCONNECT")),
            Some(_) => return Ok(p),
            None => return Err(invalid("empty SSH packet")),
        }
    }
    Err(invalid("too many SSH_MSG_IGNORE/DEBUG packets"))
}

/// Frames an unencrypted binary packet (block size 8, at least 4 bytes padding).
pub fn packet(payload: &[u8]) -> Vec<u8> {
    let mut pad = 8 - (payload.len() + 5) % 8;
    if pad < 4 {
        pad += 8;
    }
    let mut p = ((payload.len() + pad + 1) as u32).to_be_bytes().to_vec();
    p.push(pad as u8);
    p.extend_from_slice(payload);
    p.extend(super::tls::random_bytes(pad));
    p
}

fn put_string(out: &mut Vec<u8>, b: &[u8]) {
    out.extend((b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn get_string(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let end = 4usize.checked_add(n)?;
    Some((b.get(4..end)?, &b[end..]))
}

/// Host key algorithms in the order the probe asks for them: RSA first when
/// offered (its modulus size is what matters), otherwise the server's order.
fn host_key_preference(server: &[String]) -> Vec<String> {
    let (mut rsa, other): (Vec<String>, Vec<String>) = server
        .iter()
        .cloned()
        .partition(|h| (h.starts_with("rsa-sha2-") || h == "ssh-rsa") && !h.contains("-cert-v01@"));
    rsa.extend(other);
    rsa
}

/// Sends KEXINIT and an ECDH init, and returns the host key blob from the reply.
/// `Ok(None)` when the server offers no key exchange the probe can start.
fn read_host_key<S: Read + Write>(
    w: &mut S,
    r: &mut impl Read,
    server: &KexInit,
) -> std::io::Result<Option<Vec<u8>>> {
    let Some(&(kex, group)) = ECDH_KEX
        .iter()
        .find(|(n, _)| server.kex.iter().any(|k| k == n))
    else {
        return Ok(None);
    };
    let share = KeyShare::new(group).ok_or_else(|| invalid("unsupported curve"))?;
    let mut ki = vec![MSG_KEXINIT];
    ki.extend(super::tls::random_bytes(16));
    put_string(&mut ki, kex.as_bytes());
    put_string(
        &mut ki,
        host_key_preference(&server.host_keys).join(",").as_bytes(),
    );
    // Echo the server's cipher/MAC/compression lists so negotiation succeeds.
    for l in &server.lists[2..10] {
        put_string(&mut ki, l.as_bytes());
    }
    ki.extend([0, 0, 0, 0, 0]);
    let mut init = vec![MSG_KEX_ECDH_INIT];
    put_string(&mut init, &share.public());
    w.write_all(&[packet(&ki), packet(&init)].concat())?;
    let reply = read_message(r)?;
    if reply.first() != Some(&MSG_KEX_ECDH_REPLY) {
        return Err(invalid("unexpected reply to SSH_MSG_KEX_ECDH_INIT"));
    }
    let (k_s, _) = get_string(&reply[1..]).ok_or_else(|| invalid("truncated host key"))?;
    Ok(Some(k_s.to_vec()))
}

struct Session {
    banner: String,
    kex: KexInit,
    host_key: Option<AlgorithmRef>,
    host_key_error: Option<String>,
}

fn session(t: &Target, opts: &ProbeOptions) -> std::io::Result<Session> {
    let mut s = t.connect(opts.timeout)?;
    s.write_all(format!("SSH-2.0-pqtools_{}\r\n", env!("CARGO_PKG_VERSION")).as_bytes())?;
    let mut r = BufReader::new(s.try_clone()?);
    let mut banner = String::new();
    // RFC 4253 §4.2: the server may send other lines before its version string.
    for _ in 0..20 {
        banner.clear();
        let n = (&mut r).take(1024).read_line(&mut banner)?;
        if n == 0 || (n == 1024 && !banner.ends_with('\n')) {
            return Err(invalid("invalid or oversized SSH banner"));
        }
        if banner.starts_with("SSH-") {
            break;
        }
    }
    if !banner.starts_with("SSH-") {
        return Err(invalid("not an SSH server"));
    }
    let payload = read_message(&mut r)?;
    let kex = parse_kexinit(&payload).ok_or_else(|| invalid("no KEXINIT"))?;
    let (host_key, host_key_error) = match read_host_key(&mut s, &mut r, &kex) {
        Ok(blob) => (blob.and_then(|b| crate::scan::keys::ssh_key_blob(&b)), None),
        Err(e) => (None, Some(e.to_string())),
    };
    Ok(Session {
        banner: banner.trim().to_string(),
        kex,
        host_key,
        host_key_error,
    })
}

/// Probes one SSH endpoint.
pub fn probe(t: &Target, opts: &ProbeOptions) -> ScanReport {
    let mut report = ScanReport::new();
    let endpoint = t.display();
    report.scan.targets.push(format!("ssh://{endpoint}"));
    let lang = opts.lang;
    let mut ep = EndpointAsset {
        id: format!("ssh:{endpoint}"),
        host: t.host.clone(),
        port: t.port,
        protocol: "ssh".into(),
        ..Default::default()
    };
    let Session {
        banner,
        kex,
        host_key,
        host_key_error,
    } = match session(t, opts) {
        Ok(v) => v,
        Err(e) => {
            ep.error = Some(e.to_string());
            report.issues.push(ScanIssue {
                target: endpoint,
                message: format!("{}: {e}", tr(lang, "probe.ssh-failed")),
            });
            report.endpoints.push(ep);
            return report;
        }
    };
    ep.reachable = true;
    ep.banner = Some(banner.clone());
    ep.groups = kex
        .kex
        .iter()
        .filter(|k| !ssh::is_pseudo(k))
        .cloned()
        .collect();
    ep.pq_groups = kex
        .kex
        .iter()
        .filter(|k| ssh::is_pq_kex(k))
        .cloned()
        .collect();
    ep.host_key_algorithms = kex.host_keys.clone();
    ep.cipher_suites = kex.ciphers.clone();
    ep.macs = kex.macs.clone();
    ep.pq_ready = !ep.pq_groups.is_empty();
    ep.strict_kex = Some(kex.strict_kex());
    ep.host_key = host_key.clone();
    // Prefer a standardised ML-KEM hybrid for the headline group.
    let is_sntrup = |k: &str| k.starts_with("sntrup");
    let standard_pq = ep.pq_groups.iter().find(|k| !is_sntrup(k));
    ep.negotiated_group = standard_pq
        .or(ep.pq_groups.first())
        .or_else(|| ep.groups.first())
        .cloned();
    if let Some(e) = host_key_error {
        report.issues.push(ScanIssue {
            target: endpoint.clone(),
            message: format!("{}: {e}", tr(lang, "probe.ssh-host-key-unread")),
        });
    }
    let ctx_banner = ("banner", banner.clone());
    if let Some(pq) = standard_pq.or(ep.pq_groups.first()) {
        let a = ssh::lookup(pq);
        let (id, param) = a
            .map(|a| (a.algorithm, a.param))
            .unwrap_or(("mlkem768x25519-sha256", None));
        // Only Streamlined NTRU Prime: post-quantum, but not a NIST-standardised
        // KEM (CNSA 2.0 and similar profiles do not accept it).
        let rule = if standard_pq.is_some() {
            "ssh.pq-kex"
        } else {
            "ssh.pq-kex-sntrup-only"
        };
        report.findings.push(net_finding(
            rule,
            &endpoint,
            id,
            param,
            Operation::Negotiation,
            Some(QuantumStatus::Hybrid),
            Some(Primitive::Kem),
            &[("kex", pq.clone()), ctx_banner.clone()],
            lang,
        ));
    } else {
        let first = ep.groups.first().and_then(|n| ssh::lookup(n));
        let (id, param) = first
            .map(|a| (a.algorithm, a.param))
            .unwrap_or(("ecdh", None));
        let mut ctx = vec![("kex", ep.groups.join(",")), ctx_banner.clone()];
        if let Some((maj, min)) = ssh::parse_openssh_version(&banner)
            && let Some(def) = ssh::openssh_default_pq_kex(maj, min)
        {
            ctx.push((
                "hint",
                tf(
                    lang,
                    "probe.openssh-hint",
                    &[("version", &format!("{maj}.{min}")), ("kex", def)],
                ),
            ));
        }
        report.findings.push(net_finding(
            "ssh.no-pq-kex",
            &endpoint,
            id,
            param,
            Operation::Negotiation,
            Some(QuantumStatus::Vulnerable),
            Some(Primitive::KeyAgree),
            &ctx,
            lang,
        ));
    }
    // Terrapin (CVE-2023-48795): prefix truncation without strict key exchange.
    let modes = kex.terrapin_modes();
    if !kex.strict_kex() && !modes.is_empty() {
        report.findings.push(net_finding(
            "ssh.terrapin",
            &endpoint,
            "ssh",
            None,
            Operation::Negotiation,
            Some(QuantumStatus::Weak),
            Some(Primitive::Protocol),
            &[
                ("modes", modes.join(", ")),
                ("cve", "CVE-2023-48795".into()),
                ctx_banner.clone(),
            ],
            lang,
        ));
    }
    for name in kex
        .kex
        .iter()
        .chain(&kex.host_keys)
        .chain(&kex.ciphers)
        .chain(&kex.macs)
    {
        let Some(a) = ssh::lookup(name) else { continue };
        if matches!(a.status, QuantumStatus::Broken | QuantumStatus::Weak) {
            let op = match a.kind {
                SshKind::Kex => Operation::KeyAgreement,
                SshKind::HostKey => Operation::Sign,
                SshKind::Cipher => Operation::Cipher,
                SshKind::Mac => Operation::Mac,
            };
            report.findings.push(net_finding(
                "ssh.legacy-algorithm",
                &endpoint,
                a.algorithm,
                a.param,
                op,
                Some(a.status),
                None,
                &[("ssh_name", name.clone())],
                lang,
            ));
        }
    }
    // The host key the server actually presented (with the RSA modulus size);
    // otherwise the first quantum-vulnerable host key algorithm it offers.
    let offered = kex
        .host_keys
        .iter()
        .find_map(|h| ssh::lookup(h).filter(|a| a.status == QuantumStatus::Vulnerable));
    let mut ctx = vec![("host_keys", kex.host_keys.join(","))];
    let alg = match &host_key {
        Some(k) => {
            if let Some(b) = k.bits {
                ctx.push(("bits", b.to_string()));
            }
            Some(k.clone())
        }
        None => offered.map(|hk| crate::kb::kb().algorithm_ref(hk.algorithm, hk.param, None)),
    };
    if let Some(alg) = alg {
        let mut f = net_finding_with_bits(
            "ssh.host-key",
            &endpoint,
            &alg.id,
            alg.param.as_deref(),
            alg.bits,
            Operation::Sign,
            None,
            Some(Primitive::Signature),
            &ctx,
            lang,
        );
        // Classify with the key size (e.g. RSA-1024 is weaker than RSA-3072).
        f.status = crate::kb::kb().classify(&alg).status;
        f.algorithm = alg;
        if f.status.needs_action() {
            report.findings.push(f);
        }
    }
    for f in &mut report.findings {
        f.asset = Some(ep.id.clone());
    }
    report.endpoints.push(ep);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;
    use crate::probe::Protocol;
    use crate::probe::mock::{SshPersona, kexinit_payload, serve_ssh};
    use std::time::Duration;

    fn rsa_blob(bytes: usize) -> Vec<u8> {
        let mut b = Vec::new();
        put_string(&mut b, b"ssh-rsa");
        put_string(&mut b, &[1, 0, 1]);
        let mut n = vec![0u8];
        n.extend(vec![0xc3; bytes]);
        put_string(&mut b, &n);
        b
    }

    fn ed25519_blob() -> Vec<u8> {
        let mut b = Vec::new();
        put_string(&mut b, b"ssh-ed25519");
        put_string(&mut b, &[7; 32]);
        b
    }

    fn run_mock(p: SshPersona, lang: Lang) -> ScanReport {
        let addr = serve_ssh(p);
        let t = Target {
            host: "127.0.0.1".into(),
            port: addr.port(),
        };
        let mut opts = ProbeOptions::new(Protocol::Ssh, vec![t.clone()], lang);
        opts.timeout = Duration::from_secs(5);
        probe(&t, &opts)
    }

    fn rules(r: &ScanReport) -> Vec<&str> {
        r.findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    fn openssh(kex: &'static str) -> SshPersona {
        SshPersona {
            banner: "SSH-2.0-OpenSSH_9.6",
            kex,
            host_keys: "rsa-sha2-512,ssh-ed25519",
            ciphers_c2s: "aes256-gcm@openssh.com",
            ciphers_s2c: "aes256-gcm@openssh.com",
            macs_c2s: "hmac-sha2-256",
            macs_s2c: "hmac-sha2-256",
            host_key_blob: ed25519_blob(),
            ..Default::default()
        }
    }

    #[test]
    fn parses_kexinit_in_both_directions() {
        // Cross-direction CBC (s2c only) + EtM (c2s only) is NOT vulnerable to Terrapin.
        let k = parse_kexinit(&kexinit_payload(&SshPersona {
            kex: "mlkem768x25519-sha256,curve25519-sha256,ext-info-s",
            host_keys: "ssh-ed25519,rsa-sha2-512",
            ciphers_c2s: "aes256-gcm@openssh.com",
            ciphers_s2c: "aes256-gcm@openssh.com,3des-cbc",
            macs_c2s: "hmac-sha2-256-etm@openssh.com",
            macs_s2c: "hmac-md5",
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(k.kex.len(), 3);
        assert!(ssh::is_pq_kex(&k.kex[0]));
        assert_eq!(k.host_keys, vec!["ssh-ed25519", "rsa-sha2-512"]);
        assert_eq!(k.ciphers, vec!["aes256-gcm@openssh.com", "3des-cbc"]);
        assert_eq!(k.macs, vec!["hmac-sha2-256-etm@openssh.com", "hmac-md5"]);
        assert_eq!(k.lists.len(), 10);
        assert!(!k.strict_kex());
        assert!(k.terrapin_modes().is_empty(), "{:?}", k.terrapin_modes());
        // Same-direction CBC + EtM is vulnerable.
        let same_dir = parse_kexinit(&kexinit_payload(&SshPersona {
            ciphers_s2c: "aes256-gcm@openssh.com,3des-cbc",
            macs_s2c: "hmac-sha2-256-etm@openssh.com",
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(
            same_dir.terrapin_modes(),
            vec!["3des-cbc + hmac-sha2-256-etm@openssh.com"]
        );
        assert!(parse_kexinit(&[21, 0, 0]).is_none());
        assert!(parse_kexinit(&[20; 30]).is_none());
    }

    #[test]
    fn rsa_host_keys_are_requested_first() {
        let server: Vec<String> = [
            "ssh-ed25519",
            "ecdsa-sha2-nistp256",
            "rsa-sha2-256",
            "ssh-rsa",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(
            host_key_preference(&server),
            [
                "rsa-sha2-256",
                "ssh-rsa",
                "ssh-ed25519",
                "ecdsa-sha2-nistp256"
            ]
        );
    }

    #[test]
    fn packets_are_block_aligned() {
        for n in 0..40 {
            let p = packet(&vec![5u8; n]);
            assert_eq!(p.len() % 8, 0);
            assert!(p[4] >= 4);
            assert_eq!(read_packet(&mut &p[..]).unwrap(), vec![5u8; n]);
        }
    }

    #[test]
    fn mock_legacy_server_noise_terrapin_and_rsa_host_key() {
        let r = run_mock(
            SshPersona {
                pre_banner: vec!["Welcome", "Authorised use only"],
                noise: true,
                kex: "curve25519-sha256,diffie-hellman-group1-sha1,ext-info-s",
                ciphers_s2c: "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,3des-cbc",
                macs_s2c: "hmac-sha2-256,hmac-md5",
                host_key_blob: rsa_blob(128),
                ..openssh("")
            },
            Lang::En,
        );
        assert!(r.issues.is_empty(), "{:?}", r.issues);
        let ep = &r.endpoints[0];
        assert_eq!(ep.banner.as_deref(), Some("SSH-2.0-OpenSSH_9.6"));
        assert!(ep.cipher_suites.iter().any(|c| c == "3des-cbc"));
        assert!(ep.macs.iter().any(|m| m == "hmac-md5"));
        assert_eq!(ep.strict_kex, Some(false));
        assert!(!ep.pq_ready);
        let hk = ep.host_key.as_ref().unwrap();
        assert_eq!((hk.id.as_str(), hk.bits), ("rsa", Some(1024)));
        let ids = rules(&r);
        for want in ["ssh.no-pq-kex", "ssh.terrapin", "ssh.host-key"] {
            assert!(ids.contains(&want), "{want} missing from {ids:?}");
        }
        let legacy: Vec<&str> = r
            .findings
            .iter()
            .filter(|f| f.rule_id == "ssh.legacy-algorithm")
            .map(|f| f.context["ssh_name"].as_str())
            .collect();
        for want in ["3des-cbc", "hmac-md5", "diffie-hellman-group1-sha1"] {
            assert!(legacy.contains(&want), "{want} missing from {legacy:?}");
        }
        let hk = r
            .findings
            .iter()
            .find(|f| f.rule_id == "ssh.host-key")
            .unwrap();
        assert_eq!(hk.context["bits"], "1024");
        assert_eq!(hk.algorithm.bits, Some(1024));
        let t = r
            .findings
            .iter()
            .find(|f| f.rule_id == "ssh.terrapin")
            .unwrap();
        assert!(t.context["modes"].contains("chacha20-poly1305@openssh.com"));
        // OpenSSH 9.6 already ships a post-quantum default.
        let no_pq = r
            .findings
            .iter()
            .find(|f| f.rule_id == "ssh.no-pq-kex")
            .unwrap();
        assert!(no_pq.context["hint"].contains("sntrup761x25519-sha512"));
    }

    #[test]
    fn mock_modern_server_with_strict_kex() {
        let r = run_mock(
            SshPersona {
                ciphers_s2c: "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
                ..openssh(
                    "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,kex-strict-s-v00@openssh.com",
                )
            },
            Lang::En,
        );
        let ep = &r.endpoints[0];
        assert!(ep.pq_ready);
        assert_eq!(ep.strict_kex, Some(true));
        assert_eq!(
            ep.negotiated_group.as_deref(),
            Some("mlkem768x25519-sha256")
        );
        assert!(!ep.groups.iter().any(|g| g.starts_with("kex-strict")));
        assert_eq!(ep.host_key.as_ref().unwrap().id, "ed25519");
        let ids = rules(&r);
        assert!(ids.contains(&"ssh.pq-kex"), "{ids:?}");
        for absent in [
            "ssh.terrapin",
            "ssh.pq-kex-sntrup-only",
            "ssh.legacy-algorithm",
        ] {
            assert!(!ids.contains(&absent), "{absent} in {ids:?}");
        }
    }

    #[test]
    fn mock_sntrup_only_server() {
        let r = run_mock(
            openssh("sntrup761x25519-sha512@openssh.com,curve25519-sha256"),
            Lang::Tr,
        );
        assert!(r.endpoints[0].pq_ready);
        let ids = rules(&r);
        assert!(ids.contains(&"ssh.pq-kex-sntrup-only"), "{ids:?}");
        assert!(!ids.contains(&"ssh.pq-kex"), "{ids:?}");
        let f = &r.findings[0];
        assert_eq!(f.algorithm.id, "sntrup761x25519-sha512");
        assert!(f.title.contains("yalnızca"), "{}", f.title);
    }

    #[test]
    fn mock_without_ecdh_uses_offered_host_keys() {
        let r = run_mock(
            SshPersona {
                host_key_blob: Vec::new(),
                host_keys: "ssh-ed25519",
                ..openssh("diffie-hellman-group16-sha512")
            },
            Lang::En,
        );
        assert!(r.issues.is_empty(), "{:?}", r.issues);
        let ep = &r.endpoints[0];
        assert!(ep.reachable && ep.host_key.is_none());
        assert!(rules(&r).contains(&"ssh.host-key"));
    }

    #[test]
    fn mock_non_ssh_service_is_reported() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let _ = s.write_all(b"220 smtp.example ESMTP\r\n");
            }
        });
        let t = Target {
            host: "127.0.0.1".into(),
            port,
        };
        let mut opts = ProbeOptions::new(Protocol::Ssh, vec![t.clone()], Lang::Tr);
        opts.timeout = Duration::from_secs(5);
        let r = probe(&t, &opts);
        assert!(!r.endpoints[0].reachable);
        assert!(
            r.issues[0]
                .message
                .starts_with(&tr(Lang::Tr, "probe.ssh-failed"))
        );
    }
}
