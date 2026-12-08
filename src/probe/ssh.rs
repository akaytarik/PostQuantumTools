//! SSH probe: reads the server banner and its KEXINIT (sent unencrypted before key exchange).

use super::{ProbeOptions, Target, net_finding};
use crate::kb::ssh::{self, SshKind};
use crate::model::{EndpointAsset, Operation, Primitive, QuantumStatus, ScanIssue, ScanReport};
use std::io::{BufRead, BufReader, Read, Write};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
}

/// Parses an SSH_MSG_KEXINIT payload (starting with the message number 20).
pub fn parse_kexinit(payload: &[u8]) -> Option<KexInit> {
    if payload.first() != Some(&20) || payload.len() < 17 {
        return None;
    }
    let mut p = 17;
    let mut lists = Vec::new();
    for _ in 0..10 {
        let len = u32::from_be_bytes(payload.get(p..p + 4)?.try_into().ok()?) as usize;
        let s = std::str::from_utf8(payload.get(p + 4..p + 4 + len)?).ok()?;
        lists.push(
            s.split(',')
                .filter(|x| !x.is_empty())
                .map(String::from)
                .collect::<Vec<_>>(),
        );
        p += 4 + len;
    }
    Some(KexInit {
        kex: lists[0].clone(),
        host_keys: lists[1].clone(),
        ciphers: lists[2].clone(),
        macs: lists[4].clone(),
    })
}

/// Reads one unencrypted binary packet and returns its payload.
fn read_packet(r: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr)?;
    let len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let pad = hdr[4] as usize;
    if !(5..=256 * 1024).contains(&len) || pad >= len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid SSH packet",
        ));
    }
    let mut rest = vec![0u8; len - 1];
    r.read_exact(&mut rest)?;
    rest.truncate(len - 1 - pad);
    Ok(rest)
}

pub fn probe(t: &Target, opts: &ProbeOptions) -> ScanReport {
    let mut report = ScanReport::new();
    let endpoint = t.display();
    report.scan.targets.push(format!("ssh://{endpoint}"));
    let mut ep = EndpointAsset {
        id: format!("ssh:{endpoint}"),
        host: t.host.clone(),
        port: t.port,
        protocol: "ssh".into(),
        ..Default::default()
    };
    let result = (|| -> std::io::Result<(String, KexInit)> {
        let mut s = t.connect(opts.timeout)?;
        s.write_all(format!("SSH-2.0-pqtools_{}\r\n", env!("CARGO_PKG_VERSION")).as_bytes())?;
        let mut r = BufReader::new(s);
        let mut banner = String::new();
        for _ in 0..20 {
            banner.clear();
            r.read_line(&mut banner)?;
            if banner.starts_with("SSH-") || banner.is_empty() {
                break;
            }
        }
        if !banner.starts_with("SSH-") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "not an SSH server",
            ));
        }
        let payload = read_packet(&mut r)?;
        let kex = parse_kexinit(&payload)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "no KEXINIT"))?;
        Ok((banner.trim().to_string(), kex))
    })();
    let (banner, kex) = match result {
        Ok(v) => v,
        Err(e) => {
            ep.error = Some(e.to_string());
            report.issues.push(ScanIssue {
                target: endpoint,
                message: format!("SSH probe failed: {e}"),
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
    ep.negotiated_group = ep
        .pq_groups
        .first()
        .cloned()
        .or_else(|| ep.groups.first().cloned());
    let lang = opts.lang;
    let ctx_banner = ("banner", banner.clone());
    if let Some(pq) = ep.pq_groups.first() {
        let a = ssh::lookup(pq);
        let (id, param) = a
            .map(|a| (a.algorithm, a.param))
            .unwrap_or(("mlkem768x25519-sha256", None));
        report.findings.push(net_finding(
            "ssh.pq-kex",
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
                format!("OpenSSH {maj}.{min} supports {def}; check KexAlgorithms"),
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
    // Host key algorithms: quantum-vulnerable signatures (one finding for the strongest offered).
    if let Some(hk) = kex
        .host_keys
        .iter()
        .find_map(|h| ssh::lookup(h).filter(|a| a.status == QuantumStatus::Vulnerable))
    {
        report.findings.push(net_finding(
            "ssh.host-key",
            &endpoint,
            hk.algorithm,
            hk.param,
            Operation::Sign,
            None,
            Some(Primitive::Signature),
            &[("host_keys", kex.host_keys.join(","))],
            lang,
        ));
    }
    report.endpoints.push(ep);
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name_list(v: &str) -> Vec<u8> {
        let mut b = (v.len() as u32).to_be_bytes().to_vec();
        b.extend(v.as_bytes());
        b
    }

    #[test]
    fn parses_kexinit() {
        let mut p = vec![20];
        p.extend([0u8; 16]);
        for l in [
            "mlkem768x25519-sha256,curve25519-sha256,ext-info-s",
            "ssh-ed25519,rsa-sha2-512",
            "aes256-gcm@openssh.com",
            "aes256-gcm@openssh.com",
            "hmac-sha2-256",
            "hmac-sha2-256",
            "none",
            "none",
            "",
            "",
        ] {
            p.extend(name_list(l));
        }
        p.extend([0, 0, 0, 0, 0]);
        let k = parse_kexinit(&p).unwrap();
        assert_eq!(k.kex.len(), 3);
        assert!(ssh::is_pq_kex(&k.kex[0]));
        assert_eq!(k.host_keys, vec!["ssh-ed25519", "rsa-sha2-512"]);
    }
}
