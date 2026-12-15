//! Structured configuration checks that need list semantics or sections:
//! OpenSSH (sshd_config / ssh_config), WireGuard and IPsec (strongSwan, libreswan).

use super::finding::{Draft, finish};
use super::source::{LineIndex, snippet};
use super::{FileCtx, FileOutput};
use crate::kb::kb;
use crate::kb::ssh::{self, SshKind};
use crate::model::{
    AlgorithmRef, Category, Confidence, Location, Operation, Primitive, QuantumStatus,
};
use regex::Regex;
use std::sync::LazyLock;

struct Ctx<'a> {
    file: &'a FileCtx<'a>,
    text: &'a str,
    idx: LineIndex,
    out: FileOutput,
    test: bool,
}

impl<'a> Ctx<'a> {
    fn new(file: &'a FileCtx<'a>, text: &'a str) -> Self {
        Ctx {
            file,
            text,
            idx: LineIndex::new(text),
            out: FileOutput::default(),
            test: super::lang::is_test_path(file.path),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &mut self,
        rule: &str,
        alg: AlgorithmRef,
        op: Operation,
        line: usize,
        status: Option<QuantumStatus>,
        primitive: Option<Primitive>,
        ctx: &[(&str, String)],
        api: &str,
    ) {
        let mut d = Draft::new(rule, Category::Config, alg, op);
        d.location = Location {
            path: Some(self.file.path.to_string()),
            line: Some(line),
            column: None,
            endpoint: None,
            snippet: Some(snippet(self.idx.line(self.text, line))),
        };
        d.status = status;
        d.primitive = primitive;
        d.confidence = Confidence::High;
        d.context.insert("api".into(), api.into());
        for (k, v) in ctx {
            d.context.insert((*k).into(), v.clone());
        }
        if self.test {
            d.context.insert("test".into(), "true".into());
        }
        self.out.findings.push(finish(d, self.file.lang));
    }
}

// ------------------------------------------------------------------------------------ OpenSSH

fn is_ssh_config(name: &str, path: &str, text: &str) -> bool {
    let p = path.replace('\\', "/");
    name == "sshd_config"
        || name == "ssh_config"
        || p.contains("sshd_config.d/")
        || p.contains("ssh_config.d/")
        || (name.ends_with(".conf") || !name.contains('.')) && SSH_DIRECTIVE.is_match(text)
}

static SSH_DIRECTIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?mi)^[ \t]*(KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|PubkeyAcceptedKeyTypes|CASignatureAlgorithms|HostbasedAcceptedAlgorithms|Ciphers|MACs|HostKey)\s*[=\s]\s*(?:"([^"\n]+)"|'([^'\n]+)'|(\S+))"#).unwrap()
});

fn ssh_alg_ref(a: &ssh::SshAlg) -> AlgorithmRef {
    kb().algorithm_ref(a.algorithm, a.param, None)
}

fn scan_ssh(c: &mut Ctx<'_>) {
    let matches: Vec<(usize, String, String)> = SSH_DIRECTIVE
        .captures_iter(c.text)
        .filter_map(|m| {
            let (line, _) = c.idx.position(m.get(0)?.start());
            let val = m.get(2).or(m.get(3)).or(m.get(4))?.as_str().trim();
            Some((line, m[1].to_ascii_lowercase(), val.to_string()))
        })
        .collect();
    for (line, key, value) in matches {
        if key == "hostkey" {
            let file = value
                .rsplit('/')
                .next()
                .unwrap_or(&value)
                .to_ascii_lowercase();
            let alg = ["ed25519", "ecdsa", "rsa", "dsa"]
                .into_iter()
                .find(|k| file.contains(&format!("_{k}_")) || file.contains(&format!("{k}_key")));
            if let Some(a) = alg {
                let id = if a == "dsa" {
                    "dsa"
                } else if a == "ecdsa" {
                    "ecdsa"
                } else {
                    a
                };
                c.emit(
                    "ssh.hostkey",
                    kb().algorithm_ref(id, None, None),
                    Operation::KeyLoad,
                    line,
                    None,
                    Some(Primitive::Signature),
                    &[("file", value.clone())],
                    "OpenSSH",
                );
            }
            continue;
        }
        let (mode, list) = match value.chars().next() {
            Some(p @ ('+' | '-' | '^')) => (p, &value[1..]),
            _ => ('=', value.as_str()),
        };
        if mode == '-' {
            continue;
        }
        let names: Vec<&str> = list
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let api = "OpenSSH";
        for n in &names {
            let Some(a) = ssh::lookup(n) else { continue };
            if matches!(a.status, QuantumStatus::Broken | QuantumStatus::Weak) {
                let op = match a.kind {
                    SshKind::Kex => Operation::KeyAgreement,
                    SshKind::HostKey => Operation::Sign,
                    SshKind::Cipher => Operation::Cipher,
                    SshKind::Mac => Operation::Mac,
                };
                c.emit(
                    "ssh.algorithm.legacy",
                    ssh_alg_ref(a),
                    op,
                    line,
                    Some(a.status),
                    None,
                    &[("ssh_name", n.to_string())],
                    api,
                );
            }
        }
        if key == "kexalgorithms" {
            let pq: Vec<&&str> = names.iter().filter(|n| ssh::is_pq_kex(n)).collect();
            if let Some(first) = pq.first() {
                let a = ssh::lookup(first)
                    .map(ssh_alg_ref)
                    .unwrap_or_else(|| kb().algorithm_ref("mlkem768x25519-sha256", None, None));
                c.emit(
                    "ssh.kex.pq",
                    a,
                    Operation::Configuration,
                    line,
                    None,
                    Some(Primitive::Kem),
                    &[("ssh_name", first.to_string())],
                    api,
                );
            } else if mode == '=' || mode == '^' {
                let first = names
                    .first()
                    .and_then(|n| ssh::lookup(n))
                    .map(ssh_alg_ref)
                    .unwrap_or_else(|| kb().algorithm_ref("ecdh", None, None));
                c.emit(
                    "ssh.kex.no-pq",
                    first,
                    Operation::Configuration,
                    line,
                    Some(QuantumStatus::Vulnerable),
                    Some(Primitive::KeyAgree),
                    &[("list", names.join(","))],
                    api,
                );
            }
        }
    }
}

// ------------------------------------------------------------------------------------ WireGuard

fn scan_wireguard(c: &mut Ctx<'_>) {
    let mut peers: Vec<(usize, bool, String)> = Vec::new();
    let mut current: Option<usize> = None;
    for (i, raw) in c.text.lines().enumerate() {
        let l = raw.split('#').next().unwrap_or("").trim();
        if l.eq_ignore_ascii_case("[peer]") {
            peers.push((i + 1, false, String::new()));
            current = Some(peers.len() - 1);
        } else if l.starts_with('[') {
            current = None;
        } else if let Some(p) = current
            && let Some((k, v)) = l.split_once('=')
        {
            let key = k.trim();
            let val = v.trim();
            if (key.eq_ignore_ascii_case("presharedkey")
                || key.eq_ignore_ascii_case("presharedkeyfile"))
                && !val.is_empty()
            {
                peers[p].1 = true;
            } else if key.eq_ignore_ascii_case("endpoint")
                || (key.eq_ignore_ascii_case("publickey") && peers[p].2.is_empty())
            {
                peers[p].2 = val.chars().take(24).collect();
            }
        }
    }
    for (line, psk, label) in peers {
        let x = kb().algorithm_ref("x25519", None, None);
        if psk {
            c.emit(
                "wireguard.peer-psk",
                x,
                Operation::KeyAgreement,
                line,
                Some(QuantumStatus::Hybrid),
                Some(Primitive::KeyAgree),
                &[("peer", label)],
                "WireGuard",
            );
        } else {
            c.emit(
                "wireguard.peer-no-psk",
                x,
                Operation::KeyAgreement,
                line,
                Some(QuantumStatus::Vulnerable),
                Some(Primitive::KeyAgree),
                &[("peer", label)],
                "WireGuard",
            );
        }
    }
}

// ------------------------------------------------------------------------------------ IPsec

static IPSEC_PROPOSAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?mi)^[ \t]*(proposals|esp_proposals|ike|esp|phase2alg)\s*[=:]\s*([^\n#]+)")
        .unwrap()
});

/// The key exchange group named by one IKE proposal token (`ecp256`, `modp2048`, `ke1_mlkem768` ...).
pub(crate) fn ike_group(tok: &str) -> Option<AlgorithmRef> {
    let k = kb();
    let t = tok.to_ascii_lowercase();
    let t = t
        .trim_start_matches("ke1_")
        .trim_start_matches("ke2_")
        .trim_start_matches("ke3_");
    let modp = |bits: u32| Some(k.algorithm_ref("dh", None, Some(bits)));
    match t {
        "modp768" | "dh1" => modp(768),
        "modp1024" | "dh2" | "modp1024s160" | "dh22" => modp(1024),
        "modp1536" | "dh5" => modp(1536),
        "modp2048" | "dh14" | "modp2048s224" | "modp2048s256" | "dh23" | "dh24" => modp(2048),
        "modp3072" | "dh15" => modp(3072),
        "modp4096" | "dh16" => modp(4096),
        "modp6144" | "dh17" => modp(6144),
        "modp8192" | "dh18" => modp(8192),
        "ecp256" | "dh19" => Some(k.algorithm_ref("ecdh", Some("P-256"), None)),
        "ecp384" | "dh20" => Some(k.algorithm_ref("ecdh", Some("P-384"), None)),
        "ecp521" | "dh21" => Some(k.algorithm_ref("ecdh", Some("P-521"), None)),
        "curve25519" | "x25519" | "dh31" => Some(k.algorithm_ref("x25519", None, None)),
        "curve448" | "x448" | "dh32" => Some(k.algorithm_ref("x448", None, None)),
        "mlkem512" => Some(k.algorithm_ref("ml-kem", Some("512"), None)),
        "mlkem768" | "mlkem" => Some(k.algorithm_ref("ml-kem", Some("768"), None)),
        "mlkem1024" => Some(k.algorithm_ref("ml-kem", Some("1024"), None)),
        _ => None,
    }
}

fn scan_ipsec(c: &mut Ctx<'_>) {
    let props: Vec<(usize, String, String)> = IPSEC_PROPOSAL
        .captures_iter(c.text)
        .map(|m| {
            let (line, _) = c.idx.position(m.get(0).unwrap().start());
            (line, m[1].to_ascii_lowercase(), m[2].trim().to_string())
        })
        .collect();
    if let Some((i, _)) = c.text.lines().enumerate().find(|(_, raw)| {
        let code = raw.split('#').next().unwrap_or("");
        code.split_once('=').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("keyexchange") && v.trim().eq_ignore_ascii_case("ikev1")
        })
    }) {
        c.emit(
            "ipsec.ikev1",
            kb().algorithm_ref("ikev1", None, None),
            Operation::Configuration,
            i + 1,
            None,
            None,
            &[],
            "IPsec",
        );
    }
    for (line, key, value) in props {
        let groups: Vec<AlgorithmRef> = value
            .split(|ch: char| {
                ch == '-' || ch == ',' || ch == ';' || ch == '!' || ch == ' ' || ch == '+'
            })
            .filter_map(ike_group)
            .collect();
        if groups.is_empty() {
            continue;
        }
        let has_pq = groups.iter().any(|g| g.id == "ml-kem");
        let api = if key == "proposals" || key == "esp_proposals" {
            "strongSwan"
        } else {
            "IPsec (ipsec.conf)"
        };
        for g in groups
            .iter()
            .filter(|g| g.id == "dh" && g.bits.is_some_and(|b| b < 2048))
        {
            c.emit(
                "ipsec.ke.weak-group",
                g.clone(),
                Operation::KeyAgreement,
                line,
                None,
                Some(Primitive::KeyAgree),
                &[("proposal", value.clone())],
                api,
            );
        }
        if has_pq {
            let g = groups.iter().find(|g| g.id == "ml-kem").cloned().unwrap();
            c.emit(
                "ipsec.ke.pq",
                g,
                Operation::KeyAgreement,
                line,
                Some(QuantumStatus::Hybrid),
                Some(Primitive::Kem),
                &[("proposal", value.clone())],
                api,
            );
        } else {
            let g = groups
                .iter()
                .find(|g| !(g.id == "dh" && g.bits.is_some_and(|b| b < 2048)))
                .cloned()
                .unwrap_or_else(|| groups[0].clone());
            c.emit(
                "ipsec.ke.no-pq",
                g,
                Operation::KeyAgreement,
                line,
                Some(QuantumStatus::Vulnerable),
                Some(Primitive::KeyAgree),
                &[("proposal", value.clone())],
                api,
            );
        }
    }
}

/// Runs the structured config checks on one text file.
pub fn scan_file(file: &FileCtx<'_>) -> FileOutput {
    let Some(text) = file.text else {
        return FileOutput::default();
    };
    let name = file.file_name.to_ascii_lowercase();
    let conf_like = name.ends_with(".conf")
        || name.ends_with(".cfg")
        || !name.contains('.')
        || name.ends_with(".secrets");
    let do_ssh = conf_like && is_ssh_config(&name, file.path, text);
    let lower_text = if conf_like || name.contains("ipsec") || name.contains("swanctl") {
        Some(text.to_ascii_lowercase())
    } else {
        None
    };
    let do_wg = conf_like
        && lower_text
            .as_deref()
            .is_some_and(|l| l.contains("[interface]") && l.contains("privatekey"));
    let do_ipsec = (name.contains("ipsec") || name.contains("swanctl") || name.ends_with(".conf"))
        && (text.contains("conn ") || text.contains("connections") || text.contains("children"))
        && (IPSEC_PROPOSAL.is_match(text)
            || lower_text
                .as_deref()
                .is_some_and(|l| l.contains("keyexchange")));
    if !do_ssh && !do_wg && !do_ipsec {
        return FileOutput::default();
    }
    let mut c = Ctx::new(file, text);
    if do_ssh {
        scan_ssh(&mut c);
    }
    if do_wg {
        scan_wireguard(&mut c);
    }
    if do_ipsec {
        scan_ipsec(&mut c);
    }
    super::source::apply_inline_suppressions(&mut c.out.findings, text);
    c.out
}
