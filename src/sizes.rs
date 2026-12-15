//! Size impact of a migration: how much larger signatures, public keys,
//! ciphertexts and TLS key shares become with the post-quantum replacement,
//! and what that breaks (JWTs, cookies, database columns, handshakes,
//! certificate chains).
//!
//! Sizes are the encoded sizes of FIPS 203 / FIPS 204 objects and of the
//! classical algorithms in their usual wire format (raw r||s ECDSA signatures,
//! uncompressed EC points, RSA modulus-sized values).

use crate::i18n::{Lang, tf};
use crate::kb::profiles::Profile;
use crate::model::{Category, Finding, Operation, Primitive};
use serde::Serialize;

/// One object that grows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SizeDelta {
    /// `signature`, `public-key`, `ciphertext`, `client-share`, `server-share`.
    pub what: &'static str,
    pub from: u32,
    pub to: u32,
}

#[derive(Debug, Clone, Serialize)]
pub struct SizeImpact {
    pub from: String,
    pub to: String,
    pub deltas: Vec<SizeDelta>,
    /// Localised consequences (JWT, cookie, columns, handshake, chain).
    pub warnings: Vec<String>,
}

/// ML-DSA public key and signature sizes (FIPS 204, table 2).
pub fn mldsa(level: u32) -> (u32, u32) {
    match level {
        44 => (1312, 2420),
        87 => (2592, 4627),
        _ => (1952, 3309),
    }
}

/// ML-KEM encapsulation key and ciphertext sizes (FIPS 203, table 3).
pub fn mlkem(level: u32) -> (u32, u32) {
    match level {
        512 => (800, 768),
        1024 => (1568, 1568),
        _ => (1184, 1088),
    }
}

/// Size of a classical signature and public key.
fn classical_signature(id: &str, param: Option<&str>, bits: Option<u32>) -> Option<(u32, u32)> {
    let curve = param.map(crate::kb::normalize).unwrap_or_default();
    Some(match id {
        "rsa" => {
            let n = bits.unwrap_or(2048) / 8;
            (n, n)
        }
        "ecdsa" | "ecc" => match curve.as_str() {
            "p384" | "secp384r1" | "nistp384" => (96, 97),
            "p521" | "secp521r1" | "nistp521" => (132, 133),
            // Ethereum signatures carry a recovery id: r || s || v.
            "secp256k1" => (65, 65),
            _ => (64, 65),
        },
        "ed25519" | "eddsa" => (64, 32),
        "ed448" => (114, 57),
        "dsa" => (64, bits.unwrap_or(2048) / 8),
        "bls12-381" => (96, 48),
        "gost" => (128, 128),
        _ => return None,
    })
}

/// Size of a classical key-agreement share / encryption ciphertext.
fn classical_share(id: &str, param: Option<&str>, bits: Option<u32>) -> Option<u32> {
    let curve = param.map(crate::kb::normalize).unwrap_or_default();
    Some(match id {
        "rsa" => bits.unwrap_or(2048) / 8,
        "x25519" => 32,
        "x448" => 56,
        "ecdh" | "ecc" => match curve.as_str() {
            "p384" | "secp384r1" | "nistp384" => 97,
            "p521" | "secp521r1" | "nistp521" => 133,
            _ => 65,
        },
        "dh" | "ffdhe" => bits.unwrap_or(2048) / 8,
        "hpke" => 32,
        _ => return None,
    })
}

fn is_jwt(f: &Finding) -> bool {
    let hay = format!(
        "{} {} {}",
        f.rule_id,
        f.title,
        f.location.snippet.as_deref().unwrap_or("")
    )
    .to_ascii_lowercase();
    ["jwt", "jose", "jws", "jsonwebtoken", "jwk"]
        .iter()
        .any(|k| hay.contains(k))
}

fn mentions_cookie(f: &Finding) -> bool {
    let hay = format!(
        "{} {}",
        f.title,
        f.location.snippet.as_deref().unwrap_or("")
    )
    .to_ascii_lowercase();
    hay.contains("cookie") || hay.contains("session")
}

/// TLS / SSH / IKE key exchange configured on a server or seen on the wire.
fn is_protocol_kex(f: &Finding) -> bool {
    matches!(
        f.category,
        Category::Config | Category::Infrastructure | Category::Network
    ) || matches!(
        f.operation,
        Operation::Configuration | Operation::Negotiation
    )
}

fn kb1(bytes: u32, lang: Lang) -> String {
    decimal1(f64::from(bytes) / 1024.0, lang)
}

/// One decimal place, with the decimal separator of `lang`.
fn decimal1(x: f64, lang: Lang) -> String {
    let s = format!("{x:.1}");
    if lang == Lang::Tr {
        s.replace('.', ",")
    } else {
        s
    }
}

/// What the migration of this group of findings does to object sizes.
pub fn impact(lead: &Finding, group: &[&Finding], p: &Profile, lang: Lang) -> Option<SizeImpact> {
    // Dependencies are upgraded, not re-sized; their callers carry the impact.
    if lead.category == Category::Dependency || lead.rule_id.starts_with("wireguard.") {
        return None;
    }
    // The recommended parameter sets (ML-KEM-768, ML-DSA-65) unless the profile asks for more.
    let kem_level = p.min_mlkem.max(768);
    let dsa_level = p.min_mldsa.max(65);
    let a = &lead.algorithm;
    let id = a.id.as_str();
    let param = a.param.as_deref();
    let mut warnings = Vec::new();
    let signing = lead.primitive == Primitive::Signature
        || matches!(lead.operation, Operation::Sign | Operation::Verify)
        || (lead.category == Category::Certificate && id != "x25519");
    let kex = matches!(
        lead.primitive,
        Primitive::KeyAgree | Primitive::Kem | Primitive::Pke
    ) || matches!(
        lead.operation,
        Operation::KeyAgreement | Operation::Encrypt | Operation::Decrypt | Operation::Encapsulate
    );

    if kex && !signing && is_protocol_kex(lead) {
        let from = classical_share(id, param, a.bits)?;
        let (group_name, client, server) = if kem_level >= 1024 {
            ("SecP384r1MLKEM1024", 97 + 1568, 97 + 1568)
        } else {
            ("X25519MLKEM768", 32 + 1184, 32 + 1088)
        };
        if !lead.rule_id.starts_with("ssh.")
            && !lead.rule_id.starts_with("net.ssh-")
            && !lead.rule_id.starts_with("ipsec.")
        {
            warnings.push(tf(
                lang,
                "plan.size.handshake",
                &[("n", &group_digits(client + 300, lang))],
            ));
        }
        return Some(SizeImpact {
            from: a.name.clone(),
            to: group_name.into(),
            deltas: vec![
                SizeDelta {
                    what: "client-share",
                    from,
                    to: client,
                },
                SizeDelta {
                    what: "server-share",
                    from,
                    to: server,
                },
            ],
            warnings,
        });
    }

    if signing {
        let (sig, pk) = classical_signature(id, param, a.bits)?;
        let (npk, nsig) = mldsa(dsa_level);
        let to = format!("ML-DSA-{dsa_level}");
        if group.iter().any(|f| is_jwt(f)) {
            // header + payload of a typical token plus the base64url signature
            let token = 300 + nsig.div_ceil(3) * 4;
            warnings.push(tf(
                lang,
                "plan.size.jwt",
                &[("alg", &to), ("kb", &kb1(token, lang))],
            ));
        }
        if group.iter().any(|f| mentions_cookie(f)) {
            warnings.push(tf(lang, "plan.size.cookie", &[]));
        }
        if lead.category == Category::Certificate || lead.operation == Operation::Certificate {
            let per = npk + nsig + 300;
            warnings.push(tf(
                lang,
                "plan.size.chain",
                &[
                    ("alg", &to),
                    ("kb", &kb1(per, lang)),
                    ("chain", &kb1(per * 3, lang)),
                ],
            ));
        } else {
            warnings.push(tf(
                lang,
                "plan.size.db",
                &[
                    ("from", &group_digits(sig, lang)),
                    ("to", &group_digits(nsig, lang)),
                ],
            ));
        }
        return Some(SizeImpact {
            from: a.name.clone(),
            to,
            deltas: vec![
                SizeDelta {
                    what: "signature",
                    from: sig,
                    to: nsig,
                },
                SizeDelta {
                    what: "public-key",
                    from: pk,
                    to: npk,
                },
            ],
            warnings,
        });
    }

    if kex {
        let from = classical_share(id, param, a.bits)?;
        let (ek, ct) = mlkem(kem_level);
        warnings.push(tf(
            lang,
            "plan.size.kem",
            &[
                ("from", &group_digits(from, lang)),
                ("to", &group_digits(ct, lang)),
            ],
        ));
        return Some(SizeImpact {
            from: a.name.clone(),
            to: format!("ML-KEM-{kem_level}"),
            deltas: vec![
                SizeDelta {
                    what: "ciphertext",
                    from,
                    to: ct,
                },
                SizeDelta {
                    what: "public-key",
                    from,
                    to: ek,
                },
            ],
            warnings,
        });
    }
    None
}

/// `signature 64 B → 3,309 B (×52) · public key 65 B → 1,952 B (×30)`
pub fn render(s: &SizeImpact, lang: Lang) -> String {
    let parts: Vec<String> = s
        .deltas
        .iter()
        .map(|d| {
            let factor = if d.from > 0 {
                f64::from(d.to) / f64::from(d.from)
            } else {
                0.0
            };
            format!(
                "{} {} B → {} B (×{})",
                crate::i18n::t(lang, &format!("plan.size.{}", d.what)),
                group_digits(d.from, lang),
                group_digits(d.to, lang),
                if factor >= 10.0 {
                    format!("{factor:.0}")
                } else {
                    decimal1(factor, lang)
                }
            )
        })
        .collect();
    format!("{} → {}: {}", s.from, s.to, parts.join(" · "))
}

fn group_digits(n: u32, lang: Lang) -> String {
    let sep = if lang == Lang::Tr { '.' } else { ',' };
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(sep);
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmRef, Confidence, Location, QuantumStatus, Severity};

    fn finding(
        rule: &str,
        id: &str,
        param: Option<&str>,
        prim: Primitive,
        op: Operation,
        cat: Category,
    ) -> Finding {
        Finding {
            id: "x".into(),
            rule_id: rule.into(),
            category: cat,
            title: String::new(),
            algorithm: AlgorithmRef {
                id: id.into(),
                name: id.to_uppercase(),
                param: param.map(String::from),
                ..Default::default()
            },
            primitive: prim,
            operation: op,
            status: QuantumStatus::Vulnerable,
            severity: Severity::High,
            score: 80,
            confidence: Confidence::High,
            hndl: false,
            location: Location::default(),
            context: Default::default(),
            tags: Vec::new(),
            deadline: None,
            replacement: None,
            remediation: None,
            asset: None,
            suppressed: None,
        }
    }

    #[test]
    fn signature_jwt_and_handshake_impacts() {
        let p = crate::kb::profiles::get("nist").unwrap();
        let f = finding(
            "js.jwt.algorithm",
            "ecdsa",
            Some("P-256"),
            Primitive::Signature,
            Operation::Sign,
            Category::Code,
        );
        let s = impact(&f, &[&f], p, Lang::En).unwrap();
        assert_eq!(s.to, "ML-DSA-65");
        assert_eq!(
            s.deltas[0],
            SizeDelta {
                what: "signature",
                from: 64,
                to: 3309
            }
        );
        assert!(
            s.warnings.iter().any(|w| w.contains("JWT")),
            "{:?}",
            s.warnings
        );
        let line = render(&s, Lang::En);
        assert!(line.contains("64 B → 3,309 B (×52)"), "{line}");
        let dep = finding(
            "dep.library",
            "rsa",
            None,
            Primitive::Signature,
            Operation::Dependency,
            Category::Dependency,
        );
        assert!(impact(&dep, &[&dep], p, Lang::En).is_none());

        let cnsa = crate::kb::profiles::get("cnsa2").unwrap();
        let k = finding(
            "conf.nginx.ecdh-curve",
            "ecdh",
            Some("P-256"),
            Primitive::KeyAgree,
            Operation::Configuration,
            Category::Config,
        );
        let s = impact(&k, &[&k], cnsa, Lang::Tr).unwrap();
        assert_eq!(s.to, "SecP384r1MLKEM1024");
        assert_eq!(s.deltas[0].to, 1665);
        assert!(render(&s, Lang::Tr).contains("1.665"));
        let tr = render(
            &SizeImpact {
                from: "RSA".into(),
                to: "ML-KEM-768".into(),
                deltas: vec![SizeDelta {
                    what: "ciphertext",
                    from: 256,
                    to: 1088,
                }],
                warnings: Vec::new(),
            },
            Lang::Tr,
        );
        assert!(tr.contains("256 B → 1.088 B (×4,2)"), "{tr}");

        let h = finding(
            "py.hashlib.weak",
            "sha1",
            None,
            Primitive::Hash,
            Operation::Digest,
            Category::Code,
        );
        assert!(impact(&h, &[&h], p, Lang::En).is_none());
    }

    #[test]
    fn skips_wireguard_tls_size_hints() {
        let wg = finding(
            "wireguard.psk.missing",
            "x25519",
            None,
            Primitive::KeyAgree,
            Operation::Configuration,
            Category::Config,
        );
        let p = crate::kb::profiles::get("nist").unwrap();
        assert!(impact(&wg, &[&wg], p, Lang::En).is_none());
    }
}
