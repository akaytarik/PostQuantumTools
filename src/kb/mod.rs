//! Knowledge base: algorithms, aliases, classification, OIDs, protocol tables
//! and compliance profiles.

pub mod curves;
pub mod landscape;
pub mod libraries;
pub mod oids;
pub mod profiles;
pub mod ssh;
pub mod tls;

use crate::i18n::{LText, Lang};
use crate::model::{AlgorithmRef, Primitive, QuantumStatus};
use regex::Regex;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::LazyLock;

static ALGORITHMS_SRC: &str = include_str!("../../kb/algorithms.toml");

/// One algorithm family of the knowledge base.
#[derive(Debug, Clone, Deserialize)]
pub struct Algorithm {
    pub id: String,
    pub name: String,
    pub family: String,
    pub primitives: Vec<String>,
    pub status: QuantumStatus,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub replacement: LText,
    #[serde(default)]
    pub summary: LText,
    #[serde(default)]
    pub remediation: LText,
}

impl Algorithm {
    pub fn primitives(&self) -> Vec<Primitive> {
        self.primitives
            .iter()
            .filter_map(|p| p.parse().ok())
            .collect()
    }

    /// The most likely primitive when the usage is unknown.
    pub fn default_primitive(&self) -> Primitive {
        self.primitives()
            .first()
            .copied()
            .unwrap_or(Primitive::Unknown)
    }
}

#[derive(Debug, Deserialize)]
struct AlgorithmFile {
    algorithm: Vec<Algorithm>,
}

/// Result of resolving a free-form algorithm token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub id: String,
    pub param: Option<String>,
}

/// Classification of an algorithm instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    pub status: QuantumStatus,
    /// Approximate classical security strength in bits.
    pub classical_bits: Option<u32>,
    /// NIST post-quantum security category (0 = quantum-vulnerable).
    pub nist_category: Option<u8>,
}

pub struct KnowledgeBase {
    pub algorithms: Vec<Algorithm>,
    index: HashMap<String, usize>,
    aliases: HashMap<String, (usize, Option<String>)>,
}

/// Lower-cases and strips every non-alphanumeric character.
pub fn normalize(token: &str) -> String {
    token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Splits `name@param` alias syntax. A domain-like suffix (an SSH vendor
/// suffix like `@openssh.com`) is part of the name.
fn split_alias(alias: &str) -> (&str, Option<&str>) {
    if let Some((name, param)) = alias.rsplit_once('@') {
        let vendor_domain = param.contains('.') && param.chars().any(|c| c.is_ascii_alphabetic());
        if !vendor_domain && !name.is_empty() {
            return (name, Some(param));
        }
    }
    (alias, None)
}

static KB: LazyLock<KnowledgeBase> = LazyLock::new(|| {
    KnowledgeBase::from_toml(ALGORITHMS_SRC).expect("embedded kb/algorithms.toml must be valid")
});

/// The embedded knowledge base.
pub fn kb() -> &'static KnowledgeBase {
    &KB
}

struct PatternResolver {
    re: Regex,
    id: &'static str,
    param_group: Option<usize>,
    /// Format for the captured parameter (`{}` is replaced), e.g. `P-{}` for curves.
    param_fmt: &'static str,
}

/// Fallback patterns for parameterised names that are impractical to list as aliases
/// (cipher strings such as `aes-256-gcm`, `id-aes128-wrap`, hash names ...).
static PATTERNS: LazyLock<Vec<PatternResolver>> = LazyLock::new(|| {
    let pf = |re: &str, id: &'static str, param_group: Option<usize>, param_fmt: &'static str| {
        PatternResolver {
            re: Regex::new(re).expect("valid resolver regex"),
            id,
            param_group,
            param_fmt,
        }
    };
    let p = |re: &str, id: &'static str, param_group: Option<usize>| pf(re, id, param_group, "{}");
    vec![
        p(r"^(?:id)?aes(128|192|256)", "aes", Some(1)),
        p(r"^camellia(128|192|256)", "camellia", Some(1)),
        p(r"^aes", "aes", None),
        p(r"^(?:x)?chacha20", "chacha20", None),
        p(
            r"^(?:des)?(?:ede3|desede|tripledes|3des|tdes)",
            "3des",
            None,
        ),
        // OpenSSL cipher names: DES-CBC3-SHA, DES-CBC-SHA, EXP-RC4-MD5, NULL-SHA ...
        p(r"^descbc3", "3des", None),
        p(r"^des(?:cbc|ecb|cfb|ofb)?(?:sha|md5)?$", "des", None),
        p(r"^null", "null-cipher", None),
        p(r"^exp(?:1024)?[a-z]*?rc4", "rc4", None),
        p(r"^exp(?:1024)?[a-z]*?rc2", "rc2", None),
        p(r"^exp(?:1024)?[a-z]*?des", "des", None),
        p(r"^(?:rc4|arcfour)", "rc4", None),
        p(r"^rc2", "rc2", None),
        p(r"^(?:bf|blowfish)(?:cbc|ecb|cfb|ofb)?$", "blowfish", None),
        p(r"^sm4", "sm4", None),
        p(r"^sha3(224|256|384|512)", "sha3", Some(1)),
        p(r"^sha512(224|256)$", "sha2", Some(1)),
        p(r"^sha2?(224|256|384|512)$", "sha2", Some(1)),
        p(r"^hmacsha(224|256|384|512)", "sha2", Some(1)),
        p(r"^hmac(224|256|384|512)$", "sha2", Some(1)),
        p(r"^hmacsha1", "sha1", None),
        p(r"^hmacmd5", "md5", None),
        pf(r"^shake(128|256)", "sha3", Some(1), "SHAKE{}"),
        p(r"^mlkem(512|768|1024)", "ml-kem", Some(1)),
        p(r"^mldsa(44|65|87)", "ml-dsa", Some(1)),
        p(r"^slhdsa", "slh-dsa", None),
        // Cloud KMS: PQ_SIGN_ML_DSA_65, PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256
        p(r"^pqsignmldsa(44|65|87)", "ml-dsa", Some(1)),
        p(r"^pqsign(?:hash)?slhdsa", "slh-dsa", None),
        p(r"^kyber(512|768|1024)", "kyber", Some(1)),
        p(r"^dilithium([235])", "dilithium", Some(1)),
        p(r"^falcon(512|1024)", "falcon", Some(1)),
        // liboqs / PQClean identifiers: sphincs_sha2_128f_simple, classic_mceliece_348864 ...
        p(r"^sphincs", "sphincs", None),
        p(r"^classicmceliece", "classic-mceliece", None),
        p(r"^frodokem", "frodokem", None),
        p(r"^bike", "bike", None),
        p(r"^hqc(128|192|256)", "hqc", Some(1)),
        p(r"^xwing", "x-wing", None),
        // ECDSA_nistP256, ecdsa-sha2-nistp256, sk-ecdsa-sha2-nistp256@openssh.com
        pf(
            r"^(?:sk)?ecdsa(?:sha2)?nistp(256|384|521)",
            "ecdsa",
            Some(1),
            "P-{}",
        ),
        pf(r"^ecdh(?:sha2)?nistp(256|384|521)", "ecdh", Some(1), "P-{}"),
        // ring: ECDSA_P256_SHA256_ASN1; Cloud KMS: EC_SIGN_P384_SHA384
        pf(r"^ecdsap(256|384|521)", "ecdsa", Some(1), "P-{}"),
        pf(r"^ecsignp(256|384|521)", "ecdsa", Some(1), "P-{}"),
        p(r"^ecsign(secp256k1)", "ecdsa", Some(1)),
        p(r"^ecsigned25519", "ed25519", None),
        // Security.framework SecKeyAlgorithm names: ecdsaSignatureMessageX962SHA256 ...
        p(r"^ecdsa", "ecdsa", None),
        p(r"^ecies", "ecdh", None),
        p(r"^ecdh", "ecdh", None),
        // RSA_DECRYPT_OAEP_3072_SHA256, RSA_SIGN_PKCS1_2048_SHA256, RSA_PKCS1_2048_8192_SHA256
        p(r"^rsa[a-z0-9]*?(1024|2048|3072|4096|8192)", "rsa", Some(1)),
        p(r"^rsa", "rsa", None),
    ]
});

impl KnowledgeBase {
    pub fn from_toml(src: &str) -> Result<Self, toml::de::Error> {
        let file: AlgorithmFile = toml::from_str(src)?;
        let mut index = HashMap::new();
        let mut aliases = HashMap::new();
        for (i, alg) in file.algorithm.iter().enumerate() {
            index.insert(alg.id.clone(), i);
            aliases.insert(normalize(&alg.id), (i, None));
            for a in &alg.aliases {
                let (name, param) = split_alias(a);
                aliases.insert(normalize(name), (i, param.map(str::to_string)));
            }
        }
        Ok(KnowledgeBase {
            algorithms: file.algorithm,
            index,
            aliases,
        })
    }

    pub fn get(&self, id: &str) -> Option<&Algorithm> {
        self.index.get(id).map(|&i| &self.algorithms[i])
    }

    /// Resolves a free-form token (`"SHA256withRSA"`, `"P-256"`, `"aes-256-gcm"`) to an algorithm id.
    pub fn resolve(&self, token: &str) -> Option<Resolved> {
        let n = normalize(token);
        if n.is_empty() {
            return None;
        }
        if let Some((i, param)) = self.aliases.get(&n) {
            return Some(Resolved {
                id: self.algorithms[*i].id.clone(),
                param: param.clone(),
            });
        }
        for pr in PATTERNS.iter() {
            if let Some(c) = pr.re.captures(&n) {
                let param = pr
                    .param_group
                    .and_then(|g| c.get(g))
                    .map(|m| pr.param_fmt.replace("{}", m.as_str()));
                return Some(Resolved {
                    id: pr.id.to_string(),
                    param,
                });
            }
        }
        None
    }

    /// Builds a display reference for an algorithm instance.
    pub fn algorithm_ref(&self, id: &str, param: Option<&str>, bits: Option<u32>) -> AlgorithmRef {
        let base = self
            .get(id)
            .map(|a| a.name.clone())
            .unwrap_or_else(|| id.to_string());
        let param = param.map(|p| canonical_param(id, p));
        let bits = bits.or_else(|| param.as_deref().and_then(|p| param_bits(id, p)));
        let name = display_name(id, &base, param.as_deref(), bits);
        AlgorithmRef {
            id: id.to_string(),
            name,
            param,
            bits,
        }
    }

    /// Classifies an algorithm instance (status, classical strength, NIST PQ category).
    pub fn classify(&self, r: &AlgorithmRef) -> Classification {
        classify(self.get(&r.id), r)
    }

    pub fn summary(&self, id: &str, lang: Lang) -> String {
        self.get(id)
            .map(|a| a.summary.get(lang).to_string())
            .unwrap_or_default()
    }

    pub fn remediation(&self, id: &str, lang: Lang) -> String {
        self.get(id)
            .map(|a| a.remediation.get(lang).to_string())
            .unwrap_or_default()
    }
}

/// Normalises parameters: curves to their canonical names, `ML-KEM-768` to `768` ...
fn canonical_param(id: &str, p: &str) -> String {
    match id {
        "ecdsa" | "ecdh" | "ecc" => curves::canonical(p).unwrap_or(p).to_string(),
        "ml-kem" | "ml-dsa" | "kyber" | "fn-dsa" | "hqc" | "falcon" | "dilithium"
        | "composite-ml-kem" => {
            let digits: String = p.chars().filter(|c| c.is_ascii_digit()).collect();
            if digits.is_empty() {
                p.to_string()
            } else {
                digits
            }
        }
        "tls" | "ssl" => {
            let n = normalize(p);
            match n.as_str() {
                "10" | "1" | "tlsv1" | "tls1" | "tlsv10" | "tls10" => "1.0".into(),
                "11" | "tlsv11" | "tls11" => "1.1".into(),
                "12" | "tlsv12" | "tls12" => "1.2".into(),
                "13" | "tlsv13" | "tls13" => "1.3".into(),
                "20" | "2" | "sslv2" => "2.0".into(),
                "30" | "3" | "sslv3" => "3.0".into(),
                _ => p.to_string(),
            }
        }
        _ => p.to_string(),
    }
}

/// Key size in bits implied by a parameter.
fn param_bits(id: &str, p: &str) -> Option<u32> {
    match id {
        "rsa" | "dh" | "aes" | "camellia" | "sha2" => p.parse().ok(),
        "sha3" => match p {
            "SHAKE128" | "KMAC128" => Some(128),
            "SHAKE256" | "KMAC256" => Some(256),
            _ => p.parse().ok(),
        },
        "ecdsa" | "ecdh" | "ecc" => curves::bits(p),
        _ => None,
    }
}

fn display_name(id: &str, base: &str, param: Option<&str>, bits: Option<u32>) -> String {
    match (id, param, bits) {
        ("rsa" | "dh" | "dsa", _, Some(b)) => format!("{base}-{b}"),
        ("aes" | "camellia", _, Some(b)) => format!("{base}-{b}"),
        ("ecdsa" | "ecdh" | "ecc", Some(p), _) => format!("{base} {p}"),
        ("ml-kem" | "ml-dsa" | "fn-dsa" | "hqc" | "composite-ml-kem", Some(p), _) => {
            format!("{base}-{p}")
        }
        ("slh-dsa", Some(p), _) => format!("{base}-{p}"),
        ("kyber", Some(p), _) => format!("Kyber{p} (pre-standard)"),
        ("dilithium", Some(p), _) => format!("Dilithium{p} (pre-standard)"),
        ("falcon", Some(p), _) => format!("Falcon-{p} (pre-standard)"),
        ("sha2", Some(p), _) => format!("SHA-{p}"),
        ("sha3", Some(p), _) if p.starts_with("SHAKE") || p.starts_with("KMAC") => p.to_string(),
        ("sha3", Some("128"), _) => "SHAKE128".to_string(),
        ("sha3", Some(p), _) => format!("SHA3-{p}"),
        ("tls", Some(p), _) => format!("TLS {p}"),
        ("ssl", Some(p), _) => format!("SSL {p}"),
        _ => base.to_string(),
    }
}

/// Classical security strength of an RSA / finite-field modulus (NIST SP 800-57).
pub fn ifc_strength(bits: u32) -> u32 {
    match bits {
        0..=1023 => 64,
        1024..=2047 => 80,
        2048..=3071 => 112,
        3072..=7679 => 128,
        7680..=15359 => 192,
        _ => 256,
    }
}

fn classify(alg: Option<&Algorithm>, r: &AlgorithmRef) -> Classification {
    let Some(alg) = alg else {
        return Classification {
            status: QuantumStatus::Unknown,
            classical_bits: None,
            nist_category: None,
        };
    };
    let base = alg.status;
    let vuln = |bits: Option<u32>| Classification {
        status: QuantumStatus::Vulnerable,
        classical_bits: bits,
        nist_category: Some(0),
    };
    let broken = |bits: Option<u32>| Classification {
        status: QuantumStatus::Broken,
        classical_bits: bits,
        nist_category: Some(0),
    };
    let safe = |bits: Option<u32>, cat: Option<u8>| Classification {
        status: QuantumStatus::Safe,
        classical_bits: bits,
        nist_category: cat,
    };
    let param = r.param.as_deref().unwrap_or("");
    match alg.id.as_str() {
        "rsa" | "dh" | "elgamal" => match r.bits {
            Some(b) if b < 2048 => broken(Some(ifc_strength(b))),
            Some(b) => vuln(Some(ifc_strength(b))),
            None => vuln(None),
        },
        "dsa" => broken(r.bits.map(ifc_strength)),
        "ecdsa" | "ecdh" | "ecc" | "sm2" => {
            let bits = r.bits.or_else(|| curves::bits(param));
            match bits {
                Some(b) if b < 224 => broken(Some(b / 2)),
                Some(b) => vuln(Some(b / 2)),
                None => vuln(None),
            }
        }
        "ed25519" | "x25519" => vuln(Some(128)),
        "ed448" | "x448" => vuln(Some(224)),
        "aes" | "camellia" => match r.bits {
            Some(128) => safe(Some(128), Some(1)),
            Some(192) => safe(Some(192), Some(3)),
            Some(256) => safe(Some(256), Some(5)),
            _ => safe(None, None),
        },
        "chacha20" => safe(Some(256), Some(5)),
        "sm4" => safe(Some(128), Some(1)),
        "sha2" => match r.bits {
            Some(224) => Classification {
                status: QuantumStatus::Weak,
                classical_bits: Some(112),
                nist_category: Some(1),
            },
            Some(256) => safe(Some(128), Some(2)),
            Some(384) => safe(Some(192), Some(4)),
            Some(512) => safe(Some(256), Some(5)),
            _ => safe(None, None),
        },
        "sha3" => {
            if param.eq_ignore_ascii_case("SHAKE128") || param.eq_ignore_ascii_case("KMAC128") {
                safe(Some(128), Some(2))
            } else if param.eq_ignore_ascii_case("SHAKE256")
                || param.eq_ignore_ascii_case("KMAC256")
            {
                safe(Some(256), Some(5))
            } else {
                match r.bits {
                    Some(224) => Classification {
                        status: QuantumStatus::Weak,
                        classical_bits: Some(112),
                        nist_category: Some(1),
                    },
                    Some(256) | Some(128) => safe(Some(128), Some(2)),
                    Some(384) => safe(Some(192), Some(4)),
                    Some(512) => safe(Some(256), Some(5)),
                    _ => safe(None, None),
                }
            }
        }
        "ml-kem" => safe(
            None,
            match param {
                "512" => Some(1),
                "768" => Some(3),
                "1024" => Some(5),
                _ => None,
            },
        ),
        "ml-dsa" => safe(
            None,
            match param {
                "44" => Some(2),
                "65" => Some(3),
                "87" => Some(5),
                _ => None,
            },
        ),
        "slh-dsa" => safe(
            None,
            if param.contains("128") {
                Some(1)
            } else if param.contains("192") {
                Some(3)
            } else if param.contains("256") {
                Some(5)
            } else {
                None
            },
        ),
        "fn-dsa" => safe(
            None,
            match param {
                "512" => Some(1),
                "1024" => Some(5),
                _ => None,
            },
        ),
        "hqc" => safe(
            None,
            match param {
                "128" => Some(1),
                "192" => Some(3),
                "256" => Some(5),
                _ => None,
            },
        ),
        "x25519mlkem768" | "secp256r1mlkem768" | "mlkem768x25519-sha256" | "x-wing" => {
            Classification {
                status: QuantumStatus::Hybrid,
                classical_bits: Some(128),
                nist_category: Some(3),
            }
        }
        "composite-ml-kem" => Classification {
            status: QuantumStatus::Hybrid,
            classical_bits: Some(if param == "1024" { 224 } else { 128 }),
            nist_category: Some(if param == "1024" { 5 } else { 3 }),
        },
        "secp384r1mlkem1024" => Classification {
            status: QuantumStatus::Hybrid,
            classical_bits: Some(192),
            nist_category: Some(5),
        },
        "tls" => match param {
            "1.0" | "1.1" => broken(None),
            "1.2" => Classification {
                status: QuantumStatus::Weak,
                classical_bits: None,
                nist_category: None,
            },
            "1.3" => Classification {
                status: QuantumStatus::Safe,
                classical_bits: None,
                nist_category: None,
            },
            _ => Classification {
                status: QuantumStatus::Unknown,
                classical_bits: None,
                nist_category: None,
            },
        },
        _ => Classification {
            status: base,
            classical_bits: None,
            nist_category: match base {
                QuantumStatus::Vulnerable | QuantumStatus::Broken => Some(0),
                _ => None,
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kb_loads_and_has_no_alias_collisions() {
        let mut seen: HashMap<String, String> = HashMap::new();
        for alg in &kb().algorithms {
            for a in &alg.aliases {
                let (name, _) = split_alias(a);
                let n = normalize(name);
                if let Some(prev) = seen.insert(n.clone(), alg.id.clone()) {
                    assert_eq!(
                        prev, alg.id,
                        "alias '{a}' ({n}) maps to {prev} and {}",
                        alg.id
                    );
                }
            }
            assert!(!alg.summary.is_empty(), "{} has no summary", alg.id);
            assert!(!alg.remediation.is_empty(), "{} has no remediation", alg.id);
            assert!(!alg.primitives().is_empty(), "{} has no primitives", alg.id);
        }
    }

    #[test]
    fn resolves_common_tokens() {
        let k = kb();
        let r = |t: &str| k.resolve(t).map(|r| (r.id, r.param));
        assert_eq!(r("SHA256withRSA"), Some(("rsa".into(), None)));
        assert_eq!(r("RSA"), Some(("rsa".into(), None)));
        assert_eq!(r("ES256"), Some(("ecdsa".into(), Some("P-256".into()))));
        assert_eq!(r("prime256v1"), Some(("ecc".into(), Some("P-256".into()))));
        assert_eq!(r("aes-256-gcm"), Some(("aes".into(), Some("256".into()))));
        assert_eq!(r("AES/GCM/NoPadding").map(|x| x.0), Some("aes".into()));
        assert_eq!(r("DESede"), Some(("3des".into(), None)));
        assert_eq!(r("des-ede3-cbc"), Some(("3des".into(), None)));
        assert_eq!(r("SHA-1"), Some(("sha1".into(), None)));
        assert_eq!(r("SHA-384"), Some(("sha2".into(), Some("384".into()))));
        assert_eq!(r("ML-KEM-768"), Some(("ml-kem".into(), Some("768".into()))));
        assert_eq!(r("mlkem1024"), Some(("ml-kem".into(), Some("1024".into()))));
        assert_eq!(r("X25519MLKEM768"), Some(("x25519mlkem768".into(), None)));
        assert_eq!(
            r("sk-ssh-ed25519@openssh.com"),
            Some(("ed25519".into(), None))
        );
        assert_eq!(
            r("aes128-gcm@openssh.com"),
            Some(("aes".into(), Some("128".into())))
        );
        assert_eq!(r("TLSv1.1"), Some(("tls".into(), Some("1.1".into()))));
        assert_eq!(r("RSA_2048"), Some(("rsa".into(), Some("2048".into()))));
        assert_eq!(r("totally-unknown-thing"), None);
    }

    #[test]
    fn classification_by_parameters() {
        let k = kb();
        let c = |id: &str, p: Option<&str>, b: Option<u32>| k.classify(&k.algorithm_ref(id, p, b));
        assert_eq!(c("rsa", None, Some(1024)).status, QuantumStatus::Broken);
        assert_eq!(c("rsa", None, Some(2048)).status, QuantumStatus::Vulnerable);
        assert_eq!(c("rsa", None, Some(3072)).classical_bits, Some(128));
        assert_eq!(
            c("ecdsa", Some("P-192"), None).status,
            QuantumStatus::Broken
        );
        assert_eq!(
            c("ecdsa", Some("prime256v1"), None).status,
            QuantumStatus::Vulnerable
        );
        assert_eq!(c("aes", Some("128"), None).nist_category, Some(1));
        assert_eq!(c("sha2", Some("224"), None).status, QuantumStatus::Weak);
        assert_eq!(c("ml-kem", Some("768"), None).nist_category, Some(3));
        assert_eq!(
            c("x25519mlkem768", None, None).status,
            QuantumStatus::Hybrid
        );
        assert_eq!(c("md5", None, None).status, QuantumStatus::Broken);
        assert_eq!(c("tls", Some("TLSv1"), None).status, QuantumStatus::Broken);
        assert_eq!(c("tls", Some("1.3"), None).status, QuantumStatus::Safe);
    }

    #[test]
    fn display_names() {
        let k = kb();
        assert_eq!(k.algorithm_ref("rsa", None, Some(2048)).name, "RSA-2048");
        assert_eq!(
            k.algorithm_ref("ecdsa", Some("secp384r1"), None).name,
            "ECDSA P-384"
        );
        assert_eq!(
            k.algorithm_ref("ml-kem", Some("ML-KEM-768"), None).name,
            "ML-KEM-768"
        );
        assert_eq!(k.algorithm_ref("aes", Some("256"), None).name, "AES-256");
        assert_eq!(k.algorithm_ref("sha2", Some("256"), None).name, "SHA-256");
        assert_eq!(
            k.algorithm_ref("tls", Some("TLSv1.2"), None).name,
            "TLS 1.2"
        );
    }
}
