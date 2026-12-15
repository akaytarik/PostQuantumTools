//! Object identifiers of public-key, signature and hash algorithms.

/// What an OID denotes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OidInfo {
    pub oid: &'static str,
    /// Knowledge-base algorithm id.
    pub algorithm: &'static str,
    /// Parameter set (e.g. `65` for ML-DSA-65).
    pub param: Option<&'static str>,
    /// Hash used by a signature algorithm.
    pub hash: Option<&'static str>,
    pub name: &'static str,
}

const fn o(
    oid: &'static str,
    algorithm: &'static str,
    param: Option<&'static str>,
    hash: Option<&'static str>,
    name: &'static str,
) -> OidInfo {
    OidInfo {
        oid,
        algorithm,
        param,
        hash,
        name,
    }
}

pub static OIDS: &[OidInfo] = &[
    // --- Public-key algorithms -------------------------------------------------
    o("1.2.840.113549.1.1.1", "rsa", None, None, "rsaEncryption"),
    o("1.2.840.113549.1.1.7", "rsa", None, None, "RSAES-OAEP"),
    o("1.2.840.113549.1.1.10", "rsa", None, None, "RSASSA-PSS"),
    o("2.5.8.1.1", "rsa", None, None, "id-ea-rsa"),
    o("1.2.840.10045.2.1", "ecc", None, None, "id-ecPublicKey"),
    o("1.3.132.1.12", "ecdh", None, None, "id-ecDH"),
    o("1.3.132.1.13", "ecdh", None, None, "id-ecMQV"),
    o("1.3.101.110", "x25519", None, None, "id-X25519"),
    o("1.3.101.111", "x448", None, None, "id-X448"),
    o("1.3.101.112", "ed25519", None, None, "id-Ed25519"),
    o("1.3.101.113", "ed448", None, None, "id-Ed448"),
    o("1.2.840.10040.4.1", "dsa", None, None, "id-dsa"),
    o("1.2.840.10046.2.1", "dh", None, None, "dhpublicnumber"),
    o("1.2.840.113549.1.3.1", "dh", None, None, "dhKeyAgreement"),
    o("1.2.156.10197.1.301", "sm2", None, None, "sm2"),
    // --- RSA signatures --------------------------------------------------------
    o(
        "1.2.840.113549.1.1.2",
        "rsa",
        None,
        Some("md2"),
        "md2WithRSAEncryption",
    ),
    o(
        "1.2.840.113549.1.1.4",
        "rsa",
        None,
        Some("md5"),
        "md5WithRSAEncryption",
    ),
    o(
        "1.2.840.113549.1.1.5",
        "rsa",
        None,
        Some("sha1"),
        "sha1WithRSAEncryption",
    ),
    o(
        "1.2.840.113549.1.1.14",
        "rsa",
        None,
        Some("sha224"),
        "sha224WithRSAEncryption",
    ),
    o(
        "1.2.840.113549.1.1.11",
        "rsa",
        None,
        Some("sha256"),
        "sha256WithRSAEncryption",
    ),
    o(
        "1.2.840.113549.1.1.12",
        "rsa",
        None,
        Some("sha384"),
        "sha384WithRSAEncryption",
    ),
    o(
        "1.2.840.113549.1.1.13",
        "rsa",
        None,
        Some("sha512"),
        "sha512WithRSAEncryption",
    ),
    o(
        "2.16.840.1.101.3.4.3.13",
        "rsa",
        None,
        Some("sha3-224"),
        "id-rsassa-pkcs1-v1_5-with-sha3-224",
    ),
    o(
        "2.16.840.1.101.3.4.3.14",
        "rsa",
        None,
        Some("sha3-256"),
        "id-rsassa-pkcs1-v1_5-with-sha3-256",
    ),
    o(
        "2.16.840.1.101.3.4.3.15",
        "rsa",
        None,
        Some("sha3-384"),
        "id-rsassa-pkcs1-v1_5-with-sha3-384",
    ),
    o(
        "2.16.840.1.101.3.4.3.16",
        "rsa",
        None,
        Some("sha3-512"),
        "id-rsassa-pkcs1-v1_5-with-sha3-512",
    ),
    o(
        "1.3.14.3.2.29",
        "rsa",
        None,
        Some("sha1"),
        "sha1WithRSASignature (OIW)",
    ),
    // --- ECDSA signatures ------------------------------------------------------
    o(
        "1.2.840.10045.4.1",
        "ecdsa",
        None,
        Some("sha1"),
        "ecdsa-with-SHA1",
    ),
    o(
        "1.2.840.10045.4.3.1",
        "ecdsa",
        None,
        Some("sha224"),
        "ecdsa-with-SHA224",
    ),
    o(
        "1.2.840.10045.4.3.2",
        "ecdsa",
        None,
        Some("sha256"),
        "ecdsa-with-SHA256",
    ),
    o(
        "1.2.840.10045.4.3.3",
        "ecdsa",
        None,
        Some("sha384"),
        "ecdsa-with-SHA384",
    ),
    o(
        "1.2.840.10045.4.3.4",
        "ecdsa",
        None,
        Some("sha512"),
        "ecdsa-with-SHA512",
    ),
    o(
        "2.16.840.1.101.3.4.3.9",
        "ecdsa",
        None,
        Some("sha3-224"),
        "id-ecdsa-with-sha3-224",
    ),
    o(
        "2.16.840.1.101.3.4.3.10",
        "ecdsa",
        None,
        Some("sha3-256"),
        "id-ecdsa-with-sha3-256",
    ),
    o(
        "2.16.840.1.101.3.4.3.11",
        "ecdsa",
        None,
        Some("sha3-384"),
        "id-ecdsa-with-sha3-384",
    ),
    o(
        "2.16.840.1.101.3.4.3.12",
        "ecdsa",
        None,
        Some("sha3-512"),
        "id-ecdsa-with-sha3-512",
    ),
    o(
        "1.2.156.10197.1.501",
        "sm2",
        None,
        Some("sm3"),
        "SM2-with-SM3",
    ),
    // --- DSA signatures --------------------------------------------------------
    o(
        "1.2.840.10040.4.3",
        "dsa",
        None,
        Some("sha1"),
        "dsa-with-sha1",
    ),
    o(
        "2.16.840.1.101.3.4.3.1",
        "dsa",
        None,
        Some("sha224"),
        "dsa-with-sha224",
    ),
    o(
        "2.16.840.1.101.3.4.3.2",
        "dsa",
        None,
        Some("sha256"),
        "dsa-with-sha256",
    ),
    // --- ML-DSA (FIPS 204) -----------------------------------------------------
    o(
        "2.16.840.1.101.3.4.3.17",
        "ml-dsa",
        Some("44"),
        None,
        "id-ml-dsa-44",
    ),
    o(
        "2.16.840.1.101.3.4.3.18",
        "ml-dsa",
        Some("65"),
        None,
        "id-ml-dsa-65",
    ),
    o(
        "2.16.840.1.101.3.4.3.19",
        "ml-dsa",
        Some("87"),
        None,
        "id-ml-dsa-87",
    ),
    o(
        "2.16.840.1.101.3.4.3.32",
        "ml-dsa",
        Some("44"),
        Some("sha512"),
        "id-hash-ml-dsa-44-with-sha512",
    ),
    o(
        "2.16.840.1.101.3.4.3.33",
        "ml-dsa",
        Some("65"),
        Some("sha512"),
        "id-hash-ml-dsa-65-with-sha512",
    ),
    o(
        "2.16.840.1.101.3.4.3.34",
        "ml-dsa",
        Some("87"),
        Some("sha512"),
        "id-hash-ml-dsa-87-with-sha512",
    ),
    // --- SLH-DSA (FIPS 205) ----------------------------------------------------
    o(
        "2.16.840.1.101.3.4.3.20",
        "slh-dsa",
        Some("SHA2-128s"),
        None,
        "id-slh-dsa-sha2-128s",
    ),
    o(
        "2.16.840.1.101.3.4.3.21",
        "slh-dsa",
        Some("SHA2-128f"),
        None,
        "id-slh-dsa-sha2-128f",
    ),
    o(
        "2.16.840.1.101.3.4.3.22",
        "slh-dsa",
        Some("SHA2-192s"),
        None,
        "id-slh-dsa-sha2-192s",
    ),
    o(
        "2.16.840.1.101.3.4.3.23",
        "slh-dsa",
        Some("SHA2-192f"),
        None,
        "id-slh-dsa-sha2-192f",
    ),
    o(
        "2.16.840.1.101.3.4.3.24",
        "slh-dsa",
        Some("SHA2-256s"),
        None,
        "id-slh-dsa-sha2-256s",
    ),
    o(
        "2.16.840.1.101.3.4.3.25",
        "slh-dsa",
        Some("SHA2-256f"),
        None,
        "id-slh-dsa-sha2-256f",
    ),
    o(
        "2.16.840.1.101.3.4.3.26",
        "slh-dsa",
        Some("SHAKE-128s"),
        None,
        "id-slh-dsa-shake-128s",
    ),
    o(
        "2.16.840.1.101.3.4.3.27",
        "slh-dsa",
        Some("SHAKE-128f"),
        None,
        "id-slh-dsa-shake-128f",
    ),
    o(
        "2.16.840.1.101.3.4.3.28",
        "slh-dsa",
        Some("SHAKE-192s"),
        None,
        "id-slh-dsa-shake-192s",
    ),
    o(
        "2.16.840.1.101.3.4.3.29",
        "slh-dsa",
        Some("SHAKE-192f"),
        None,
        "id-slh-dsa-shake-192f",
    ),
    o(
        "2.16.840.1.101.3.4.3.30",
        "slh-dsa",
        Some("SHAKE-256s"),
        None,
        "id-slh-dsa-shake-256s",
    ),
    o(
        "2.16.840.1.101.3.4.3.31",
        "slh-dsa",
        Some("SHAKE-256f"),
        None,
        "id-slh-dsa-shake-256f",
    ),
    // --- ML-KEM (FIPS 203) -----------------------------------------------------
    o(
        "2.16.840.1.101.3.4.4.1",
        "ml-kem",
        Some("512"),
        None,
        "id-alg-ml-kem-512",
    ),
    o(
        "2.16.840.1.101.3.4.4.2",
        "ml-kem",
        Some("768"),
        None,
        "id-alg-ml-kem-768",
    ),
    o(
        "2.16.840.1.101.3.4.4.3",
        "ml-kem",
        Some("1024"),
        None,
        "id-alg-ml-kem-1024",
    ),
    // --- Stateful hash-based signatures (SP 800-208) ---------------------------
    o(
        "1.2.840.113549.1.9.16.3.17",
        "lms",
        None,
        None,
        "id-alg-hss-lms-hashsig",
    ),
    o(
        "1.3.6.1.5.5.7.6.34",
        "xmss",
        None,
        None,
        "id-alg-xmss-hashsig",
    ),
    o(
        "1.3.6.1.5.5.7.6.35",
        "xmss",
        Some("MT"),
        None,
        "id-alg-xmssmt-hashsig",
    ),
    // --- Hash functions --------------------------------------------------------
    o("1.2.840.113549.2.4", "md4", None, None, "md4"),
    o("1.2.840.113549.2.2", "md2", None, None, "md2"),
    o("1.2.840.113549.2.5", "md5", None, None, "md5"),
    o("1.3.14.3.2.26", "sha1", None, None, "sha1"),
    o(
        "2.16.840.1.101.3.4.2.4",
        "sha2",
        Some("224"),
        None,
        "sha224",
    ),
    o(
        "2.16.840.1.101.3.4.2.1",
        "sha2",
        Some("256"),
        None,
        "sha256",
    ),
    o(
        "2.16.840.1.101.3.4.2.2",
        "sha2",
        Some("384"),
        None,
        "sha384",
    ),
    o(
        "2.16.840.1.101.3.4.2.3",
        "sha2",
        Some("512"),
        None,
        "sha512",
    ),
    o(
        "2.16.840.1.101.3.4.2.7",
        "sha3",
        Some("224"),
        None,
        "sha3-224",
    ),
    o(
        "2.16.840.1.101.3.4.2.8",
        "sha3",
        Some("256"),
        None,
        "sha3-256",
    ),
    o(
        "2.16.840.1.101.3.4.2.9",
        "sha3",
        Some("384"),
        None,
        "sha3-384",
    ),
    o(
        "2.16.840.1.101.3.4.2.10",
        "sha3",
        Some("512"),
        None,
        "sha3-512",
    ),
    o(
        "2.16.840.1.101.3.4.2.11",
        "sha3",
        Some("SHAKE128"),
        None,
        "shake128",
    ),
    o(
        "2.16.840.1.101.3.4.2.12",
        "sha3",
        Some("SHAKE256"),
        None,
        "shake256",
    ),
];

/// Looks up an OID in dotted notation.
pub fn lookup(oid: &str) -> Option<&'static OidInfo> {
    OIDS.iter().find(|o| o.oid == oid)
}

/// OID of an algorithm (and parameter set) itself, for CBOM `cryptoProperties.oid`.
/// Signature-with-hash OIDs are not considered; a parameterised algorithm only
/// matches the entry for its parameter set.
pub fn for_algorithm(id: &str, param: Option<&str>) -> Option<&'static str> {
    let mut candidates = OIDS
        .iter()
        .filter(|o| o.algorithm == id && o.hash.is_none());
    match param {
        Some(p) => {
            let all: Vec<&OidInfo> = candidates.collect();
            all.iter()
                .find(|o| o.param.is_some_and(|q| q.eq_ignore_ascii_case(p)))
                .or_else(|| {
                    all.iter()
                        .all(|o| o.param.is_none())
                        .then(|| all.first())
                        .flatten()
                })
                .map(|o| o.oid)
        }
        None => candidates.find(|o| o.param.is_none()).map(|o| o.oid),
    }
}

/// Composite ML-DSA OIDs (IETF LAMPS drafts) live under 1.3.6.1.5.5.7.6.37+.
pub fn is_composite_mldsa(oid: &str) -> bool {
    oid.strip_prefix("1.3.6.1.5.5.7.6.")
        .and_then(|rest| rest.parse::<u32>().ok())
        .is_some_and(|n| (37..=70).contains(&n))
}

/// Hash id/param pair for the `hash` field of a signature OID (e.g. `sha256` → (`sha2`, `256`)).
pub fn hash_ref(hash: &str) -> (&'static str, Option<String>) {
    match hash {
        "md2" => ("md2", None),
        "md4" => ("md4", None),
        "md5" => ("md5", None),
        "sha1" => ("sha1", None),
        h if h.starts_with("sha3-") => ("sha3", Some(h.trim_start_matches("sha3-").to_string())),
        h if h.starts_with("sha") => ("sha2", Some(h.trim_start_matches("sha").to_string())),
        "sm3" => ("sm3", None),
        _ => ("sha2", None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_lookup() {
        assert_eq!(for_algorithm("rsa", None), Some("1.2.840.113549.1.1.1"));
        assert_eq!(
            for_algorithm("ml-kem", Some("768")),
            Some("2.16.840.1.101.3.4.4.2")
        );
        assert_eq!(
            for_algorithm("sha2", Some("256")),
            Some("2.16.840.1.101.3.4.2.1")
        );
        assert_eq!(for_algorithm("md4", None), Some("1.2.840.113549.2.4"));
        assert_eq!(for_algorithm("ml-kem", Some("999")), None);
        assert_eq!(for_algorithm("aes", Some("256")), None);
    }

    #[test]
    fn oid_lookup() {
        assert_eq!(lookup("1.2.840.113549.1.1.11").unwrap().algorithm, "rsa");
        assert_eq!(lookup("2.16.840.1.101.3.4.3.18").unwrap().param, Some("65"));
        assert_eq!(
            lookup("2.16.840.1.101.3.4.4.2").unwrap().algorithm,
            "ml-kem"
        );
        assert!(lookup("1.2.3.4").is_none());
        assert!(is_composite_mldsa("1.3.6.1.5.5.7.6.40"));
        assert!(!is_composite_mldsa("1.3.6.1.5.5.7.6.34"));
    }

    #[test]
    fn oids_reference_known_algorithms() {
        for o in OIDS {
            assert!(
                super::super::kb().get(o.algorithm).is_some(),
                "OID {} references unknown algorithm {}",
                o.oid,
                o.algorithm
            );
        }
    }

    #[test]
    fn hash_refs() {
        assert_eq!(hash_ref("sha256"), ("sha2", Some("256".to_string())));
        assert_eq!(hash_ref("sha3-384"), ("sha3", Some("384".to_string())));
        assert_eq!(hash_ref("sha1"), ("sha1", None));
    }
}
