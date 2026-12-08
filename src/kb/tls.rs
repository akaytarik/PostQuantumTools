//! TLS tables: named groups, cipher suites, signature schemes and versions.

use super::normalize;

/// A TLS named group (supported_groups / key_share).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Group {
    pub code: u16,
    pub name: &'static str,
    /// Knowledge-base algorithm id.
    pub algorithm: &'static str,
    pub param: Option<&'static str>,
    /// Post-quantum or hybrid group.
    pub pq: bool,
    /// Normalised alternative spellings used by OpenSSL, Go, Java, nginx ...
    pub aliases: &'static [&'static str],
}

const fn g(
    code: u16,
    name: &'static str,
    algorithm: &'static str,
    param: Option<&'static str>,
    pq: bool,
    aliases: &'static [&'static str],
) -> Group {
    Group {
        code,
        name,
        algorithm,
        param,
        pq,
        aliases,
    }
}

pub static GROUPS: &[Group] = &[
    g(
        0x11EC,
        "X25519MLKEM768",
        "x25519mlkem768",
        None,
        true,
        &[
            "x25519mlkem768",
            "x25519mlkem768draft",
            "curvex25519mlkem768",
        ],
    ),
    g(
        0x11EB,
        "SecP256r1MLKEM768",
        "secp256r1mlkem768",
        None,
        true,
        &["secp256r1mlkem768", "p256mlkem768"],
    ),
    g(
        0x11ED,
        "SecP384r1MLKEM1024",
        "secp384r1mlkem1024",
        None,
        true,
        &["secp384r1mlkem1024", "p384mlkem1024"],
    ),
    g(
        0x0200,
        "MLKEM512",
        "ml-kem",
        Some("512"),
        true,
        &["mlkem512"],
    ),
    g(
        0x0201,
        "MLKEM768",
        "ml-kem",
        Some("768"),
        true,
        &["mlkem768"],
    ),
    g(
        0x0202,
        "MLKEM1024",
        "ml-kem",
        Some("1024"),
        true,
        &["mlkem1024"],
    ),
    g(
        0x6399,
        "X25519Kyber768Draft00",
        "x25519kyber768",
        None,
        true,
        &["x25519kyber768draft00", "x25519kyber768"],
    ),
    g(
        0x639A,
        "SecP256r1Kyber768Draft00",
        "x25519kyber768",
        None,
        true,
        &["secp256r1kyber768draft00", "p256kyber768"],
    ),
    g(
        0x001D,
        "x25519",
        "x25519",
        None,
        false,
        &["x25519", "curve25519"],
    ),
    g(0x001E, "x448", "x448", None, false, &["x448", "curve448"]),
    g(
        0x0017,
        "secp256r1",
        "ecdh",
        Some("P-256"),
        false,
        &["secp256r1", "p256", "prime256v1", "curvep256", "nistp256"],
    ),
    g(
        0x0018,
        "secp384r1",
        "ecdh",
        Some("P-384"),
        false,
        &["secp384r1", "p384", "curvep384", "nistp384"],
    ),
    g(
        0x0019,
        "secp521r1",
        "ecdh",
        Some("P-521"),
        false,
        &["secp521r1", "p521", "curvep521", "nistp521"],
    ),
    g(
        0x001A,
        "brainpoolP256r1",
        "ecdh",
        Some("brainpoolP256r1"),
        false,
        &["brainpoolp256r1"],
    ),
    g(
        0x001B,
        "brainpoolP384r1",
        "ecdh",
        Some("brainpoolP384r1"),
        false,
        &["brainpoolp384r1"],
    ),
    g(
        0x001C,
        "brainpoolP512r1",
        "ecdh",
        Some("brainpoolP512r1"),
        false,
        &["brainpoolp512r1"],
    ),
    g(
        0x001F,
        "brainpoolP256r1tls13",
        "ecdh",
        Some("brainpoolP256r1"),
        false,
        &["brainpoolp256r1tls13"],
    ),
    g(
        0x0020,
        "brainpoolP384r1tls13",
        "ecdh",
        Some("brainpoolP384r1"),
        false,
        &["brainpoolp384r1tls13"],
    ),
    g(
        0x0021,
        "brainpoolP512r1tls13",
        "ecdh",
        Some("brainpoolP512r1"),
        false,
        &["brainpoolp512r1tls13"],
    ),
    g(0x0029, "curveSM2", "sm2", None, false, &["curvesm2", "sm2"]),
    g(
        0x0100,
        "ffdhe2048",
        "dh",
        Some("2048"),
        false,
        &["ffdhe2048"],
    ),
    g(
        0x0101,
        "ffdhe3072",
        "dh",
        Some("3072"),
        false,
        &["ffdhe3072"],
    ),
    g(
        0x0102,
        "ffdhe4096",
        "dh",
        Some("4096"),
        false,
        &["ffdhe4096"],
    ),
    g(
        0x0103,
        "ffdhe6144",
        "dh",
        Some("6144"),
        false,
        &["ffdhe6144"],
    ),
    g(
        0x0104,
        "ffdhe8192",
        "dh",
        Some("8192"),
        false,
        &["ffdhe8192"],
    ),
];

pub fn group_by_code(code: u16) -> Option<&'static Group> {
    GROUPS.iter().find(|g| g.code == code)
}

pub fn group_by_name(name: &str) -> Option<&'static Group> {
    let n = normalize(name);
    GROUPS
        .iter()
        .find(|g| normalize(g.name) == n || g.aliases.contains(&n.as_str()))
}

/// True when a group name denotes a post-quantum or hybrid key exchange.
pub fn is_pq_group_name(name: &str) -> bool {
    if let Some(g) = group_by_name(name) {
        return g.pq;
    }
    let n = normalize(name);
    [
        "mlkem", "kyber", "sntrup", "frodo", "mceliece", "hqc", "xwing",
    ]
    .iter()
    .any(|k| n.contains(k))
}

/// Splits an OpenSSL / nginx / Go / Java group list into names.
///
/// Handles `:`, `,`, `/` and whitespace separators as well as the OpenSSL 3.5
/// prefixes `?` (ignore unknown) and `*` (send key share). Entries prefixed
/// with `-` / `!` are removals and are skipped.
pub fn parse_group_list(list: &str) -> Vec<String> {
    list.split(|c: char| c == ':' || c == ',' || c == '/' || c.is_whitespace())
        .map(|s| {
            s.trim()
                .trim_matches(|c| c == '"' || c == '\'' || c == '[' || c == ']')
        })
        .filter(|s| !s.is_empty())
        .filter(|s| !s.starts_with('-') && !s.starts_with('!'))
        .map(|s| s.trim_start_matches(['?', '*', '+']).to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// TLS protocol version from its wire code.
pub fn version_name(code: u16) -> &'static str {
    match code {
        0x0200 => "SSL 2.0",
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        _ => "unknown",
    }
}

/// A TLS signature scheme (signature_algorithms extension).
#[derive(Debug, Clone, Copy)]
pub struct SigScheme {
    pub code: u16,
    pub name: &'static str,
    pub algorithm: &'static str,
}

pub static SIG_SCHEMES: &[SigScheme] = &[
    SigScheme {
        code: 0x0905,
        name: "mldsa65",
        algorithm: "ml-dsa",
    },
    SigScheme {
        code: 0x0906,
        name: "mldsa87",
        algorithm: "ml-dsa",
    },
    SigScheme {
        code: 0x0904,
        name: "mldsa44",
        algorithm: "ml-dsa",
    },
    SigScheme {
        code: 0x0403,
        name: "ecdsa_secp256r1_sha256",
        algorithm: "ecdsa",
    },
    SigScheme {
        code: 0x0503,
        name: "ecdsa_secp384r1_sha384",
        algorithm: "ecdsa",
    },
    SigScheme {
        code: 0x0603,
        name: "ecdsa_secp521r1_sha512",
        algorithm: "ecdsa",
    },
    SigScheme {
        code: 0x0807,
        name: "ed25519",
        algorithm: "ed25519",
    },
    SigScheme {
        code: 0x0808,
        name: "ed448",
        algorithm: "ed448",
    },
    SigScheme {
        code: 0x0804,
        name: "rsa_pss_rsae_sha256",
        algorithm: "rsa",
    },
    SigScheme {
        code: 0x0805,
        name: "rsa_pss_rsae_sha384",
        algorithm: "rsa",
    },
    SigScheme {
        code: 0x0806,
        name: "rsa_pss_rsae_sha512",
        algorithm: "rsa",
    },
    SigScheme {
        code: 0x0809,
        name: "rsa_pss_pss_sha256",
        algorithm: "rsa",
    },
    SigScheme {
        code: 0x080a,
        name: "rsa_pss_pss_sha384",
        algorithm: "rsa",
    },
    SigScheme {
        code: 0x080b,
        name: "rsa_pss_pss_sha512",
        algorithm: "rsa",
    },
    SigScheme {
        code: 0x0401,
        name: "rsa_pkcs1_sha256",
        algorithm: "rsa",
    },
    SigScheme {
        code: 0x0501,
        name: "rsa_pkcs1_sha384",
        algorithm: "rsa",
    },
    SigScheme {
        code: 0x0601,
        name: "rsa_pkcs1_sha512",
        algorithm: "rsa",
    },
    SigScheme {
        code: 0x0201,
        name: "rsa_pkcs1_sha1",
        algorithm: "rsa",
    },
    SigScheme {
        code: 0x0203,
        name: "ecdsa_sha1",
        algorithm: "ecdsa",
    },
];

/// IANA cipher suite registry subset (code, name).
pub static CIPHER_SUITES: &[(u16, &str)] = &[
    (0x1301, "TLS_AES_128_GCM_SHA256"),
    (0x1302, "TLS_AES_256_GCM_SHA384"),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
    (0x1304, "TLS_AES_128_CCM_SHA256"),
    (0x1305, "TLS_AES_128_CCM_8_SHA256"),
    (0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"),
    (0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"),
    (0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
    (0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA"),
    (0xC09C, "TLS_RSA_WITH_AES_128_CCM"),
    (0xC09D, "TLS_RSA_WITH_AES_256_CCM"),
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0009, "TLS_RSA_WITH_DES_CBC_SHA"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
    (0x0001, "TLS_RSA_WITH_NULL_MD5"),
    (0x0002, "TLS_RSA_WITH_NULL_SHA"),
    (0x003B, "TLS_RSA_WITH_NULL_SHA256"),
    (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
    (0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"),
    (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"),
    (0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"),
    (0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"),
    (0xC004, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xC00E, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA"),
    (0x00A8, "TLS_PSK_WITH_AES_128_GCM_SHA256"),
    (0x00A9, "TLS_PSK_WITH_AES_256_GCM_SHA384"),
];

pub fn suite_name(code: u16) -> Option<&'static str> {
    CIPHER_SUITES
        .iter()
        .find(|(c, _)| *c == code)
        .map(|(_, n)| *n)
}

/// Key exchange of a cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kex {
    /// TLS 1.3 suite: key exchange is negotiated separately (named group).
    Tls13,
    Ecdhe,
    Dhe,
    /// Static RSA key transport (no forward secrecy).
    Rsa,
    /// Static (EC)DH.
    StaticDh,
    Psk,
    Anon,
    Unknown,
}

/// Decomposed cipher suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteInfo {
    pub name: String,
    pub kex: Kex,
    /// Authentication algorithm id (`rsa`, `ecdsa`, `dsa`, ...), if any.
    pub auth: Option<&'static str>,
    /// Bulk cipher algorithm id and key bits.
    pub cipher: Option<(&'static str, Option<u32>)>,
    pub export: bool,
    pub null_cipher: bool,
    pub md5_mac: bool,
}

/// Parses an IANA (`TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`) or OpenSSL
/// (`ECDHE-RSA-AES128-GCM-SHA256`, `AES128-SHA`, `DES-CBC3-SHA`) suite name.
pub fn parse_suite(name: &str) -> SuiteInfo {
    let upper = name.trim().to_ascii_uppercase();
    let mut info = SuiteInfo {
        name: name.trim().to_string(),
        kex: Kex::Unknown,
        auth: None,
        cipher: None,
        export: upper.contains("EXPORT") || upper.starts_with("EXP"),
        null_cipher: upper.contains("NULL"),
        md5_mac: upper.ends_with("MD5"),
    };
    let iana = upper.starts_with("TLS_") || upper.starts_with("SSL_");
    let (kex_part, cipher_part) = if iana {
        let body = &upper[4..];
        match body.split_once("_WITH_") {
            Some((k, c)) => (k.to_string(), c.to_string()),
            None => {
                // TLS 1.3 style: TLS_AES_128_GCM_SHA256
                info.kex = Kex::Tls13;
                (String::new(), body.to_string())
            }
        }
    } else {
        // OpenSSL style
        let parts: Vec<&str> = upper.split('-').collect();
        let kex_tokens = [
            "ECDHE", "EECDH", "DHE", "EDH", "ECDH", "DH", "ADH", "AECDH", "PSK", "RSA", "ECDSA",
            "DSS", "SRP",
        ];
        let n = parts.iter().take_while(|p| kex_tokens.contains(p)).count();
        (parts[..n].join("_"), parts[n..].join("_"))
    };

    if info.kex != Kex::Tls13 {
        let k = kex_part.as_str();
        info.kex = if k.contains("ANON") || k.starts_with("ADH") || k.starts_with("AECDH") {
            Kex::Anon
        } else if k.starts_with("ECDHE") || k.starts_with("EECDH") {
            Kex::Ecdhe
        } else if k.starts_with("DHE") || k.starts_with("EDH") {
            Kex::Dhe
        } else if k.starts_with("ECDH") || k.starts_with("DH_") || k == "DH" {
            Kex::StaticDh
        } else if k.starts_with("PSK") {
            Kex::Psk
        } else if k.is_empty() || k.starts_with("RSA") {
            Kex::Rsa
        } else {
            Kex::Unknown
        };
        info.auth = if k.contains("ECDSA") {
            Some("ecdsa")
        } else if k.contains("DSS") {
            Some("dsa")
        } else if k.contains("RSA") || info.kex == Kex::Rsa {
            Some("rsa")
        } else {
            None
        };
    }

    let c = cipher_part.replace('-', "_");
    info.cipher = if c.contains("CHACHA20") {
        Some(("chacha20", Some(256)))
    } else if c.contains("AES_256") || c.contains("AES256") {
        Some(("aes", Some(256)))
    } else if c.contains("AES_128") || c.contains("AES128") {
        Some(("aes", Some(128)))
    } else if c.contains("3DES") || c.contains("DES_CBC3") || c.contains("DES_EDE") {
        Some(("3des", Some(112)))
    } else if c.contains("DES") {
        Some(("des", Some(56)))
    } else if c.contains("RC4") {
        Some(("rc4", None))
    } else if c.contains("RC2") {
        Some(("rc2", None))
    } else if c.contains("CAMELLIA_256") || c.contains("CAMELLIA256") {
        Some(("camellia", Some(256)))
    } else if c.contains("CAMELLIA") {
        Some(("camellia", Some(128)))
    } else if c.contains("IDEA") {
        Some(("idea", None))
    } else {
        None
    };
    info
}

impl SuiteInfo {
    /// Classically broken: NULL/EXPORT/anon/RC4/DES/3DES/RC2/MD5.
    pub fn is_broken(&self) -> bool {
        self.export
            || self.null_cipher
            || self.kex == Kex::Anon
            || self.md5_mac
            || matches!(
                self.cipher,
                Some(("rc4", _)) | Some(("des", _)) | Some(("3des", _)) | Some(("rc2", _))
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_lookup_by_any_spelling() {
        assert_eq!(group_by_name("X25519MLKEM768").unwrap().code, 0x11EC);
        assert_eq!(group_by_name("prime256v1").unwrap().code, 0x0017);
        assert_eq!(group_by_name("CurveP256").unwrap().code, 0x0017);
        assert_eq!(group_by_name("P-384").unwrap().code, 0x0018);
        assert!(group_by_code(0x11EC).unwrap().pq);
        assert!(is_pq_group_name("SecP384r1MLKEM1024"));
        assert!(is_pq_group_name("sntrup761x25519-sha512@openssh.com"));
        assert!(!is_pq_group_name("x25519"));
    }

    #[test]
    fn group_list_parsing() {
        assert_eq!(
            parse_group_list("?X25519MLKEM768:*X25519/P-256:-ffdhe2048"),
            vec!["X25519MLKEM768", "X25519", "P-256"]
        );
        assert_eq!(
            parse_group_list("[X25519, CurveP256]"),
            vec!["X25519", "CurveP256"]
        );
    }

    #[test]
    fn suite_parsing() {
        let s = parse_suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256");
        assert_eq!(s.kex, Kex::Ecdhe);
        assert_eq!(s.auth, Some("rsa"));
        assert_eq!(s.cipher, Some(("aes", Some(128))));
        let s = parse_suite("TLS_AES_256_GCM_SHA384");
        assert_eq!(s.kex, Kex::Tls13);
        assert_eq!(s.cipher, Some(("aes", Some(256))));
        let s = parse_suite("AES128-SHA");
        assert_eq!(s.kex, Kex::Rsa);
        let s = parse_suite("DES-CBC3-SHA");
        assert_eq!(s.kex, Kex::Rsa);
        assert!(s.is_broken());
        let s = parse_suite("ECDHE-ECDSA-CHACHA20-POLY1305");
        assert_eq!(s.kex, Kex::Ecdhe);
        assert_eq!(s.auth, Some("ecdsa"));
        assert!(!s.is_broken());
        let s = parse_suite("TLS_RSA_WITH_RC4_128_MD5");
        assert!(s.is_broken());
        let s = parse_suite("DHE-RSA-AES256-GCM-SHA384");
        assert_eq!(s.kex, Kex::Dhe);
        assert_eq!(suite_name(0x1301), Some("TLS_AES_128_GCM_SHA256"));
    }

    #[test]
    fn tables_reference_known_algorithms() {
        for g in GROUPS {
            assert!(super::super::kb().get(g.algorithm).is_some(), "{}", g.name);
        }
        for s in SIG_SCHEMES {
            assert!(super::super::kb().get(s.algorithm).is_some(), "{}", s.name);
        }
    }
}
