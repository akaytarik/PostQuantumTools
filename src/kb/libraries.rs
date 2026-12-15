//! Catalog of cryptographic libraries and runtimes with their post-quantum readiness.

use crate::i18n::LText;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::LazyLock;

const SRC: &str = include_str!("../../kb/libraries.toml");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Library {
    pub ecosystem: String,
    pub names: Vec<String>,
    pub pqc: String,
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub algorithms: Vec<String>,
    #[serde(default)]
    pub note: LText,
}

#[derive(Deserialize)]
struct File {
    library: Vec<Library>,
}

static LIBS: LazyLock<Vec<Library>> = LazyLock::new(|| {
    toml::from_str::<File>(SRC)
        .expect("kb/libraries.toml must be valid")
        .library
});

fn norm_lib_name(ecosystem: &str, s: &str) -> String {
    match ecosystem {
        "pypi" | "cargo" => s.to_ascii_lowercase().replace('_', "-"),
        "nuget" | "npm" | "gem" | "composer" | "swift" | "hex" | "cpp" | "pub" => {
            s.to_ascii_lowercase()
        }
        _ => s.to_string(),
    }
}

static INDEX: LazyLock<HashMap<(String, String), usize>> = LazyLock::new(|| {
    let mut map = HashMap::new();
    for (idx, lib) in LIBS.iter().enumerate() {
        let eco = match lib.ecosystem.as_str() {
            "cmake" | "vcpkg" | "conan" => "cpp",
            e => e,
        };
        for name in &lib.names {
            map.entry((eco.to_string(), norm_lib_name(eco, name)))
                .or_insert(idx);
        }
    }
    map
});

pub fn all() -> &'static [Library] {
    &LIBS
}

/// Looks up a dependency (case-insensitive for npm/PyPI/NuGet names, `_`/`-`-normalized for PyPI/Cargo).
pub fn find(ecosystem: &str, name: &str) -> Option<&'static Library> {
    // CMake, vcpkg and Conan share the C/C++ catalogue.
    let ecosystem = match ecosystem {
        "cmake" | "vcpkg" | "conan" => "cpp",
        e => e,
    };
    let n = norm_lib_name(ecosystem, name);
    INDEX
        .get(&(ecosystem.to_string(), n))
        .map(|&idx| &LIBS[idx])
}

/// Numeric version components ("^1.79.0" → [1, 79, 0]).
pub fn version_parts(v: &str) -> Vec<u64> {
    let v = v.trim().trim_start_matches(|c: char| !c.is_ascii_digit());
    v.split(['.', '-', '+', '_'])
        .map_while(|p| {
            let d: String = p.chars().take_while(|c| c.is_ascii_digit()).collect();
            d.parse().ok()
        })
        .collect()
}

/// `a < b` comparing numeric components; `None` if `a` has no digits.
pub fn version_lt(a: &str, b: &str) -> Option<bool> {
    let (x, y) = (version_parts(a), version_parts(b));
    if x.is_empty() {
        return None;
    }
    for i in 0..x.len().max(y.len()) {
        let (p, q) = (
            x.get(i).copied().unwrap_or(0),
            y.get(i).copied().unwrap_or(0),
        );
        if p != q {
            return Some(p < q);
        }
    }
    Some(false)
}

/// Effective PQC support of a library at a version.
pub fn support(lib: &Library, version: Option<&str>) -> &'static str {
    let level = match lib.pqc.as_str() {
        "full" => "full",
        "partial" => "partial",
        "pre-standard" => "pre-standard",
        _ => "none",
    };
    match (&lib.since, version) {
        (Some(since), Some(v)) => match version_lt(v, since) {
            Some(true) => "none",
            Some(false) => level,
            None => "unknown",
        },
        (Some(_), None) => "unknown",
        _ => level,
    }
}

/// Runtime/toolchain minimum versions that bring post-quantum support.
pub struct Runtime {
    pub id: &'static str,
    pub name: &'static str,
    pub min: &'static str,
    pub note_en: &'static str,
    pub note_tr: &'static str,
}

pub static RUNTIMES: &[Runtime] = &[
    Runtime {
        id: "go",
        name: "Go",
        min: "1.24",
        note_en: "Go 1.24+ adds crypto/mlkem and enables hybrid X25519MLKEM768 in crypto/tls by default.",
        note_tr: "Go 1.24+ crypto/mlkem ekler ve crypto/tls'de hibrit X25519MLKEM768'i varsayılan olarak etkinleştirir.",
    },
    Runtime {
        id: "node",
        name: "Node.js",
        min: "24.7",
        note_en: "Node.js 24.7+ exposes ML-KEM and ML-DSA in node:crypto.",
        note_tr: "Node.js 24.7+ node:crypto içinde ML-KEM ve ML-DSA sunar.",
    },
    Runtime {
        id: "java",
        name: "Java",
        min: "24",
        note_en: "JDK 24+ adds ML-KEM (JEP 496) and ML-DSA (JEP 497); JDK 27 enables hybrid X25519MLKEM768 TLS by default (JEP 527).",
        note_tr: "JDK 24+ ML-KEM (JEP 496) ve ML-DSA (JEP 497) ekler; JDK 27 hibrit X25519MLKEM768 TLS'i varsayılan yapar (JEP 527).",
    },
    Runtime {
        id: "dotnet",
        name: ".NET",
        min: "10",
        note_en: ".NET 10+ adds MLKem, MLDsa and SlhDsa in System.Security.Cryptography.",
        note_tr: ".NET 10+ System.Security.Cryptography içine MLKem, MLDsa ve SlhDsa ekler.",
    },
    Runtime {
        id: "openssl",
        name: "OpenSSL",
        min: "3.5",
        note_en: "OpenSSL 3.5+ implements ML-KEM, ML-DSA and SLH-DSA and offers X25519MLKEM768 by default.",
        note_tr: "OpenSSL 3.5+ ML-KEM, ML-DSA ve SLH-DSA'yı uygular ve X25519MLKEM768'i varsayılan olarak sunar.",
    },
    Runtime {
        id: "openssh",
        name: "OpenSSH",
        min: "9.0",
        note_en: "OpenSSH 9.0+ negotiates the hybrid sntrup761x25519-sha512 key exchange by default; 9.9 adds mlkem768x25519-sha256 (ML-KEM, FIPS 203), the default from 10.0.",
        note_tr: "OpenSSH 9.0+ varsayılan olarak hibrit sntrup761x25519-sha512 anahtar değişimini kullanır; 9.9 mlkem768x25519-sha256'yı (ML-KEM, FIPS 203) ekler, 10.0'dan itibaren varsayılan budur.",
    },
];

pub fn runtime(id: &str) -> Option<&'static Runtime> {
    RUNTIMES.iter().find(|r| r.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_and_versions() {
        assert!(!all().is_empty());
        let bc = find("maven", "org.bouncycastle:bcprov-jdk18on").unwrap();
        assert_eq!(support(bc, Some("1.78.1")), "none");
        assert_eq!(support(bc, Some("1.80")), "partial");
        assert_eq!(find("pypi", "PyJWT").unwrap().pqc, "none");
        assert_eq!(version_lt("1.22.5", "1.24"), Some(true));
        assert_eq!(version_lt("^24.10.0", "24.7"), Some(false));
        assert_eq!(version_lt("latest", "1"), None);
        // Version thresholds.
        let rustls = find("cargo", "rustls").unwrap();
        assert_eq!(support(rustls, Some("0.23.21")), "none");
        assert_eq!(support(rustls, Some("0.23.22")), "partial");
        assert_eq!(
            support(find("cargo", "aws-lc-rs").unwrap(), Some("1.11.1")),
            "none"
        );
        assert_eq!(
            support(
                find("nuget", "BouncyCastle.Cryptography").unwrap(),
                Some("2.4.0")
            ),
            "none"
        );
        let fips = find("maven", "org.bouncycastle:bc-fips").unwrap();
        assert_eq!(support(fips, Some("2.0.0")), "none");
        assert_eq!(support(fips, Some("2.1.0")), "partial");
        // Round 3 Kyber / Dilithium are pre-standard, not full.
        for (eco, name) in [
            ("npm", "crystals-kyber"),
            ("npm", "pqc-kyber"),
            ("pypi", "kyber-py"),
            ("pypi", "dilithium-py"),
            ("cargo", "pqcrypto-kyber"),
            ("cargo", "pqcrypto-dilithium"),
        ] {
            assert_eq!(
                support(find(eco, name).unwrap(), Some("9.9")),
                "pre-standard"
            );
        }
        assert_eq!(find("cargo", "fips203").unwrap().pqc, "full");
        // C/C++ manifests share one catalogue.
        assert_eq!(
            find("conan", "openssl").unwrap().since.as_deref(),
            Some("3.5")
        );
        assert_eq!(
            find("vcpkg", "wolfssl").unwrap().since.as_deref(),
            Some("5.7.4")
        );
        assert_eq!(find("cmake", "libsodium").unwrap().pqc, "none");
        for (eco, name) in [
            ("go", "golang.org/x/crypto"),
            ("go", "filippo.io/age"),
            ("go", "github.com/tink-crypto/tink-go/v2"),
            ("cargo", "russh"),
            ("npm", "ssh2"),
            ("maven", "org.conscrypt:conscrypt-openjdk-uber"),
            ("maven", "io.netty:netty-tcnative-boringssl-static"),
            ("maven", "com.google.crypto.tink:tink"),
            ("npm", "@aws-sdk/client-kms"),
            ("npm", "@google-cloud/kms"),
            ("npm", "@azure/keyvault-keys"),
            ("pypi", "boto3"),
            ("pypi", "tink"),
            ("pub", "pointycastle"),
        ] {
            assert!(find(eco, name).is_some(), "{eco}:{name}");
        }
        let valid = ["none", "partial", "full", "pre-standard"];
        for l in all() {
            assert!(valid.contains(&l.pqc.as_str()), "{:?}", l.names);
        }
        for l in all() {
            for a in &l.algorithms {
                assert!(crate::kb::kb().get(a).is_some(), "unknown algorithm {a}");
            }
        }
    }

    #[test]
    fn cargo_underscores_and_unknown_versions_resolve_cleanly() {
        assert!(
            find("cargo", "pqcrypto_mlkem").is_some(),
            "pqcrypto_mlkem should normalize underscores"
        );
        let aws = find("cargo", "aws_lc_rs").expect("aws_lc_rs should normalize underscores");
        assert_eq!(support(aws, Some("workspace:*")), "unknown");
        assert_eq!(support(aws, Some("1.12.0")), "partial");
    }
}
