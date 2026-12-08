//! Catalog of cryptographic libraries and runtimes with their post-quantum readiness.

use crate::i18n::LText;
use serde::Deserialize;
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

pub fn all() -> &'static [Library] {
    &LIBS
}

/// Looks up a dependency (case-insensitive for npm/PyPI/NuGet names).
pub fn find(ecosystem: &str, name: &str) -> Option<&'static Library> {
    let norm = |s: &str| match ecosystem {
        "pypi" => s.to_ascii_lowercase().replace('_', "-"),
        "nuget" | "npm" | "gem" | "composer" | "swift" | "hex" => s.to_ascii_lowercase(),
        _ => s.to_string(),
    };
    let n = norm(name);
    LIBS.iter()
        .find(|l| l.ecosystem == ecosystem && l.names.iter().any(|x| norm(x) == n))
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
        _ => "none",
    };
    match (&lib.since, version) {
        (Some(since), Some(v)) if version_lt(v, since) == Some(true) => "none",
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
        for l in all() {
            for a in &l.algorithms {
                assert!(crate::kb::kb().get(a).is_some(), "unknown algorithm {a}");
            }
        }
    }
}
