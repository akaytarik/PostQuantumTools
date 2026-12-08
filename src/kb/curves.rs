//! Elliptic-curve name normalisation.

use super::normalize;

/// (canonical name, field size in bits, normalised aliases, OID)
const CURVES: &[(&str, u32, &[&str], &str)] = &[
    (
        "P-192",
        192,
        &["p192", "secp192r1", "prime192v1", "nistp192", "nist192p"],
        "1.2.840.10045.3.1.1",
    ),
    (
        "P-224",
        224,
        &["p224", "secp224r1", "nistp224", "nist224p"],
        "1.3.132.0.33",
    ),
    (
        "P-256",
        256,
        &[
            "p256",
            "secp256r1",
            "prime256v1",
            "x962prime256v1",
            "nistp256",
            "nist256p",
            "curvep256",
            "ecdsap256",
            "nistp256r1",
        ],
        "1.2.840.10045.3.1.7",
    ),
    (
        "P-384",
        384,
        &[
            "p384",
            "secp384r1",
            "nistp384",
            "curvep384",
            "ecdsap384",
            "nist384p",
        ],
        "1.3.132.0.34",
    ),
    (
        "P-521",
        521,
        &[
            "p521",
            "secp521r1",
            "nistp521",
            "curvep521",
            "ecdsap521",
            "nist521p",
        ],
        "1.3.132.0.35",
    ),
    (
        "secp256k1",
        256,
        &["secp256k1", "k256", "p256k"],
        "1.3.132.0.10",
    ),
    (
        "brainpoolP256r1",
        256,
        &["brainpoolp256r1", "bp256", "brainpoolp256r1tls13"],
        "1.3.36.3.3.2.8.1.1.7",
    ),
    (
        "brainpoolP384r1",
        384,
        &["brainpoolp384r1", "bp384", "brainpoolp384r1tls13"],
        "1.3.36.3.3.2.8.1.1.11",
    ),
    (
        "brainpoolP512r1",
        512,
        &["brainpoolp512r1", "bp512", "brainpoolp512r1tls13"],
        "1.3.36.3.3.2.8.1.1.13",
    ),
    (
        "Curve25519",
        255,
        &["curve25519", "x25519", "ed25519"],
        "1.3.101.110",
    ),
    (
        "Curve448",
        448,
        &["curve448", "x448", "ed448"],
        "1.3.101.111",
    ),
    (
        "SM2",
        256,
        &["sm2", "sm2p256v1", "curvesm2"],
        "1.2.156.10197.1.301",
    ),
];

/// Canonical curve name for any common spelling.
pub fn canonical(name: &str) -> Option<&'static str> {
    let n = normalize(name);
    CURVES
        .iter()
        .find(|(canon, _, aliases, _)| normalize(canon) == n || aliases.contains(&n.as_str()))
        .map(|(canon, ..)| *canon)
}

/// Field size (bits) of a curve.
pub fn bits(name: &str) -> Option<u32> {
    let canon = canonical(name)?;
    CURVES.iter().find(|c| c.0 == canon).map(|c| c.1)
}

/// Canonical curve name for a named-curve OID.
pub fn from_oid(oid: &str) -> Option<&'static str> {
    CURVES.iter().find(|c| c.3 == oid).map(|c| c.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curve_lookup() {
        assert_eq!(canonical("prime256v1"), Some("P-256"));
        assert_eq!(canonical("secp384r1"), Some("P-384"));
        assert_eq!(canonical("NIST P-521"), Some("P-521"));
        assert_eq!(canonical("P-256"), Some("P-256"));
        assert_eq!(bits("secp256k1"), Some(256));
        assert_eq!(from_oid("1.3.132.0.34"), Some("P-384"));
        assert_eq!(canonical("unknown-curve"), None);
    }
}
