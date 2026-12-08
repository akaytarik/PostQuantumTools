//! SSH algorithm names (RFC 4253 and OpenSSH extensions).

use crate::model::QuantumStatus;

/// SSH algorithm class (which name-list it belongs to).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshKind {
    Kex,
    HostKey,
    Cipher,
    Mac,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SshAlg {
    pub name: &'static str,
    pub kind: SshKind,
    /// Knowledge-base algorithm id.
    pub algorithm: &'static str,
    pub param: Option<&'static str>,
    pub status: QuantumStatus,
}

const fn s(
    name: &'static str,
    kind: SshKind,
    algorithm: &'static str,
    param: Option<&'static str>,
    status: QuantumStatus,
) -> SshAlg {
    SshAlg {
        name,
        kind,
        algorithm,
        param,
        status,
    }
}

use QuantumStatus::{Broken, Hybrid, Safe, Vulnerable, Weak};
use SshKind::{Cipher, HostKey, Kex, Mac};

pub static SSH_ALGORITHMS: &[SshAlg] = &[
    // Key exchange
    s(
        "mlkem768x25519-sha256",
        Kex,
        "mlkem768x25519-sha256",
        None,
        Hybrid,
    ),
    s(
        "sntrup761x25519-sha512",
        Kex,
        "sntrup761x25519-sha512",
        None,
        Hybrid,
    ),
    s(
        "sntrup761x25519-sha512@openssh.com",
        Kex,
        "sntrup761x25519-sha512",
        None,
        Hybrid,
    ),
    s(
        "mlkem1024nistp384-sha384",
        Kex,
        "secp384r1mlkem1024",
        None,
        Hybrid,
    ),
    s(
        "mlkem768nistp256-sha256",
        Kex,
        "secp256r1mlkem768",
        None,
        Hybrid,
    ),
    s("curve25519-sha256", Kex, "x25519", None, Vulnerable),
    s(
        "curve25519-sha256@libssh.org",
        Kex,
        "x25519",
        None,
        Vulnerable,
    ),
    s("curve448-sha512", Kex, "x448", None, Vulnerable),
    s("ecdh-sha2-nistp256", Kex, "ecdh", Some("P-256"), Vulnerable),
    s("ecdh-sha2-nistp384", Kex, "ecdh", Some("P-384"), Vulnerable),
    s("ecdh-sha2-nistp521", Kex, "ecdh", Some("P-521"), Vulnerable),
    s(
        "diffie-hellman-group-exchange-sha256",
        Kex,
        "dh",
        None,
        Vulnerable,
    ),
    s(
        "diffie-hellman-group16-sha512",
        Kex,
        "dh",
        Some("4096"),
        Vulnerable,
    ),
    s(
        "diffie-hellman-group18-sha512",
        Kex,
        "dh",
        Some("8192"),
        Vulnerable,
    ),
    s(
        "diffie-hellman-group14-sha256",
        Kex,
        "dh",
        Some("2048"),
        Vulnerable,
    ),
    s("diffie-hellman-group14-sha1", Kex, "dh", Some("2048"), Weak),
    s(
        "diffie-hellman-group-exchange-sha1",
        Kex,
        "dh",
        None,
        Broken,
    ),
    s(
        "diffie-hellman-group1-sha1",
        Kex,
        "dh",
        Some("1024"),
        Broken,
    ),
    s("gss-gex-sha1-", Kex, "dh", None, Broken),
    s("gss-group1-sha1-", Kex, "dh", Some("1024"), Broken),
    s("gss-group14-sha256-", Kex, "dh", Some("2048"), Vulnerable),
    s("gss-curve25519-sha256-", Kex, "x25519", None, Vulnerable),
    s("rsa1024-sha1", Kex, "rsa", Some("1024"), Broken),
    s("rsa2048-sha256", Kex, "rsa", Some("2048"), Vulnerable),
    // Host keys / public key signatures
    s("ssh-ed25519", HostKey, "ed25519", None, Vulnerable),
    s(
        "ssh-ed25519-cert-v01@openssh.com",
        HostKey,
        "ed25519",
        None,
        Vulnerable,
    ),
    s(
        "sk-ssh-ed25519@openssh.com",
        HostKey,
        "ed25519",
        None,
        Vulnerable,
    ),
    s(
        "sk-ssh-ed25519-cert-v01@openssh.com",
        HostKey,
        "ed25519",
        None,
        Vulnerable,
    ),
    s("ssh-ed448", HostKey, "ed448", None, Vulnerable),
    s(
        "ecdsa-sha2-nistp256",
        HostKey,
        "ecdsa",
        Some("P-256"),
        Vulnerable,
    ),
    s(
        "ecdsa-sha2-nistp384",
        HostKey,
        "ecdsa",
        Some("P-384"),
        Vulnerable,
    ),
    s(
        "ecdsa-sha2-nistp521",
        HostKey,
        "ecdsa",
        Some("P-521"),
        Vulnerable,
    ),
    s(
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        HostKey,
        "ecdsa",
        Some("P-256"),
        Vulnerable,
    ),
    s(
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        HostKey,
        "ecdsa",
        Some("P-384"),
        Vulnerable,
    ),
    s(
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        HostKey,
        "ecdsa",
        Some("P-521"),
        Vulnerable,
    ),
    s(
        "sk-ecdsa-sha2-nistp256@openssh.com",
        HostKey,
        "ecdsa",
        Some("P-256"),
        Vulnerable,
    ),
    s("rsa-sha2-512", HostKey, "rsa", None, Vulnerable),
    s("rsa-sha2-256", HostKey, "rsa", None, Vulnerable),
    s(
        "rsa-sha2-512-cert-v01@openssh.com",
        HostKey,
        "rsa",
        None,
        Vulnerable,
    ),
    s(
        "rsa-sha2-256-cert-v01@openssh.com",
        HostKey,
        "rsa",
        None,
        Vulnerable,
    ),
    s("ssh-rsa", HostKey, "rsa", None, Weak),
    s("ssh-rsa-cert-v01@openssh.com", HostKey, "rsa", None, Weak),
    s("ssh-dss", HostKey, "dsa", None, Broken),
    s("ssh-dss-cert-v01@openssh.com", HostKey, "dsa", None, Broken),
    s("ssh-mldsa-44", HostKey, "ml-dsa", Some("44"), Safe),
    s("ssh-mldsa-65", HostKey, "ml-dsa", Some("65"), Safe),
    s("ssh-mldsa-87", HostKey, "ml-dsa", Some("87"), Safe),
    // Ciphers
    s(
        "chacha20-poly1305@openssh.com",
        Cipher,
        "chacha20",
        None,
        Safe,
    ),
    s("aes256-gcm@openssh.com", Cipher, "aes", Some("256"), Safe),
    s("aes128-gcm@openssh.com", Cipher, "aes", Some("128"), Safe),
    s("aes256-ctr", Cipher, "aes", Some("256"), Safe),
    s("aes192-ctr", Cipher, "aes", Some("192"), Safe),
    s("aes128-ctr", Cipher, "aes", Some("128"), Safe),
    s("aes256-cbc", Cipher, "aes", Some("256"), Weak),
    s("aes192-cbc", Cipher, "aes", Some("192"), Weak),
    s("aes128-cbc", Cipher, "aes", Some("128"), Weak),
    s(
        "rijndael-cbc@lysator.liu.se",
        Cipher,
        "aes",
        Some("256"),
        Weak,
    ),
    s("3des-cbc", Cipher, "3des", None, Broken),
    s("blowfish-cbc", Cipher, "blowfish", None, Broken),
    s("cast128-cbc", Cipher, "cast5", None, Broken),
    s("arcfour", Cipher, "rc4", None, Broken),
    s("arcfour128", Cipher, "rc4", None, Broken),
    s("arcfour256", Cipher, "rc4", None, Broken),
    // MACs
    s(
        "hmac-sha2-512-etm@openssh.com",
        Mac,
        "sha2",
        Some("512"),
        Safe,
    ),
    s(
        "hmac-sha2-256-etm@openssh.com",
        Mac,
        "sha2",
        Some("256"),
        Safe,
    ),
    s("hmac-sha2-512", Mac, "sha2", Some("512"), Safe),
    s("hmac-sha2-256", Mac, "sha2", Some("256"), Safe),
    s("umac-128-etm@openssh.com", Mac, "sha2", Some("256"), Safe),
    s("umac-128@openssh.com", Mac, "sha2", Some("256"), Safe),
    s("umac-64-etm@openssh.com", Mac, "sha1", None, Weak),
    s("umac-64@openssh.com", Mac, "sha1", None, Weak),
    s("hmac-sha1-etm@openssh.com", Mac, "sha1", None, Weak),
    s("hmac-sha1", Mac, "sha1", None, Weak),
    s("hmac-sha1-96", Mac, "sha1", None, Weak),
    s("hmac-sha1-96-etm@openssh.com", Mac, "sha1", None, Weak),
    s("hmac-md5", Mac, "md5", None, Broken),
    s("hmac-md5-96", Mac, "md5", None, Broken),
    s("hmac-md5-etm@openssh.com", Mac, "md5", None, Broken),
    s("hmac-md5-96-etm@openssh.com", Mac, "md5", None, Broken),
    s("hmac-ripemd160", Mac, "ripemd160", None, Weak),
    s("hmac-ripemd160@openssh.com", Mac, "ripemd160", None, Weak),
];

/// Pseudo-algorithms that signal extensions rather than real algorithms.
pub fn is_pseudo(name: &str) -> bool {
    name.starts_with("ext-info-") || name.starts_with("kex-strict-") || name.starts_with("kex-gss-")
}

/// Looks up an SSH algorithm name. GSS-API kex names carry a mechanism suffix,
/// so prefixes ending in `-` match any suffix.
pub fn lookup(name: &str) -> Option<&'static SshAlg> {
    let name = name.trim();
    SSH_ALGORITHMS
        .iter()
        .find(|a| a.name == name || (a.name.ends_with('-') && name.starts_with(a.name)))
}

/// True for post-quantum (hybrid) key exchange names.
pub fn is_pq_kex(name: &str) -> bool {
    lookup(name).is_some_and(|a| a.kind == Kex && a.status == Hybrid)
        || super::tls::is_pq_group_name(name)
}

/// The key exchange OpenSSH negotiates by default, by version.
pub fn openssh_default_pq_kex(major: u32, minor: u32) -> Option<&'static str> {
    if major >= 10 {
        Some("mlkem768x25519-sha256")
    } else if major == 9 {
        Some("sntrup761x25519-sha512@openssh.com")
    } else if major == 8 && minor >= 5 {
        // available but not default before 9.0
        None
    } else {
        None
    }
}

/// Parses an OpenSSH version banner such as `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13`.
pub fn parse_openssh_version(banner: &str) -> Option<(u32, u32)> {
    let idx = banner.find("OpenSSH_")?;
    let rest = &banner[idx + "OpenSSH_".len()..];
    let ver: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    let mut it = ver.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next().and_then(|m| m.parse().ok()).unwrap_or(0);
    Some((major, minor))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_lookup() {
        assert_eq!(lookup("mlkem768x25519-sha256").unwrap().status, Hybrid);
        assert_eq!(lookup("curve25519-sha256").unwrap().status, Vulnerable);
        assert_eq!(lookup("ssh-dss").unwrap().status, Broken);
        assert_eq!(
            lookup("gss-group1-sha1-toWM5Slw5Ew8Mqkay+al2g==")
                .unwrap()
                .status,
            Broken
        );
        assert!(is_pq_kex("sntrup761x25519-sha512@openssh.com"));
        assert!(!is_pq_kex("ecdh-sha2-nistp256"));
        assert!(is_pseudo("kex-strict-s-v00@openssh.com"));
        assert!(is_pseudo("ext-info-c"));
    }

    #[test]
    fn openssh_versions() {
        assert_eq!(
            parse_openssh_version("SSH-2.0-OpenSSH_9.6p1 Ubuntu"),
            Some((9, 6))
        );
        assert_eq!(parse_openssh_version("SSH-2.0-OpenSSH_10.0"), Some((10, 0)));
        assert_eq!(parse_openssh_version("SSH-2.0-dropbear_2022.83"), None);
        assert_eq!(openssh_default_pq_kex(10, 0), Some("mlkem768x25519-sha256"));
        assert_eq!(openssh_default_pq_kex(8, 9), None);
    }

    #[test]
    fn ssh_table_references_known_algorithms() {
        for a in SSH_ALGORITHMS {
            assert!(super::super::kb().get(a.algorithm).is_some(), "{}", a.name);
        }
    }
}
