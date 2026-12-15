//! Keeps secret key material out of reports.
//!
//! Snippets (the source line a finding points at) end up in JSON, SARIF,
//! CycloneDX and HTML reports that are uploaded to code-scanning dashboards,
//! attached to tickets and shared with auditors. A finding on a line that
//! embeds a private key must not copy the key into all of them, so every
//! snippet passes through [`redact`] before it is stored.

use regex::{Captures, Regex};
use std::borrow::Cow;
use std::sync::LazyLock;

/// Replacement text for removed secret material.
pub const REDACTED: &str = "[REDACTED]";

/// A PEM private key (PKCS#1/#8, SEC1, OpenSSH, OpenPGP, encrypted or not) up to
/// its END line or the end of the snippet, with real or escaped (`\n`) newlines.
static PEM_PRIVATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?s)(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)(.*?)(-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|$)",
    )
    .unwrap()
});

/// Private members of a JSON Web Key (RFC 7518 §6.2.2, §6.3.2, §6.4.1) and the
/// `priv` member of post-quantum JWK drafts.
static JWK_PRIVATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"("(?:d|p|q|dp|dq|qi|k|priv)"\s*:\s*)"[^"]*""#).unwrap());

/// Single-letter JWK private members on their own line (multi-line JWKs where
/// `"kty"` is on another line): only redact values that look like encoded key material.
static JWK_PRIVATE_B64: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"("(?:d|p|q|k)"\s*:\s*)"[A-Za-z0-9+/=_-]{16,}""#).unwrap());

/// `name = value` / `name: value` settings whose name says the value is a secret
/// (WireGuard `PrivateKey`/`PresharedKey`, keystore passwords, client secrets).
/// Quoted values are always removed; bare values only when they look like
/// encoded material, so `password = read_password()` stays readable.
static SECRET_SETTING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(\b[\w.-]*(?:private[_.-]?key|pre[_.-]?shared[_.-]?key|secret|password|passwd|passphrase|api[_.-]?key)[\w.-]*["']?\s*[:=]\s*)(?:"([^"]*)"|'([^']*)'|([A-Za-z0-9+/=_-]{4,})([\s,;}\]#]|$))"#,
    )
    .unwrap()
});

/// Removes private key material and secret values from a snippet.
pub fn redact(line: &str) -> Cow<'_, str> {
    let mut out = Cow::Borrowed(line);
    if out.contains("PRIVATE KEY")
        && let Cow::Owned(s) =
            PEM_PRIVATE.replace_all(&out, |c: &Captures| format!("{}{REDACTED}{}", &c[1], &c[3]))
    {
        out = Cow::Owned(s);
    }
    if out.contains('"') && out.contains(':') {
        let has_jwk_ctx = [
            "\"kty\"", "\"crv\"", "\"dp\"", "\"dq\"", "\"qi\"", "\"priv\"",
        ]
        .iter()
        .any(|k| out.contains(k));
        let re = if has_jwk_ctx {
            &*JWK_PRIVATE
        } else {
            &*JWK_PRIVATE_B64
        };
        if let Cow::Owned(s) = re.replace_all(&out, format!("${{1}}\"{REDACTED}\"").as_str()) {
            out = Cow::Owned(s);
        }
    }
    if let Cow::Owned(s) = SECRET_SETTING.replace_all(&out, |c: &Captures| {
        let value = if c.get(2).is_some() {
            format!("\"{REDACTED}\"")
        } else if c.get(3).is_some() {
            format!("'{REDACTED}'")
        } else {
            // Keep the character that ended the bare value.
            format!("{REDACTED}{}", c.get(5).map_or("", |m| m.as_str()))
        };
        format!("{}{value}", &c[1])
    }) {
        out = Cow::Owned(s);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pem_private_keys() {
        let escaped = r#"KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow\nSECRET\n-----END RSA PRIVATE KEY-----\n""#;
        let r = redact(escaped);
        assert_eq!(
            r,
            r#"KEY = "-----BEGIN RSA PRIVATE KEY-----[REDACTED]-----END RSA PRIVATE KEY-----\n""#
        );
        // Truncated before the END line.
        let cut = "k = '-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC";
        assert_eq!(redact(cut), "k = '-----BEGIN PRIVATE KEY-----[REDACTED]");
        for kind in [
            "EC PRIVATE KEY",
            "OPENSSH PRIVATE KEY",
            "ENCRYPTED PRIVATE KEY",
            "PGP PRIVATE KEY BLOCK",
        ] {
            let s = format!("-----BEGIN {kind}-----\\nAAAA\\n-----END {kind}-----");
            assert!(!redact(&s).contains("AAAA"), "{kind}");
        }
        // Public keys and certificates are evidence, not secrets.
        let public = "V = \"-----BEGIN PUBLIC KEY-----\\nMIIBIjANBg\\n-----END PUBLIC KEY-----\"";
        assert_eq!(redact(public), public);
    }

    #[test]
    fn jwk_private_members() {
        let jwk =
            r#"{"kty":"EC","crv":"P-256","x":"f83O","y":"x_FE","d":"jpsQnnGQmL-YBIffH1136cspYG6"}"#;
        let r = redact(jwk);
        assert!(!r.contains("jpsQ"), "{r}");
        assert!(r.contains(r#""x":"f83O""#) && r.contains(r#""d":"[REDACTED]""#));
        let rsa = r#"{"kty": "RSA", "n": "0vx7", "e": "AQAB", "d": "X4cT", "p": "83i", "q": "3dfO", "dp": "G4sP", "dq": "s9lA", "qi": "GyM_"}"#;
        let r = redact(rsa);
        for secret in ["X4cT", "83i", "3dfO", "G4sP", "s9lA", "GyM_"] {
            assert!(!r.contains(secret), "{secret} in {r}");
        }
        assert!(r.contains(r#""n": "0vx7""#));
        // Not a JWK: unrelated "d"/"p" members stay.
        let other = r#"{"p": "page", "d": "day"}"#;
        assert_eq!(redact(other), other);
    }

    #[test]
    fn secret_settings() {
        assert_eq!(
            redact("PrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="),
            "PrivateKey = [REDACTED]"
        );
        assert_eq!(
            redact("PresharedKey = 4bF/ZmJ0c3RnYXJiYWdlZm9ydGVzdHM="),
            "PresharedKey = [REDACTED]"
        );
        assert_eq!(
            redact("server.ssl.key-store-password=changeit"),
            "server.ssl.key-store-password=[REDACTED]"
        );
        assert_eq!(
            redact(r#"JWT_SECRET = "hunter2hunter2""#),
            r#"JWT_SECRET = "[REDACTED]""#
        );
        assert_eq!(
            redact(r#"{"client_secret": "abc123", "alg": "RS256"}"#),
            r#"{"client_secret": "[REDACTED]", "alg": "RS256"}"#
        );
        // Code reading a secret is kept; so is ordinary crypto configuration.
        for keep in [
            "password = read_password()",
            "password=${DB_PASSWORD}",
            "ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA;",
            r#"Cipher.getInstance("AES/GCM/NoPadding")"#,
            "KexAlgorithms curve25519-sha256",
        ] {
            assert_eq!(redact(keep), keep);
        }
    }
}
