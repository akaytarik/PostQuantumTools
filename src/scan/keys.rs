//! Certificates and key material: PEM/DER X.509, PKCS#1/#8, SEC1, SPKI, DH parameters,
//! OpenSSH private/public keys, authorized_keys/known_hosts, PuTTY, OpenPGP (armored and
//! binary), JKS/JCEKS, PKCS#12, PKCS#7/CMS, JSON Web Keys and signed JAR/APK archives.

pub mod archive;
mod cms;
mod jwk;
mod pkcs12;

use super::der::{self, BIT_STRING, INTEGER, OCTET_STRING, OID, SEQUENCE};
use super::finding::{Draft, finish};
use super::source::{LineIndex, snippet};
use super::{FileCtx, FileOutput};
use crate::kb::{curves, kb, oids};
use crate::model::{
    AlgorithmRef, Category, CertificateAsset, Confidence, KeyAsset, Location, Operation, Primitive,
    QuantumStatus, ScanIssue,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use regex::Regex;
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

const KEY_EXTS: &[&str] = &[
    "pem",
    "crt",
    "cer",
    "der",
    "key",
    "pub",
    "p12",
    "pfx",
    "jks",
    "jceks",
    "keystore",
    "truststore",
    "csr",
    "req",
    "p7b",
    "p7c",
    "p7s",
    "jwk",
    "jwks",
    "asc",
    "gpg",
    "pgp",
    "ppk",
    "ca-bundle",
    "cert",
    "spc",
];
const KEY_NAMES: &[&str] = &[
    "authorized_keys",
    "authorized_keys2",
    "known_hosts",
    "ssh_known_hosts",
    "cacerts",
];

/// Does the file deserve a look by the key scanner?
pub fn is_candidate(file_name: &str, text: Option<&str>) -> bool {
    let lower = file_name.to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    KEY_EXTS.contains(&ext)
        || KEY_NAMES.contains(&lower.as_str())
        || lower.starts_with("id_rsa")
        || lower.starts_with("id_dsa")
        || lower.starts_with("id_ecdsa")
        || lower.starts_with("id_ed25519")
        || (lower.starts_with("ssh_host_") && lower.contains("_key"))
        || text.is_some_and(|t| t.contains("-----BEGIN ") || t.contains("PuTTY-User-Key-File"))
        || jwk::is_candidate(&lower, text)
}

fn fp(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Algorithm of a SubjectPublicKeyInfo.
pub fn spki_algorithm(spki: &[u8]) -> Option<AlgorithmRef> {
    let (seq, _) = der::read(spki)?;
    if seq.tag != SEQUENCE {
        return None;
    }
    let ch = der::children(seq.value);
    let alg_id = ch.first()?;
    let (oid, param) = der::algorithm_identifier(alg_id)?;
    let key = ch
        .get(1)
        .filter(|t| t.tag == BIT_STRING)
        .map(|t| t.value.get(1..).unwrap_or(&[]))?;
    let mut a = algorithm_from_oid(&oid, param.as_deref(), Some(key))?;
    if matches!(a.id.as_str(), "dsa" | "dh") && a.bits.is_none() {
        // Dss-Parms / DomainParameters / DHParameter: the prime p comes first.
        a.bits = der::children(alg_id.value)
            .get(1)
            .filter(|t| t.tag == SEQUENCE)
            .and_then(|t| der::children(t.value).first().copied())
            .filter(|t| t.tag == INTEGER)
            .map(|t| der::int_bits(t.value));
        if a.bits.is_some() {
            a = kb().algorithm_ref(&a.id, a.param.as_deref(), a.bits);
        }
    }
    Some(a)
}

fn algorithm_from_oid(
    oid: &str,
    param_oid: Option<&str>,
    key: Option<&[u8]>,
) -> Option<AlgorithmRef> {
    let k = kb();
    if oids::is_composite_mldsa(oid) {
        return Some(k.algorithm_ref("composite-ml-dsa", None, None));
    }
    let Some(info) = oids::lookup(oid) else {
        return Some(unknown_oid(oid));
    };
    match info.algorithm {
        "rsa" => {
            let bits = key.and_then(rsa_public_bits);
            Some(k.algorithm_ref("rsa", None, bits))
        }
        "ecc" | "ecdsa" | "ecdh" => {
            let curve = param_oid.and_then(curves::from_oid).map(str::to_string);
            Some(k.algorithm_ref("ecc", curve.as_deref(), None))
        }
        "dsa" | "dh" => Some(k.algorithm_ref(info.algorithm, info.param, None)),
        other => Some(k.algorithm_ref(other, info.param, None)),
    }
}

/// Modulus size of an RSAPublicKey (SEQUENCE { n, e }).
fn rsa_public_bits(der_bytes: &[u8]) -> Option<u32> {
    let (seq, _) = der::read(der_bytes)?;
    let ch = der::children(seq.value);
    ch.first()
        .filter(|t| t.tag == INTEGER)
        .map(|t| der::int_bits(t.value))
}

/// RSAPrivateKey (PKCS#1): SEQUENCE { version, n, e, d, ... }.
fn rsa_private_bits(der_bytes: &[u8]) -> Option<u32> {
    let (seq, _) = der::read(der_bytes)?;
    let ch = der::children(seq.value);
    ch.get(1)
        .filter(|t| t.tag == INTEGER)
        .map(|t| der::int_bits(t.value))
}

/// PrivateKeyInfo (PKCS#8): SEQUENCE { version, AlgorithmIdentifier, OCTET STRING key }.
fn pkcs8_algorithm(der_bytes: &[u8]) -> Option<AlgorithmRef> {
    let (seq, _) = der::read(der_bytes)?;
    let ch = der::children(seq.value);
    let alg_id = ch.get(1)?;
    let (oid, param) = der::algorithm_identifier(alg_id)?;
    let inner = ch.get(2).filter(|t| t.tag == OCTET_STRING).map(|t| t.value);
    let info = oids::lookup(&oid);
    if info.is_some_and(|i| i.algorithm == "rsa") {
        let bits = inner.and_then(rsa_private_bits);
        return Some(kb().algorithm_ref("rsa", None, bits));
    }
    let mut a = algorithm_from_oid(&oid, param.as_deref(), None)?;
    if matches!(a.id.as_str(), "dsa" | "dh") && a.bits.is_none() {
        a.bits = der::children(alg_id.value)
            .get(1)
            .filter(|t| t.tag == SEQUENCE)
            .and_then(|t| der::children(t.value).first().copied())
            .filter(|t| t.tag == INTEGER)
            .map(|t| der::int_bits(t.value));
        if a.bits.is_some() {
            a = kb().algorithm_ref(&a.id, a.param.as_deref(), a.bits);
        }
    } else if a.id == "ecc"
        && a.param.is_none()
        && let Some(sec1) = inner.and_then(sec1_algorithm)
        && sec1.param.is_some()
    {
        a = sec1;
    }
    Some(a)
}

/// ECPrivateKey (SEC1): SEQUENCE { 1, OCTET STRING, [0] curve OID, [1] public key }.
fn sec1_algorithm(der_bytes: &[u8]) -> Option<AlgorithmRef> {
    let (seq, _) = der::read(der_bytes)?;
    let ch = der::children(seq.value);
    let curve = ch
        .iter()
        .find(|t| t.tag == 0xa0)
        .and_then(|t| der::read(t.value))
        .filter(|(t, _)| t.tag == OID)
        .and_then(|(t, _)| der::oid_string(t.value))
        .and_then(|o| curves::from_oid(&o));
    Some(kb().algorithm_ref("ecc", curve, None))
}

/// First INTEGER's size in a SEQUENCE (DH/DSA parameters, DSA private key's p).
fn seq_int_bits(der_bytes: &[u8], index: usize) -> Option<u32> {
    let (seq, _) = der::read(der_bytes)?;
    let ch = der::children(seq.value);
    ch.get(index)
        .filter(|t| t.tag == INTEGER)
        .map(|t| der::int_bits(t.value))
}

// ---------------------------------------------------------------- SSH wire format

fn ssh_string(b: &[u8]) -> Option<(&[u8], &[u8])> {
    if b.len() < 4 {
        return None;
    }
    let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
    let rest = &b[4..];
    (rest.len() >= n).then(|| (&rest[..n], &rest[n..]))
}

/// Parses an SSH public key blob: key type and RSA modulus size.
pub fn ssh_key_blob(blob: &[u8]) -> Option<AlgorithmRef> {
    let (ktype, mut rest) = ssh_string(blob)?;
    let ktype = std::str::from_utf8(ktype).ok()?;
    let k = kb();
    let base = if let Some((b, _)) = ktype.split_once("-cert-v01@") {
        // OpenSSH certificates start with a 32-byte nonce string before public key fields.
        let (_nonce, after) = ssh_string(rest)?;
        rest = after;
        b
    } else {
        ktype
    };
    if base == "ssh-rsa" {
        let (_e, rest) = ssh_string(rest)?;
        let (n, _) = ssh_string(rest)?;
        return Some(k.algorithm_ref("rsa", None, Some(der::int_bits(n))));
    }
    if base == "ssh-dss" {
        let (p, _) = ssh_string(rest)?;
        return Some(k.algorithm_ref("dsa", None, Some(der::int_bits(p))));
    }
    let r = k.resolve(base)?;
    Some(k.algorithm_ref(&r.id, r.param.as_deref(), None))
}

/// `openssh-key-v1` private key: (algorithm, encrypted).
fn openssh_private(blob: &[u8]) -> Option<(AlgorithmRef, bool)> {
    let rest = blob.strip_prefix(b"openssh-key-v1\0")?;
    let (cipher, rest) = ssh_string(rest)?;
    let (_kdf, rest) = ssh_string(rest)?;
    let (_kdfopts, rest) = ssh_string(rest)?;
    let rest = rest.get(4..)?; // number of keys
    let (pubkey, _) = ssh_string(rest)?;
    Some((ssh_key_blob(pubkey)?, cipher != b"none"))
}

// ---------------------------------------------------------------- OpenPGP

fn pgp_curve_oid(b: &[u8]) -> Option<String> {
    let n = *b.first()? as usize;
    let oid = b.get(1..1 + n)?;
    der::oid_string(oid)
}

fn pgp_algorithm(algo: u8, body: &[u8]) -> Option<AlgorithmRef> {
    let k = kb();
    let mpi_bits = |b: &[u8]| b.get(0..2).map(|x| u16::from_be_bytes([x[0], x[1]]) as u32);
    Some(match algo {
        1..=3 => k.algorithm_ref("rsa", None, mpi_bits(body)),
        16 | 20 => k.algorithm_ref("elgamal", None, mpi_bits(body)),
        17 => k.algorithm_ref("dsa", None, mpi_bits(body)),
        18 | 19 => {
            let c = pgp_curve_oid(body);
            match c.as_deref() {
                Some("1.3.6.1.4.1.3029.1.5.1") => k.algorithm_ref("x25519", None, None),
                Some("1.3.101.110") => k.algorithm_ref("x25519", None, None),
                Some("1.3.101.111") => k.algorithm_ref("x448", None, None),
                c => {
                    let cv = c.and_then(curves::from_oid);
                    k.algorithm_ref(if algo == 18 { "ecdh" } else { "ecdsa" }, cv, None)
                }
            }
        }
        22 => match pgp_curve_oid(body).as_deref() {
            Some("1.3.101.113") => k.algorithm_ref("ed448", None, None),
            _ => k.algorithm_ref("ed25519", None, None),
        },
        25 => k.algorithm_ref("x25519", None, None),
        26 => k.algorithm_ref("x448", None, None),
        27 => k.algorithm_ref("ed25519", None, None),
        28 => k.algorithm_ref("ed448", None, None),
        // draft-ietf-openpgp-pqc composite algorithms
        30 | 31 => k.algorithm_ref("composite-ml-dsa", None, None),
        32..=34 => k.algorithm_ref("slh-dsa", None, None),
        35 => k.algorithm_ref("ml-kem", Some("768"), None),
        36 => k.algorithm_ref("ml-kem", Some("1024"), None),
        _ => return None,
    })
}

fn pgp_pub_params_end(algo: u8, body: &[u8]) -> Option<usize> {
    let skip_mpis = |count: usize, mut p: usize| -> Option<usize> {
        for _ in 0..count {
            let b0 = *body.get(p)? as usize;
            let b1 = *body.get(p + 1)? as usize;
            let bits = (b0 << 8) | b1;
            let bytes = bits.div_ceil(8);
            p = p.checked_add(2)?.checked_add(bytes)?;
            if p > body.len() {
                return None;
            }
        }
        Some(p)
    };
    let skip_curve_and_mpis = |mpis: usize| -> Option<usize> {
        let n = *body.first()? as usize;
        if n == 0 || n == 255 {
            return None;
        }
        let p = 1usize.checked_add(n)?;
        if p > body.len() {
            return None;
        }
        skip_mpis(mpis, p)
    };
    match algo {
        1..=3 => skip_mpis(2, 0),
        16 | 20 => skip_mpis(3, 0),
        17 => skip_mpis(4, 0),
        18 => {
            let p = skip_curve_and_mpis(1)?;
            let kdf_len = *body.get(p)? as usize;
            let end = p.checked_add(1)?.checked_add(kdf_len)?;
            (end <= body.len()).then_some(end)
        }
        19 | 22 => skip_curve_and_mpis(1),
        25..=28 => {
            let n = match algo {
                25 => 32,
                26 => 56,
                27 => 32,
                28 => 57,
                _ => unreachable!(),
            };
            (n <= body.len()).then_some(n)
        }
        _ => None,
    }
}

/// Key packets in an OpenPGP message: (is_secret, algorithm, packet_body, is_encrypted).
fn pgp_keys(mut data: &[u8]) -> Vec<(bool, AlgorithmRef, &[u8], bool)> {
    let mut out = Vec::new();
    while let Some((&h, rest)) = data.split_first() {
        if h & 0x80 == 0 {
            break;
        }
        let (tag, len, rest) = if h & 0x40 != 0 {
            let tag = h & 0x3f;
            let Some((&a, r)) = rest.split_first() else {
                break;
            };
            match a {
                0..=191 => (tag, a as usize, r),
                192..=223 => {
                    let Some((&b, r2)) = r.split_first() else {
                        break;
                    };
                    (tag, (((a as usize) - 192) << 8) + b as usize + 192, r2)
                }
                255 if r.len() >= 4 => (
                    tag,
                    u32::from_be_bytes([r[0], r[1], r[2], r[3]]) as usize,
                    &r[4..],
                ),
                _ => break,
            }
        } else {
            let tag = (h >> 2) & 0x0f;
            match h & 3 {
                0 if !rest.is_empty() => (tag, rest[0] as usize, &rest[1..]),
                1 if rest.len() >= 2 => (
                    tag,
                    u16::from_be_bytes([rest[0], rest[1]]) as usize,
                    &rest[2..],
                ),
                2 if rest.len() >= 4 => (
                    tag,
                    u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize,
                    &rest[4..],
                ),
                _ => (tag, rest.len(), rest),
            }
        };
        if rest.len() < len {
            break;
        }
        let body = &rest[..len];
        if matches!(tag, 5 | 6 | 7 | 14)
            && let Some(&ver) = body.first()
        {
            let (algo_idx, off) = match ver {
                3 => (7, 8),
                4 => (5, 6),
                5 | 6 => (5, 10),
                _ => (0, 0),
            };
            if off > 0
                && let Some(&algo) = body.get(algo_idx)
                && let Some(params) = body.get(off..)
                && let Some(a) = pgp_algorithm(algo, params)
            {
                let secret = matches!(tag, 5 | 7);
                let encrypted = if secret {
                    pgp_pub_params_end(algo, params)
                        .and_then(|end| params.get(end))
                        .is_some_and(|&s2k| s2k != 0)
                } else {
                    false
                };
                out.push((secret, a, body, encrypted));
            }
        }
        data = &rest[len..];
    }
    out
}

// ---------------------------------------------------------------- X.509

struct ParsedCert {
    asset: CertificateAsset,
    sig_hash: Option<AlgorithmRef>,
}

fn parse_cert(der_bytes: &[u8], format: &str) -> Option<ParsedCert> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(der_bytes).ok()?;
    let k = kb();
    let public_key = spki_algorithm(cert.public_key().raw)
        .unwrap_or_else(|| unknown_oid(&cert.public_key().algorithm.algorithm.to_id_string()));
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let (signature, sig_hash, hash_name) = match oids::lookup(&sig_oid) {
        Some(info) => {
            let hash = info.hash.map(|h| {
                let (id, p) = oids::hash_ref(h);
                k.algorithm_ref(id, p.as_deref(), None)
            });
            (
                k.algorithm_ref(info.algorithm, info.param, None),
                hash,
                info.hash.map(str::to_string),
            )
        }
        None if oids::is_composite_mldsa(&sig_oid) => {
            (k.algorithm_ref("composite-ml-dsa", None, None), None, None)
        }
        None => (unknown_oid(&sig_oid), None, None),
    };
    // RSASSA-PSS names its hash in the parameters (default SHA-1).
    let (sig_hash, hash_name) = if sig_oid == RSASSA_PSS && hash_name.is_none() {
        let h = pss_hash(der_bytes).unwrap_or("sha1");
        let (id, p) = oids::hash_ref(h);
        (
            Some(k.algorithm_ref(id, p.as_deref(), None)),
            Some(h.to_string()),
        )
    } else {
        (sig_hash, hash_name)
    };
    let expired = cert.validity().not_after.to_datetime().date() < crate::risk::today();
    let fmt_time = |t: &ASN1Time| crate::risk::fmt_date(t.to_datetime().date());
    let rfc3339 = |t: &ASN1Time| {
        let d = t.to_datetime();
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            d.year(),
            u8::from(d.month()),
            d.day(),
            d.hour(),
            d.minute(),
            d.second()
        )
    };
    let mut san = Vec::new();
    if let Ok(Some(ext)) = cert.subject_alternative_name() {
        for n in &ext.value.general_names {
            match n {
                GeneralName::DNSName(d) => san.push(d.to_string()),
                GeneralName::IPAddress(ip) => san.push(format!("ip:{}", hex::encode(ip))),
                _ => {}
            }
        }
    }
    let mut eku = Vec::new();
    if let Ok(Some(ext)) = cert.extended_key_usage() {
        let e = ext.value;
        for (on, name) in [
            (e.server_auth, "serverAuth"),
            (e.client_auth, "clientAuth"),
            (e.code_signing, "codeSigning"),
            (e.email_protection, "emailProtection"),
            (e.time_stamping, "timeStamping"),
            (e.ocsp_signing, "ocspSigning"),
        ] {
            if on {
                eku.push(name.to_string());
            }
        }
    }
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    Some(ParsedCert {
        asset: CertificateAsset {
            id: fp(der_bytes),
            self_signed: subject == issuer,
            subject,
            issuer,
            serial: cert.raw_serial_as_string(),
            not_before: fmt_time(&cert.validity().not_before),
            not_after: fmt_time(&cert.validity().not_after),
            not_before_utc: Some(rfc3339(&cert.validity().not_before)),
            not_after_utc: Some(rfc3339(&cert.validity().not_after)),
            public_key,
            signature,
            signature_hash: hash_name,
            is_ca: cert.is_ca(),
            san,
            extended_key_usage: eku,
            format: format.to_string(),
            expired,
            locations: Vec::new(),
        },
        sig_hash,
    })
}

const RSASSA_PSS: &str = "1.2.840.113549.1.1.10";

/// Hash of an RSASSA-PSS certificate signature: `RSASSA-PSS-params` →
/// `[0] hashAlgorithm` (absent means SHA-1).
fn pss_hash(cert_der: &[u8]) -> Option<&'static str> {
    let (cert, _) = der::read(cert_der)?;
    let sig_alg = *der::children(cert.value).get(1)?;
    let params = *der::children(sig_alg.value).get(1)?;
    let Some(hash) = der::children(params.value)
        .into_iter()
        .find(|t| t.tag == 0xa0)
    else {
        return Some("sha1");
    };
    let (alg, _) = der::read(hash.value)?;
    let (oid, _) = der::algorithm_identifier(&alg)?;
    let info = oids::lookup(&oid)?;
    Some(match (info.algorithm, info.param) {
        ("sha1", _) => "sha1",
        ("md5", _) => "md5",
        ("sha2", Some("224")) => "sha224",
        ("sha2", Some("256")) => "sha256",
        ("sha2", Some("384")) => "sha384",
        ("sha2", Some("512")) => "sha512",
        ("sha3", Some("256")) => "sha3-256",
        ("sha3", Some("384")) => "sha3-384",
        ("sha3", Some("512")) => "sha3-512",
        _ => return None,
    })
}

fn short_name(dn: &str) -> String {
    dn.split(',')
        .map(str::trim)
        .find_map(|p| p.strip_prefix("CN="))
        .unwrap_or(dn)
        .to_string()
}

// ---------------------------------------------------------------- findings

/// Findings and asset for a certificate seen on a network endpoint.
pub fn certificate_findings(
    der_bytes: &[u8],
    format: &str,
    endpoint: &str,
    lang: crate::i18n::Lang,
) -> FileOutput {
    let ctx = FileCtx {
        path: endpoint,
        file_name: "",
        bytes: &[],
        text: None,
        lang,
        keystore_password: None,
    };
    let mut em = Emitter {
        ctx: &ctx,
        out: FileOutput::default(),
        test: false,
    };
    let loc = Location {
        endpoint: Some(endpoint.to_string()),
        ..Default::default()
    };
    em.certificate(der_bytes, format, loc);
    em.out
}

struct Emitter<'a> {
    ctx: &'a FileCtx<'a>,
    out: FileOutput,
    test: bool,
}

impl<'a> Emitter<'a> {
    fn loc(&self, line: Option<usize>, snip: Option<String>) -> Location {
        Location {
            path: Some(self.ctx.path.to_string()),
            line,
            column: None,
            endpoint: None,
            snippet: snip,
        }
    }

    fn draft(
        &self,
        rule: &str,
        cat: Category,
        alg: AlgorithmRef,
        op: Operation,
        loc: Location,
    ) -> Draft {
        let oid = (alg.id == "unknown").then(|| alg.param.clone()).flatten();
        let mut d = Draft::new(rule, cat, alg, op);
        d.location = loc;
        if let Some(oid) = oid {
            d.context.insert("oid".into(), oid);
        }
        if self.test {
            d.context.insert("test".into(), "true".into());
        }
        d
    }

    fn push(&mut self, d: Draft) {
        self.out.findings.push(finish(d, self.ctx.lang));
    }

    fn certificate(&mut self, der_bytes: &[u8], format: &str, loc: Location) {
        let Some(pc) = parse_cert(der_bytes, format) else {
            self.out.issues.push(ScanIssue {
                target: self.ctx.path.into(),
                message: format!("unparseable certificate ({format})"),
            });
            return;
        };
        let c = &pc.asset;
        let cn = short_name(&c.subject);
        let mut ctx_pairs = vec![
            ("subject", cn.clone()),
            ("issuer", short_name(&c.issuer)),
            ("not_after", c.not_after.clone()),
            ("ca", c.is_ca.to_string()),
            ("self_signed", c.self_signed.to_string()),
        ];
        if c.expired {
            ctx_pairs.push(("expired", "true".into()));
        }
        let mut d = self.draft(
            "cert.public-key",
            Category::Certificate,
            c.public_key.clone(),
            Operation::Certificate,
            loc.clone(),
        );
        d.primitive = Some(
            match kb().get(&c.public_key.id).map(|a| a.default_primitive()) {
                Some(p @ (Primitive::Kem | Primitive::KeyAgree)) => p,
                _ => Primitive::Signature,
            },
        );
        for (k, v) in &ctx_pairs {
            d.context.insert((*k).into(), v.clone());
        }
        d.asset = Some(c.id.clone());
        self.push(d);
        if !(c.self_signed && c.is_ca) {
            let mut d = self.draft(
                "cert.signature",
                Category::Certificate,
                c.signature.clone(),
                Operation::Sign,
                loc.clone(),
            );
            for (k, v) in &ctx_pairs {
                d.context.insert((*k).into(), v.clone());
            }
            d.asset = Some(c.id.clone());
            d.primitive = Some(Primitive::Signature);
            if let Some(h) = &pc.sig_hash
                && matches!(
                    kb().classify(h).status,
                    QuantumStatus::Broken | QuantumStatus::Weak
                )
            {
                let mut hd = d.clone();
                hd.rule_id = "cert.signature#hash".into();
                hd.algorithm = h.clone();
                hd.operation = Operation::Digest;
                hd.primitive = None;
                self.push(hd);
            }
            self.push(d);
        }
        if c.expired {
            // Hygiene, not quantum risk: informational.
            let mut d = self.draft(
                "cert.expired",
                Category::Certificate,
                c.public_key.clone(),
                Operation::Certificate,
                loc.clone(),
            );
            d.status = Some(QuantumStatus::Unknown);
            d.primitive = Some(Primitive::Signature);
            d.confidence = Confidence::High;
            for (k, v) in &ctx_pairs {
                d.context.insert((*k).into(), v.clone());
            }
            d.tags.push("expired-certificate".into());
            d.asset = Some(c.id.clone());
            self.push(d);
        }
        let mut asset = pc.asset;
        asset.locations.push(loc);
        self.out.certificates.push(asset);
    }

    fn key(
        &mut self,
        kind: &str,
        alg: AlgorithmRef,
        format: &str,
        encrypted: bool,
        raw: &[u8],
        loc: Location,
    ) {
        let id = fp(raw)[..32].to_string();
        let rule = match kind {
            "private-key" => "key.private",
            "secret-key" => "key.secret",
            "public-key" => "key.public",
            _ => "key.parameters",
        };
        let mut d = self.draft(
            rule,
            Category::Key,
            alg.clone(),
            Operation::KeyLoad,
            loc.clone(),
        );
        d.context.insert("format".into(), format.into());
        if kind == "private-key" || kind == "secret-key" {
            d.context.insert("encrypted".into(), encrypted.to_string());
            if !encrypted {
                d.tags.push(format!("unencrypted-{kind}"));
            }
        }
        d.asset = Some(id.clone());
        if kind == "parameters" {
            d.primitive = Some(Primitive::KeyAgree);
        }
        self.push(d);
        self.out.keys.push(KeyAsset {
            id,
            kind: kind.into(),
            algorithm: alg,
            format: format.into(),
            encrypted,
            comment: None,
            protection: None,
            locations: vec![loc],
        });
    }
}

static PEM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN ([A-Z0-9 .#-]+)-----([\s\S]*?)-----END ([A-Z0-9 .#-]+)-----").unwrap()
});
static SSH_PUB_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(?:^|[\s,])((?:ssh|ecdsa|sk)-[\w@.-]+)\s+(AAAA[A-Za-z0-9+/]+={0,3})").unwrap()
});

fn pem_body(body: &str) -> Option<Vec<u8>> {
    // Skip RFC 1421 / OpenPGP armor headers ("Proc-Type: ...", "Version: ...") and the CRC line.
    let body = body.trim_start_matches(['\r', '\n']);
    let mut b64 = String::new();
    let has_headers = body.lines().any(|l| l.contains(": "));
    let mut in_headers = has_headers;
    for line in body.lines() {
        let l = line.trim();
        if in_headers {
            if l.is_empty() {
                in_headers = false;
            }
            continue;
        }
        if l.starts_with('=') && l.len() <= 6 {
            continue;
        }
        b64.push_str(l);
    }
    if has_headers && b64.is_empty() {
        b64 = body
            .lines()
            .filter(|l| !l.contains(':'))
            .map(str::trim)
            .collect();
    }
    STANDARD.decode(b64.as_bytes()).ok()
}

/// Scans one file for certificates and key material.
pub fn scan_file(ctx: &FileCtx<'_>, detected_language: bool) -> FileOutput {
    let mut em = Emitter {
        ctx,
        out: FileOutput::default(),
        test: super::lang::is_test_path(ctx.path),
    };
    let lower = ctx.file_name.to_ascii_lowercase();
    let bytes = ctx.bytes;

    // Binary keystores and DER files.
    if bytes.len() >= 4 && bytes[..4] == [0xfe, 0xed, 0xfe, 0xed]
        || bytes.len() >= 4 && bytes[..4] == [0xce, 0xce, 0xce, 0xce]
    {
        jks(&mut em);
        return em.out;
    }
    let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let der_like = bytes.first() == Some(&SEQUENCE)
        && matches!(
            ext,
            "der" | "cer" | "crt" | "p12" | "pfx" | "key" | "pub" | "p7b" | "p7c" | "p7s"
        )
        && bytes
            .iter()
            .take(64)
            .any(|b| *b < 0x09 || (*b > 0x0d && *b < 0x20) || *b >= 0x80);
    // Binary OpenPGP (transferable keys, keyrings): the first byte is a packet tag.
    let pgp_binary = matches!(ext, "gpg" | "pgp" | "key" | "pub")
        && bytes
            .first()
            .is_some_and(|b| b & 0x80 != 0 && b & 0x40 == 0 || matches!(b, 0xc5 | 0xc6));
    if pgp_binary {
        let loc = em.loc(None, None);
        for (secret, a, pkt, enc) in pgp_keys(bytes) {
            em.key(
                if secret { "private-key" } else { "public-key" },
                a,
                "openpgp",
                enc,
                pkt,
                loc.clone(),
            );
        }
        return em.out;
    }
    if ctx.text.is_none() || der_like {
        if lower.ends_with(".p12") || lower.ends_with(".pfx") {
            pkcs12(&mut em);
        } else if bytes.first() == Some(&SEQUENCE) {
            let loc = em.loc(None, None);
            let format = if matches!(ext, "p7b" | "p7c" | "p7s") {
                "pkcs7"
            } else {
                "der"
            };
            der_blob(&mut em, bytes, format, loc);
        }
        return em.out;
    }
    let Some(text) = ctx.text else { return em.out };
    if jwk::is_candidate(&lower, Some(text)) {
        let before = em.out.findings.len();
        jwk::scan(&mut em, text);
        if em.out.findings.len() > before || !text.contains("-----BEGIN ") {
            super::source::apply_inline_suppressions(&mut em.out.findings, text);
            return em.out;
        }
    }

    // PEM blocks (also inside source strings with escaped newlines).
    let (unescaped, offsets);
    let (pem_text, map): (&str, Option<&[usize]>) =
        if text.contains("-----BEGIN ") && text.contains("\\n") {
            (unescaped, offsets) = unescape_newlines(text);
            (&unescaped, Some(&offsets))
        } else {
            (text, None)
        };
    // Lines and snippets always refer to the original file.
    let idx = LineIndex::new(text);
    for caps in PEM_RE.captures_iter(pem_text) {
        let label = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        if caps.get(3).map(|m| m.as_str()) != Some(label) {
            continue;
        }
        let start = caps.get(0).unwrap().start();
        let start = map.map_or(start, |m| m[start]);
        let (line, _) = idx.position(start);
        let loc = em.loc(Some(line), Some(snippet(idx.line(text, line))));
        let body = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let encrypted_legacy = body.contains("Proc-Type: 4,ENCRYPTED");
        let Some(data) = pem_body(body) else {
            if !encrypted_legacy {
                em.out.issues.push(ScanIssue {
                    target: ctx.path.into(),
                    message: format!("invalid base64 in PEM block '{label}'"),
                });
            }
            continue;
        };
        pem_block(&mut em, label, &data, encrypted_legacy, loc);
    }

    // OpenSSH public keys (authorized_keys, known_hosts, *.pub) outside source code.
    if !detected_language {
        for caps in SSH_PUB_RE.captures_iter(text) {
            let Ok(blob) = STANDARD.decode(caps[2].as_bytes()) else {
                continue;
            };
            let Some(alg) = ssh_key_blob(&blob) else {
                continue;
            };
            let (line, _) = idx.position(caps.get(1).unwrap().start());
            let loc = em.loc(
                Some(line),
                Some(snippet(
                    &idx.line(text, line).chars().take(80).collect::<String>(),
                )),
            );
            let fmt = if lower.contains("known_hosts") {
                "known_hosts"
            } else if lower.contains("authorized_keys") {
                "authorized_keys"
            } else {
                "openssh-public"
            };
            em.key("public-key", alg, fmt, false, &blob, loc);
        }
        if text.starts_with("PuTTY-User-Key-File-") {
            let b64: String = text
                .lines()
                .skip_while(|l| !l.starts_with("Public-Lines:"))
                .skip(1)
                .take_while(|l| !l.contains(':'))
                .collect();
            let encrypted = !text.lines().any(|l| l.trim() == "Encryption: none");
            if let Ok(blob) = STANDARD.decode(b64.trim())
                && let Some(alg) = ssh_key_blob(&blob)
            {
                em.key(
                    "private-key",
                    alg,
                    "putty-ppk",
                    encrypted,
                    &blob,
                    em.loc(Some(1), None),
                );
            }
        }
    }
    super::source::apply_inline_suppressions(&mut em.out.findings, text);
    em.out
}

fn pem_block(
    em: &mut Emitter<'_>,
    label: &str,
    data: &[u8],
    encrypted_legacy: bool,
    loc: Location,
) {
    let k = kb();
    match label {
        "CERTIFICATE" | "TRUSTED CERTIFICATE" | "X509 CERTIFICATE" => {
            // A TRUSTED CERTIFICATE has trailing auxiliary data; parse_cert ignores it.
            em.certificate(data, "pem", loc);
        }
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => {
            // CertificationRequestInfo → SubjectPublicKeyInfo is its third element.
            let alg = der::read(data)
                .and_then(|(seq, _)| der::children(seq.value).first().copied())
                .and_then(|info| der::children(info.value).get(2).copied())
                .and_then(|spki| {
                    let mut buf = vec![SEQUENCE];
                    buf.extend(encode_len(spki.value.len()));
                    buf.extend_from_slice(spki.value);
                    spki_algorithm(&buf)
                });
            if let Some(a) = alg {
                let mut d = em.draft(
                    "cert.request",
                    Category::Certificate,
                    a,
                    Operation::Certificate,
                    loc,
                );
                d.primitive = Some(Primitive::Signature);
                em.push(d);
            }
        }
        "RSA PRIVATE KEY" => {
            let bits = if encrypted_legacy {
                None
            } else {
                rsa_private_bits(data)
            };
            em.key(
                "private-key",
                k.algorithm_ref("rsa", None, bits),
                "pkcs1",
                encrypted_legacy,
                data,
                loc,
            );
        }
        "RSA PUBLIC KEY" => em.key(
            "public-key",
            k.algorithm_ref("rsa", None, rsa_public_bits(data)),
            "pkcs1",
            false,
            data,
            loc,
        ),
        "EC PRIVATE KEY" => {
            let alg = if encrypted_legacy {
                k.algorithm_ref("ecc", None, None)
            } else {
                sec1_algorithm(data).unwrap_or_else(|| k.algorithm_ref("ecc", None, None))
            };
            em.key("private-key", alg, "sec1", encrypted_legacy, data, loc);
        }
        "DSA PRIVATE KEY" => {
            let bits = if encrypted_legacy {
                None
            } else {
                seq_int_bits(data, 1)
            };
            em.key(
                "private-key",
                k.algorithm_ref("dsa", None, bits),
                "dsa",
                encrypted_legacy,
                data,
                loc,
            );
        }
        "PRIVATE KEY" => {
            if let Some(a) = pkcs8_algorithm(data) {
                em.key("private-key", a, "pkcs8", false, data, loc);
            }
        }
        "ENCRYPTED PRIVATE KEY" => encrypted_pkcs8(em, data, loc),
        "PUBLIC KEY" => {
            if let Some(a) = spki_algorithm(data) {
                em.key("public-key", a, "spki", false, data, loc);
            }
        }
        "DH PARAMETERS" | "X9.42 DH PARAMETERS" => {
            em.key(
                "parameters",
                k.algorithm_ref("dh", None, seq_int_bits(data, 0)),
                "dhparam",
                false,
                data,
                loc,
            );
        }
        "OPENSSH PRIVATE KEY" => {
            if let Some((a, enc)) = openssh_private(data) {
                em.key("private-key", a, "openssh", enc, data, loc);
            }
        }
        "SSH2 PUBLIC KEY" => {
            if let Some(a) = ssh_key_blob(data) {
                em.key("public-key", a, "ssh2", false, data, loc);
            }
        }
        "PKCS7" | "CMS" | "PKCS #7 SIGNED DATA" => {
            cms::emit(em, data, "pkcs7", loc);
        }
        "PGP PUBLIC KEY BLOCK" | "PGP PRIVATE KEY BLOCK" => {
            for (secret, a, pkt, enc) in pgp_keys(data) {
                em.key(
                    if secret { "private-key" } else { "public-key" },
                    a,
                    "openpgp",
                    enc,
                    pkt,
                    loc.clone(),
                );
            }
        }
        _ => {}
    }
}

fn encode_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let bytes: Vec<u8> = n
            .to_be_bytes()
            .iter()
            .copied()
            .skip_while(|b| *b == 0)
            .collect();
        let mut v = vec![0x80 | bytes.len() as u8];
        v.extend(bytes);
        v
    }
}

/// Cipher and hash protecting an `EncryptedPrivateKeyInfo` (PKCS#8): PBES1,
/// PKCS#12 PBE and PBES2 (PBKDF2 PRF + encryption scheme).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Pbe {
    /// Knowledge-base cipher id and key bits.
    cipher: Option<(&'static str, Option<u32>)>,
    /// Knowledge-base hash id (PBES1 digest or PBKDF2 PRF).
    hash: Option<&'static str>,
}

fn pbe_cipher_oid(oid: &str) -> Option<(&'static str, Option<u32>)> {
    Some(match oid {
        "2.16.840.1.101.3.4.1.2" | "2.16.840.1.101.3.4.1.6" => ("aes", Some(128)),
        "2.16.840.1.101.3.4.1.22" | "2.16.840.1.101.3.4.1.26" => ("aes", Some(192)),
        "2.16.840.1.101.3.4.1.42" | "2.16.840.1.101.3.4.1.46" => ("aes", Some(256)),
        "1.2.840.113549.3.7" => ("3des", None),
        "1.3.14.3.2.7" => ("des", None),
        "1.2.840.113549.3.2" => ("rc2", None),
        "1.2.840.113549.3.4" => ("rc4", None),
        "1.2.156.10197.1.104.2" => ("sm4", None),
        _ => return None,
    })
}

fn pbe_prf_oid(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "1.2.840.113549.2.7" => "sha1",
        "1.2.840.113549.2.5" => "md5",
        "1.2.840.113549.2.8"
        | "1.2.840.113549.2.9"
        | "1.2.840.113549.2.10"
        | "1.2.840.113549.2.11" => "sha2",
        _ => return None,
    })
}

fn pbe_info(data: &[u8]) -> Option<Pbe> {
    let (seq, _) = der::read(data)?;
    let alg = *der::children(seq.value).first()?;
    let parts = der::children(alg.value);
    let oid = parts
        .first()
        .filter(|t| t.tag == OID)
        .and_then(|t| der::oid_string(t.value))?;
    let pbes1 = |cipher: &'static str, hash: &'static str| Pbe {
        cipher: Some((cipher, None)),
        hash: Some(hash),
    };
    Some(match oid.as_str() {
        "1.2.840.113549.1.5.1" => pbes1("des", "md2"),
        "1.2.840.113549.1.5.3" => pbes1("des", "md5"),
        "1.2.840.113549.1.5.4" => pbes1("rc2", "md2"),
        "1.2.840.113549.1.5.6" => pbes1("rc2", "md5"),
        "1.2.840.113549.1.5.10" => pbes1("des", "sha1"),
        "1.2.840.113549.1.5.11" => pbes1("rc2", "sha1"),
        "1.2.840.113549.1.12.1.1" | "1.2.840.113549.1.12.1.2" => pbes1("rc4", "sha1"),
        "1.2.840.113549.1.12.1.3" | "1.2.840.113549.1.12.1.4" => pbes1("3des", "sha1"),
        "1.2.840.113549.1.12.1.5" | "1.2.840.113549.1.12.1.6" => pbes1("rc2", "sha1"),
        // PBES2: SEQUENCE { keyDerivationFunc, encryptionScheme }
        "1.2.840.113549.1.5.13" => {
            let params = der::children(parts.get(1)?.value);
            let mut pbe = Pbe::default();
            if let Some(enc) = params.get(1)
                && let Some((enc_oid, _)) = der::algorithm_identifier(enc)
            {
                pbe.cipher = pbe_cipher_oid(&enc_oid);
            }
            if let Some(kdf) = params.first() {
                let kdf_parts = der::children(kdf.value);
                // PBKDF2-params: salt, iterationCount, keyLength?, prf (default hmacWithSHA1)
                let pbkdf2 = kdf_parts
                    .first()
                    .and_then(|t| der::oid_string(t.value))
                    .is_some_and(|o| o == "1.2.840.113549.1.5.12");
                if pbkdf2 {
                    let prf = kdf_parts
                        .get(1)
                        .map(|p| der::children(p.value))
                        .and_then(|c| {
                            c.iter()
                                .find(|t| t.tag == SEQUENCE)
                                .and_then(der::algorithm_identifier)
                        })
                        .map(|(o, _)| o);
                    pbe.hash = match prf {
                        Some(o) => pbe_prf_oid(&o),
                        None => Some("sha1"),
                    };
                }
            }
            pbe
        }
        _ => return None,
    })
}

/// Findings for a weak cipher or hash protecting an encrypted PKCS#8 key.
fn encrypted_pkcs8(em: &mut Emitter<'_>, data: &[u8], loc: Location) {
    let k = kb();
    let pbe = pbe_info(data).unwrap_or_default();
    let protection = pbe.cipher.map(|(id, bits)| k.algorithm_ref(id, None, bits));
    let weak = |a: &AlgorithmRef| {
        matches!(
            k.classify(a).status,
            QuantumStatus::Broken | QuantumStatus::Weak
        )
    };
    if let Some(c) = protection.clone().filter(|c| weak(c)) {
        let mut d = em.draft(
            "key.pkcs8.weak-pbe",
            Category::Key,
            c,
            Operation::Encrypt,
            loc.clone(),
        );
        d.primitive = Some(Primitive::BlockCipher);
        em.push(d);
    }
    if let Some(h) = pbe.hash.map(|h| k.algorithm_ref(h, None, None))
        && weak(&h)
    {
        let mut d = em.draft(
            "key.pkcs8.weak-pbe#hash",
            Category::Key,
            h,
            Operation::Digest,
            loc.clone(),
        );
        d.primitive = Some(Primitive::Hash);
        em.push(d);
    }
    em.out.keys.push(KeyAsset {
        id: fp(data)[..32].to_string(),
        kind: "private-key".into(),
        algorithm: AlgorithmRef {
            id: "unknown".into(),
            name: "encrypted PKCS#8".into(),
            param: None,
            bits: None,
        },
        format: "pkcs8-encrypted".into(),
        encrypted: true,
        comment: None,
        protection,
        locations: vec![loc],
    });
}

/// Reference for an algorithm OID the knowledge base does not know.
fn unknown_oid(oid: &str) -> AlgorithmRef {
    AlgorithmRef {
        id: "unknown".into(),
        name: format!("unknown ({oid})"),
        param: Some(oid.to_string()),
        bits: None,
    }
}

/// Text with `\n` / `\r\n` escapes turned into newlines, and for each byte of
/// the result its offset in the original (so findings keep original lines).
fn unescape_newlines(text: &str) -> (String, Vec<usize>) {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut map = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i..].starts_with(b"\\r\\n") {
            out.push(b'\n');
            map.push(i);
            i += 4;
        } else if b[i..].starts_with(b"\\n") {
            out.push(b'\n');
            map.push(i);
            i += 2;
        } else {
            out.push(b[i]);
            map.push(i);
            i += 1;
        }
    }
    map.push(b.len());
    (String::from_utf8_lossy(&out).into_owned(), map)
}

/// A DER file: certificate, PKCS#7/CMS, PKCS#8, encrypted PKCS#8 or SPKI.
fn der_blob(em: &mut Emitter<'_>, data: &[u8], format: &str, loc: Location) {
    if cms::emit(em, data, "pkcs7", loc.clone()) {
        return;
    }
    if parse_cert(data, format).is_some() {
        em.certificate(data, format, loc);
    } else if pbe_info(data).is_some() {
        encrypted_pkcs8(em, data, loc);
    } else if let Some(a) = pkcs8_algorithm(data) {
        em.key("private-key", a, "pkcs8-der", false, data, loc);
    } else if let Some(a) = spki_algorithm(data) {
        em.key("public-key", a, "spki-der", false, data, loc);
    }
}

fn pkcs12(em: &mut Emitter<'_>) {
    let b = em.ctx.bytes;
    let has = |needle: &[u8]| b.windows(needle.len()).any(|w| w == needle);
    const PBE_RC2_40: &[u8] = &[
        0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x06,
    ];
    const PBE_3DES: &[u8] = &[
        0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x01, 0x03,
    ];
    let k = kb();
    let loc = em.loc(None, None);
    for (needle, alg) in [(PBE_RC2_40, "rc2"), (PBE_3DES, "3des")] {
        if has(needle) {
            let mut d = em.draft(
                "keystore.pkcs12.legacy-pbe",
                Category::Key,
                k.algorithm_ref(alg, None, None),
                Operation::Encrypt,
                loc.clone(),
            );
            d.primitive = Some(Primitive::BlockCipher);
            d.confidence = Confidence::High;
            em.push(d);
        }
    }
    let contents = pkcs12::read(b, em.ctx.keystore_password);
    let lang = em.ctx.lang;
    let comment = match &contents {
        None => Some(crate::i18n::t(lang, "keys.pkcs12-unparsed")),
        Some(c) if c.failed > 0 => {
            em.out.issues.push(ScanIssue {
                target: em.ctx.path.into(),
                message: crate::i18n::t(lang, "keys.pkcs12-wrong-password"),
            });
            Some(crate::i18n::t(lang, "keys.pkcs12-wrong-password"))
        }
        Some(c) if c.locked > 0 => Some(crate::i18n::t(lang, "keys.pkcs12-locked")),
        Some(_) => None,
    };
    for (name, cert) in contents.iter().flat_map(|c| &c.certs) {
        let mut l = loc.clone();
        l.snippet = name.as_ref().map(|n| format!("alias: {n}"));
        em.certificate(cert, "pkcs12", l);
    }
    for (name, key) in contents.iter().flat_map(|c| &c.keys) {
        let Some(a) = pkcs8_algorithm(key) else {
            continue;
        };
        let mut l = loc.clone();
        l.snippet = name.as_ref().map(|n| format!("alias: {n}"));
        // Stored inside the (encrypted or MAC-protected) keystore.
        em.key("private-key", a, "pkcs12", true, key, l);
    }
    em.out.keys.push(KeyAsset {
        id: fp(b)[..32].to_string(),
        kind: "keystore".into(),
        algorithm: AlgorithmRef {
            id: "unknown".into(),
            name: "PKCS#12".into(),
            param: None,
            bits: None,
        },
        format: "pkcs12".into(),
        encrypted: true,
        comment,
        protection: None,
        locations: vec![loc],
    });
}

fn jks(em: &mut Emitter<'_>) {
    let b = em.ctx.bytes;
    let mut p = 4usize;
    let u32_at = |p: usize| {
        b.get(p..p + 4)
            .map(|x| u32::from_be_bytes([x[0], x[1], x[2], x[3]]))
    };
    let u16_at = |p: usize| {
        b.get(p..p + 2)
            .map(|x| u16::from_be_bytes([x[0], x[1]]) as usize)
    };
    let Some(version) = u32_at(p) else { return };
    p += 4;
    let Some(count) = u32_at(p) else { return };
    p += 4;
    let format = if b[0] == 0xfe { "jks" } else { "jceks" };
    let mut certs: Vec<(String, Vec<u8>)> = Vec::new();
    for _ in 0..count.min(10_000) {
        let Some(tag) = u32_at(p) else { break };
        p += 4;
        let Some(alen) = u16_at(p) else { break };
        let alias = String::from_utf8_lossy(b.get(p + 2..p + 2 + alen).unwrap_or(&[])).to_string();
        p += 2 + alen + 8;
        let read_cert = |p: &mut usize| -> Option<Vec<u8>> {
            if version == 2 {
                let tlen = u16_at(*p)?;
                *p += 2 + tlen;
            }
            let clen = u32_at(*p)? as usize;
            *p += 4;
            let c = b.get(*p..*p + clen)?.to_vec();
            *p += clen;
            Some(c)
        };
        match tag {
            1 => {
                let Some(klen) = u32_at(p) else { break };
                p += 4 + klen as usize;
                let Some(n) = u32_at(p) else { break };
                p += 4;
                for _ in 0..n.min(100) {
                    match read_cert(&mut p) {
                        Some(c) => certs.push((alias.clone(), c)),
                        None => break,
                    }
                }
            }
            2 => match read_cert(&mut p) {
                Some(c) => certs.push((alias.clone(), c)),
                None => break,
            },
            _ => break, // JCEKS secret keys are serialized Java objects
        }
    }
    for (alias, c) in certs {
        let mut loc = em.loc(None, None);
        loc.snippet = Some(format!("alias: {alias}"));
        em.certificate(&c, format, loc);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_oids_are_not_reported_as_rsa() {
        let a = algorithm_from_oid("1.3.6.1.4.1.99999.1.2", None, None).unwrap();
        assert_eq!(a.id, "unknown");
        assert_eq!(a.param.as_deref(), Some("1.3.6.1.4.1.99999.1.2"));
        assert_eq!(kb().classify(&a).status, QuantumStatus::Unknown);
    }

    #[test]
    fn escaped_newlines_map_back_to_original_offsets() {
        let src = "a\\nb\\r\\nc";
        let (text, map) = unescape_newlines(src);
        assert_eq!(text, "a\nb\nc");
        assert_eq!(map[2], 3, "'b' sits at byte 3 of the original");
        assert_eq!(map[4], 8, "'c' sits at byte 8 of the original");
        assert_eq!(map[text.len()], src.len());
    }

    #[test]
    fn ssh_blob_rsa_bits() {
        // ssh-rsa blob with e=65537 and a 2048-bit modulus
        let mut blob = Vec::new();
        let put = |b: &mut Vec<u8>, s: &[u8]| {
            b.extend((s.len() as u32).to_be_bytes());
            b.extend_from_slice(s);
        };
        put(&mut blob, b"ssh-rsa");
        put(&mut blob, &[1, 0, 1]);
        let mut n = vec![0u8];
        n.push(0xc1);
        n.extend(vec![0x11; 255]);
        put(&mut blob, &n);
        let a = ssh_key_blob(&blob).unwrap();
        assert_eq!(a.id, "rsa");
        assert_eq!(a.bits, Some(2048));
    }

    fn fixture(rel: &str) -> Vec<u8> {
        std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)).unwrap()
    }

    /// Truncated and corrupted inputs must never panic and must not invent keys.
    #[test]
    fn hostile_inputs_are_safe() {
        let ctx = |b: &'static [u8]| FileCtx {
            path: "x",
            file_name: "x.apk",
            bytes: b,
            text: None,
            lang: crate::i18n::Lang::En,
            keystore_password: Some("changeit"),
        };
        for rel in [
            "tests/fixtures/archives/app.apk",
            "tests/fixtures/archives/signed.jar",
            "tests/fixtures/keystores/modern-aes.p12",
            "tests/fixtures/keystores/legacy-rc2.p12",
            "tests/fixtures/keystores/chain.p7b",
            "tests/fixtures/keystores/pgp-rsa.gpg",
        ] {
            let full = fixture(rel);
            for cut in (0..full.len()).step_by(full.len() / 97 + 1) {
                let mut part = full[..cut].to_vec();
                let _ = pkcs12::read(&part, Some("changeit"));
                let _ = cms::signed_data(&part);
                let _ = pgp_keys(&part);
                let c = ctx(&[]);
                let _ = archive::scan(&mut std::io::Cursor::new(&part), &c);
                // Flip a byte in the middle as well.
                if let Some(b) = part.get_mut(cut / 2) {
                    *b ^= 0x5a;
                }
                let _ = pkcs12::read(&part, Some("changeit"));
                let _ = archive::scan(&mut std::io::Cursor::new(&part), &c);
            }
        }
        let out = archive::scan(&mut std::io::Cursor::new(b"not a zip"), &ctx(&[]));
        assert_eq!(out.issues.len(), 1);
        assert!(pkcs12::read(b"\x30\x03\x02\x01\x03", None).is_none());
    }

    #[test]
    fn jwk_details() {
        let j = |s: &str| jwk::jwk_algorithm(&serde_json::from_str(s).unwrap());
        let (a, kind) = j(r#"{"kty":"EC","crv":"P-384","alg":"ECDH-ES","d":"AA"}"#).unwrap();
        assert_eq!(
            (a.id.as_str(), a.param.as_deref(), kind),
            ("ecdh", Some("P-384"), "private-key")
        );
        let (a, _) = j(r#"{"kty":"OKP","crv":"X25519"}"#).unwrap();
        assert_eq!(a.id, "x25519");
        let (a, kind) =
            j(r#"{"kty":"oct","alg":"A256KW","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#)
                .unwrap();
        assert_eq!(
            (a.id.as_str(), a.bits, kind),
            ("aes", Some(256), "secret-key")
        );
        assert!(j(r#"{"kty":"XYZ"}"#).is_none());
        assert!(jwk::is_candidate("jwks.json", None));
        assert!(jwk::is_candidate("keys.json", Some(r#"{"kty":"RSA"}"#)));
        assert!(!jwk::is_candidate("package.json", Some("{}")));
        assert!(archive::is_archive("App.APK"));
        assert!(!archive::is_archive("app.zip"));
    }

    #[test]
    fn candidates() {
        assert!(is_candidate("server.crt", None));
        assert!(is_candidate("id_ed25519", None));
        assert!(is_candidate(
            "app.py",
            Some("x = '-----BEGIN CERTIFICATE-----'")
        ));
        assert!(!is_candidate("app.py", Some("print(1)")));
    }
}
