//! PKCS#12 / PFX keystores: certificates and keys in unencrypted bags, and — with
//! `--keystore-password` / `PQTOOLS_KEYSTORE_PASSWORD` — in password-encrypted bags
//! (PBES2 with PBKDF2 + AES/3DES-CBC, and the PKCS#12 PBE schemes with SHA-1 +
//! 3DES/RC2/RC4). Without a password nothing is decrypted or guessed.

use super::*;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockModeDecrypt, InnerIvInit, KeyInit, KeyIvInit};

const DATA: &str = "1.2.840.113549.1.7.1";
const ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
const KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
const SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
const SAFE_CONTENTS_BAG: &str = "1.2.840.113549.1.12.10.1.6";
const X509_CERT: &str = "1.2.840.113549.1.9.22.1";
const FRIENDLY_NAME: &str = "1.2.840.113549.1.9.20";
const PBES2: &str = "1.2.840.113549.1.5.13";
const PBKDF2: &str = "1.2.840.113549.1.5.12";
/// Largest iteration count honoured (protects against hostile files).
const MAX_ITERATIONS: u64 = 10_000_000;

/// Outcome of reading a keystore.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Contents {
    /// (friendly name, certificate DER).
    pub certs: Vec<(Option<String>, Vec<u8>)>,
    /// (friendly name, PrivateKeyInfo DER).
    pub keys: Vec<(Option<String>, Vec<u8>)>,
    /// Encrypted parts left unread (no password given).
    pub locked: usize,
    /// Encrypted parts the password did not open.
    pub failed: usize,
}

/// Reads a PFX. `password` is used only for encrypted parts.
pub(super) fn read(pfx: &[u8], password: Option<&str>) -> Option<Contents> {
    let (pfx, _) = der::read(pfx)?;
    if pfx.tag != SEQUENCE {
        return None;
    }
    let ch = der::children(pfx.value);
    if ch.first().and_then(der::uint) != Some(3) {
        return None;
    }
    let auth_safe = content_info_data(ch.get(1)?)?;
    let (seq, _) = der::read(&auth_safe)?;
    let mut out = Contents::default();
    for ci in der::children(seq.value) {
        let parts = der::children(ci.value);
        let Some(oid) = parts.first().and_then(|t| der::oid_string(t.value)) else {
            continue;
        };
        match oid.as_str() {
            DATA => {
                if let Some(sc) = content_info_data(&ci) {
                    safe_contents(&sc, password, &mut out, 0);
                }
            }
            ENCRYPTED_DATA => {
                let Some(pw) = password else {
                    out.locked += 1;
                    continue;
                };
                match encrypted_data(&parts, pw) {
                    Some(sc) => safe_contents(&sc, password, &mut out, 0),
                    None => out.failed += 1,
                }
            }
            _ => {}
        }
    }
    Some(out)
}

/// Payload of a `ContentInfo` of type `data`: `[0] EXPLICIT OCTET STRING`.
fn content_info_data(ci: &der::Tlv<'_>) -> Option<Vec<u8>> {
    let parts = der::children(ci.value);
    let oid = parts.first().and_then(|t| der::oid_string(t.value))?;
    if oid != DATA {
        return None;
    }
    let (os, _) = der::read(parts.get(1).filter(|t| t.tag == 0xa0)?.value)?;
    der::octets(&os)
}

/// `EncryptedData { version, EncryptedContentInfo { type, algorithm, [0] content } }`.
fn encrypted_data(parts: &[der::Tlv<'_>], password: &str) -> Option<Vec<u8>> {
    let (ed, _) = der::read(parts.get(1).filter(|t| t.tag == 0xa0)?.value)?;
    let eci = *der::children(ed.value).get(1)?;
    let f = der::children(eci.value);
    let alg = *f.get(1)?;
    let content = der::octets(f.get(2)?)?;
    decrypt(&alg, &content, password)
}

fn safe_contents(data: &[u8], password: Option<&str>, out: &mut Contents, depth: u8) {
    let Some((seq, _)) = der::read(data) else {
        return;
    };
    for bag in der::children(seq.value) {
        let f = der::children(bag.value);
        let Some(id) = f.first().and_then(|t| der::oid_string(t.value)) else {
            continue;
        };
        let Some(value) = f
            .get(1)
            .filter(|t| t.tag == 0xa0)
            .and_then(|t| der::children_raw(t.value).into_iter().next())
        else {
            continue;
        };
        let name = f.get(2).and_then(friendly_name);
        match id.as_str() {
            CERT_BAG => {
                let c = der::children(value.0.value);
                let is_x509 = c
                    .first()
                    .and_then(|t| der::oid_string(t.value))
                    .is_some_and(|o| o == X509_CERT);
                if let Some(cert) = c
                    .get(1)
                    .filter(|_| is_x509)
                    .and_then(|t| der::read(t.value))
                    .and_then(|(os, _)| der::octets(&os))
                {
                    out.certs.push((name, cert));
                }
            }
            KEY_BAG => out.keys.push((name, value.1.to_vec())),
            SHROUDED_KEY_BAG => {
                let Some(pw) = password else {
                    out.locked += 1;
                    continue;
                };
                // EncryptedPrivateKeyInfo { algorithm, encryptedData OCTET STRING }
                let e = der::children(value.0.value);
                let plain = e
                    .first()
                    .zip(e.get(1).and_then(der::octets))
                    .and_then(|(alg, ct)| decrypt(alg, &ct, pw));
                match plain {
                    Some(k) => out.keys.push((name, k)),
                    None => out.failed += 1,
                }
            }
            SAFE_CONTENTS_BAG if depth < 4 => {
                safe_contents(value.1, password, out, depth + 1);
            }
            _ => {}
        }
    }
}

/// `friendlyName` attribute (BMPString) of a bag.
fn friendly_name(attrs: &der::Tlv<'_>) -> Option<String> {
    for a in der::children(attrs.value) {
        let f = der::children(a.value);
        if f.first().and_then(|t| der::oid_string(t.value)).as_deref() != Some(FRIENDLY_NAME) {
            continue;
        }
        let set = f.get(1)?;
        let (bmp, _) = der::read(set.value)?;
        let units: Vec<u16> = bmp
            .value
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16(&units).ok();
    }
    None
}

/// Decrypts with a PBES2 or PKCS#12 PBE `AlgorithmIdentifier`. A wrong password can
/// still yield valid padding by chance, so the plaintext must also be exactly one
/// DER SEQUENCE.
fn decrypt(alg: &der::Tlv<'_>, ct: &[u8], password: &str) -> Option<Vec<u8>> {
    decrypt_raw(alg, ct, password)
        .filter(|p| der::read(p).is_some_and(|(t, rest)| t.tag == SEQUENCE && rest.is_empty()))
}

fn decrypt_raw(alg: &der::Tlv<'_>, ct: &[u8], password: &str) -> Option<Vec<u8>> {
    let f = der::children(alg.value);
    let oid = f.first().and_then(|t| der::oid_string(t.value))?;
    let params = f.get(1)?;
    if oid == PBES2 {
        return pbes2(params, ct, password);
    }
    let scheme = oid.strip_prefix("1.2.840.113549.1.12.1.")?;
    let p = der::children(params.value);
    let salt = der::octets(p.first()?)?;
    let iter = der::uint(p.get(1)?).filter(|&i| (1..=MAX_ITERATIONS).contains(&i))? as u32;
    let bmp = bmp_password(password);
    let key = |n| p12_kdf(&bmp, &salt, 1, iter, n);
    let iv = || p12_kdf(&bmp, &salt, 2, iter, 8);
    match scheme {
        // pbeWithSHAAnd128BitRC4 / 40BitRC4
        "1" => Some(rc4(&key(16), ct)),
        "2" => Some(rc4(&key(5), ct)),
        "3" => cbc_decrypt::<des::TdesEde3>(&key(24), &iv(), ct),
        "4" => cbc_decrypt::<des::TdesEde2>(&key(16), &iv(), ct),
        "5" => rc2_cbc(&key(16), 128, &iv(), ct),
        "6" => rc2_cbc(&key(5), 40, &iv(), ct),
        _ => None,
    }
}

/// PBES2: PBKDF2 (HMAC-SHA-1/-224/-256/-384/-512) and AES-CBC or 3DES-CBC.
fn pbes2(params: &der::Tlv<'_>, ct: &[u8], password: &str) -> Option<Vec<u8>> {
    let p = der::children(params.value);
    let kdf = der::children(p.first()?.value);
    if kdf
        .first()
        .and_then(|t| der::oid_string(t.value))
        .as_deref()
        != Some(PBKDF2)
    {
        return None;
    }
    let kp = der::children(kdf.get(1)?.value);
    let salt = der::octets(kp.first()?)?;
    let iter = der::uint(kp.get(1)?).filter(|&i| (1..=MAX_ITERATIONS).contains(&i))? as u32;
    let prf = kp
        .iter()
        .skip(2)
        .find(|t| t.tag == SEQUENCE)
        .and_then(der::algorithm_identifier)
        .map(|(o, _)| o);
    let enc = der::children(p.get(1)?.value);
    let enc_oid = enc.first().and_then(|t| der::oid_string(t.value))?;
    let iv = der::octets(enc.get(1)?)?;
    let key_len = match enc_oid.as_str() {
        "2.16.840.1.101.3.4.1.2" => 16,
        "2.16.840.1.101.3.4.1.22" => 24,
        "2.16.840.1.101.3.4.1.42" => 32,
        "1.2.840.113549.3.7" => 24,
        _ => return None,
    };
    let mut key = vec![0u8; key_len];
    let pw = password.as_bytes();
    match prf.as_deref() {
        None | Some("1.2.840.113549.2.7") => {
            pbkdf2::pbkdf2_hmac::<sha1::Sha1>(pw, &salt, iter, &mut key)
        }
        Some("1.2.840.113549.2.8") => {
            pbkdf2::pbkdf2_hmac::<sha2::Sha224>(pw, &salt, iter, &mut key)
        }
        Some("1.2.840.113549.2.9") => {
            pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pw, &salt, iter, &mut key)
        }
        Some("1.2.840.113549.2.10") => {
            pbkdf2::pbkdf2_hmac::<sha2::Sha384>(pw, &salt, iter, &mut key)
        }
        Some("1.2.840.113549.2.11") => {
            pbkdf2::pbkdf2_hmac::<sha2::Sha512>(pw, &salt, iter, &mut key)
        }
        _ => return None,
    }
    match key_len {
        16 => cbc_decrypt::<aes::Aes128>(&key, &iv, ct),
        24 if enc_oid == "1.2.840.113549.3.7" => cbc_decrypt::<des::TdesEde3>(&key, &iv, ct),
        24 => cbc_decrypt::<aes::Aes192>(&key, &iv, ct),
        _ => cbc_decrypt::<aes::Aes256>(&key, &iv, ct),
    }
}

fn cbc_decrypt<C>(key: &[u8], iv: &[u8], ct: &[u8]) -> Option<Vec<u8>>
where
    C: cbc::cipher::BlockCipherDecrypt + KeyInit,
{
    cbc::Decryptor::<C>::new_from_slices(key, iv)
        .ok()?
        .decrypt_padded_vec::<Pkcs7>(ct)
        .ok()
}

fn rc2_cbc(key: &[u8], eff_bits: usize, iv: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    let cipher = rc2::Rc2::new_with_eff_key_len(key, eff_bits);
    cbc::Decryptor::<rc2::Rc2>::inner_iv_slice_init(cipher, iv)
        .ok()?
        .decrypt_padded_vec::<Pkcs7>(ct)
        .ok()
}

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let (mut i, mut j) = (0u8, 0u8);
    data.iter()
        .map(|b| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            b ^ s[s[i as usize].wrapping_add(s[j as usize]) as usize]
        })
        .collect()
}

/// Password as a NUL-terminated big-endian BMPString (RFC 7292 B.1).
fn bmp_password(password: &str) -> Vec<u8> {
    let mut v: Vec<u8> = password.encode_utf16().flat_map(u16::to_be_bytes).collect();
    v.extend([0, 0]);
    v
}

/// PKCS#12 key derivation (RFC 7292 appendix B.2) with SHA-1.
fn p12_kdf(password: &[u8], salt: &[u8], id: u8, iterations: u32, n: usize) -> Vec<u8> {
    use sha1::{Digest as _, Sha1};
    const V: usize = 64;
    const U: usize = 20;
    let fill = |s: &[u8]| -> Vec<u8> {
        if s.is_empty() {
            return Vec::new();
        }
        let len = V * s.len().div_ceil(V);
        s.iter().copied().cycle().take(len).collect()
    };
    let mut i_buf = fill(salt);
    i_buf.extend(fill(password));
    let mut out = Vec::with_capacity(n + U);
    loop {
        let mut h = Sha1::new();
        h.update([id; V]);
        h.update(&i_buf);
        let mut a = h.finalize().to_vec();
        for _ in 1..iterations {
            a = Sha1::digest(&a).to_vec();
        }
        out.extend_from_slice(&a);
        if out.len() >= n {
            out.truncate(n);
            return out;
        }
        // I_j = (I_j + B + 1) mod 2^(8v), with B = A repeated to v bytes.
        let b: Vec<u8> = a.iter().copied().cycle().take(V).collect();
        for chunk in i_buf.chunks_mut(V) {
            let mut carry = 1u16;
            for k in (0..V).rev() {
                let sum = u16::from(chunk[k]) + u16::from(b[k]) + carry;
                chunk[k] = sum as u8;
                carry = sum >> 8;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rc4_known_answer() {
        // RFC 6229 is long; the classic "Key"/"Plaintext" vector.
        assert_eq!(hex::encode(rc4(b"Key", b"Plaintext")), "bbf316e8d940af0ad3");
    }

    #[test]
    fn p12_kdf_is_deterministic_and_sized() {
        let pw = bmp_password("smeg");
        let salt = hex::decode("0a58cf64530d823f").unwrap();
        // Test vector from the OpenSSL / BouncyCastle PKCS#12 KDF tests.
        assert_eq!(
            hex::encode(p12_kdf(&pw, &salt, 1, 1, 24)),
            "8aaae6297b6cb04642ab5b077851284eb7128f1a2a7fbca3"
        );
        assert_eq!(
            hex::encode(p12_kdf(&pw, &salt, 2, 1, 8)),
            "79993dfe048d3b76"
        );
    }
}
