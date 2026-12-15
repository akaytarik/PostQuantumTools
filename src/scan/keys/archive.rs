//! Signing certificates in Java and Android archives (JAR, WAR, EAR, AAR, APK, AAB):
//! `META-INF/*.RSA|*.EC|*.DSA` signature blocks (PKCS#7) and the APK Signature
//! Scheme v2/v3 block. Only the central directory, the signature entries and the
//! signing block are read, with size limits, so large archives stay cheap.

use super::*;
use std::io::{Read, Seek, SeekFrom};

const ARCHIVE_EXTS: &[&str] = &["jar", "war", "ear", "aar", "apk", "aab"];
/// Largest central directory read.
const MAX_CD: u64 = 64 * 1024 * 1024;
/// Largest signature block entry (compressed or not).
const MAX_ENTRY: u64 = 4 * 1024 * 1024;
/// Largest APK signing block read.
const MAX_SIG_BLOCK: u64 = 16 * 1024 * 1024;
const APK_V2: u32 = 0x7109_871a;
const APK_V3: u32 = 0xf053_68c0;
const APK_V31: u32 = 0x1b93_ad61;

/// Is this a Java / Android archive the key scanner reads?
pub fn is_archive(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower
        .rsplit_once('.')
        .is_some_and(|(_, e)| ARCHIVE_EXTS.contains(&e))
}

fn u16_at(b: &[u8], p: usize) -> Option<u16> {
    b.get(p..p + 2).map(|x| u16::from_le_bytes([x[0], x[1]]))
}
fn u32_at(b: &[u8], p: usize) -> Option<u32> {
    b.get(p..p + 4)
        .map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}
fn u64_at(b: &[u8], p: usize) -> Option<u64> {
    b.get(p..p + 8).map(|x| {
        let mut a = [0u8; 8];
        a.copy_from_slice(x);
        u64::from_le_bytes(a)
    })
}

fn read_at<R: Read + Seek>(r: &mut R, offset: u64, len: u64) -> Option<Vec<u8>> {
    r.seek(SeekFrom::Start(offset)).ok()?;
    let mut buf = vec![0u8; usize::try_from(len).ok()?];
    r.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// A signature entry of the central directory.
struct SigEntry {
    name: String,
    method: u16,
    compressed: u64,
    uncompressed: u64,
    local_offset: u64,
}

/// (central directory offset, central directory bytes).
fn central_directory<R: Read + Seek>(r: &mut R) -> Option<(u64, Vec<u8>)> {
    let len = r.seek(SeekFrom::End(0)).ok()?;
    let tail_len = len.min(65_557);
    let tail = read_at(r, len - tail_len, tail_len)?;
    let eocd = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])?;
    let mut cd_size = u64::from(u32_at(&tail, eocd + 12)?);
    let mut cd_offset = u64::from(u32_at(&tail, eocd + 16)?);
    if cd_offset == 0xffff_ffff || cd_size == 0xffff_ffff {
        // ZIP64: the locator sits right before the end-of-central-directory record.
        let loc = eocd.checked_sub(20)?;
        if tail[loc..loc + 4] != [0x50, 0x4b, 0x06, 0x07] {
            return None;
        }
        let rec_off = u64_at(&tail, loc + 8)?;
        let rec = read_at(r, rec_off, 56)?;
        if rec[..4] != [0x50, 0x4b, 0x06, 0x06] {
            return None;
        }
        cd_size = u64_at(&rec, 40)?;
        cd_offset = u64_at(&rec, 48)?;
    }
    if cd_size > MAX_CD || cd_offset.checked_add(cd_size)? > len {
        return None;
    }
    Some((cd_offset, read_at(r, cd_offset, cd_size)?))
}

fn signature_entries(cd: &[u8]) -> Vec<SigEntry> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while cd.get(p..p + 4) == Some(&[0x50, 0x4b, 0x01, 0x02]) {
        let (
            Some(method),
            Some(csize),
            Some(usize_),
            Some(nlen),
            Some(elen),
            Some(clen),
            Some(off),
        ) = (
            u16_at(cd, p + 10),
            u32_at(cd, p + 20),
            u32_at(cd, p + 24),
            u16_at(cd, p + 28),
            u16_at(cd, p + 30),
            u16_at(cd, p + 32),
            u32_at(cd, p + 42),
        )
        else {
            break;
        };
        let (nlen, elen, clen) = (nlen as usize, elen as usize, clen as usize);
        let Some(name) = cd.get(p + 46..p + 46 + nlen) else {
            break;
        };
        let name = String::from_utf8_lossy(name).into_owned();
        let upper = name.to_ascii_uppercase();
        let is_sig = upper.strip_prefix("META-INF/").is_some_and(|n| {
            !n.contains('/') && (n.ends_with(".RSA") || n.ends_with(".EC") || n.ends_with(".DSA"))
        });
        let Some(extra) = cd.get(p + 46 + nlen..p + 46 + nlen + elen) else {
            break;
        };
        if is_sig {
            let (mut cs, mut us, mut lo) = (u64::from(csize), u64::from(usize_), u64::from(off));
            if csize == 0xffff_ffff || usize_ == 0xffff_ffff || off == 0xffff_ffff {
                let mut ep = 0usize;
                while ep + 4 <= extra.len() {
                    let hid = u16_at(extra, ep).unwrap_or(0);
                    let hlen = u16_at(extra, ep + 2).unwrap_or(0) as usize;
                    let Some(body) = extra.get(ep + 4..ep + 4 + hlen) else {
                        break;
                    };
                    if hid == 0x0001 {
                        let mut zp = 0usize;
                        if usize_ == 0xffff_ffff {
                            if let Some(v) = u64_at(body, zp) {
                                us = v;
                            }
                            zp += 8;
                        }
                        if csize == 0xffff_ffff {
                            if let Some(v) = u64_at(body, zp) {
                                cs = v;
                            }
                            zp += 8;
                        }
                        if off == 0xffff_ffff
                            && let Some(v) = u64_at(body, zp)
                        {
                            lo = v;
                        }
                        break;
                    }
                    ep += 4 + hlen;
                }
            }
            out.push(SigEntry {
                name,
                method,
                compressed: cs,
                uncompressed: us,
                local_offset: lo,
            });
        }
        p += 46 + nlen + elen + clen;
        if out.len() >= 64 {
            break;
        }
    }
    out
}

fn entry_data<R: Read + Seek>(r: &mut R, e: &SigEntry) -> Option<Vec<u8>> {
    if e.compressed > MAX_ENTRY || e.uncompressed > MAX_ENTRY {
        return None;
    }
    let header = read_at(r, e.local_offset, 30)?;
    if header[..4] != [0x50, 0x4b, 0x03, 0x04] {
        return None;
    }
    let start =
        e.local_offset + 30 + u64::from(u16_at(&header, 26)?) + u64::from(u16_at(&header, 28)?);
    let data = read_at(r, start, e.compressed)?;
    match e.method {
        0 => Some(data),
        8 => miniz_oxide::inflate::decompress_to_vec_with_limit(&data, MAX_ENTRY as usize).ok(),
        _ => None,
    }
}

/// Length-prefixed (u32 little-endian) field.
fn lp(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let n = u32_at(b, 0)? as usize;
    let rest = b.get(4..)?;
    (rest.len() >= n).then(|| (&rest[..n], &rest[n..]))
}

/// Certificates of an APK Signature Scheme v2/v3 block value.
fn apk_scheme_certs(value: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Some((mut signers, _)) = lp(value) else {
        return out;
    };
    while let Some((signer, rest)) = lp(signers) {
        signers = rest;
        // signer: signed data, ...; signed data: digests, certificates, ...
        let Some((signed, _)) = lp(signer) else {
            continue;
        };
        let Some((_digests, rest)) = lp(signed) else {
            continue;
        };
        let Some((mut certs, _)) = lp(rest) else {
            continue;
        };
        while let Some((c, rest)) = lp(certs) {
            out.push(c.to_vec());
            certs = rest;
        }
    }
    out
}

/// (scheme name, certificate) pairs of the APK signing block before the central directory.
fn apk_signing_block<R: Read + Seek>(r: &mut R, cd_offset: u64) -> Vec<(&'static str, Vec<u8>)> {
    let mut out = Vec::new();
    let Some(foot) = cd_offset.checked_sub(24).and_then(|o| read_at(r, o, 24)) else {
        return out;
    };
    if &foot[8..] != b"APK Sig Block 42" {
        return out;
    }
    let Some(size) = u64_at(&foot, 0) else {
        return out;
    };
    if !(24..=MAX_SIG_BLOCK).contains(&size) {
        return out;
    }
    // The block: size (8), pairs, size (8), magic (16); `size` excludes the first field.
    let Some(start) = cd_offset.checked_sub(size + 8) else {
        return out;
    };
    let Some(pairs) = read_at(r, start + 8, size - 24) else {
        return out;
    };
    let mut p = 0usize;
    while let Some(len) = u64_at(&pairs, p) {
        let Ok(len) = usize::try_from(len) else { break };
        let Some(end) = p.checked_add(8).and_then(|s| s.checked_add(len)) else {
            break;
        };
        let Some(pair) = pairs.get(p + 8..end) else {
            break;
        };
        if let Some(id) = u32_at(pair, 0) {
            let scheme = match id {
                APK_V2 => Some("apk-v2"),
                APK_V3 => Some("apk-v3"),
                APK_V31 => Some("apk-v3.1"),
                _ => None,
            };
            if let Some(scheme) = scheme {
                for c in apk_scheme_certs(&pair[4..]) {
                    out.push((scheme, c));
                }
            }
        }
        p = end;
    }
    out
}

/// Certificates and signers of a Java / Android archive.
pub fn scan<R: Read + Seek>(r: &mut R, ctx: &FileCtx<'_>) -> FileOutput {
    let mut em = Emitter {
        ctx,
        out: FileOutput::default(),
        test: super::super::lang::is_test_path(ctx.path),
    };
    let Some((cd_offset, cd)) = central_directory(r) else {
        em.out.issues.push(ScanIssue {
            target: ctx.path.into(),
            message: crate::i18n::t(ctx.lang, "keys.archive-unreadable"),
        });
        return em.out;
    };
    let mut seen = std::collections::HashSet::new();
    for e in signature_entries(&cd) {
        let Some(data) = entry_data(r, &e) else {
            continue;
        };
        let mut loc = em.loc(None, None);
        loc.snippet = Some(e.name.clone());
        for c in cms::signed_data(&data).map(|s| s.certs).unwrap_or_default() {
            seen.insert(fp(c));
        }
        cms::emit(&mut em, &data, "jar-signature", loc);
    }
    for (scheme, c) in apk_signing_block(r, cd_offset) {
        // v2/v3 normally repeat the v1 signer: report each certificate once.
        if !seen.insert(fp(&c)) {
            continue;
        }
        let mut loc = em.loc(None, None);
        loc.snippet = Some(format!("APK Signing Block ({scheme})"));
        em.certificate(&c, scheme, loc);
    }
    em.out
}
