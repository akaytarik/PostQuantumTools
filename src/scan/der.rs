//! Minimal DER reader for key structures (PKCS#1, PKCS#8, SEC1, SPKI, DH params).

pub const SEQUENCE: u8 = 0x30;
pub const INTEGER: u8 = 0x02;
pub const BIT_STRING: u8 = 0x03;
pub const OCTET_STRING: u8 = 0x04;
pub const OID: u8 = 0x06;

/// One TLV element.
#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
}

/// Reads one TLV; returns it and the remaining bytes.
pub fn read(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    read_depth(input, 0)
}

fn read_depth(input: &[u8], depth: usize) -> Option<(Tlv<'_>, &[u8])> {
    const MAX_DEPTH: usize = 64;
    if depth > MAX_DEPTH {
        return None;
    }
    let (&tag, rest) = input.split_first()?;
    if tag & 0x1f == 0x1f {
        return None; // high tag numbers are not used in the structures we parse
    }
    let (&first, mut rest) = rest.split_first()?;
    if first == 0x80 {
        if tag & 0x20 == 0 {
            return None;
        }
        let mut cur = rest;
        while cur.len() >= 2 {
            if cur[0] == 0 && cur[1] == 0 {
                let len = rest.len() - cur.len();
                return Some((
                    Tlv {
                        tag,
                        value: &rest[..len],
                    },
                    &cur[2..],
                ));
            }
            let (_, next) = read_depth(cur, depth + 1)?;
            cur = next;
        }
        return None;
    }
    let len = if first < 0x80 {
        first as usize
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        let mut l = 0usize;
        for &b in &rest[..n] {
            l = (l << 8) | b as usize;
        }
        rest = &rest[n..];
        l
    };
    if rest.len() < len {
        return None;
    }
    Some((
        Tlv {
            tag,
            value: &rest[..len],
        },
        &rest[len..],
    ))
}

/// All children of a constructed element.
pub fn children(value: &[u8]) -> Vec<Tlv<'_>> {
    let mut out = Vec::new();
    let mut rest = value;
    while !rest.is_empty() {
        match read(rest) {
            Some((t, r)) => {
                out.push(t);
                rest = r;
            }
            None => break,
        }
    }
    out
}

/// All children of a constructed element with their complete encodings
/// (tag, length and value), e.g. to hand a nested certificate to a parser.
pub fn children_raw(value: &[u8]) -> Vec<(Tlv<'_>, &[u8])> {
    let mut out = Vec::new();
    let mut rest = value;
    while !rest.is_empty() {
        match read(rest) {
            Some((t, r)) => {
                out.push((t, &rest[..rest.len() - r.len()]));
                rest = r;
            }
            None => break,
        }
    }
    out
}

/// Content of an OCTET STRING, also in its constructed (BER) form.
pub fn octets(t: &Tlv<'_>) -> Option<Vec<u8>> {
    octets_depth(t, 0)
}

fn octets_depth(t: &Tlv<'_>, depth: usize) -> Option<Vec<u8>> {
    const MAX_DEPTH: usize = 32;
    if depth > MAX_DEPTH {
        return None;
    }
    match t.tag {
        OCTET_STRING | 0x80 => Some(t.value.to_vec()),
        0x24 | 0xa0 => {
            let mut v = Vec::new();
            for c in children(t.value) {
                v.extend(octets_depth(&c, depth + 1)?);
            }
            Some(v)
        }
        _ => None,
    }
}

/// Small unsigned INTEGER.
pub fn uint(t: &Tlv<'_>) -> Option<u64> {
    if t.tag != INTEGER || t.value.len() > 8 || t.value.first().is_some_and(|b| b & 0x80 != 0) {
        return None;
    }
    Some(t.value.iter().fold(0u64, |a, &b| (a << 8) | b as u64))
}

/// Decodes an OBJECT IDENTIFIER body to dotted form.
pub fn oid_string(body: &[u8]) -> Option<String> {
    let (&first, rest) = body.split_first()?;
    let mut parts = vec![
        (first / 40).min(2) as u64,
        (first as u64) - 40 * (first / 40).min(2) as u64,
    ];
    let mut acc: u64 = 0;
    for &b in rest {
        acc = (acc << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            parts.push(acc);
            acc = 0;
        }
    }
    Some(
        parts
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

/// Bit length of an unsigned big-endian INTEGER body.
pub fn int_bits(body: &[u8]) -> u32 {
    let b: &[u8] = {
        let mut s = body;
        while s.len() > 1 && s[0] == 0 {
            s = &s[1..];
        }
        s
    };
    match b.first() {
        None | Some(0) => 0,
        Some(&f) => (b.len() as u32 - 1) * 8 + (8 - f.leading_zeros()),
    }
}

/// An `AlgorithmIdentifier`: (algorithm OID, parameter OID if the parameter is an OID).
pub fn algorithm_identifier(t: &Tlv<'_>) -> Option<(String, Option<String>)> {
    if t.tag != SEQUENCE {
        return None;
    }
    let ch = children(t.value);
    let oid = ch
        .first()
        .filter(|c| c.tag == OID)
        .and_then(|c| oid_string(c.value))?;
    let param = ch
        .get(1)
        .filter(|c| c.tag == OID)
        .and_then(|c| oid_string(c.value));
    Some((oid, param))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_and_bits() {
        assert_eq!(
            oid_string(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]).unwrap(),
            "1.2.840.10045.2.1"
        );
        assert_eq!(int_bits(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(int_bits(&[0x01]), 1);
        let ch = children_raw(&[0x02, 0x01, 0x05, 0x04, 0x01, 0x07]);
        assert_eq!(ch[1].1, &[0x04, 0x01, 0x07]);
        assert_eq!(octets(&ch[1].0), Some(vec![7]));
        assert_eq!(uint(&ch[0].0), Some(5));
        // Constructed OCTET STRING made of two segments.
        let (t, _) = read(&[0x24, 0x06, 0x04, 0x01, 0xaa, 0x04, 0x01, 0xbb]).unwrap();
        assert_eq!(octets(&t), Some(vec![0xaa, 0xbb]));
        let (t, rest) = read(&[0x02, 0x01, 0x05, 0xff]).unwrap();
        assert_eq!((t.tag, t.value, rest), (INTEGER, &[5u8][..], &[0xffu8][..]));
    }
}
