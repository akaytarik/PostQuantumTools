//! JSON Web Keys (RFC 7517): `*.jwk`, `*.jwks`, `jwks.json` and JSON files holding
//! a JWK or a JWK Set.

use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Is this file a JSON Web Key (Set) by name, or JSON that looks like one?
pub(super) fn is_candidate(lower_name: &str, text: Option<&str>) -> bool {
    lower_name.ends_with(".jwk")
        || lower_name.ends_with(".jwks")
        || lower_name.ends_with("jwks.json")
        || lower_name.ends_with("jwk.json")
        || (lower_name.ends_with(".json") && text.is_some_and(|t| t.contains("\"kty\"")))
}

fn b64url(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('=').as_bytes())
        .ok()
}

/// Algorithm of one JWK and whether it holds private (or secret) material.
pub(super) fn jwk_algorithm(key: &serde_json::Value) -> Option<(AlgorithmRef, &'static str)> {
    let k = kb();
    let s = |f: &str| key.get(f).and_then(|v| v.as_str());
    let private = key.get("d").is_some() || key.get("priv").is_some();
    let kind = if private { "private-key" } else { "public-key" };
    let alg = s("alg");
    Some(match s("kty")? {
        "RSA" => {
            let bits = s("n").and_then(b64url).map(|n| der::int_bits(&n));
            (k.algorithm_ref("rsa", None, bits), kind)
        }
        "EC" => {
            let crv = s("crv").and_then(curves::canonical);
            let id = match alg {
                Some(a) if a.starts_with("ECDH") => "ecdh",
                Some(a) if a.starts_with("ES") => "ecdsa",
                _ => "ecc",
            };
            (k.algorithm_ref(id, crv, None), kind)
        }
        "OKP" => {
            let id = match s("crv")? {
                "Ed25519" => "ed25519",
                "Ed448" => "ed448",
                "X25519" => "x25519",
                "X448" => "x448",
                _ => return None,
            };
            (k.algorithm_ref(id, None, None), kind)
        }
        // Post-quantum keys (draft-ietf-cose-dilithium and successors): kty "AKP".
        "AKP" => {
            let r = alg.and_then(|a| k.resolve(a))?;
            (k.algorithm_ref(&r.id, r.param.as_deref(), None), kind)
        }
        "oct" => {
            let raw_bits = s("k").and_then(b64url).map(|v| v.len() as u32 * 8);
            let a = match alg {
                Some(a) if a.starts_with("HS") => {
                    let mut h = k.algorithm_ref("sha2", Some(a.trim_start_matches("HS")), None);
                    h.name = format!("HMAC-{}", h.name);
                    h
                }
                Some(a) if a.contains("CBC-HS") => {
                    let bits = if a.starts_with("A128") {
                        Some(128)
                    } else if a.starts_with("A192") {
                        Some(192)
                    } else if a.starts_with("A256") {
                        Some(256)
                    } else {
                        raw_bits.map(|b| b / 2)
                    };
                    k.algorithm_ref("aes", None, bits)
                }
                _ => k.algorithm_ref("aes", None, raw_bits),
            };
            (a, "secret-key")
        }
        _ => return None,
    })
}

pub(super) fn scan(em: &mut Emitter<'_>, text: &str) {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text) else {
        return;
    };
    let keys: Vec<&serde_json::Value> = match v.get("keys").and_then(|k| k.as_array()) {
        Some(a) => a.iter().collect(),
        None if v.get("kty").is_some() => vec![&v],
        None => return,
    };
    let idx = LineIndex::new(text);
    let mut from = 0usize;
    for key in keys {
        // Each key's line: the next `"kty"` in the file.
        let pos = text[from..].find("\"kty\"").map(|p| p + from);
        if let Some(p) = pos {
            from = p + 5;
        }
        let Some((alg, kind)) = jwk_algorithm(key) else {
            continue;
        };
        let line = pos.map(|p| idx.position(p).0);
        let loc = em.loc(line, line.map(|l| snippet(idx.line(text, l))));
        let raw = serde_json::to_vec(key).unwrap_or_default();
        let before = em.out.findings.len();
        em.key(kind, alg, "jwk", false, &raw, loc);
        for f in &mut em.out.findings[before..] {
            for field in ["kid", "alg", "use"] {
                if let Some(v) = key.get(field).and_then(|v| v.as_str()) {
                    f.context.insert(field.into(), v.into());
                }
            }
        }
    }
}
