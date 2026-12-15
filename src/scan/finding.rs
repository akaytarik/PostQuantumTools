//! Shared construction of findings: classification, titles, remediation, fingerprints.

use crate::i18n::{self, Lang};
use crate::kb::kb;
use crate::model::{
    AlgorithmRef, Category, Confidence, Finding, Location, Operation, Primitive, QuantumStatus,
    Severity,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// A finding before classification and scoring.
#[derive(Debug, Clone)]
pub struct Draft {
    pub rule_id: String,
    pub category: Category,
    pub algorithm: AlgorithmRef,
    pub primitive: Option<Primitive>,
    pub operation: Operation,
    /// Overrides the knowledge-base classification.
    pub status: Option<QuantumStatus>,
    pub confidence: Confidence,
    pub location: Location,
    pub context: BTreeMap<String, String>,
    pub tags: Vec<String>,
    /// Explicit title (already localised); otherwise built from templates.
    pub title: Option<String>,
    pub note: Option<String>,
    pub asset: Option<String>,
}

impl Draft {
    pub fn new(
        rule_id: impl Into<String>,
        category: Category,
        algorithm: AlgorithmRef,
        operation: Operation,
    ) -> Self {
        Draft {
            rule_id: rule_id.into(),
            category,
            algorithm,
            primitive: None,
            operation,
            status: None,
            confidence: Confidence::High,
            location: Location::default(),
            context: BTreeMap::new(),
            tags: Vec::new(),
            title: None,
            note: None,
            asset: None,
        }
    }

    pub fn ctx(mut self, k: &str, v: impl Into<String>) -> Self {
        self.context.insert(k.to_string(), v.into());
        self
    }
}

/// Picks the primitive from the operation, the rule and the algorithm.
pub fn infer_primitive(alg_id: &str, op: Operation, explicit: Option<Primitive>) -> Primitive {
    if let Some(p) = explicit {
        return p;
    }
    let alg = kb().get(alg_id);
    let prims = alg.map(|a| a.primitives()).unwrap_or_default();
    let has = |p: Primitive| prims.contains(&p);
    match op {
        Operation::Sign | Operation::Verify if has(Primitive::Signature) => Primitive::Signature,
        Operation::KeyAgreement if has(Primitive::KeyAgree) => Primitive::KeyAgree,
        Operation::KeyAgreement if has(Primitive::Kem) => Primitive::Kem,
        Operation::Encapsulate | Operation::Decapsulate if has(Primitive::Kem) => Primitive::Kem,
        Operation::Encrypt | Operation::Decrypt if has(Primitive::Pke) => Primitive::Pke,
        Operation::Digest if has(Primitive::Hash) => Primitive::Hash,
        // A hash used through a MAC API is HMAC.
        Operation::Mac if has(Primitive::Mac) || has(Primitive::Hash) => Primitive::Mac,
        // Key generation/loading of a multi-purpose algorithm (RSA, EC): use unknown.
        Operation::Keygen | Operation::KeyLoad | Operation::Usage | Operation::Certificate
            if prims
                .iter()
                .filter(|p| {
                    matches!(
                        p,
                        Primitive::Signature
                            | Primitive::Pke
                            | Primitive::KeyAgree
                            | Primitive::Kem
                    )
                })
                .count()
                > 1 =>
        {
            Primitive::Unknown
        }
        _ => alg
            .map(|a| a.default_primitive())
            .unwrap_or(Primitive::Unknown),
    }
}

/// Classifies a draft and turns it into a finding (score/severity are set later by the risk engine).
pub fn finish(d: Draft, lang: Lang) -> Finding {
    let k = kb();
    let class = k.classify(&d.algorithm);
    let mut status = d.status.unwrap_or(class.status);
    // HMAC does not rely on collision resistance: HMAC-MD5 and HMAC-SHA-1 are
    // not broken (RFC 6151, RFC 2104 analysis) but are being phased out, so
    // they are weak rather than "remove now".
    if d.status.is_none()
        && d.operation == Operation::Mac
        && status == QuantumStatus::Broken
        && matches!(d.algorithm.id.as_str(), "md5" | "sha1")
    {
        status = QuantumStatus::Weak;
    }
    let primitive = infer_primitive(&d.algorithm.id, d.operation, d.primitive);
    // Harvest-now-decrypt-later is a property of public-key key establishment
    // (RSA/ECDH/DH recorded today, broken by a future quantum computer).
    // Symmetric ciphers, MACs and hashes encrypting data are not exposed that
    // way: a legacy cipher such as 3DES is a problem today, not later.
    let hndl = status.needs_action()
        && !primitive.is_symmetric()
        && primitive != Primitive::Hash
        && (primitive.is_key_establishment() || d.operation.protects_confidentiality());
    let title = d
        .title
        .clone()
        .unwrap_or_else(|| default_title(&d.rule_id, &d.algorithm, d.operation, &d.context, lang));
    let alg = k.get(&d.algorithm.id);
    let replacement = alg
        .map(|a| a.replacement.get(lang).to_string())
        .filter(|r| !r.is_empty() && status.needs_action());
    let mut remediation = if status.needs_action() {
        Some(k.remediation(&d.algorithm.id, lang)).filter(|r| !r.is_empty())
    } else {
        None
    };
    if let Some(n) = &d.note {
        remediation = Some(match remediation {
            Some(r) => format!("{n} {r}"),
            None => n.clone(),
        });
    }
    let mut context = d.context;
    if let Some(b) = class.classical_bits {
        context
            .entry("classical_bits".into())
            .or_insert_with(|| b.to_string());
    }
    if let Some(c) = class.nist_category.filter(|c| *c > 0) {
        context
            .entry("nist_category".into())
            .or_insert_with(|| c.to_string());
    }
    Finding {
        id: String::new(),
        rule_id: d.rule_id,
        category: d.category,
        title,
        algorithm: d.algorithm,
        primitive,
        operation: d.operation,
        status,
        severity: Severity::Info,
        score: 0,
        confidence: d.confidence,
        hndl,
        location: d.location,
        context,
        tags: d.tags,
        deadline: None,
        replacement,
        remediation,
        asset: d.asset,
        suppressed: None,
    }
}

/// Title: `rule.<id>` template, else `op.<operation>` template plus the API.
pub fn default_title(
    rule_id: &str,
    alg: &AlgorithmRef,
    op: Operation,
    context: &BTreeMap<String, String>,
    lang: Lang,
) -> String {
    let mut args: Vec<(&str, &str)> = vec![("alg", alg.name.as_str())];
    for (k, v) in context {
        args.push((k.as_str(), v.as_str()));
    }
    if let Some(t) = i18n::lookup(lang, &format!("rule.{rule_id}")) {
        return i18n::format_template(&t, &args);
    }
    let base = i18n::lookup(lang, &format!("op.{}", op.as_str()))
        .map(|t| i18n::format_template(&t, &args))
        .unwrap_or_else(|| alg.name.clone());
    match context.get("api") {
        Some(api) if !api.is_empty() => format!("{base} ({api})"),
        _ => base,
    }
}

/// When several rules report the same algorithm on the same line, keeps the
/// most useful finding: unsuppressed first, then a parameterised algorithm
/// (RSA-2048 over RSA), the highest confidence, the most severe status and the
/// richest context. Findings whose parameters differ (TLS 1.0 and TLS 1.2,
/// RSA-1024 and RSA-4096) are different findings. The order is kept.
pub fn dedup_same_line(findings: &mut Vec<Finding>) {
    use std::cmp::Reverse;
    use std::collections::HashMap;
    let rank = |f: &Finding| {
        (
            !f.is_suppressed(),
            f.algorithm.param.is_some() || f.algorithm.bits.is_some(),
            f.confidence,
            Reverse(f.status),
            f.context.len(),
        )
    };
    let compatible = |a: &AlgorithmRef, b: &AlgorithmRef| {
        let same = |x: &Option<String>, y: &Option<String>| x.is_none() || y.is_none() || x == y;
        let same_bits = |x: Option<u32>, y: Option<u32>| x.is_none() || y.is_none() || x == y;
        same(&a.param, &b.param) && same_bits(a.bits, b.bits)
    };
    let mut groups: HashMap<(String, usize, String), Vec<usize>> = HashMap::new();
    let mut keep = vec![true; findings.len()];
    for i in 0..findings.len() {
        let f = &findings[i];
        let (Some(path), Some(line)) = (&f.location.path, f.location.line) else {
            continue;
        };
        // Informational companions and distinct key/cert findings on the same line.
        if f.rule_id == "cert.expired" {
            continue;
        }
        let key_rule = if matches!(f.category, Category::Certificate | Category::Key) {
            format!(
                "{}:{}:{}",
                f.algorithm.id,
                f.rule_id,
                f.asset.as_deref().unwrap_or("")
            )
        } else {
            f.algorithm.id.clone()
        };
        let kept = groups.entry((path.clone(), line, key_rule)).or_default();
        match kept
            .iter()
            .position(|&j| compatible(&findings[j].algorithm, &f.algorithm))
        {
            None => kept.push(i),
            Some(k) => {
                let j = kept[k];
                if rank(f) > rank(&findings[j]) {
                    keep[j] = false;
                    kept[k] = i;
                } else {
                    keep[i] = false;
                }
            }
        }
    }
    let mut it = keep.into_iter();
    findings.retain(|_| it.next().unwrap_or(true));
}

/// Assigns stable fingerprints: sha256(rule|location-key|snippet) + occurrence counter.
pub fn assign_ids(findings: &mut [Finding]) {
    let mut seen: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    for f in findings.iter_mut() {
        let loc = f
            .location
            .endpoint
            .clone()
            .or_else(|| f.location.path.clone())
            .unwrap_or_default();
        let snippet = f.location.snippet.as_deref().map(str::trim).unwrap_or("");
        let key = format!("{}|{}|{}|{}", f.rule_id, loc, snippet, f.algorithm.name);
        let n = seen.entry(key.clone()).or_insert(0);
        *n += 1;
        let mut h = Sha256::new();
        h.update(key.as_bytes());
        h.update(n.to_string().as_bytes());
        f.id = hex::encode(&h.finalize()[..10]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Confidence;

    fn f(rule: &str, alg: AlgorithmRef, conf: Confidence) -> Finding {
        let mut d = Draft::new(rule, Category::Code, alg, Operation::Usage);
        d.confidence = conf;
        d.location = Location {
            path: Some("a.js".into()),
            line: Some(3),
            ..Default::default()
        };
        finish(d, Lang::En)
    }

    #[test]
    fn dedup_keeps_the_most_specific_finding_per_line_and_algorithm() {
        let k = kb();
        let mut v = vec![
            f(
                "generic",
                k.algorithm_ref("rsa", None, None),
                Confidence::High,
            ),
            f(
                "specific",
                k.algorithm_ref("rsa", None, Some(2048)),
                Confidence::Medium,
            ),
            f(
                "tls10",
                k.algorithm_ref("tls", Some("1.0"), None),
                Confidence::High,
            ),
            f(
                "tls12",
                k.algorithm_ref("tls", Some("1.2"), None),
                Confidence::High,
            ),
            f("hash", k.algorithm_ref("sha1", None, None), Confidence::Low),
        ];
        dedup_same_line(&mut v);
        let ids: Vec<&str> = v.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(ids, vec!["specific", "tls10", "tls12", "hash"]);
        let mut s = vec![
            f("a", k.algorithm_ref("ecdsa", None, None), Confidence::High),
            f(
                "b",
                k.algorithm_ref("ecdsa", None, None),
                Confidence::Medium,
            ),
        ];
        s[0].suppressed = Some("inline".into());
        dedup_same_line(&mut s);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].rule_id, "b", "an unsuppressed finding wins");
    }

    #[test]
    fn harvest_now_decrypt_later_is_for_public_key_confidentiality() {
        let k = kb();
        let draft = |alg: &str, op: Operation| {
            finish(
                Draft::new("t", Category::Code, k.algorithm_ref(alg, None, None), op),
                Lang::En,
            )
        };
        assert!(draft("rsa", Operation::Encrypt).hndl, "RSA key transport");
        assert!(draft("ecdh", Operation::KeyAgreement).hndl);
        assert!(!draft("rsa", Operation::Sign).hndl, "signatures");
        assert!(!draft("3des", Operation::Encrypt).hndl, "symmetric cipher");
        assert!(!draft("rc4", Operation::Decrypt).hndl);
        assert!(!draft("md5", Operation::Digest).hndl);
    }
}
