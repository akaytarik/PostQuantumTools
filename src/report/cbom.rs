//! CycloneDX 1.6 Cryptography Bill of Materials (CBOM).

use crate::kb::kb;
use crate::model::{AlgorithmRef, Finding, Location, ScanReport};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn alg_ref(a: &AlgorithmRef) -> String {
    format!(
        "crypto/algorithm/{}",
        a.name
            .to_ascii_lowercase()
            .replace([' ', '/', '(', ')'], "-")
            .replace("--", "-")
            .trim_end_matches('-')
    )
}

fn occurrence(l: &Location) -> Value {
    let mut o = serde_json::Map::new();
    o.insert(
        "location".into(),
        json!(
            l.path
                .clone()
                .or_else(|| l.endpoint.clone())
                .unwrap_or_default()
        ),
    );
    if let Some(line) = l.line {
        o.insert("line".into(), json!(line));
    }
    if let Some(c) = l.column {
        o.insert("offset".into(), json!(c));
    }
    if let Some(s) = &l.snippet {
        o.insert("additionalContext".into(), json!(s));
    }
    Value::Object(o)
}

fn uuid_from(data: &[u8]) -> String {
    let mut h = Sha256::digest(data)[..16].to_vec();
    h[6] = (h[6] & 0x0f) | 0x40;
    h[8] = (h[8] & 0x3f) | 0x80;
    let x = hex::encode(h);
    format!(
        "{}-{}-{}-{}-{}",
        &x[0..8],
        &x[8..12],
        &x[12..16],
        &x[16..20],
        &x[20..32]
    )
}

struct AlgEntry<'a> {
    first: &'a Finding,
    functions: Vec<&'static str>,
    occurrences: Vec<Value>,
}

pub fn build(r: &ScanReport) -> Value {
    let k = kb();
    let mut algs: BTreeMap<String, AlgEntry> = BTreeMap::new();
    for f in r.active_findings() {
        let e = algs
            .entry(alg_ref(&f.algorithm))
            .or_insert_with(|| AlgEntry {
                first: f,
                functions: Vec::new(),
                occurrences: Vec::new(),
            });
        let func = f.operation.cdx_function();
        if !e.functions.contains(&func) {
            e.functions.push(func);
        }
        e.occurrences.push(occurrence(&f.location));
    }
    let mut components = Vec::new();
    // Algorithms referenced by certificates and keys must exist too.
    let mut extra: BTreeMap<String, AlgorithmRef> = BTreeMap::new();
    for c in &r.certificates {
        for a in [&c.public_key, &c.signature] {
            extra.entry(alg_ref(a)).or_insert_with(|| a.clone());
        }
    }
    for key in &r.keys {
        extra
            .entry(alg_ref(&key.algorithm))
            .or_insert_with(|| key.algorithm.clone());
    }
    for (bref, e) in &algs {
        let f = e.first;
        let class = k.classify(&f.algorithm);
        let mut props = json!({
            "primitive": f.primitive.cdx(),
            "executionEnvironment": "software-plain-ram",
            "implementationPlatform": "unknown",
            "cryptoFunctions": e.functions,
            "nistQuantumSecurityLevel": class.nist_category.unwrap_or(0),
        });
        if let Some(p) = &f.algorithm.param {
            props["parameterSetIdentifier"] = json!(p);
        } else if let Some(b) = f.algorithm.bits {
            props["parameterSetIdentifier"] = json!(b.to_string());
        }
        if let Some(c) = &f
            .algorithm
            .param
            .as_deref()
            .and_then(crate::kb::curves::canonical)
        {
            props["curve"] = json!(c);
        }
        if let Some(b) = class.classical_bits {
            props["classicalSecurityLevel"] = json!(b);
        }
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": bref,
            "name": f.algorithm.name,
            "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": props },
            "evidence": { "occurrences": e.occurrences },
            "properties": [
                { "name": "pqtools:status", "value": f.status.as_str() },
                { "name": "pqtools:replacement", "value": f.replacement.clone().unwrap_or_default() },
            ],
        }));
    }
    for (bref, a) in extra {
        if algs.contains_key(&bref) {
            continue;
        }
        let class = k.classify(&a);
        let prim = k
            .get(&a.id)
            .map(|x| x.default_primitive())
            .unwrap_or(crate::model::Primitive::Unknown);
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": bref,
            "name": a.name,
            "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": {
                "primitive": prim.cdx(),
                "nistQuantumSecurityLevel": class.nist_category.unwrap_or(0),
            }},
            "properties": [{ "name": "pqtools:status", "value": class.status.as_str() }],
        }));
    }
    for c in &r.certificates {
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("crypto/certificate/{}", c.id),
            "name": c.subject,
            "cryptoProperties": { "assetType": "certificate", "certificateProperties": {
                "subjectName": c.subject,
                "issuerName": c.issuer,
                "notValidBefore": c.not_before,
                "notValidAfter": c.not_after,
                "signatureAlgorithmRef": alg_ref(&c.signature),
                "subjectPublicKeyRef": alg_ref(&c.public_key),
                "certificateFormat": c.format,
                "certificateExtension": if c.format.contains("der") { "der" } else { "pem" },
            }},
            "evidence": { "occurrences": c.locations.iter().map(occurrence).collect::<Vec<_>>() },
        }));
    }
    for key in &r.keys {
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("crypto/key/{}", key.id),
            "name": format!("{} {}", key.algorithm.name, key.kind),
            "cryptoProperties": { "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {
                "type": key.kind,
                "algorithmRef": alg_ref(&key.algorithm),
                "size": key.algorithm.bits,
                "format": key.format,
                "secured": key.encrypted,
            }},
            "evidence": { "occurrences": key.locations.iter().map(occurrence).collect::<Vec<_>>() },
        }));
    }
    for e in r.endpoints.iter().filter(|e| e.reachable) {
        let mut props = json!({ "type": e.protocol });
        if let Some(v) = &e.negotiated_version {
            props["version"] = json!(v);
        }
        if !e.cipher_suites.is_empty() {
            props["cipherSuites"] = json!(
                e.cipher_suites
                    .iter()
                    .map(|c| json!({ "name": c }))
                    .collect::<Vec<_>>()
            );
        }
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("crypto/protocol/{}", e.id),
            "name": format!("{} {}:{}", e.protocol.to_uppercase(), e.host, e.port),
            "cryptoProperties": { "assetType": "protocol", "protocolProperties": props },
            "properties": [
                { "name": "pqtools:pq_ready", "value": e.pq_ready.to_string() },
                { "name": "pqtools:negotiated_group", "value": e.negotiated_group.clone().unwrap_or_default() },
            ],
        }));
    }
    for l in &r.libraries {
        let mut c = json!({
            "type": "library",
            "bom-ref": format!("pkg/{}", l.id),
            "name": l.name,
            "properties": [{ "name": "pqtools:pqc_support", "value": l.pqc_support }],
        });
        if let Some(v) = &l.version {
            c["version"] = json!(v);
        }
        if let Some(p) = &l.purl {
            c["purl"] = json!(p);
        }
        components.push(c);
    }
    let serial = uuid_from(
        serde_json::to_string(&components)
            .unwrap_or_default()
            .as_bytes(),
    );
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{serial}"),
        "version": 1,
        "metadata": {
            "timestamp": r.scan.finished_at,
            "tools": { "components": [{ "type": "application", "name": "pqtools", "version": r.tool.version }] },
            "properties": [
                { "name": "pqtools:readiness_score", "value": r.summary.readiness_score.to_string() },
                { "name": "pqtools:grade", "value": r.summary.grade },
                { "name": "pqtools:profile", "value": r.scan.profile },
            ],
        },
        "components": components,
    })
}
