//! CycloneDX 1.6 Cryptography Bill of Materials (CBOM).
//!
//! Every `bom-ref` is unique: a component seen more than once (the same
//! algorithm in many files, a certificate in two keystores) is emitted once and
//! its places are merged under `evidence.occurrences`. Libraries, runtimes,
//! certificates, keys and protocols are linked to the algorithms they use in
//! the top-level `dependencies` graph.

use crate::kb::{kb, oids};
use crate::model::{
    AlgorithmRef, Category, CertificateAsset, EndpointAsset, Finding, KeyAsset, LibraryAsset,
    Location, Primitive, QuantumStatus, ScanReport,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;

/// `relatedCryptoMaterialProperties.type` values allowed by CycloneDX 1.6.
pub const MATERIAL_TYPES: &[&str] = &[
    "private-key",
    "public-key",
    "secret-key",
    "key",
    "ciphertext",
    "signature",
    "digest",
    "initialization-vector",
    "nonce",
    "seed",
    "salt",
    "shared-secret",
    "tag",
    "additional-data",
    "password",
    "credential",
    "token",
    "other",
    "unknown",
];

/// `protocolProperties.type` values allowed by CycloneDX 1.6.
pub const PROTOCOL_TYPES: &[&str] = &[
    "tls", "ssh", "ipsec", "ike", "sstp", "wpa", "other", "unknown",
];

/// Lower-case, URL- and ref-friendly form of a name.
fn slug(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars().flat_map(char::to_lowercase) {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '_') {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

fn alg_ref(a: &AlgorithmRef) -> String {
    format!("crypto/algorithm/{}", slug(&a.name))
}

fn occurrence(l: &Location) -> Value {
    let mut o = Map::new();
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

struct HashWriter<'a>(&'a mut Sha256);

impl io::Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn uuid_from_json<T: serde::Serialize>(value: &T) -> String {
    let mut h_ctx = Sha256::new();
    let _ = serde_json::to_writer(HashWriter(&mut h_ctx), value);
    let digest = h_ctx.finalize();
    let mut h: [u8; 16] = digest[..16].try_into().expect("digest has 32 bytes");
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

/// RFC 3339 timestamp: exact when known, otherwise the start of the day (UTC).
pub fn rfc3339(exact: Option<&str>, date: &str) -> String {
    if let Some(e) = exact.filter(|e| !e.is_empty()) {
        return e.to_string();
    }
    let d = date.trim();
    if d.len() == 10 && d.is_ascii() && d.as_bytes()[4] == b'-' && d.as_bytes()[7] == b'-' {
        format!("{d}T00:00:00Z")
    } else if d.len() >= 19
        && d.is_char_boundary(10)
        && d.is_char_boundary(11)
        && d.is_char_boundary(19)
        && d.as_bytes()[10] == b' '
    {
        let mut s = d.to_string();
        s.replace_range(10..11, "T");
        if !s.ends_with('Z') && !s[19..].contains(['+', '-']) {
            s.push('Z');
        }
        s
    } else {
        d.to_string()
    }
}

fn properties(pairs: &[(&str, Option<String>)]) -> Value {
    Value::Array(
        pairs
            .iter()
            .filter_map(|(n, v)| {
                v.as_ref()
                    .filter(|v| !v.is_empty())
                    .map(|v| json!({ "name": n, "value": v }))
            })
            .collect(),
    )
}

/// Components keyed by `bom-ref`, plus the dependency graph between them.
#[derive(Default)]
struct Bom {
    components: Vec<Value>,
    index: HashMap<String, usize>,
    deps: BTreeMap<String, BTreeSet<String>>,
}

impl Bom {
    fn has(&self, r: &str) -> bool {
        self.index.contains_key(r)
    }

    /// Adds a component, or merges its occurrences and crypto functions into
    /// the component that already has this `bom-ref`.
    fn add(&mut self, c: Value) -> String {
        let r = c["bom-ref"].as_str().unwrap_or_default().to_string();
        match self.index.get(&r) {
            Some(&i) => merge_component(&mut self.components[i], c),
            None => {
                self.index.insert(r.clone(), self.components.len());
                self.components.push(c);
            }
        }
        r
    }

    fn add_occurrence(&mut self, r: &str, occ: Value) {
        if let Some(&i) = self.index.get(r) {
            push_occurrence(&mut self.components[i], occ);
        }
    }

    fn depend(&mut self, from: &str, to: &str) {
        if from != to {
            self.deps
                .entry(from.to_string())
                .or_default()
                .insert(to.to_string());
        }
    }
}

fn push_occurrence(c: &mut Value, occ: Value) {
    let ev = c
        .as_object_mut()
        .expect("component is an object")
        .entry("evidence")
        .or_insert_with(|| json!({}));
    let list = ev
        .as_object_mut()
        .expect("evidence is an object")
        .entry("occurrences")
        .or_insert_with(|| json!([]));
    if let Some(a) = list.as_array_mut()
        && !a.contains(&occ)
    {
        a.push(occ);
    }
}

fn merge_component(existing: &mut Value, new: Value) {
    if let Some(occs) = new
        .pointer("/evidence/occurrences")
        .and_then(Value::as_array)
    {
        for o in occs {
            push_occurrence(existing, o.clone());
        }
    }
    if let Some(funcs) = new
        .pointer("/cryptoProperties/algorithmProperties/cryptoFunctions")
        .and_then(Value::as_array)
        && let Some(Value::Object(props)) =
            existing.pointer_mut("/cryptoProperties/algorithmProperties")
        && let Value::Array(have) = props.entry("cryptoFunctions").or_insert_with(|| json!([]))
    {
        for f in funcs {
            if !have.contains(f) {
                have.push(f.clone());
            }
        }
    }
}

/// Status, primitive and replacement of an algorithm component.
struct AlgInfo<'a> {
    alg: &'a AlgorithmRef,
    primitive: Primitive,
    status: QuantumStatus,
    replacement: Option<String>,
    function: Option<&'static str>,
    in_code: bool,
}

impl<'a> AlgInfo<'a> {
    fn of_finding(f: &'a Finding) -> Self {
        AlgInfo {
            alg: &f.algorithm,
            primitive: f.primitive,
            status: f.status,
            replacement: f.replacement.clone(),
            function: Some(f.operation.cdx_function()),
            in_code: f.category == Category::Code,
        }
    }

    fn of_ref(a: &'a AlgorithmRef) -> Self {
        let k = kb();
        let known = k.get(&a.id);
        AlgInfo {
            alg: a,
            primitive: known
                .map(|x| x.default_primitive())
                .unwrap_or(Primitive::Unknown),
            status: k.classify(a).status,
            replacement: None,
            function: None,
            in_code: false,
        }
    }
}

fn algorithm_component(info: &AlgInfo<'_>) -> Value {
    let a = info.alg;
    let class = kb().classify(a);
    let mut props = Map::new();
    props.insert("primitive".into(), json!(info.primitive.cdx()));
    if let Some(p) = &a.param {
        props.insert("parameterSetIdentifier".into(), json!(p));
    } else if let Some(b) = a.bits {
        props.insert("parameterSetIdentifier".into(), json!(b.to_string()));
    }
    if let Some(c) = a.param.as_deref().and_then(crate::kb::curves::canonical) {
        props.insert("curve".into(), json!(c));
    }
    if info.in_code {
        props.insert("executionEnvironment".into(), json!("software-plain-ram"));
    }
    if let Some(func) = info.function {
        props.insert("cryptoFunctions".into(), json!([func]));
    }
    if let Some(b) = class.classical_bits {
        props.insert("classicalSecurityLevel".into(), json!(b));
    }
    props.insert(
        "nistQuantumSecurityLevel".into(),
        json!(class.nist_category.unwrap_or(0)),
    );
    let mut crypto = json!({ "assetType": "algorithm", "algorithmProperties": props });
    if let Some(oid) = oids::for_algorithm(&a.id, a.param.as_deref()) {
        crypto["oid"] = json!(oid);
    }
    json!({
        "type": "cryptographic-asset",
        "bom-ref": alg_ref(a),
        "name": a.name,
        "cryptoProperties": crypto,
        "properties": properties(&[
            ("pqtools:status", Some(info.status.as_str().to_string())),
            ("pqtools:replacement", info.replacement.clone()),
        ]),
    })
}

fn add_algorithm(bom: &mut Bom, info: &AlgInfo<'_>) -> String {
    bom.add(algorithm_component(info))
}

/// Protocol assets (TLS/SSL, SSH, IKE) found in code and configuration.
fn is_protocol(f: &Finding) -> bool {
    f.primitive == Primitive::Protocol
        || kb()
            .get(&f.algorithm.id)
            .is_some_and(|a| a.primitives.iter().any(|p| p == "protocol"))
}

fn protocol_type(id: &str) -> &'static str {
    let family = kb()
        .get(id)
        .map(|a| a.family.to_ascii_lowercase())
        .unwrap_or_default();
    match (id, family.as_str()) {
        (_, "tls") => "tls",
        (_, "ssh") => "ssh",
        ("ikev1" | "ikev2", _) => "ike",
        (_, "ipsec") => "ipsec",
        _ => "other",
    }
}

fn protocol_component(f: &Finding) -> Value {
    let mut props = json!({ "type": protocol_type(&f.algorithm.id) });
    if let Some(v) = &f.algorithm.param {
        props["version"] = json!(v);
    }
    json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("crypto/protocol/{}", slug(&f.algorithm.name)),
        "name": f.algorithm.name,
        "cryptoProperties": { "assetType": "protocol", "protocolProperties": props },
        "evidence": { "occurrences": [occurrence(&f.location)] },
        "properties": properties(&[
            ("pqtools:status", Some(f.status.as_str().to_string())),
            ("pqtools:replacement", f.replacement.clone()),
        ]),
    })
}

/// A runtime or toolchain (`dep.runtime-*`) as a platform or framework component.
fn runtime_component(f: &Finding) -> Value {
    let name = f
        .context
        .get("runtime")
        .cloned()
        .unwrap_or_else(|| f.algorithm.name.clone());
    let version = f.context.get("version").cloned();
    let kind = if name.contains(".NET") {
        "framework"
    } else {
        "platform"
    };
    let mut c = json!({
        "type": kind,
        "bom-ref": format!(
            "runtime/{}@{}",
            slug(&name),
            slug(version.as_deref().unwrap_or("unknown"))
        ),
        "name": name,
        "evidence": { "occurrences": [occurrence(&f.location)] },
        "properties": properties(&[
            ("pqtools:status", Some(f.status.as_str().to_string())),
            ("pqtools:pq_min_version", f.context.get("min").cloned()),
        ]),
    });
    if let Some(v) = version {
        c["version"] = json!(v);
    }
    c
}

fn certificate_component(c: &CertificateAsset) -> Value {
    json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("crypto/certificate/{}", c.id),
        "name": c.subject,
        "cryptoProperties": { "assetType": "certificate", "certificateProperties": {
            "subjectName": c.subject,
            "issuerName": c.issuer,
            "notValidBefore": rfc3339(c.not_before_utc.as_deref(), &c.not_before),
            "notValidAfter": rfc3339(c.not_after_utc.as_deref(), &c.not_after),
            "signatureAlgorithmRef": alg_ref(&c.signature),
            "subjectPublicKeyRef": alg_ref(&c.public_key),
            "certificateFormat": "X.509",
            "certificateExtension": c.format,
        }},
        "evidence": { "occurrences": c.locations.iter().map(occurrence).collect::<Vec<_>>() },
        "properties": properties(&[
            ("pqtools:serial", Some(c.serial.clone())),
            ("pqtools:is_ca", Some(c.is_ca.to_string())),
        ]),
    })
}

/// Maps a key kind to a CycloneDX `relatedCryptoMaterialProperties.type`.
fn material_type(kind: &str) -> &'static str {
    MATERIAL_TYPES
        .iter()
        .find(|t| **t == kind)
        .copied()
        .unwrap_or("other")
}

fn key_component(key: &KeyAsset) -> Value {
    let mut props = Map::new();
    props.insert("type".into(), json!(material_type(&key.kind)));
    props.insert("algorithmRef".into(), json!(alg_ref(&key.algorithm)));
    if let Some(b) = key.algorithm.bits {
        props.insert("size".into(), json!(b));
    }
    props.insert("format".into(), json!(key.format));
    if key.encrypted {
        let mut secured = json!({ "mechanism": "Software" });
        if let Some(p) = &key.protection {
            secured["algorithmRef"] = json!(alg_ref(p));
        }
        props.insert("securedBy".into(), secured);
    }
    json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("crypto/key/{}", key.id),
        "name": format!("{} {}", key.algorithm.name, key.kind),
        "cryptoProperties": { "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": props },
        "evidence": { "occurrences": key.locations.iter().map(occurrence).collect::<Vec<_>>() },
        "properties": properties(&[
            ("pqtools:kind", Some(key.kind.clone())),
            ("pqtools:encrypted", Some(key.encrypted.to_string())),
        ]),
    })
}

fn endpoint_ref(e: &EndpointAsset) -> String {
    format!("crypto/protocol/{}", e.id)
}

fn endpoint_component(e: &EndpointAsset, algorithms: &BTreeSet<String>) -> Value {
    let ptype = PROTOCOL_TYPES
        .iter()
        .find(|t| **t == e.protocol.to_ascii_lowercase())
        .copied()
        .unwrap_or("other");
    let mut props = json!({ "type": ptype });
    if let Some(v) = &e.negotiated_version {
        let v = v
            .trim_start_matches(|c: char| c.is_ascii_alphabetic() || c == 'v' || c == ' ')
            .trim();
        if !v.is_empty() {
            props["version"] = json!(v);
        }
    }
    if !e.cipher_suites.is_empty() {
        props["cipherSuites"] = json!(
            e.cipher_suites
                .iter()
                .map(|c| json!({ "name": c }))
                .collect::<Vec<_>>()
        );
    }
    if !algorithms.is_empty() {
        props["cryptoRefArray"] = json!(algorithms);
    }
    json!({
        "type": "cryptographic-asset",
        "bom-ref": endpoint_ref(e),
        "name": format!("{} {}:{}", e.protocol.to_uppercase(), e.host, e.port),
        "cryptoProperties": { "assetType": "protocol", "protocolProperties": props },
        "evidence": { "occurrences": [{ "location": format!("{}:{}", e.host, e.port) }] },
        "properties": properties(&[
            ("pqtools:pq_ready", Some(e.pq_ready.to_string())),
            ("pqtools:negotiated_group", e.negotiated_group.clone()),
        ]),
    })
}

/// Findings that belong in the inventory: active ones and those only hidden
/// by a baseline (still real cryptography in use).
fn inventoried(r: &ScanReport) -> impl Iterator<Item = &Finding> {
    r.findings
        .iter()
        .filter(|f| !f.is_suppressed() || f.suppressed.as_deref() == Some("baseline"))
        // Informational hints about the build, not cryptography in use.
        .filter(|f| !f.rule_id.starts_with("dep.base-image") && f.rule_id != "cert.expired")
}

fn root_component(r: &ScanReport) -> Value {
    let name = r
        .scan
        .targets
        .first()
        .map(|t| {
            let t = t.trim_end_matches(['/', '\\']);
            t.rsplit(['/', '\\']).next().unwrap_or(t).to_string()
        })
        .filter(|n| !n.is_empty() && n != ".")
        .unwrap_or_else(|| "scanned-project".into());
    json!({
        "type": "application",
        "bom-ref": format!("app/{}", slug(&name)),
        "name": name,
    })
}

pub fn build(r: &ScanReport) -> Value {
    let mut bom = Bom::default();
    let root = root_component(r);
    let root_ref = root["bom-ref"].as_str().unwrap_or_default().to_string();

    // Endpoints first, so that probe findings can link to them.
    let endpoints: BTreeMap<String, &EndpointAsset> = r
        .endpoints
        .iter()
        .filter(|e| e.reachable)
        .map(|e| (e.id.clone(), e))
        .collect();
    let mut ep_lookup: HashMap<String, String> = HashMap::new();
    for e in endpoints.values() {
        let er = endpoint_ref(e);
        ep_lookup.insert(e.id.clone(), er.clone());
        ep_lookup.insert(format!("{}:{}", e.host, e.port), er.clone());
        if e.host.contains(':') && !e.host.starts_with('[') {
            ep_lookup.insert(format!("[{}]:{}", e.host, e.port), er);
        }
    }
    let mut endpoint_algs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let lib_bom_ref = |l: &LibraryAsset| -> String {
        match &l.version {
            Some(v) if !v.is_empty() => format!("pkg/{}@{}", l.id, slug(v)),
            _ => format!("pkg/{}", l.id),
        }
    };
    let mut lib_exact: HashMap<(String, Option<String>), String> = HashMap::new();
    let mut lib_by_id: HashMap<String, Vec<String>> = HashMap::new();
    for l in &r.libraries {
        let rref = lib_bom_ref(l);
        lib_exact.insert((l.id.clone(), l.version.clone()), rref.clone());
        lib_by_id.entry(l.id.clone()).or_default().push(rref);
    }
    let mut library_algs: Vec<(String, String)> = Vec::new();

    for f in inventoried(r) {
        let endpoint = f
            .asset
            .as_deref()
            .and_then(|a| ep_lookup.get(a).cloned())
            .or_else(|| {
                f.location
                    .endpoint
                    .as_deref()
                    .and_then(|ep| ep_lookup.get(ep).cloned())
            });
        if f.rule_id.starts_with("dep.runtime") {
            let rt = bom.add(runtime_component(f));
            let a = add_algorithm(
                &mut bom,
                &AlgInfo {
                    function: None,
                    ..AlgInfo::of_finding(f)
                },
            );
            bom.depend(&rt, &a);
            bom.depend(&root_ref, &rt);
            continue;
        }
        if is_protocol(f) {
            match endpoint {
                Some(ep) => {
                    bom.depend(&root_ref, &ep);
                }
                None => {
                    let p = bom.add(protocol_component(f));
                    bom.depend(&root_ref, &p);
                }
            }
            continue;
        }
        let a = add_algorithm(&mut bom, &AlgInfo::of_finding(f));
        if f.category == Category::Dependency
            && let (Some(eco), Some(pkg)) = (f.context.get("ecosystem"), f.context.get("package"))
        {
            let lid = format!("{eco}:{pkg}");
            let matched = lib_exact
                .get(&(lid.clone(), f.context.get("version").cloned()))
                .cloned()
                .into_iter()
                .collect::<Vec<_>>();
            let refs = if matched.is_empty() {
                lib_by_id.get(&lid).cloned().unwrap_or_default()
            } else {
                matched
            };
            if !refs.is_empty() {
                for lr in refs {
                    library_algs.push((lr, a.clone()));
                }
                continue;
            }
        }
        bom.add_occurrence(&a, occurrence(&f.location));
        match endpoint {
            Some(ep) => {
                endpoint_algs.entry(ep).or_default().insert(a);
            }
            None => bom.depend(&root_ref, &a),
        }
    }

    for c in &r.certificates {
        for a in [&c.public_key, &c.signature] {
            add_algorithm(&mut bom, &AlgInfo::of_ref(a));
        }
        let cr = bom.add(certificate_component(c));
        bom.depend(&cr, &alg_ref(&c.signature));
        bom.depend(&cr, &alg_ref(&c.public_key));
        bom.depend(&root_ref, &cr);
    }
    for key in &r.keys {
        let a = add_algorithm(&mut bom, &AlgInfo::of_ref(&key.algorithm));
        let kr = bom.add(key_component(key));
        bom.depend(&kr, &a);
        if let Some(p) = key.protection.as_ref().filter(|_| key.encrypted) {
            let pr = add_algorithm(&mut bom, &AlgInfo::of_ref(p));
            bom.depend(&kr, &pr);
        }
        bom.depend(&root_ref, &kr);
    }
    for e in endpoints.values() {
        let algs = endpoint_algs
            .get(&endpoint_ref(e))
            .cloned()
            .unwrap_or_default();
        let er = bom.add(endpoint_component(e, &algs));
        for a in &algs {
            bom.depend(&er, a);
        }
        bom.depend(&root_ref, &er);
    }
    for l in &r.libraries {
        let mut c = json!({
            "type": "library",
            "bom-ref": lib_bom_ref(l),
            "name": l.name,
            "evidence": { "occurrences": [{ "location": l.manifest }] },
            "properties": properties(&[
                ("pqtools:pqc_support", Some(l.pqc_support.clone())),
                ("pqtools:ecosystem", Some(l.ecosystem.clone())),
            ]),
        });
        if let Some(v) = &l.version {
            c["version"] = json!(v);
        }
        if let Some(p) = &l.purl {
            c["purl"] = json!(p);
        }
        let lr = bom.add(c);
        bom.depend(&root_ref, &lr);
    }
    for (lib, a) in library_algs {
        bom.depend(&lib, &a);
    }

    let mut dependencies = vec![json!({
        "ref": root_ref,
        "dependsOn": bom
            .deps
            .get(&root_ref)
            .map(|s| s.iter().filter(|x| bom.has(x)).collect::<Vec<_>>())
            .unwrap_or_default(),
    })];
    for c in &bom.components {
        let r = c["bom-ref"].as_str().unwrap_or_default();
        let mut d = json!({ "ref": r });
        if let Some(on) = bom.deps.get(r).filter(|s| !s.is_empty()) {
            d["dependsOn"] = json!(on.iter().filter(|x| bom.has(x)).collect::<Vec<_>>());
        }
        dependencies.push(d);
    }
    let components = bom.components;
    let serial = uuid_from_json(&components);
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:{serial}"),
        "version": 1,
        "metadata": {
            "timestamp": r.scan.finished_at,
            "tools": { "components": [tool_component(r)] },
            "component": root,
            "properties": metadata_properties(r),
        },
        "components": components,
        "dependencies": dependencies,
    })
}

fn tool_component(r: &ScanReport) -> Value {
    json!({ "type": "application", "name": "pqtools", "version": r.tool.version })
}

fn metadata_properties(r: &ScanReport) -> Vec<Value> {
    vec![
        json!({ "name": "pqtools:readiness_score", "value": r.summary.readiness_score.to_string() }),
        json!({ "name": "pqtools:grade", "value": r.summary.grade }),
        json!({ "name": "pqtools:profile", "value": r.scan.profile }),
    ]
}

/// What `enrich` changed in an existing SBOM.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EnrichStats {
    /// Components added (cryptographic assets, runtimes, libraries the SBOM lacked).
    pub added: usize,
    /// pqtools components matched to components already in the SBOM.
    pub matched: usize,
    /// Dependency entries added or extended.
    pub dependencies: usize,
}

/// `pkg:type/namespace/name@version` without qualifiers or subpath, lower-cased.
fn purl_key(p: &str) -> String {
    p.split(['?', '#']).next().unwrap_or(p).to_ascii_lowercase()
}

fn purl_base(p: &str) -> String {
    let k = purl_key(p);
    match k.rfind('@') {
        Some(i) if i > k.rfind('/').unwrap_or(0) => k[..i].to_string(),
        _ => k,
    }
}

/// Every component of an SBOM, nested ones included, with its JSON pointer.
fn walk_components(v: &Value, base: &str, out: &mut Vec<(String, Value)>) {
    if let Some(list) = v.get("components").and_then(Value::as_array) {
        for (i, c) in list.iter().enumerate() {
            let ptr = format!("{base}/components/{i}");
            out.push((ptr.clone(), c.clone()));
            walk_components(c, &ptr, out);
        }
    }
}

fn spec_at_least_16(v: &str) -> bool {
    let mut it = v.split('.').map(|x| x.parse::<u32>().unwrap_or(0));
    let (major, minor) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
    (major, minor) >= (1, 6)
}

/// Merges the CBOM of `report` into an existing CycloneDX SBOM (Syft, Trivy,
/// cdxgen ...) without dropping or rewriting anything it holds: components the
/// SBOM already lists (matched by purl, or by name and version) receive the
/// pqtools properties and keep their `bom-ref`; cryptographic assets, runtimes
/// and missing libraries are appended; the dependency graph is extended. The
/// spec version is raised to 1.6 when older (cryptographic assets need it) and
/// the BOM `version` is incremented.
pub fn enrich(mut sbom: Value, report: &ScanReport) -> anyhow::Result<(Value, EnrichStats)> {
    if sbom.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
        anyhow::bail!("not a CycloneDX JSON document (bomFormat != \"CycloneDX\")");
    }
    let cbom = build(report);
    let mut stats = EnrichStats::default();

    // Index the SBOM's components.
    let mut existing = Vec::new();
    walk_components(&sbom, "", &mut existing);
    let mut by_ref: HashMap<String, String> = HashMap::new();
    let mut ref_kind: HashMap<String, (Value, Value)> = HashMap::new();
    let mut by_purl: HashMap<String, String> = HashMap::new();
    let mut by_base: HashMap<String, Vec<String>> = HashMap::new();
    let mut by_name: HashMap<(String, String), String> = HashMap::new();
    for (ptr, c) in &existing {
        if let Some(r) = c.get("bom-ref").and_then(Value::as_str) {
            by_ref.insert(r.to_string(), ptr.clone());
            ref_kind.insert(r.to_string(), (c["type"].clone(), c["name"].clone()));
        }
        if let Some(p) = c.get("purl").and_then(Value::as_str) {
            by_purl.insert(purl_key(p), ptr.clone());
            by_base.entry(purl_base(p)).or_default().push(ptr.clone());
        }
        if let Some(n) = c.get("name").and_then(Value::as_str) {
            let v = c.get("version").and_then(Value::as_str).unwrap_or("");
            by_name.insert((n.to_ascii_lowercase(), v.to_string()), ptr.clone());
        }
    }

    // Root component: reuse the SBOM's, giving it a bom-ref if it has none.
    let our_root = cbom["metadata"]["component"]["bom-ref"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let mut remap: HashMap<String, String> = HashMap::new();
    if sbom.pointer("/metadata/component").is_none() {
        let meta = sbom
            .as_object_mut()
            .expect("checked CycloneDX object")
            .entry("metadata")
            .or_insert_with(|| json!({}));
        if let Some(m) = meta.as_object_mut() {
            m.insert("component".into(), cbom["metadata"]["component"].clone());
        }
    }
    if let Some(mc) = sbom
        .pointer_mut("/metadata/component")
        .and_then(Value::as_object_mut)
    {
        let r = mc
            .entry("bom-ref")
            .or_insert_with(|| json!(our_root.clone()))
            .as_str()
            .unwrap_or_default()
            .to_string();
        remap.insert(our_root.clone(), r);
    }

    let mut appended: Vec<Value> = Vec::new();
    let mut taken: BTreeSet<String> = by_ref.keys().cloned().collect();
    if let Some(root_ref) = remap.get(&our_root) {
        taken.insert(root_ref.clone());
    }
    for c in cbom["components"].as_array().cloned().unwrap_or_default() {
        let ours = c["bom-ref"].as_str().unwrap_or_default().to_string();
        // The same component from an earlier enrichment: merge into it.
        let same = ref_kind
            .get(&ours)
            .filter(|(t, n)| *t == c["type"] && *n == c["name"])
            .and_then(|_| by_ref.get(&ours).cloned());
        let matched = same.or_else(|| {
            c.get("purl")
                .and_then(Value::as_str)
                .and_then(|p| {
                    by_purl.get(&purl_key(p)).cloned().or_else(|| {
                        by_base
                            .get(&purl_base(p))
                            .filter(|v| v.len() == 1)
                            .map(|v| v[0].clone())
                    })
                })
                .or_else(|| {
                    (c["type"] != "cryptographic-asset")
                        .then(|| {
                            let n = c["name"].as_str().unwrap_or("").to_ascii_lowercase();
                            let v = c["version"].as_str().unwrap_or("").to_string();
                            by_name.get(&(n, v)).cloned()
                        })
                        .flatten()
                })
        });
        if let Some(ptr) = matched {
            let target = sbom.pointer_mut(&ptr).expect("pointer from walk");
            let props = target
                .as_object_mut()
                .expect("component is an object")
                .entry("properties")
                .or_insert_with(|| json!([]));
            if let Some(list) = props.as_array_mut() {
                for p in c["properties"].as_array().into_iter().flatten() {
                    let pname = p["name"].as_str().unwrap_or("");
                    if pname.starts_with("pqtools:") {
                        if let Some(q) = list.iter_mut().find(|q| q["name"] == p["name"]) {
                            *q = p.clone();
                        } else {
                            list.push(p.clone());
                        }
                    } else if !list.iter().any(|q| q["name"] == p["name"]) {
                        list.push(p.clone());
                    }
                }
            }
            if c["type"] == "cryptographic-asset" {
                merge_component(target, c.clone());
            }
            let r = match target.get("bom-ref").and_then(Value::as_str) {
                Some(r) => r.to_string(),
                None => {
                    let mut r = ours.clone();
                    while taken.contains(&r) {
                        r.push('_');
                    }
                    target["bom-ref"] = json!(r);
                    taken.insert(r.clone());
                    r
                }
            };
            remap.insert(ours, r);
            stats.matched += 1;
            continue;
        }
        let mut c = c;
        if taken.contains(&ours) {
            // Same ref already used by the SBOM for something else.
            let mut r = format!("pqtools:{ours}");
            while taken.contains(&r) {
                r.push('_');
            }
            c["bom-ref"] = json!(r.clone());
            remap.insert(ours.clone(), r);
        }
        taken.insert(c["bom-ref"].as_str().unwrap_or_default().to_string());
        appended.push(c);
        stats.added += 1;
    }
    let rename = |r: &str| remap.get(r).cloned().unwrap_or_else(|| r.to_string());
    // References inside appended components (certificate and key algorithm refs).
    for c in appended.iter_mut() {
        rewrite_refs(c, &remap);
    }
    let obj = sbom.as_object_mut().expect("checked CycloneDX object");
    let comps = obj.entry("components").or_insert_with(|| json!([]));
    if let Some(list) = comps.as_array_mut() {
        list.extend(appended);
    }

    // Dependencies: extend entries with the same ref, append the others.
    let deps = obj.entry("dependencies").or_insert_with(|| json!([]));
    if let Some(list) = deps.as_array_mut() {
        let mut dep_idx: HashMap<String, usize> = list
            .iter()
            .enumerate()
            .filter_map(|(i, e)| e["ref"].as_str().map(|s| (s.to_string(), i)))
            .collect();
        for d in cbom["dependencies"].as_array().into_iter().flatten() {
            let r = rename(d["ref"].as_str().unwrap_or_default());
            let mut seen_on = BTreeSet::new();
            let on: Vec<String> = d["dependsOn"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(&rename)
                .filter(|x| x != &r && seen_on.insert(x.clone()))
                .collect();
            if let Some(&idx) = dep_idx.get(&r) {
                let e = &mut list[idx];
                let have = e
                    .as_object_mut()
                    .expect("dependency is an object")
                    .entry("dependsOn")
                    .or_insert_with(|| json!([]));
                if let Some(h) = have.as_array_mut() {
                    let mut existing: BTreeSet<String> = h
                        .iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect();
                    let before = h.len();
                    for x in on {
                        if existing.insert(x.clone()) {
                            h.push(json!(x));
                        }
                    }
                    if h.len() > before {
                        stats.dependencies += 1;
                    }
                }
            } else {
                let mut e = json!({ "ref": r });
                if !on.is_empty() {
                    e["dependsOn"] = json!(on);
                }
                dep_idx.insert(r, list.len());
                list.push(e);
                stats.dependencies += 1;
            }
        }
    }

    // Metadata: add pqtools as a tool and the readiness properties.
    let meta = obj
        .entry("metadata")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("metadata is not an object"))?;
    let tool = tool_component(report);
    match meta
        .entry("tools")
        .or_insert_with(|| json!({ "components": [] }))
    {
        Value::Array(legacy) => {
            if !legacy.iter().any(|t| t["name"] == "pqtools") {
                legacy.push(json!({
                    "name": "pqtools",
                    "version": report.tool.version,
                }));
            }
        }
        Value::Object(t) => {
            if let Some(list) = t
                .entry("components")
                .or_insert_with(|| json!([]))
                .as_array_mut()
                && !list.iter().any(|t| t["name"] == "pqtools")
            {
                list.push(tool);
            }
        }
        _ => {}
    }
    if let Some(list) = meta
        .entry("properties")
        .or_insert_with(|| json!([]))
        .as_array_mut()
    {
        for p in metadata_properties(report) {
            if let Some(q) = list.iter_mut().find(|q| q["name"] == p["name"]) {
                *q = p;
            } else {
                list.push(p);
            }
        }
    }
    let old_spec = obj
        .get("specVersion")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !spec_at_least_16(&old_spec) {
        obj.insert("specVersion".into(), json!("1.6"));
        if obj.contains_key("$schema") {
            obj.insert(
                "$schema".into(),
                json!("http://cyclonedx.org/schema/bom-1.6.schema.json"),
            );
        }
    }
    let version = obj.get("version").and_then(Value::as_u64).unwrap_or(1);
    obj.insert("version".into(), json!(version + 1));
    Ok((sbom, stats))
}

/// Rewrites bom-ref valued fields of an appended component after renames.
fn rewrite_refs(v: &mut Value, remap: &HashMap<String, String>) {
    const REF_FIELDS: &[&str] = &[
        "signatureAlgorithmRef",
        "subjectPublicKeyRef",
        "algorithmRef",
    ];
    match v {
        Value::Object(m) => {
            for (k, x) in m.iter_mut() {
                match x {
                    Value::String(s) if REF_FIELDS.contains(&k.as_str()) => {
                        if let Some(n) = remap.get(s.as_str()) {
                            *s = n.clone();
                        }
                    }
                    Value::Array(a) if k == "cryptoRefArray" => {
                        for e in a.iter_mut() {
                            if let Some(n) = e.as_str().and_then(|s| remap.get(s)) {
                                *e = json!(n);
                            }
                        }
                    }
                    _ => rewrite_refs(x, remap),
                }
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| rewrite_refs(x, remap)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_are_rfc3339() {
        assert_eq!(rfc3339(None, "2026-12-08"), "2026-12-08T00:00:00Z");
        assert_eq!(
            rfc3339(Some("2026-12-08T18:34:23Z"), "2026-12-08"),
            "2026-12-08T18:34:23Z"
        );
        assert_eq!(rfc3339(None, "2026-12-08 18:34:23"), "2026-12-08T18:34:23Z");
    }

    #[test]
    fn enum_mappings() {
        assert_eq!(material_type("private-key"), "private-key");
        assert_eq!(material_type("keystore"), "other");
        assert_eq!(material_type("parameters"), "other");
        assert_eq!(protocol_type("tls"), "tls");
        assert_eq!(protocol_type("ssl"), "tls");
        assert_eq!(protocol_type("ssh1"), "ssh");
        assert_eq!(protocol_type("ikev1"), "ike");
        assert!(PROTOCOL_TYPES.contains(&protocol_type("frobnicate")));
    }

    #[test]
    fn refs_and_versions() {
        assert_eq!(slug("ECDSA P-256 (SHA-256)"), "ecdsa-p-256-sha-256");
        assert_eq!(slug("TLS 1.0"), "tls-1.0");
        assert_eq!(
            purl_base("pkg:npm/node-forge@1.3.1?vcs_url=x"),
            "pkg:npm/node-forge"
        );
        assert_eq!(
            purl_key("pkg:PyPI/Cryptography@41.0.7#sub"),
            "pkg:pypi/cryptography@41.0.7"
        );
        assert!(spec_at_least_16("1.6") && spec_at_least_16("1.7"));
        assert!(!spec_at_least_16("1.5") && !spec_at_least_16(""));
    }

    #[test]
    fn legacy_tools_array_and_old_spec() {
        let sbom = json!({
            "bomFormat": "CycloneDX", "specVersion": "1.4", "version": 3,
            "metadata": { "tools": [{ "vendor": "acme", "name": "scanner" }] },
            "components": []
        });
        let (merged, stats) = enrich(sbom, &ScanReport::new()).unwrap();
        assert_eq!(merged["specVersion"], "1.6");
        assert_eq!(merged["version"], 4);
        assert_eq!(merged["metadata"]["tools"][0]["name"], "scanner");
        assert_eq!(merged["metadata"]["tools"][1]["name"], "pqtools");
        assert_eq!(stats.added, 0);
        // The SBOM had no root component: the scan's root becomes it, so the
        // dependency entry pqtools adds resolves.
        let root = merged["metadata"]["component"]["bom-ref"].as_str().unwrap();
        assert!(
            merged["dependencies"]
                .as_array()
                .unwrap()
                .iter()
                .all(|d| d["ref"] == root)
        );
        assert!(enrich(json!({ "spdxVersion": "SPDX-2.3" }), &ScanReport::new()).is_err());
    }

    #[test]
    fn enrich_updates_pqtools_properties_and_dedups_dependencies() {
        let mut r = ScanReport::new();
        r.summary.readiness_score = 88;
        let sbom = json!({
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": { "bom-ref": "app-root", "type": "application", "name": "app" },
                "properties": [
                    { "name": "pqtools:readiness_score", "value": "10" },
                    { "name": "custom:keep", "value": "yes" }
                ]
            },
            "components": [],
            "dependencies": [
                { "ref": "app-root", "dependsOn": ["app-root"] }
            ]
        });
        let (out, _) = enrich(sbom, &r).unwrap();
        let props = out["metadata"]["properties"].as_array().unwrap();
        let score_props: Vec<_> = props
            .iter()
            .filter(|p| p["name"] == "pqtools:readiness_score")
            .collect();
        assert_eq!(score_props.len(), 1);
        assert_eq!(score_props[0]["value"], "88");
        assert!(props.iter().any(|p| p["name"] == "custom:keep"));
    }
}
