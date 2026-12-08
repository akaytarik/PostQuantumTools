//! CycloneDX 1.6 CBOM conformance and `pqtools cbom enrich`.

use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_pqtools"));
    c.env("PQTOOLS_TODAY", "2026-12-08")
        .env_remove("PQTOOLS_LANG")
        .env("LANG", "C")
        .env("NO_COLOR", "1")
        .current_dir(env!("CARGO_MANIFEST_DIR"));
    c
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(p: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// Scans the example app and the key/rule fixtures; returns (report, cbom) paths.
fn scan(dir: &Path) -> (PathBuf, PathBuf) {
    let report = dir.join("r.json");
    let cbom = dir.join("r.cdx.json");
    let st = bin()
        .arg("scan")
        .arg(root().join("examples/vulnerable-app"))
        .arg(root().join("tests/fixtures/keys"))
        .arg(root().join("tests/fixtures/rules"))
        .arg(root().join("tests/fixtures/config"))
        .args(["--no-config", "-q", "--fail-on", "never", "-o"])
        .arg(&report)
        .arg("-o")
        .arg(&cbom)
        .status()
        .unwrap();
    assert!(st.success());
    (report, cbom)
}

/// Enumerations of the official CycloneDX 1.6 schema.
struct Enums {
    schema: Value,
}

impl Enums {
    fn load() -> Self {
        Enums {
            schema: read(&root().join("tests/fixtures/cyclonedx/bom-1.6.schema.json")),
        }
    }

    fn get(&self, pointer: &str) -> HashSet<String> {
        self.schema
            .pointer(&format!("/definitions/{pointer}/enum"))
            .unwrap_or_else(|| panic!("no enum at {pointer}"))
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }
}

fn all_components(v: &Value, out: &mut Vec<Value>) {
    for c in v["components"].as_array().into_iter().flatten() {
        out.push(c.clone());
        all_components(c, out);
    }
}

fn no_nulls(v: &Value, path: &str) {
    match v {
        Value::Null => panic!("null at {path}"),
        Value::Array(a) => a
            .iter()
            .enumerate()
            .for_each(|(i, x)| no_nulls(x, &format!("{path}/{i}"))),
        Value::Object(m) => m
            .iter()
            .for_each(|(k, x)| no_nulls(x, &format!("{path}/{k}"))),
        _ => {}
    }
}

/// Checks the conformance rules pqtools guarantees for any CBOM it writes.
fn check_cbom(doc: &Value) {
    let enums = Enums::load();
    let rfc3339 =
        Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$").unwrap();
    assert_eq!(doc["bomFormat"], "CycloneDX");
    assert_eq!(doc["specVersion"], "1.6");
    no_nulls(doc, "");
    assert!(rfc3339.is_match(doc["metadata"]["timestamp"].as_str().unwrap()));

    let mut comps = Vec::new();
    all_components(doc, &mut comps);
    let mut refs = BTreeSet::new();
    if let Some(r) = doc["metadata"]["component"]["bom-ref"].as_str() {
        refs.insert(r.to_string());
    }
    let types = enums.get("component/properties/type");
    let assets = enums.get("cryptoProperties/properties/assetType");
    let primitives =
        enums.get("cryptoProperties/properties/algorithmProperties/properties/primitive");
    let functions = enums
        .get("cryptoProperties/properties/algorithmProperties/properties/cryptoFunctions/items");
    let environments = enums
        .get("cryptoProperties/properties/algorithmProperties/properties/executionEnvironment");
    let materials =
        enums.get("cryptoProperties/properties/relatedCryptoMaterialProperties/properties/type");
    let protocols = enums.get("cryptoProperties/properties/protocolProperties/properties/type");
    for c in &comps {
        if let Some(r) = c["bom-ref"].as_str() {
            assert!(refs.insert(r.to_string()), "duplicate bom-ref {r}");
        }
        let t = c["type"].as_str().unwrap();
        assert!(types.contains(t), "component type {t}");
        let cp = &c["cryptoProperties"];
        if t != "cryptographic-asset" {
            assert!(cp.is_null(), "{c}");
            continue;
        }
        let asset = cp["assetType"].as_str().unwrap();
        assert!(assets.contains(asset), "assetType {asset}");
        match asset {
            "algorithm" => {
                let ap = &cp["algorithmProperties"];
                assert!(
                    primitives.contains(ap["primitive"].as_str().unwrap()),
                    "{c}"
                );
                for f in ap["cryptoFunctions"].as_array().into_iter().flatten() {
                    assert!(functions.contains(f.as_str().unwrap()), "{c}");
                }
                if let Some(e) = ap.get("executionEnvironment") {
                    assert!(environments.contains(e.as_str().unwrap()), "{c}");
                }
                let level = ap["nistQuantumSecurityLevel"].as_u64().unwrap();
                assert!(level <= 6);
                if let Some(b) = ap.get("classicalSecurityLevel") {
                    assert!(b.is_u64(), "{c}");
                }
            }
            "certificate" => {
                let p = &cp["certificateProperties"];
                for k in ["notValidBefore", "notValidAfter"] {
                    let d = p[k].as_str().unwrap();
                    assert!(rfc3339.is_match(d), "{k} = {d}");
                }
            }
            "related-crypto-material" => {
                let p = &cp["relatedCryptoMaterialProperties"];
                assert!(materials.contains(p["type"].as_str().unwrap()), "{c}");
                assert!(p.get("secured").is_none(), "{c}");
                if let Some(s) = p.get("size") {
                    assert!(s.is_u64(), "{c}");
                }
                if let Some(s) = p.get("securedBy") {
                    assert!(s["mechanism"].is_string(), "{c}");
                }
            }
            "protocol" => {
                let p = &cp["protocolProperties"];
                assert!(protocols.contains(p["type"].as_str().unwrap()), "{c}");
            }
            _ => unreachable!(),
        }
        for o in c["evidence"]["occurrences"]
            .as_array()
            .into_iter()
            .flatten()
        {
            assert!(o["location"].is_string(), "{c}");
            for k in ["line", "offset"] {
                if let Some(n) = o.get(k) {
                    assert!(n.is_u64(), "{c}");
                }
            }
        }
    }

    // Every reference resolves to a component.
    let resolves = |r: &str, what: &str| assert!(refs.contains(r), "{what} → missing {r}");
    for c in &comps {
        let cp = &c["cryptoProperties"];
        for p in [
            "/certificateProperties/signatureAlgorithmRef",
            "/certificateProperties/subjectPublicKeyRef",
            "/relatedCryptoMaterialProperties/algorithmRef",
            "/relatedCryptoMaterialProperties/securedBy/algorithmRef",
        ] {
            if let Some(r) = cp.pointer(p).and_then(Value::as_str) {
                resolves(r, p);
            }
        }
        for r in cp
            .pointer("/protocolProperties/cryptoRefArray")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            resolves(r.as_str().unwrap(), "cryptoRefArray");
        }
    }
    let deps = doc["dependencies"].as_array().unwrap();
    let mut seen = HashSet::new();
    for d in deps {
        let r = d["ref"].as_str().unwrap();
        assert!(seen.insert(r.to_string()), "dependency {r} listed twice");
        resolves(r, "dependencies.ref");
        for o in d["dependsOn"].as_array().into_iter().flatten() {
            resolves(o.as_str().unwrap(), r);
        }
    }
}

fn find(comps: &[Value], pred: impl Fn(&Value) -> bool) -> Option<&Value> {
    comps.iter().find(|c| pred(c))
}

#[test]
fn cbom_conforms_to_cyclonedx_16() {
    let dir = tempfile::tempdir().unwrap();
    let (_, cbom) = scan(dir.path());
    let doc = read(&cbom);
    check_cbom(&doc);

    let comps = doc["components"].as_array().unwrap().clone();
    let asset = |c: &Value| {
        c["cryptoProperties"]["assetType"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    // Protocols are protocol assets, not algorithms.
    let tls = find(&comps, |c| c["name"] == "TLS 1.0").unwrap();
    assert_eq!(asset(tls), "protocol");
    assert_eq!(tls["cryptoProperties"]["protocolProperties"]["type"], "tls");
    assert_eq!(
        tls["cryptoProperties"]["protocolProperties"]["version"],
        "1.0"
    );
    assert!(
        comps
            .iter()
            .filter(|c| asset(c) == "algorithm")
            .all(|c| !c["name"].as_str().unwrap().starts_with("TLS"))
    );
    // Runtimes are platform components linked to the algorithm they lack.
    let node = find(&comps, |c| {
        c["type"] == "platform" && c["name"] == "Node.js"
    })
    .unwrap();
    let node_ref = node["bom-ref"].as_str().unwrap();
    let deps = doc["dependencies"].as_array().unwrap();
    let dep = |r: &str| deps.iter().find(|d| d["ref"] == r).unwrap().clone();
    assert!(!dep(node_ref)["dependsOn"].as_array().unwrap().is_empty());
    // A library depends on the algorithm it was reported for.
    let lib = find(&comps, |c| {
        c["type"] == "library" && c["name"] == "cryptography"
    })
    .unwrap();
    assert!(
        !dep(lib["bom-ref"].as_str().unwrap())["dependsOn"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    // Certificates depend on their key and signature algorithms.
    let cert = find(&comps, |c| asset(c) == "certificate").unwrap();
    assert_eq!(
        dep(cert["bom-ref"].as_str().unwrap())["dependsOn"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    // The root application depends on everything top level.
    let root_ref = doc["metadata"]["component"]["bom-ref"].as_str().unwrap();
    assert_eq!(doc["metadata"]["component"]["type"], "application");
    assert!(dep(root_ref)["dependsOn"].as_array().unwrap().len() > 10);
    // Known algorithms carry their OID.
    let rsa = find(&comps, |c| c["name"] == "RSA-2048").unwrap();
    assert_eq!(rsa["cryptoProperties"]["oid"], "1.2.840.113549.1.1.1");
    // Encrypted keys: securedBy with the PBE algorithm, never "secured".
    let enc = find(&comps, |c| {
        c["cryptoProperties"]
            .pointer("/relatedCryptoMaterialProperties/securedBy/algorithmRef")
            .is_some()
    })
    .unwrap();
    assert_eq!(
        enc["cryptoProperties"]["relatedCryptoMaterialProperties"]["securedBy"]["mechanism"],
        "Software"
    );
    // Keystores and DH parameters map to "other".
    let kinds: BTreeSet<String> = comps
        .iter()
        .filter_map(|c| {
            c["cryptoProperties"]
                .pointer("/relatedCryptoMaterialProperties/type")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .collect();
    assert!(
        kinds.contains("other") && kinds.contains("private-key"),
        "{kinds:?}"
    );
    // Repeated algorithms are merged: one component, many occurrences.
    let md5 = find(&comps, |c| c["name"] == "MD5").unwrap();
    assert!(md5["evidence"]["occurrences"].as_array().unwrap().len() > 1);
}

/// `a` is contained in `b`: objects key by key, arrays element by element
/// (b may have more elements, appended at the end).
fn contained(a: &Value, b: &Value, path: &str) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            for (k, v) in x {
                let w = y.get(k).unwrap_or_else(|| panic!("{path}/{k} dropped"));
                contained(v, w, &format!("{path}/{k}"));
            }
        }
        (Value::Array(x), Value::Array(y)) => {
            assert!(y.len() >= x.len(), "{path} shrank");
            for (i, (v, w)) in x.iter().zip(y).enumerate() {
                contained(v, w, &format!("{path}/{i}"));
            }
        }
        _ => assert_eq!(a, b, "{path} changed"),
    }
}

#[test]
fn enrich_merges_into_an_existing_sbom_losslessly() {
    let dir = tempfile::tempdir().unwrap();
    let (report, _) = scan(dir.path());
    let sbom_path = root().join("tests/fixtures/sbom/syft.cdx.json");
    let original = read(&sbom_path);
    let merged_path = dir.path().join("merged.cdx.json");
    let o = bin()
        .args(["--lang", "tr", "cbom", "enrich"])
        .arg(&sbom_path)
        .arg("--scan")
        .arg(&report)
        .arg("-o")
        .arg(&merged_path)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("CBOM birleştirildi"));
    let merged = read(&merged_path);
    check_cbom(&merged);

    // Nothing of the original is lost or changed, except the spec upgrade.
    let mut expect = original.clone();
    for k in ["specVersion", "version", "$schema"] {
        expect.as_object_mut().unwrap().remove(k);
    }
    // Components without a bom-ref may gain one; compare without it.
    let mut got = merged.clone();
    got["components"][2]
        .as_object_mut()
        .unwrap()
        .remove("bom-ref");
    contained(&expect, &got, "");
    assert_eq!(merged["version"], 2);
    assert_eq!(merged["serialNumber"], original["serialNumber"]);
    assert!(merged["$schema"].as_str().unwrap().contains("1.6"));

    let mut comps = Vec::new();
    all_components(&merged, &mut comps);
    let named = |n: &str| comps.iter().filter(|c| c["name"] == n).count();
    // Matched by purl (with and without qualifiers) or name: not duplicated.
    for n in ["cryptography", "node-forge", "jsonwebtoken"] {
        assert_eq!(named(n), 1, "{n}");
        let c = comps.iter().find(|c| c["name"] == n).unwrap();
        assert!(
            c["properties"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == "pqtools:pqc_support"),
            "{n}"
        );
    }
    let crypto = comps.iter().find(|c| c["name"] == "cryptography").unwrap();
    assert_eq!(
        crypto["bom-ref"],
        "pkg:pypi/cryptography@41.0.7?package-id=0b1c"
    );
    assert!(
        comps
            .iter()
            .any(|c| c["type"] == "cryptographic-asset" && c["name"] == "MD5")
    );
    // The SBOM's own root gains the crypto dependencies; its graph is kept.
    let deps = merged["dependencies"].as_array().unwrap();
    let root = deps
        .iter()
        .find(|d| d["ref"] == "d1f0c9a2b3e4f5a6")
        .unwrap();
    let on: Vec<&str> = root["dependsOn"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(on[0], "pkg:npm/express@4.19.2?package-id=12cd");
    assert!(on.contains(&"pkg:pypi/cryptography@41.0.7?package-id=0b1c"));
    assert!(on.iter().any(|r| r.starts_with("crypto/")));
    let tools = merged["metadata"]["tools"]["components"]
        .as_array()
        .unwrap();
    assert_eq!(tools[0]["name"], "syft");
    assert!(tools.iter().any(|t| t["name"] == "pqtools"));

    // Enriching again adds nothing new.
    let again_path = dir.path().join("again.cdx.json");
    let st = bin()
        .args(["cbom", "enrich"])
        .arg(&merged_path)
        .arg("--scan")
        .arg(&report)
        .arg("-o")
        .arg(&again_path)
        .status()
        .unwrap();
    assert!(st.success());
    let again = read(&again_path);
    check_cbom(&again);
    let mut comps2 = Vec::new();
    all_components(&again, &mut comps2);
    assert_eq!(comps2.len(), comps.len());
    assert_eq!(
        again["metadata"]["tools"]["components"]
            .as_array()
            .unwrap()
            .len(),
        tools.len()
    );
}

#[test]
fn enrich_rejects_non_cyclonedx_input() {
    let dir = tempfile::tempdir().unwrap();
    let (report, _) = scan(dir.path());
    let spdx = dir.path().join("spdx.json");
    std::fs::write(&spdx, r#"{"spdxVersion":"SPDX-2.3"}"#).unwrap();
    let o = bin()
        .args(["cbom", "enrich"])
        .arg(&spdx)
        .arg("--scan")
        .arg(&report)
        .output()
        .unwrap();
    assert!(!o.status.success());
}
