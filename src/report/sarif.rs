//! SARIF 2.1.0 output (GitHub code scanning, Azure DevOps, GitLab).

use crate::i18n::Lang;
use crate::kb::kb;
use crate::model::{Finding, ScanReport};
use serde_json::{Value, json};
use std::collections::BTreeMap;

const INFO_URI: &str = "https://github.com/akaytarik/PostQuantumTools";

fn rule_entry(f: &Finding, lang: Lang) -> Value {
    let summary = kb().summary(&f.algorithm.id, lang);
    let help = f.remediation.clone().unwrap_or_else(|| summary.clone());
    json!({
        "id": f.rule_id,
        "name": f.rule_id.replace(['.', '#', '-'], "_"),
        "shortDescription": { "text": format!("{} ({})", f.algorithm.name, f.status.as_str()) },
        "fullDescription": { "text": if summary.is_empty() { f.title.clone() } else { summary } },
        "help": { "text": help.clone(), "markdown": help },
        "helpUri": format!("{INFO_URI}/blob/main/docs/rules.md"),
        "defaultConfiguration": { "level": f.severity.sarif_level() },
        "properties": {
            "tags": ["security", "cryptography", "post-quantum", f.status.as_str(), f.primitive.as_str()],
            "security-severity": f.severity.security_severity(),
            "precision": match f.confidence { crate::model::Confidence::High => "high", crate::model::Confidence::Medium => "medium", crate::model::Confidence::Low => "low" },
        }
    })
}

fn location(f: &Finding) -> Value {
    match &f.location.path {
        Some(p) => {
            let mut region = serde_json::Map::new();
            if let Some(l) = f.location.line {
                region.insert("startLine".into(), json!(l));
            }
            if let Some(c) = f.location.column {
                region.insert("startColumn".into(), json!(c));
            }
            if let Some(s) = &f.location.snippet {
                region.insert("snippet".into(), json!({ "text": s }));
            }
            let mut phys = json!({ "artifactLocation": { "uri": p.replace('\\', "/") } });
            if !region.is_empty() {
                phys["region"] = Value::Object(region);
            }
            json!({ "physicalLocation": phys })
        }
        None => json!({
            "logicalLocations": [{ "name": f.location.endpoint.clone().unwrap_or_default(), "kind": "resource" }]
        }),
    }
}

pub fn build(r: &ScanReport, lang: Lang) -> Value {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();
    for f in r.findings.iter().filter(|f| f.status.needs_action()) {
        rules
            .entry(f.rule_id.clone())
            .or_insert_with(|| rule_entry(f, lang));
        let mut text = f.title.clone();
        if let Some(rep) = &f.replacement {
            text.push_str(&format!(". Replace with: {rep}"));
        }
        if let Some(d) = &f.deadline {
            text.push_str(&format!(" (deadline {d})"));
        }
        let mut res = json!({
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level(),
            "message": { "text": text },
            "locations": [location(f)],
            "partialFingerprints": { "pqtools/v1": f.id },
            "properties": {
                "algorithm": f.algorithm.name,
                "status": f.status.as_str(),
                "score": f.score,
                "hndl": f.hndl,
                "security-severity": f.severity.security_severity(),
            }
        });
        if let Some(reason) = &f.suppressed {
            res["suppressions"] = json!([{ "kind": if reason == "inline" { "inSource" } else { "external" }, "justification": reason }]);
        }
        results.push(res);
    }
    let rule_list: Vec<Value> = rules.into_values().collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "pqtools",
                "version": r.tool.version,
                "semanticVersion": r.tool.version,
                "informationUri": INFO_URI,
                "rules": rule_list,
            }},
            "automationDetails": { "id": format!("pqtools/{}", r.scan.profile) },
            "results": results,
            "properties": {
                "readinessScore": r.summary.readiness_score,
                "grade": r.summary.grade,
                "profile": r.scan.profile,
            }
        }]
    })
}
