//! SARIF 2.1.0 output (GitHub code scanning, Azure DevOps, GitLab).

use crate::i18n::{Lang, tf};
use crate::kb::kb;
use crate::model::{Confidence, Finding, ScanReport};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

const INFO_URI: &str = "https://github.com/akaytarik/PostQuantumTools";
/// `HEAD` follows the repository's default branch, whatever its name.
const DOCS_URI: &str = "https://github.com/akaytarik/PostQuantumTools/blob/HEAD/docs";

/// Where a rule is documented: its entry in the rule reference for built-in
/// rules, the rule-writing guide for a custom pack's.
fn help_uri(rule_id: &str) -> String {
    let base = rule_id.split('#').next().unwrap_or(rule_id);
    if crate::scan::rules::builtin_pack_ids().contains(base)
        || crate::explain::BUILTIN_RULES.contains(&base)
    {
        format!("{DOCS_URI}/rules.md#{}", github_anchor(base))
    } else {
        format!("{DOCS_URI}/writing-rules.md")
    }
}

fn encode_uri_path(p: &str) -> String {
    let norm = p.replace('\\', "/");
    let mut out = String::with_capacity(norm.len());
    for b in norm.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            let hi = b >> 4;
            let lo = b & 0x0f;
            out.push(
                char::from_digit(hi as u32, 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
            out.push(
                char::from_digit(lo as u32, 16)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
        }
    }
    out
}

/// The anchor GitHub gives the heading `` ### `rule_id` `` in
/// `docs/rules.md`: lower case, punctuation other than `-` and `_` dropped.
fn github_anchor(rule_id: &str) -> String {
    rule_id
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        .flat_map(char::to_lowercase)
        .collect()
}

/// One SARIF rule describes every result of a pqtools rule, so its text is
/// derived from all of them: the algorithm family when the rule only ever
/// matched one, generic wording otherwise, and the highest severity seen.
fn rule_entry(rule_id: &str, findings: &[&Finding], lang: Lang) -> Value {
    let worst = findings
        .iter()
        .max_by_key(|f| (f.severity, std::cmp::Reverse(f.status)))
        .expect("a rule entry has at least one finding");
    let families: BTreeSet<&str> = findings.iter().map(|f| f.algorithm.id.as_str()).collect();
    let family_name = |id: &str| {
        kb().get(id).map(|a| a.name.clone()).unwrap_or_else(|| {
            findings
                .iter()
                .find(|f| f.algorithm.id == id)
                .map(|f| f.algorithm.name.clone())
                .unwrap_or_else(|| id.to_string())
        })
    };
    let (short, full, help) = if families.len() == 1 {
        let id = *families.iter().next().expect("one family");
        let name = family_name(id);
        let summary = kb().summary(id, lang);
        let remediation = kb().remediation(id, lang);
        let fallback = || {
            worst
                .remediation
                .clone()
                .unwrap_or_else(|| worst.title.clone())
        };
        (
            tf(lang, "sarif.rule_single", &[("alg", &name)]),
            if summary.is_empty() {
                fallback()
            } else {
                summary
            },
            if remediation.is_empty() {
                fallback()
            } else {
                remediation
            },
        )
    } else {
        let algs = families
            .iter()
            .map(|id| family_name(id))
            .collect::<Vec<_>>()
            .join(", ");
        (
            tf(lang, "sarif.rule_generic", &[("rule", rule_id)]),
            tf(
                lang,
                "sarif.rule_generic_full",
                &[("rule", rule_id), ("algs", &algs)],
            ),
            tf(lang, "sarif.rule_generic_help", &[("rule", rule_id)]),
        )
    };
    let mut tags: Vec<&str> = vec!["security", "cryptography", "post-quantum"];
    let statuses: BTreeSet<&str> = findings.iter().map(|f| f.status.as_str()).collect();
    let primitives: BTreeSet<&str> = findings.iter().map(|f| f.primitive.as_str()).collect();
    tags.extend(statuses);
    tags.extend(primitives);
    let precision = match findings
        .iter()
        .map(|f| f.confidence)
        .max()
        .unwrap_or_default()
    {
        Confidence::High => "high",
        Confidence::Medium => "medium",
        Confidence::Low => "low",
    };
    json!({
        "id": rule_id,
        "name": rule_id.replace(['.', '#', '-'], "_"),
        "shortDescription": { "text": short },
        "fullDescription": { "text": full },
        "help": { "text": help.clone(), "markdown": help },
        "helpUri": help_uri(rule_id),
        "defaultConfiguration": { "level": worst.severity.sarif_level() },
        "properties": {
            "tags": tags,
            "security-severity": worst.severity.security_severity(),
            "precision": precision,
        }
    })
}

fn location(f: &Finding) -> Value {
    match &f.location.path {
        Some(p) => {
            let mut phys = json!({ "artifactLocation": { "uri": encode_uri_path(p) } });
            // A region needs a line; binary files (keystores, archives) have none, and
            // their snippet names the entry inside the file instead.
            if let Some(l) = f.location.line {
                let mut region = serde_json::Map::new();
                region.insert("startLine".into(), json!(l));
                if let Some(c) = f.location.column {
                    region.insert("startColumn".into(), json!(c));
                }
                if let Some(s) = &f.location.snippet {
                    region.insert("snippet".into(), json!({ "text": s }));
                }
                phys["region"] = Value::Object(region);
            }
            let mut loc = json!({ "physicalLocation": phys });
            if f.location.line.is_none()
                && let Some(s) = f.location.snippet.as_deref().filter(|s| !s.is_empty())
            {
                loc["logicalLocations"] = json!([{ "name": s, "kind": "resource" }]);
            }
            loc
        }
        None => json!({
            "logicalLocations": [{ "name": f.location.endpoint.clone().unwrap_or_default(), "kind": "resource" }]
        }),
    }
}

pub fn build(r: &ScanReport, lang: Lang) -> Value {
    let reported: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| f.status.needs_action())
        .collect();
    let mut by_rule: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in &reported {
        by_rule.entry(f.rule_id.as_str()).or_default().push(f);
    }
    let rules: BTreeMap<&str, Value> = by_rule
        .iter()
        .map(|(id, fs)| (*id, rule_entry(id, fs, lang)))
        .collect();
    let mut results = Vec::new();
    for f in reported {
        let mut text = f.title.clone();
        if let Some(rep) = &f.replacement {
            text.push_str(". ");
            text.push_str(&tf(lang, "sarif.replace_with", &[("rep", rep)]));
        }
        if let Some(d) = &f.deadline {
            text.push_str(&format!(
                " ({})",
                tf(lang, "sarif.deadline", &[("date", d)])
            ));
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
        let owners = crate::owners::of(f);
        if !owners.is_empty() {
            res["properties"]["owners"] = json!(owners);
        }
        if let Some(reason) = &f.suppressed {
            res["suppressions"] = json!([{
                "kind": if reason == "inline" { "inSource" } else { "external" },
                "status": "accepted",
                "justification": reason,
            }]);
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
            "automationDetails": { "id": format!("pqtools/{}/", r.scan.profile) },
            "results": results,
            "properties": {
                "readinessScore": r.summary.readiness_score,
                "grade": r.summary.grade,
                "profile": r.scan.profile,
            }
        }]
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, rule: &str, alg: &str, name: &str, severity: &str) -> Finding {
        serde_json::from_value(json!({
            "id": id, "rule_id": rule, "category": "code", "title": format!("{name} found"),
            "algorithm": {"id": alg, "name": name}, "primitive": "signature",
            "operation": "sign", "status": "vulnerable", "severity": severity, "score": 70,
            "confidence": "high", "location": {"path": "a.py", "line": 1},
            "replacement": "ML-DSA-65", "deadline": "2030-12-31"
        }))
        .unwrap()
    }

    #[test]
    fn binary_locations_have_no_region() {
        let mut f = finding("1", "cert.public-key", "rsa", "RSA-2048", "high");
        f.location.line = None;
        f.location.snippet = Some("META-INF/CERT.RSA".into());
        let l = location(&f);
        assert!(l["physicalLocation"].get("region").is_none());
        assert_eq!(l["logicalLocations"][0]["name"], "META-INF/CERT.RSA");
        f.location.line = Some(3);
        let l = location(&f);
        assert_eq!(l["physicalLocation"]["region"]["startLine"], 3);
        assert_eq!(
            l["physicalLocation"]["region"]["snippet"]["text"],
            "META-INF/CERT.RSA"
        );
        assert!(l.get("logicalLocations").is_none());
    }

    #[test]
    fn rules_are_generic_and_results_localised() {
        let mut r = ScanReport::new();
        r.findings = vec![
            finding("1", "multi", "ecdsa", "ECDSA P-256", "medium"),
            finding("2", "multi", "rsa", "RSA-2048", "high"),
            finding("3", "single", "rsa", "RSA-1024", "critical"),
            finding("4", "single", "rsa", "RSA-2048", "high"),
        ];
        r.findings[3].suppressed = Some("inline".into());
        let v = build(&r, Lang::Tr);
        let run = &v["runs"][0];
        let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
        let rule = |id: &str| rules.iter().find(|r| r["id"] == id).unwrap();
        let multi = rule("multi");
        let text = multi["shortDescription"]["text"].as_str().unwrap();
        assert!(
            text.contains("multi") && !text.contains("ECDSA P-256"),
            "{text}"
        );
        assert_eq!(multi["defaultConfiguration"]["level"], "error");
        let single = rule("single");
        let text = single["shortDescription"]["text"].as_str().unwrap();
        assert!(text.contains("RSA") && !text.contains("1024"), "{text}");
        // Rules of a custom pack link to the rule-writing guide, built-in
        // rules to their entry in the reference.
        assert!(
            single["helpUri"]
                .as_str()
                .unwrap()
                .ends_with("/blob/HEAD/docs/writing-rules.md")
        );
        assert_eq!(
            help_uri("conf.nginx.ecdh-curve"),
            format!("{DOCS_URI}/rules.md#confnginxecdh-curve")
        );
        assert_eq!(
            help_uri("net.server-declined-pq"),
            format!("{DOCS_URI}/rules.md#netserver-declined-pq")
        );

        let results = run["results"].as_array().unwrap();
        let msg = results[0]["message"]["text"].as_str().unwrap();
        assert!(msg.contains("Şununla değiştirin: ML-DSA-65"), "{msg}");
        assert!(msg.contains("son tarih 2030-12-31"), "{msg}");
        let sup = results
            .iter()
            .find(|r| r["partialFingerprints"]["pqtools/v1"] == "4")
            .unwrap();
        assert_eq!(sup["suppressions"][0]["status"], "accepted");
        assert_eq!(sup["suppressions"][0]["kind"], "inSource");

        let en = build(&r, Lang::En);
        let msg = en["runs"][0]["results"][0]["message"]["text"]
            .as_str()
            .unwrap();
        assert!(msg.contains("Replace with: ML-DSA-65") && msg.contains("deadline 2030-12-31"));
        assert!(
            en["runs"][0]["automationDetails"]["id"]
                .as_str()
                .unwrap()
                .ends_with('/')
        );
        assert_eq!(encode_uri_path("dir/a b#1.py"), "dir/a%20b%231.py");
    }
}
