//! Rule-driven source/config scanner.

use super::finding::{Draft, finish};
use super::lang::{self, Language};
use super::lexer::strip_comments;
use super::rules::{Rule, RuleSet};
use crate::i18n::{self, Lang};
use crate::kb::kb;
use crate::model::{AlgorithmRef, Category, Finding, Location, Operation, QuantumStatus};
use regex::Captures;
use std::collections::HashSet;

/// Byte offsets of line starts, for offset → (line, column) mapping.
pub struct LineIndex {
    starts: Vec<usize>,
}

impl LineIndex {
    pub fn new(text: &str) -> Self {
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        LineIndex { starts }
    }

    /// 1-based line and column for a byte offset.
    pub fn position(&self, offset: usize) -> (usize, usize) {
        let line = match self.starts.binary_search(&offset) {
            Ok(i) => i,
            Err(i) => i - 1,
        };
        (line + 1, offset - self.starts[line] + 1)
    }

    pub fn line<'a>(&self, text: &'a str, line: usize) -> &'a str {
        let Some(&start) = self.starts.get(line.wrapping_sub(1)) else {
            return "";
        };
        let end = self.starts.get(line).map(|e| e - 1).unwrap_or(text.len());
        text[start..end.max(start)].trim_end_matches('\r')
    }
}

/// Truncates a source line for display.
pub fn snippet(line: &str) -> String {
    let t = line.trim();
    if t.chars().count() > 200 {
        let s: String = t.chars().take(197).collect();
        format!("{s}...")
    } else {
        t.to_string()
    }
}

/// `pqtools:ignore` or `pqtools:ignore[rule-a, rule-b]` on the line or the line above.
pub fn inline_suppression(
    text: &str,
    idx: &LineIndex,
    line: usize,
    rule_id: &str,
) -> Option<String> {
    for l in [line, line.saturating_sub(1)] {
        if l == 0 {
            continue;
        }
        let s = idx.line(text, l);
        let Some(pos) = s.find("pqtools:ignore") else {
            continue;
        };
        let rest = &s[pos + "pqtools:ignore".len()..];
        if let Some(list) = rest.strip_prefix('[').and_then(|r| r.split(']').next()) {
            let hit = list.split(',').map(str::trim).any(|id| {
                !id.is_empty()
                    && (rule_id == id
                        || rule_id.starts_with(&format!("{id}."))
                        || rule_id.starts_with(&format!("{id}#")))
            });
            if hit {
                return Some("inline".into());
            }
        } else {
            return Some("inline".into());
        }
    }
    None
}

fn first_group<'t>(caps: &Captures<'t>, rule: &Rule, prefix: &str) -> Option<&'t str> {
    rule.regex
        .capture_names()
        .flatten()
        .filter(|n| n.starts_with(prefix))
        .filter_map(|n| caps.name(n))
        .map(|m| m.as_str())
        .find(|s| !s.is_empty())
}

const RESERVED: &[&str] = &["alg", "param", "bits", "curve", "hash"];

fn default_category(lang: Language) -> Category {
    match lang {
        Language::Terraform | Language::Dockerfile => Category::Infrastructure,
        l if l.is_code() => Category::Code,
        _ => Category::Config,
    }
}

/// Result of scanning one file.
#[derive(Default)]
pub struct FileResult {
    pub findings: Vec<Finding>,
    /// `{alg}` captures that the knowledge base could not resolve (rule id, token).
    pub unresolved: Vec<(String, String)>,
}

/// Scans one text file with the rule set.
pub fn scan_text(rules: &RuleSet, lang: Language, path: &str, raw: &str, ui: Lang) -> FileResult {
    let mut out = FileResult::default();
    let stripped = strip_comments(lang, raw);
    let cands = rules.candidates(lang, &stripped);
    if cands.is_empty() {
        return out;
    }
    let idx = LineIndex::new(raw);
    let is_test = lang::is_test_path(path);
    let mut seen = HashSet::new();
    let k = kb();
    for rule in cands {
        if let Some(req) = &rule.requires
            && !req.is_match(&stripped)
        {
            continue;
        }
        for caps in rule.regex.captures_iter(&stripped) {
            let m = caps.get(0).expect("group 0");
            if let Some((group, re)) = &rule.absent {
                let hay = match group.as_deref() {
                    Some("@file") => stripped.as_str(),
                    Some(g) => caps.name(g).map(|m| m.as_str()).unwrap_or(""),
                    None => m.as_str(),
                };
                if re.is_match(hay) {
                    continue;
                }
            }
            // --- algorithm ---
            let (alg_id, mut param) = if rule.algorithm == "{alg}" {
                let Some(tok) = first_group(&caps, rule, "alg") else {
                    continue;
                };
                match k.resolve(tok) {
                    Some(r) => (r.id, r.param),
                    None => {
                        out.unresolved.push((rule.id.clone(), tok.to_string()));
                        continue;
                    }
                }
            } else {
                (rule.algorithm.clone(), None)
            };
            if let Some(p) = rule
                .param
                .clone()
                .or_else(|| first_group(&caps, rule, "param").map(String::from))
            {
                param = Some(p);
            }
            let curve = first_group(&caps, rule, "curve");
            let mut alg_id = alg_id;
            if let Some(c) = curve
                && matches!(alg_id.as_str(), "ecc" | "ecdsa" | "ecdh")
            {
                let n = crate::kb::normalize(c);
                if n == "curve25519" || n == "ed25519" || n == "x25519" {
                    // e.g. CryptoKit `Curve25519.Signing` → Ed25519
                    alg_id = match rule.operation {
                        Operation::Sign | Operation::Verify => "ed25519".into(),
                        _ => "x25519".into(),
                    };
                    param = None;
                } else {
                    param = Some(c.to_string());
                }
            }
            // A bare "EC" becomes ECDSA or ECDH once the operation is known.
            if alg_id == "ecc" {
                match rule.operation {
                    Operation::Sign | Operation::Verify => alg_id = "ecdsa".into(),
                    Operation::KeyAgreement => alg_id = "ecdh".into(),
                    _ => {}
                }
            }
            let bits = first_group(&caps, rule, "bits").and_then(|b| b.parse::<u32>().ok());
            if param.is_none() && matches!(alg_id.as_str(), "ecc" | "ecdsa" | "ecdh") {
                param = match bits {
                    Some(256) => Some("P-256".into()),
                    Some(384) => Some("P-384".into()),
                    Some(521) => Some("P-521".into()),
                    _ => None,
                };
            }
            let algorithm = k.algorithm_ref(&alg_id, param.as_deref(), bits);

            // Report the first non-blank character of the match (patterns may start with `^\s*`).
            let lead = m.as_str().len() - m.as_str().trim_start().len();
            let (line, column) = idx.position(m.start() + lead);
            let key = (rule.id.clone(), line, algorithm.name.clone());
            if !seen.insert(key) {
                continue;
            }
            let raw_line = idx.line(raw, line);
            let mut d = Draft::new(
                rule.id.clone(),
                rule.category.unwrap_or(default_category(lang)),
                algorithm,
                rule.operation,
            );
            d.primitive = rule.primitive;
            d.status = rule.status;
            d.confidence = rule.confidence;
            d.location = Location {
                path: Some(path.to_string()),
                line: Some(line),
                column: Some(column),
                endpoint: None,
                snippet: Some(snippet(raw_line)),
            };
            d.context.insert("language".into(), lang.as_str().into());
            if let Some(api) = &rule.api {
                d.context.insert("api".into(), api.clone());
            }
            for name in rule.regex.capture_names().flatten() {
                if RESERVED.iter().any(|r| name.starts_with(r)) {
                    continue;
                }
                if let Some(v) = caps.name(name) {
                    d.context
                        .insert(name.to_string(), v.as_str().trim().to_string());
                }
            }
            if is_test {
                d.context.insert("test".into(), "true".into());
            }
            d.tags = rule.tags.clone();
            if let Some(t) = &rule.title {
                let bits_s = d.algorithm.bits.map(|b| b.to_string()).unwrap_or_default();
                let mut args: Vec<(&str, &str)> = vec![
                    ("alg", d.algorithm.name.as_str()),
                    ("bits", bits_s.as_str()),
                    ("param", d.algorithm.param.as_deref().unwrap_or("")),
                ];
                for (k, v) in &d.context {
                    args.push((k.as_str(), v.as_str()));
                }
                d.title = Some(i18n::format_template(t.get(ui), &args));
            }
            d.note = rule.note.as_ref().map(|n| n.get(ui).to_string());
            let suppressed = inline_suppression(raw, &idx, line, &rule.id);

            // An accompanying weak hash (e.g. SHA1withRSA) is a separate finding.
            let hash_draft = first_group(&caps, rule, "hash").and_then(|h| {
                let r = k.resolve(h)?;
                let a = k.algorithm_ref(&r.id, r.param.as_deref(), None);
                let st = k.classify(&a).status;
                matches!(st, QuantumStatus::Broken | QuantumStatus::Weak).then(|| {
                    let mut hd = d.clone();
                    hd.rule_id = format!("{}#hash", rule.id);
                    hd.algorithm = a;
                    hd.operation = Operation::Digest;
                    hd.primitive = None;
                    hd.status = None;
                    hd.title = None;
                    hd.note = None;
                    hd
                })
            });

            let mut f = finish(d, ui);
            f.suppressed = suppressed.clone();
            out.findings.push(f);
            if let Some(hd) = hash_draft {
                let mut f = finish(hd, ui);
                f.suppressed = suppressed;
                out.findings.push(f);
            }
        }
    }
    out
}

/// Convenience: algorithm reference for a token, if the knowledge base knows it.
pub fn resolve_ref(token: &str) -> Option<AlgorithmRef> {
    let k = kb();
    let r = k.resolve(token)?;
    Some(k.algorithm_ref(&r.id, r.param.as_deref(), None))
}
