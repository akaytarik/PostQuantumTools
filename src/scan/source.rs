//! Rule-driven source/config scanner.

use super::finding::{Draft, finish};
use super::lang::{self, Language};
use super::lexer::strip_comments;
use super::rules::{Rule, RuleSet};
use crate::i18n::{self, Lang};
use crate::kb::kb;
use crate::kb::tls::{self, Kex};
use crate::model::{
    AlgorithmRef, Category, Finding, Location, Operation, Primitive, QuantumStatus, UnresolvedToken,
};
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

/// Truncates a source line for display, with private key material and secret
/// values removed (snippets are copied into every report format).
pub fn snippet(line: &str) -> String {
    let redacted = super::redact::redact(line);
    let t = redacted.trim();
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

/// Applies `pqtools:ignore` comments in `text` to the findings of a scanner
/// that does not go through the rule engine (keys, config, dependencies).
pub fn apply_inline_suppressions(findings: &mut [Finding], text: &str) {
    if findings.is_empty() {
        return;
    }
    let idx = LineIndex::new(text);
    apply_inline_suppressions_with_idx(findings, text, &idx);
}

pub(crate) fn apply_inline_suppressions_with_idx(
    findings: &mut [Finding],
    text: &str,
    idx: &LineIndex,
) {
    for f in findings.iter_mut().filter(|f| f.suppressed.is_none()) {
        if let Some(line) = f.location.line
            && let Some(s) = inline_suppression(text, idx, line, &f.rule_id)
        {
            f.suppressed = Some(s);
        }
    }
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
        Language::Terraform | Language::Bicep | Language::Dockerfile => Category::Infrastructure,
        l if l.is_code() => Category::Code,
        _ => Category::Config,
    }
}

/// Result of scanning one file.
#[derive(Default)]
pub struct FileResult {
    pub findings: Vec<Finding>,
    /// `{alg}` captures that the knowledge base could not resolve.
    pub unresolved: Vec<UnresolvedToken>,
}

/// Scans one text file with the rule set.
pub fn scan_text(rules: &RuleSet, lang: Language, path: &str, raw: &str, ui: Lang) -> FileResult {
    let mut out = FileResult::default();
    // Rule patterns are written for `\n` line ends (`\n\s*-` in YAML lists,
    // `$` before a newline). A CRLF file is matched as if it had them: only
    // the `\r` before each `\n` goes, so line numbers and columns stay put.
    let lf;
    let raw = if raw.contains("\r\n") {
        lf = raw.replace("\r\n", "\n");
        lf.as_str()
    } else {
        raw
    };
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
            let mut resolved = if rule.algorithm == "{alg}" {
                let Some(tok) = first_group(&caps, rule, "alg") else {
                    continue;
                };
                match resolve_capture(tok) {
                    Some(r) => r,
                    None => {
                        let lead = m.as_str().len() - m.as_str().trim_start().len();
                        out.unresolved.push(UnresolvedToken {
                            rule_id: rule.id.clone(),
                            token: tok.to_string(),
                            path: path.to_string(),
                            line: idx.position(m.start() + lead).0,
                        });
                        continue;
                    }
                }
            } else {
                CaptureRef::plain(rule.algorithm.clone(), None)
            };
            let extras = std::mem::take(&mut resolved.extras);
            let (alg_id, mut param) = (resolved.id, resolved.param);
            if let Some(p) = rule
                .param
                .clone()
                .or_else(|| first_group(&caps, rule, "param").map(String::from))
            {
                param = Some(p);
            }
            let curve = first_group(&caps, rule, "curve");
            let mut alg_id = alg_id;
            if let Some(c) = curve {
                let signing = matches!(rule.operation, Operation::Sign | Operation::Verify);
                let n = crate::kb::normalize(c);
                let ec_family = matches!(alg_id.as_str(), "ecc" | "ecdsa" | "ecdh");
                let edwards_family = matches!(
                    alg_id.as_str(),
                    "eddsa" | "ed25519" | "ed448" | "x25519" | "x448"
                );
                let explicit = match n.as_str() {
                    "ed25519" => Some("ed25519"),
                    "x25519" => Some("x25519"),
                    "ed448" => Some("ed448"),
                    "x448" => Some("x448"),
                    _ => None,
                };
                let ambiguous = match n.as_str() {
                    "curve25519" => Some(("ed25519", "x25519")),
                    "curve448" => Some(("ed448", "x448")),
                    _ => None,
                };
                if let Some(id) = explicit
                    && (ec_family || edwards_family)
                {
                    alg_id = id.into();
                    param = None;
                } else if let Some((sig, kex)) = ambiguous
                    && (ec_family || edwards_family)
                {
                    // e.g. CryptoKit `Curve25519.Signing` → Ed25519, Erlang `:eddh, :x448` → X448
                    let sign_id = alg_id == "eddsa" || alg_id.starts_with("ed");
                    alg_id = if signing || alg_id == "ecdsa" || (edwards_family && sign_id) {
                        sig.into()
                    } else {
                        kex.into()
                    };
                    param = None;
                } else if ec_family {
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
            d.primitive = rule.primitive.or(resolved.primitive);
            d.status = rule.status.or(resolved.status);
            if d.algorithm.id == "tls"
                && matches!(d.algorithm.param.as_deref(), Some("1.0" | "1.1"))
                && d.status == Some(QuantumStatus::Vulnerable)
            {
                d.status = Some(QuantumStatus::Broken);
            }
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
                // Alternatives of one value are numbered (`len`, `len2` …)
                // because a regex cannot repeat a group name: they share
                // the context key, the first that matched wins.
                let base = name.trim_end_matches(|c: char| c.is_ascii_digit());
                let key = if base.is_empty() { name } else { base };
                if let Some(v) = caps.name(name) {
                    if key != name && d.context.contains_key(key) {
                        continue;
                    }
                    d.context
                        .insert(key.to_string(), v.as_str().trim().to_string());
                }
            }
            if let Some(suite) = &resolved.suite {
                d.context.insert("suite".into(), suite.clone());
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
            let suppressed = inline_suppression(raw, &idx, line, &rule.id).or_else(|| {
                rule.suppress.as_ref().and_then(|(re, reason)| {
                    re.is_match(call_extent(&stripped, m.start()))
                        .then(|| reason.clone())
                })
            });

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

            // Broken components of a cipher suite (3DES, RC4, NULL, MD5 ...).
            let extra_drafts: Vec<Draft> = extras
                .iter()
                .map(|e| {
                    let mut xd = d.clone();
                    xd.rule_id = format!("{}#{}", rule.id, e.suffix);
                    xd.algorithm = k.algorithm_ref(e.id, None, e.bits);
                    xd.operation = e.operation;
                    xd.primitive = None;
                    xd.status = None;
                    xd.title = None;
                    xd.note = None;
                    xd
                })
                .collect();

            let mut f = finish(d, ui);
            f.suppressed = suppressed.clone();
            out.findings.push(f);
            for xd in hash_draft.into_iter().chain(extra_drafts) {
                let mut f = finish(xd, ui);
                f.suppressed = suppressed.clone();
                out.findings.push(f);
            }
        }
    }
    super::finding::dedup_same_line(&mut out.findings);
    out
}

/// The text of the call that starts at `start`: up to the parenthesis that
/// closes the first one opened, or the end of the line when no call opens on it.
fn call_extent(text: &str, start: usize) -> &str {
    const MAX: usize = 2000;
    let rest = &text[start..];
    let mut depth = 0usize;
    for (i, c) in rest.char_indices() {
        if i > MAX {
            return &rest[..i];
        }
        match c {
            '(' => depth += 1,
            ')' if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    return &rest[..=i];
                }
            }
            '\n' if depth == 0 => return &rest[..i],
            _ => {}
        }
    }
    rest
}

/// Convenience: algorithm reference for a token, if the knowledge base knows it.
pub fn resolve_ref(token: &str) -> Option<AlgorithmRef> {
    let k = kb();
    let r = k.resolve(token)?;
    Some(k.algorithm_ref(&r.id, r.param.as_deref(), None))
}

/// A broken component of a captured cipher suite, reported as its own finding
/// (`<rule>#cipher`, `<rule>#hash`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureExtra {
    pub suffix: &'static str,
    pub id: &'static str,
    pub bits: Option<u32>,
    pub operation: Operation,
}

/// What an `{alg}` capture stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureRef {
    pub id: String,
    pub param: Option<String>,
    /// Primitive implied by the token (the key exchange of a cipher suite).
    pub primitive: Option<Primitive>,
    /// Status implied by the token (anonymous key exchange is broken).
    pub status: Option<QuantumStatus>,
    /// The cipher-suite name, when the token was decomposed as one.
    pub suite: Option<String>,
    pub extras: Vec<CaptureExtra>,
}

impl CaptureRef {
    fn plain(id: String, param: Option<String>) -> Self {
        CaptureRef {
            id,
            param,
            primitive: None,
            status: None,
            suite: None,
            extras: Vec::new(),
        }
    }
}

/// Resolves an `{alg}` capture: a knowledge-base token, or an IANA cipher-suite
/// name (`TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA`) decomposed into its key exchange
/// plus its broken bulk cipher / MAC. `None` means the token is unknown.
pub fn resolve_capture(token: &str) -> Option<CaptureRef> {
    if let Some(r) = kb().resolve(token) {
        return Some(CaptureRef::plain(r.id, r.param));
    }
    resolve_suite(token)
}

fn resolve_suite(token: &str) -> Option<CaptureRef> {
    let upper = token.trim().to_ascii_uppercase();
    let body = upper
        .strip_prefix("TLS_")
        .or_else(|| upper.strip_prefix("SSL_"))?;
    let (kex_part, _) = body.split_once("_WITH_")?;
    let info = tls::parse_suite(token);
    let ec = kex_part.contains("ECDH");
    let (id, primitive) = match info.kex {
        Kex::Rsa => ("rsa", Primitive::Pke),
        Kex::Ecdhe => ("ecdh", Primitive::KeyAgree),
        Kex::Dhe => ("dh", Primitive::KeyAgree),
        Kex::StaticDh | Kex::Anon if ec => ("ecdh", Primitive::KeyAgree),
        Kex::StaticDh | Kex::Anon => ("dh", Primitive::KeyAgree),
        Kex::Psk | Kex::Tls13 | Kex::Unknown => return None,
    };
    let mut extras = Vec::new();
    if info.null_cipher {
        extras.push(CaptureExtra {
            suffix: "cipher",
            id: "null-cipher",
            bits: None,
            operation: Operation::Configuration,
        });
    } else if let Some((c, _)) = info.cipher
        && matches!(c, "3des" | "des" | "rc4" | "rc2" | "idea")
    {
        extras.push(CaptureExtra {
            suffix: "cipher",
            id: c,
            bits: None,
            operation: Operation::Configuration,
        });
    }
    if info.md5_mac {
        extras.push(CaptureExtra {
            suffix: "hash",
            id: "md5",
            bits: None,
            operation: Operation::Digest,
        });
    }
    Some(CaptureRef {
        id: id.to_string(),
        param: None,
        primitive: Some(primitive),
        status: (info.kex == Kex::Anon).then_some(QuantumStatus::Broken),
        suite: Some(token.trim().to_string()),
        extras,
    })
}
