//! `pqtools validate-rules <path>`: checks custom rule packs and runs the
//! samples written next to each rule.
//!
//! ```toml
//! [[rule]]
//! id = "acme.legacy-digest"
//! languages = ["python"]
//! pattern = '''acme_digest\(\s*["'](?P<alg>md5|sha1)["']'''
//! algorithm = "{alg}"
//! operation = "digest"
//! # expect: h = acme_digest("md5", data)
//! # expect[alg=sha1]: h = acme_digest('sha1', data)
//! # ok: h = acme_digest("sha256", data)
//! ```
//!
//! A `# expect:` sample must make the rule report a finding whose algorithm
//! resolves in the knowledge base; a `# ok:` sample must not make it report an
//! active one. Options in brackets: a language (`# expect[kotlin]:` or
//! `lang=kotlin`; default: the rule's first language) and the algorithm the
//! finding must resolve to (`alg=sha1`). `\n` in a sample is a line break.

use crate::i18n::{Lang, t, tf};
use crate::scan::lang::Language;
use crate::scan::rules::{self, Rule, RuleSet};
use crate::scan::source;
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SampleKind {
    Expect,
    Ok,
}

/// A problem, as a message key of the `[validate]` locale table and its
/// arguments; `message` is the English text (JSON output).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Issue {
    pub code: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty", serialize_with = "args_map")]
    pub args: Vec<(&'static str, String)>,
    pub message: String,
}

fn args_map<S: serde::Serializer>(
    args: &[(&'static str, String)],
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    s.collect_map(args.iter().map(|(k, v)| (*k, v)))
}

impl Issue {
    fn new(code: &'static str, args: Vec<(&'static str, String)>) -> Self {
        let message = Self::render(code, &args, Lang::En);
        Issue {
            code,
            args,
            message,
        }
    }

    fn render(code: &str, args: &[(&'static str, String)], lang: Lang) -> String {
        let a: Vec<(&str, &str)> = args.iter().map(|(k, v)| (*k, v.as_str())).collect();
        tf(lang, &format!("validate.issue.{code}"), &a)
    }

    pub fn localized(&self, lang: Lang) -> String {
        Self::render(self.code, &self.args, lang)
    }
}

/// One `# expect:` / `# ok:` comment.
#[derive(Debug, Clone, Serialize)]
pub struct Sample {
    pub kind: SampleKind,
    pub line: usize,
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
}

/// Outcome of one sample.
#[derive(Debug, Clone, Serialize)]
pub struct SampleResult {
    #[serde(flatten)]
    pub sample: Sample,
    pub passed: bool,
    /// Algorithm ids of what the rule reported.
    pub algorithms: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<Issue>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleResult {
    pub id: String,
    pub line: usize,
    pub errors: Vec<Issue>,
    pub samples: Vec<SampleResult>,
}

impl RuleResult {
    pub fn passed(&self) -> bool {
        self.errors.is_empty() && self.samples.iter().all(|s| s.passed)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PackResult {
    pub path: String,
    /// The pack could not be read or compiled.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub rules: Vec<RuleResult>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Summary {
    pub packs: usize,
    pub rules: usize,
    pub failed: usize,
    pub untested: usize,
    pub samples: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Validation {
    pub packs: Vec<PackResult>,
    pub summary: Summary,
}

impl Validation {
    pub fn passed(&self) -> bool {
        self.summary.failed == 0 && self.packs.iter().all(|p| p.error.is_none())
    }
}

/// `[[rule]]` blocks of a pack: (line of the header, id, samples, errors).
struct Block {
    line: usize,
    id: Option<String>,
    samples: Vec<Sample>,
    errors: Vec<Issue>,
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some(o) => {
                    out.push('\\');
                    out.push(o);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parses `expect[opts]: text` / `ok: text` after the `#`.
fn parse_sample(comment: &str, line: usize) -> Option<Result<Sample, Issue>> {
    let c = comment.trim_start();
    let (kind, rest) = if let Some(r) = c.strip_prefix("expect") {
        (SampleKind::Expect, r)
    } else {
        (SampleKind::Ok, c.strip_prefix("ok")?)
    };
    let (opts, rest) = match rest.strip_prefix('[') {
        Some(r) => {
            let Some((o, r)) = r.split_once(']') else {
                return Some(Err(Issue::new(
                    "missing_bracket",
                    vec![("line", line.to_string())],
                )));
            };
            (Some(o), r)
        }
        None => (None, rest),
    };
    let text = rest.strip_prefix(':')?;
    let text = text.strip_prefix(' ').unwrap_or(text);
    let mut sample = Sample {
        kind,
        line,
        text: unescape(text),
        language: None,
        algorithm: None,
    };
    for opt in opts.into_iter().flat_map(|o| o.split(',')) {
        let opt = opt.trim();
        match opt.split_once('=') {
            Some(("lang", v)) => sample.language = Some(v.trim().to_string()),
            Some(("alg", v)) => sample.algorithm = Some(v.trim().to_string()),
            Some((k, _)) => {
                return Some(Err(Issue::new(
                    "unknown_option",
                    vec![("line", line.to_string()), ("option", k.trim().to_string())],
                )));
            }
            None if opt.is_empty() => {}
            None => sample.language = Some(opt.to_string()),
        }
    }
    if sample.text.trim().is_empty() {
        return Some(Err(Issue::new(
            "empty_sample",
            vec![("line", line.to_string())],
        )));
    }
    Some(Ok(sample))
}

/// Reads the `[[rule]]` blocks and their samples from a pack's text.
fn blocks(src: &str) -> (Vec<Block>, Vec<Issue>) {
    let mut out: Vec<Block> = Vec::new();
    let mut errors = Vec::new();
    for (i, raw) in src.lines().enumerate() {
        let line = i + 1;
        let l = raw.trim();
        if l.split('#').next().unwrap_or("").replace(' ', "") == "[[rule]]" {
            out.push(Block {
                line,
                id: None,
                samples: Vec::new(),
                errors: Vec::new(),
            });
            continue;
        }
        if let Some(b) = out.last_mut()
            && b.id.is_none()
            && let Some(v) = l.strip_prefix("id")
            && let Some(v) = v.trim_start().strip_prefix('=')
        {
            // A basic or literal TOML string, maybe followed by a comment.
            let v = v.trim();
            let id = v
                .chars()
                .next()
                .filter(|q| *q == '"' || *q == '\'')
                .and_then(|q| v[1..].split(q).next())
                .unwrap_or(v);
            b.id = Some(id.to_string());
            continue;
        }
        let Some(comment) = l.strip_prefix('#') else {
            continue;
        };
        match parse_sample(comment, line) {
            None => {}
            Some(Err(e)) => match out.last_mut() {
                Some(b) => b.errors.push(e),
                None => errors.push(e),
            },
            Some(Ok(s)) => match out.last_mut() {
                Some(b) => b.samples.push(s),
                None => errors.push(Issue::new(
                    "sample_outside",
                    vec![("line", line.to_string())],
                )),
            },
        }
    }
    (out, errors)
}

fn run_sample(rules: &RuleSet, rule: &Rule, sample: &Sample) -> SampleResult {
    let fail = |code: &'static str, args: Vec<(&'static str, String)>, algorithms: Vec<String>| {
        SampleResult {
            sample: sample.clone(),
            passed: false,
            algorithms,
            failure: Some(Issue::new(code, args)),
        }
    };
    let lang = match &sample.language {
        Some(name) => match Language::from_name(name) {
            Some(l) => l,
            None => return fail("unknown_language", vec![("name", name.clone())], vec![]),
        },
        None => rule.languages[0],
    };
    if !rule.languages.contains(&lang) {
        return fail(
            "language_not_covered",
            vec![("lang", lang.as_str().to_string())],
            vec![],
        );
    }
    let res = source::scan_text(rules, lang, "sample", &sample.text, Lang::En);
    let hits: Vec<&crate::model::Finding> = res
        .findings
        .iter()
        .filter(|f| f.rule_id == rule.id || f.rule_id.starts_with(&format!("{}#", rule.id)))
        .collect();
    let unresolved: Vec<&str> = res
        .unresolved
        .iter()
        .filter(|u| u.rule_id == rule.id)
        .map(|u| u.token.as_str())
        .collect();
    let algs: Vec<String> = {
        let mut v: Vec<String> = hits.iter().map(|f| f.algorithm.id.clone()).collect();
        v.dedup();
        v
    };
    match sample.kind {
        SampleKind::Expect => {
            if hits.is_empty() {
                if !unresolved.is_empty() {
                    return fail(
                        "unresolved",
                        vec![("tokens", unresolved.join(", "))],
                        vec![],
                    );
                }
                return fail("no_finding", vec![], vec![]);
            }
            if let Some(want) = &sample.algorithm {
                let want_id = crate::kb::kb()
                    .resolve(want)
                    .map(|r| r.id)
                    .unwrap_or_else(|| want.to_ascii_lowercase());
                if !algs.contains(&want_id) {
                    let found = algs.join(", ");
                    return fail(
                        "wrong_algorithm",
                        vec![("want", want_id), ("found", found)],
                        algs,
                    );
                }
            }
            SampleResult {
                sample: sample.clone(),
                passed: true,
                algorithms: algs,
                failure: None,
            }
        }
        SampleKind::Ok => {
            let active: Vec<String> = hits
                .iter()
                .filter(|f| f.suppressed.is_none())
                .map(|f| f.algorithm.id.clone())
                .collect();
            if active.is_empty() {
                SampleResult {
                    sample: sample.clone(),
                    passed: true,
                    algorithms: Vec::new(),
                    failure: None,
                }
            } else {
                let found = active.join(", ");
                fail("reported", vec![("found", found)], active)
            }
        }
    }
}

fn pack_files(path: &Path) -> Result<Vec<PathBuf>> {
    if path.is_dir() {
        let mut v: Vec<PathBuf> = std::fs::read_dir(path)
            .with_context(|| path.display().to_string())?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "toml"))
            .collect();
        v.sort();
        if v.is_empty() {
            bail!("{}: no .toml rule packs", path.display());
        }
        Ok(v)
    } else if path.is_file() {
        Ok(vec![path.to_path_buf()])
    } else {
        bail!("{}: no such file or directory", path.display())
    }
}

/// Validates the rule packs in `paths` (files or directories of `.toml`).
pub fn validate(paths: &[PathBuf]) -> Result<Validation> {
    let builtin = rules::builtin_pack_ids();
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut packs = Vec::new();
    let mut summary = Summary::default();
    for p in paths {
        for file in pack_files(p)? {
            summary.packs += 1;
            let name = file.display().to_string();
            let src = match std::fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    packs.push(PackResult {
                        path: name,
                        error: Some(e.to_string()),
                        rules: Vec::new(),
                    });
                    continue;
                }
            };
            let compiled = match rules::parse_pack(&name, &src) {
                Ok(r) => r,
                Err(e) => {
                    packs.push(PackResult {
                        path: name,
                        error: Some(format!("{e:#}")),
                        rules: Vec::new(),
                    });
                    continue;
                }
            };
            let (blocks, sample_errors) = blocks(&src);
            // `[[rule]]` tables keep their order, so the n-th header is the
            // n-th rule; the id is the fallback should the counts differ.
            let block_of = |i: usize, id: &str| -> Option<&Block> {
                if blocks.len() == compiled.len() {
                    blocks.get(i)
                } else {
                    blocks.iter().find(|b| b.id.as_deref() == Some(id))
                }
            };
            let mut results: Vec<RuleResult> = compiled
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    let block = block_of(i, &r.id);
                    let mut errors = Vec::new();
                    if builtin.contains(&r.id) {
                        errors.push(Issue::new("builtin_id", vec![("id", r.id.clone())]));
                    }
                    if let Some(other) = seen.insert(r.id.clone(), name.clone()) {
                        errors.push(Issue::new(
                            "duplicate_id",
                            vec![("id", r.id.clone()), ("other", other)],
                        ));
                    }
                    if let Some(b) = block {
                        errors.extend(b.errors.iter().cloned());
                    }
                    RuleResult {
                        id: r.id.clone(),
                        line: block.map(|b| b.line).unwrap_or(0),
                        errors,
                        samples: Vec::new(),
                    }
                })
                .collect();
            // Each rule is checked on its own, so another rule of the pack
            // cannot hide its finding.
            let samples_of: Vec<Vec<Sample>> = compiled
                .iter()
                .enumerate()
                .map(|(i, r)| {
                    block_of(i, &r.id)
                        .map(|b| b.samples.clone())
                        .unwrap_or_default()
                })
                .collect();
            for ((rule, res), samples) in
                compiled.into_iter().zip(results.iter_mut()).zip(samples_of)
            {
                let set = RuleSet::from_rules(vec![rule])?;
                let rule = &set.rules[0];
                res.samples = samples.iter().map(|s| run_sample(&set, rule, s)).collect();
            }
            if !sample_errors.is_empty() {
                if let Some(first) = results.first_mut() {
                    first.errors.extend(sample_errors);
                } else {
                    let msg: Vec<String> =
                        sample_errors.iter().map(|e| e.message.clone()).collect();
                    packs.push(PackResult {
                        path: name,
                        error: Some(msg.join("; ")),
                        rules: Vec::new(),
                    });
                    continue;
                }
            }
            for r in &results {
                summary.rules += 1;
                summary.samples += r.samples.len();
                if !r.passed() {
                    summary.failed += 1;
                } else if !r
                    .samples
                    .iter()
                    .any(|s| s.sample.kind == SampleKind::Expect)
                {
                    summary.untested += 1;
                }
            }
            packs.push(PackResult {
                path: name,
                error: None,
                rules: results,
            });
        }
    }
    Ok(Validation { packs, summary })
}

fn one_line(s: &str) -> String {
    let s = s.replace('\n', "\\n");
    if s.chars().count() > 70 {
        format!("{}…", s.chars().take(69).collect::<String>())
    } else {
        s
    }
}

/// Console output.
pub fn render_text(v: &Validation, lang: Lang) -> String {
    let mut o = String::new();
    for p in &v.packs {
        let _ = writeln!(o, "{}", p.path);
        if let Some(e) = &p.error {
            let _ = writeln!(o, "  ✗ {}: {e}", t(lang, "validate.pack_error"));
            continue;
        }
        for r in &p.rules {
            let expects = r
                .samples
                .iter()
                .filter(|s| s.sample.kind == SampleKind::Expect)
                .count();
            let oks = r.samples.len() - expects;
            let mark = if !r.passed() {
                "✗"
            } else if expects == 0 {
                "!"
            } else {
                "✓"
            };
            let algs: Vec<&str> = r
                .samples
                .iter()
                .filter(|s| s.passed && s.sample.kind == SampleKind::Expect)
                .flat_map(|s| s.algorithms.iter().map(String::as_str))
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect();
            let mut line = format!(
                "  {mark} {}  {}",
                r.id,
                tf(
                    lang,
                    "validate.counts",
                    &[("expect", &expects.to_string()), ("ok", &oks.to_string())]
                )
            );
            if !algs.is_empty() {
                let _ = write!(line, "  → {}", algs.join(", "));
            }
            let _ = writeln!(o, "{line}");
            if expects == 0 && r.passed() {
                let _ = writeln!(o, "      {}", t(lang, "validate.no_samples"));
            }
            for e in &r.errors {
                let _ = writeln!(o, "      {}", e.localized(lang));
            }
            for s in r.samples.iter().filter(|s| !s.passed) {
                let key = match s.sample.kind {
                    SampleKind::Expect => "validate.expect_failed",
                    SampleKind::Ok => "validate.ok_failed",
                };
                let _ = writeln!(
                    o,
                    "      {}",
                    tf(
                        lang,
                        key,
                        &[
                            ("line", &s.sample.line.to_string()),
                            ("sample", &one_line(&s.sample.text)),
                            (
                                "detail",
                                &s.failure
                                    .as_ref()
                                    .map(|f| f.localized(lang))
                                    .unwrap_or_default(),
                            ),
                        ]
                    )
                );
            }
        }
    }
    let s = &v.summary;
    let _ = writeln!(
        o,
        "\n{}",
        tf(
            lang,
            "validate.summary",
            &[
                ("packs", &s.packs.to_string()),
                ("rules", &s.rules.to_string()),
                ("samples", &s.samples.to_string()),
                ("failed", &s.failed.to_string()),
                ("untested", &s.untested.to_string()),
            ]
        )
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACK: &str = r#"
[[rule]]
id = "acme.digest"
languages = ["python", "javascript"]
pattern = '''acme_digest\(\s*["'](?P<alg>md5|sha1)["']'''
algorithm = "{alg}"
operation = "digest"
# expect: h = acme_digest("md5", data)
# expect[alg=sha1]: h = acme_digest('sha1', data)
# expect[javascript]: const h = acme_digest("md5", d);
# ok: h = acme_digest("sha256", data)
# ok: # acme_digest("md5") in a comment
"#;

    fn write(dir: &Path, name: &str, src: &str) -> PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, src).unwrap();
        p
    }

    #[test]
    fn passing_pack() {
        let d = tempfile::tempdir().unwrap();
        let p = write(d.path(), "acme.toml", PACK);
        let v = validate(&[p]).unwrap();
        assert!(v.passed(), "{}", render_text(&v, Lang::En));
        assert_eq!(v.summary.rules, 1);
        assert_eq!(v.summary.samples, 5);
        assert_eq!(v.summary.untested, 0);
        let r = &v.packs[0].rules[0];
        assert_eq!(r.samples[1].algorithms, ["sha1"]);
    }

    #[test]
    fn failures_are_reported() {
        let d = tempfile::tempdir().unwrap();
        let bad = PACK
            .replace("# ok: # acme", "# ok: acme")
            .replace("alg=sha1", "alg=md5")
            .replace("\"acme.digest\"", "\"py.hashlib.weak\"");
        let p = write(d.path(), "bad.toml", &bad);
        let v = validate(&[p]).unwrap();
        assert!(!v.passed());
        let r = &v.packs[0].rules[0];
        assert!(r.errors.iter().any(|e| e.code == "builtin_id"));
        let failed: Vec<usize> = r
            .samples
            .iter()
            .filter(|s| !s.passed)
            .map(|s| s.sample.line)
            .collect();
        assert_eq!(failed.len(), 2, "{}", render_text(&v, Lang::En));
        let text = render_text(&v, Lang::Tr);
        assert!(text.contains("✗"));
        assert!(text.contains("yerleşik"), "{text}");
        assert!(!text.contains("built-in"), "{text}");
    }

    #[test]
    fn ids_with_trailing_comments_keep_their_samples() {
        let (b, errors) = blocks(
            "[[rule]]  # first\nid = 'a.b'   # dotted\n# expect: x\n[[ rule ]]\nid = \"c\" # x\n# ok: y\n",
        );
        assert!(errors.is_empty());
        assert_eq!(b.len(), 2);
        assert_eq!(b[0].id.as_deref(), Some("a.b"));
        assert_eq!(b[0].samples.len(), 1);
        assert_eq!(b[1].id.as_deref(), Some("c"));
        assert_eq!(b[1].samples[0].kind, SampleKind::Ok);
    }

    #[test]
    fn syntax_errors_and_sample_parsing() {
        let d = tempfile::tempdir().unwrap();
        let p = write(
            d.path(),
            "broken.toml",
            "[[rule]]\nid = \"x\"\nlanguages=[\"python\"]\npattern = \"(\"\nalgorithm=\"md5\"\noperation=\"digest\"\n",
        );
        let v = validate(&[p]).unwrap();
        assert!(!v.passed());
        assert!(v.packs[0].error.as_deref().unwrap().contains("regex"));
        let s = parse_sample(" expect[kotlin, alg=rsa]: a\\nb", 3)
            .unwrap()
            .unwrap();
        assert_eq!(s.text, "a\nb");
        assert_eq!(s.language.as_deref(), Some("kotlin"));
        assert_eq!(s.algorithm.as_deref(), Some("rsa"));
        assert!(parse_sample(" expected outcome", 1).is_none());
        assert!(parse_sample(" ok[foo=1]: x", 1).unwrap().is_err());
    }
}
