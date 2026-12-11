//! Declarative detection rules (TOML rule packs).
//!
//! Rule packs are embedded from `rules/*.toml`; additional packs can be loaded
//! at runtime with `--rules <dir|file>`. See `docs/writing-rules.md` for the
//! format and `docs/rules.md` for the reference of every built-in rule.

use super::lang::Language;
use crate::i18n::LText;
use crate::model::{Confidence, Operation, Primitive, QuantumStatus};
use anyhow::{Context, Result, bail};
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};
use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

/// Embedded rule packs (name, TOML source).
pub static BUILTIN_PACKS: &[(&str, &str)] = &[
    ("python", include_str!("../../rules/python.toml")),
    ("java", include_str!("../../rules/java.toml")),
    ("go", include_str!("../../rules/go.toml")),
    ("javascript", include_str!("../../rules/javascript.toml")),
    ("c", include_str!("../../rules/c.toml")),
    ("csharp", include_str!("../../rules/csharp.toml")),
    ("rust", include_str!("../../rules/rust.toml")),
    ("php", include_str!("../../rules/php.toml")),
    ("ruby", include_str!("../../rules/ruby.toml")),
    ("swift", include_str!("../../rules/swift.toml")),
    ("elixir", include_str!("../../rules/elixir.toml")),
    ("dart", include_str!("../../rules/dart.toml")),
    ("solidity", include_str!("../../rules/solidity.toml")),
    ("generic", include_str!("../../rules/generic.toml")),
    ("shell", include_str!("../../rules/shell.toml")),
    ("iac", include_str!("../../rules/iac.toml")),
    ("config", include_str!("../../rules/config.toml")),
];

#[derive(Debug, Clone, Deserialize)]
pub struct AbsentCheck {
    /// Capture group to test (default: whole match).
    #[serde(default)]
    pub group: Option<String>,
    pub pattern: String,
}

/// Marks a finding as suppressed (still reported) when the call or match
/// contains `pattern`, e.g. `usedforsecurity=False` for a non-security hash.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressCheck {
    pub pattern: String,
    /// Recorded as the finding's `suppressed` reason.
    pub reason: String,
}

/// A rule as written in TOML.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    pub id: String,
    #[serde(default)]
    pub languages: Vec<String>,
    pub pattern: String,
    /// Algorithm id, or `{alg}` to resolve the `alg` capture group.
    pub algorithm: String,
    #[serde(default)]
    pub param: Option<String>,
    pub operation: String,
    #[serde(default)]
    pub primitive: Option<String>,
    #[serde(default)]
    pub api: Option<String>,
    #[serde(default)]
    pub confidence: Option<String>,
    /// The file must also match this regex (e.g. an import).
    #[serde(default)]
    pub requires: Option<String>,
    /// Emit only if this regex does NOT match (the whole match or a capture group).
    #[serde(default)]
    pub absent: Option<AbsentCheck>,
    /// Suppress (but keep) the finding when the matched call contains this pattern.
    #[serde(default)]
    pub suppress: Option<SuppressCheck>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub title: Option<LText>,
    #[serde(default)]
    pub note: Option<LText>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Case-insensitive matching (default true).
    #[serde(default)]
    pub case_sensitive: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PackFile {
    #[serde(default)]
    languages: Vec<String>,
    #[serde(default, rename = "rule")]
    rules: Vec<RuleDef>,
}

/// A compiled rule.
#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub pack: String,
    pub languages: Vec<Language>,
    pub regex: Regex,
    pub algorithm: String,
    pub param: Option<String>,
    pub operation: Operation,
    pub primitive: Option<Primitive>,
    pub api: Option<String>,
    pub confidence: Confidence,
    pub requires: Option<Regex>,
    pub absent: Option<(Option<String>, Regex)>,
    /// Pattern and reason of a `suppress` check.
    pub suppress: Option<(Regex, String)>,
    pub status: Option<QuantumStatus>,
    pub category: Option<crate::model::Category>,
    pub title: Option<LText>,
    pub note: Option<LText>,
    pub tags: Vec<String>,
}

/// All rules, indexed by language with a `RegexSet` prefilter per language.
///
/// A prefilter is compiled the first time a file of its language is scanned:
/// most repositories use a handful of the 31 languages, and commands that
/// only list or explain rules need none, so start-up stays fast.
pub struct RuleSet {
    pub rules: Vec<Rule>,
    by_lang: HashMap<Language, Prefilter>,
}

struct Prefilter {
    /// Indices into `RuleSet::rules`.
    idx: Vec<usize>,
    /// `None` when the set could not be built (size limit): every rule of the
    /// language is then a candidate, which is slower but finds the same.
    set: OnceLock<Option<RegexSet>>,
}

fn build_regex(pattern: &str, case_insensitive: bool) -> Result<Regex> {
    RegexBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .multi_line(true)
        .size_limit(50 * (1 << 20))
        .build()
        .with_context(|| format!("invalid regex: {pattern}"))
}

fn parse_category(s: &str) -> Result<crate::model::Category> {
    use crate::model::Category::*;
    Ok(match s {
        "code" => Code,
        "certificate" => Certificate,
        "key" => Key,
        "config" => Config,
        "infrastructure" => Infrastructure,
        "dependency" => Dependency,
        "network" => Network,
        other => bail!("unknown category '{other}'"),
    })
}

fn compile(def: RuleDef, pack: &str, default_langs: &[String]) -> Result<Rule> {
    let ctx = || format!("rule '{}' in pack '{pack}'", def.id);
    let lang_names = if def.languages.is_empty() {
        default_langs
    } else {
        &def.languages
    };
    let mut languages = Vec::new();
    for l in lang_names {
        if l == "*" || l == "all" {
            languages.extend(super::lang::ALL.iter().copied());
        } else if l == "code" {
            languages.extend(super::lang::ALL.iter().copied().filter(|l| l.is_code()));
        } else {
            languages.push(
                Language::from_name(l)
                    .with_context(|| format!("unknown language '{l}'"))
                    .with_context(ctx)?,
            );
        }
    }
    if languages.is_empty() {
        bail!("{}: no languages", ctx());
    }
    let ci = !def.case_sensitive;
    let regex = build_regex(&def.pattern, ci).with_context(ctx)?;
    if def.algorithm.contains("{alg}") && !regex.capture_names().any(|n| n == Some("alg")) {
        bail!(
            "{}: algorithm '{{alg}}' requires an `alg` capture group",
            ctx()
        );
    }
    if def.algorithm != "{alg}" && crate::kb::kb().get(&def.algorithm).is_none() {
        bail!("{}: unknown algorithm '{}'", ctx(), def.algorithm);
    }
    let requires = def
        .requires
        .as_deref()
        .map(|r| build_regex(r, ci))
        .transpose()
        .with_context(ctx)?;
    let absent = match def.absent {
        Some(a) => Some((a.group, build_regex(&a.pattern, true).with_context(ctx)?)),
        None => None,
    };
    let suppress = match def.suppress {
        Some(sc) => Some((build_regex(&sc.pattern, ci).with_context(ctx)?, sc.reason)),
        None => None,
    };
    Ok(Rule {
        suppress,
        operation: def
            .operation
            .parse()
            .map_err(anyhow::Error::msg)
            .with_context(ctx)?,
        primitive: def
            .primitive
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(anyhow::Error::msg)
            .with_context(ctx)?,
        confidence: def
            .confidence
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(anyhow::Error::msg)
            .with_context(ctx)?
            .unwrap_or(Confidence::Medium),
        status: def
            .status
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(anyhow::Error::msg)
            .with_context(ctx)?,
        category: def
            .category
            .as_deref()
            .map(parse_category)
            .transpose()
            .with_context(ctx)?,
        id: def.id,
        pack: pack.to_string(),
        languages,
        regex,
        algorithm: def.algorithm,
        param: def.param,
        api: def.api,
        requires,
        absent,
        title: def.title,
        note: def.note,
        tags: def.tags,
    })
}

/// Ids of the rules in the embedded packs, read once without compiling any
/// pattern.
pub fn builtin_pack_ids() -> &'static std::collections::HashSet<String> {
    #[derive(Deserialize)]
    struct Ids {
        #[serde(default)]
        rule: Vec<IdOnly>,
    }
    #[derive(Deserialize)]
    struct IdOnly {
        id: String,
    }
    static IDS: std::sync::LazyLock<std::collections::HashSet<String>> =
        std::sync::LazyLock::new(|| {
            BUILTIN_PACKS
                .iter()
                .filter_map(|(_, src)| toml::from_str::<Ids>(src).ok())
                .flat_map(|p| p.rule.into_iter().map(|r| r.id))
                .collect()
        });
    &IDS
}

/// Parses one rule pack.
pub fn parse_pack(name: &str, src: &str) -> Result<Vec<Rule>> {
    let file: PackFile =
        toml::from_str(src).with_context(|| format!("invalid rule pack '{name}'"))?;
    file.rules
        .into_iter()
        .map(|r| compile(r, name, &file.languages))
        .collect()
}

impl RuleSet {
    /// Builds the rule set from the embedded packs plus optional extra files/directories.
    pub fn load(extra: &[impl AsRef<Path>]) -> Result<Self> {
        use rayon::prelude::*;
        // Packs compile in parallel; the order of the rules stays the same.
        let packs: Vec<Vec<Rule>> = BUILTIN_PACKS
            .par_iter()
            .map(|(name, src)| parse_pack(name, src))
            .collect::<Result<_>>()?;
        let mut rules: Vec<Rule> = packs.into_iter().flatten().collect();
        for p in extra {
            let p = p.as_ref();
            let files: Vec<std::path::PathBuf> = if p.is_dir() {
                let mut v: Vec<_> = std::fs::read_dir(p)?
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.extension().is_some_and(|e| e == "toml"))
                    .collect();
                v.sort();
                v
            } else {
                vec![p.to_path_buf()]
            };
            for f in files {
                let src = std::fs::read_to_string(&f)
                    .with_context(|| format!("reading rule pack {}", f.display()))?;
                rules.extend(parse_pack(&f.display().to_string(), &src)?);
            }
        }
        Self::from_rules(rules)
    }

    pub fn from_rules(rules: Vec<Rule>) -> Result<Self> {
        let mut ids = std::collections::HashSet::new();
        for r in &rules {
            if !ids.insert(r.id.clone()) {
                bail!("duplicate rule id '{}'", r.id);
            }
        }
        let mut by_lang: HashMap<Language, Vec<usize>> = HashMap::new();
        for (i, r) in rules.iter().enumerate() {
            for l in &r.languages {
                by_lang.entry(*l).or_default().push(i);
            }
        }
        let by_lang = by_lang
            .into_iter()
            .map(|(lang, idx)| {
                (
                    lang,
                    Prefilter {
                        idx,
                        set: OnceLock::new(),
                    },
                )
            })
            .collect();
        Ok(RuleSet { rules, by_lang })
    }

    /// Rules for a language that match somewhere in `text`.
    pub fn candidates(&self, lang: Language, text: &str) -> Vec<&Rule> {
        let Some(pf) = self.by_lang.get(&lang) else {
            return Vec::new();
        };
        let set = pf.set.get_or_init(|| {
            // Case-insensitive for every rule: a prefilter may only ever
            // match more than the rules themselves.
            RegexSetBuilder::new(pf.idx.iter().map(|&i| self.rules[i].regex.as_str()))
                .case_insensitive(true)
                .multi_line(true)
                .size_limit(200 * (1 << 20))
                .build()
                .ok()
        });
        match set {
            Some(set) => set
                .matches(text)
                .into_iter()
                .map(|m| &self.rules[pf.idx[m]])
                .collect(),
            None => pf.idx.iter().map(|&i| &self.rules[i]).collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_packs_compile() {
        let rs = RuleSet::load(&[] as &[&str]).expect("builtin rules compile");
        assert!(rs.len() > 100, "only {} rules", rs.len());
    }

    #[test]
    fn rejects_bad_rules() {
        let bad_alg = r#"
languages = ["python"]
[[rule]]
id = "x"
pattern = "foo"
algorithm = "not-an-algorithm"
operation = "usage"
"#;
        assert!(parse_pack("t", bad_alg).is_err());
        let missing_group = r#"
languages = ["python"]
[[rule]]
id = "x"
pattern = "foo"
algorithm = "{alg}"
operation = "usage"
"#;
        assert!(parse_pack("t", missing_group).is_err());
    }
}
