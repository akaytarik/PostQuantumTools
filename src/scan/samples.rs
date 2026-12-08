//! Enumerates the literal strings a rule's capture group can match.
//!
//! Used to prove that every token an `{alg}` rule can capture resolves in the
//! knowledge base (a token that does not resolve silently drops the finding),
//! and by `pqtools rules --check`.

use regex_syntax::hir::{Class, Hir, HirKind};

/// Stands for the text matched by a wide character class (`\w`, `\d`, `[^"]`).
pub const WILDCARD: char = '\u{1}';

/// One string the group can match. `exact` is false when part of it came from
/// an open-ended class or repetition (`\w+`, `\d*`): the text then holds
/// [`WILDCARD`] where the open part goes, see [`Sample::fill`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    pub text: String,
    pub exact: bool,
}

impl Sample {
    /// Replaces each run of wildcards with `with` (`ES\u{1}\u{1}\u{1}` + `256` → `ES256`).
    pub fn fill(&self, with: &str) -> String {
        let mut out = String::with_capacity(self.text.len() + with.len());
        let mut in_run = false;
        for c in self.text.chars() {
            if c == WILDCARD {
                if !in_run {
                    out.push_str(with);
                }
                in_run = true;
            } else {
                out.push(c);
                in_run = false;
            }
        }
        out
    }
}

/// The samples of one named capture group.
#[derive(Debug, Clone)]
pub struct GroupSamples {
    pub name: String,
    /// The group's own pattern, to check filled-in samples against.
    pub regex: String,
    pub samples: Vec<Sample>,
}

/// Upper bound on samples per group, to keep nested alternations tractable.
const MAX_SAMPLES: usize = 4096;
/// Small character classes (`[235]`, `[-_ ]`) are expanded one by one.
const MAX_CLASS: usize = 12;

fn one(text: impl Into<String>, exact: bool) -> Vec<Sample> {
    vec![Sample {
        text: text.into(),
        exact,
    }]
}

fn class_chars(c: &Class) -> Option<Vec<char>> {
    let mut out = Vec::new();
    match c {
        Class::Unicode(u) => {
            for r in u.iter() {
                let (a, b) = (r.start() as u32, r.end() as u32);
                if (b - a) as usize + out.len() >= MAX_CLASS {
                    return None;
                }
                out.extend((a..=b).filter_map(char::from_u32));
            }
        }
        Class::Bytes(by) => {
            for r in by.iter() {
                let (a, b) = (r.start(), r.end());
                if (b - a) as usize + out.len() >= MAX_CLASS {
                    return None;
                }
                out.extend((a..=b).map(char::from));
            }
        }
    }
    Some(out)
}

fn product(a: Vec<Sample>, b: &[Sample]) -> Vec<Sample> {
    let mut out = Vec::with_capacity(a.len().saturating_mul(b.len()).min(MAX_SAMPLES));
    'outer: for x in &a {
        for y in b {
            if out.len() >= MAX_SAMPLES {
                break 'outer;
            }
            out.push(Sample {
                text: format!("{}{}", x.text, y.text),
                exact: x.exact && y.exact,
            });
        }
    }
    out
}

fn walk(h: &Hir) -> Vec<Sample> {
    match h.kind() {
        HirKind::Empty | HirKind::Look(_) => one("", true),
        HirKind::Literal(l) => one(String::from_utf8_lossy(&l.0), true),
        HirKind::Class(c) => match class_chars(c) {
            Some(chars) if !chars.is_empty() => chars
                .into_iter()
                .map(|c| Sample {
                    text: c.to_string(),
                    exact: true,
                })
                .collect(),
            // Wide class: a placeholder, not exact.
            _ => one(WILDCARD.to_string(), false),
        },
        HirKind::Repetition(r) => {
            let sub = walk(&r.sub);
            match (r.min, r.max) {
                (0, Some(1)) => {
                    let mut v = one("", true);
                    v.extend(sub);
                    v
                }
                (0, _) => {
                    let mut v = one("", true);
                    v.extend(sub.into_iter().map(|s| Sample {
                        text: s.text,
                        exact: false,
                    }));
                    v
                }
                (min, max) => {
                    let n = min.min(3);
                    let mut acc = one("", true);
                    for _ in 0..n {
                        acc = product(acc, &sub);
                    }
                    if max != Some(min) {
                        for s in &mut acc {
                            s.exact = false;
                        }
                    }
                    acc
                }
            }
        }
        HirKind::Capture(c) => walk(&c.sub),
        HirKind::Concat(parts) => parts
            .iter()
            .fold(one("", true), |acc, p| product(acc, &walk(p))),
        HirKind::Alternation(alts) => {
            let mut out = Vec::new();
            for a in alts {
                out.extend(walk(a));
                if out.len() >= MAX_SAMPLES {
                    out.truncate(MAX_SAMPLES);
                    break;
                }
            }
            out
        }
    }
}

fn find_groups<'h>(h: &'h Hir, prefix: &str, out: &mut Vec<(String, &'h Hir)>) {
    match h.kind() {
        HirKind::Capture(c) => {
            if let Some(name) = c.name.as_deref()
                && name.starts_with(prefix)
            {
                out.push((name.to_string(), &c.sub));
            }
            find_groups(&c.sub, prefix, out);
        }
        HirKind::Repetition(r) => find_groups(&r.sub, prefix, out),
        HirKind::Concat(v) | HirKind::Alternation(v) => {
            for x in v {
                find_groups(x, prefix, out);
            }
        }
        _ => {}
    }
}

/// Samples for every capture group whose name starts with `prefix`
/// (`alg`, `hash`, `curve` ...). Patterns are parsed case-sensitively so the
/// literals keep the spelling written in the rule.
pub fn group_samples(pattern: &str, prefix: &str) -> anyhow::Result<Vec<GroupSamples>> {
    let hir = regex_syntax::ParserBuilder::new()
        .multi_line(true)
        .build()
        .parse(pattern)?;
    let mut groups = Vec::new();
    find_groups(&hir, prefix, &mut groups);
    Ok(groups
        .into_iter()
        .map(|(name, h)| {
            let mut s = walk(h);
            s.retain(|x| !x.text.is_empty());
            s.sort_by(|a, b| a.text.cmp(&b.text));
            s.dedup();
            GroupSamples {
                name,
                regex: h.to_string(),
                samples: s,
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(p: &str) -> Vec<(String, bool)> {
        group_samples(p, "alg").unwrap()[0]
            .samples
            .iter()
            .map(|s| (s.text.clone(), s.exact))
            .collect()
    }

    #[test]
    fn enumerates_alternatives_and_classes() {
        assert_eq!(
            texts(r"\b(?P<alg>RSA|EC(?:DSA)?)\("),
            vec![
                ("EC".into(), true),
                ("ECDSA".into(), true),
                ("RSA".into(), true)
            ]
        );
        assert_eq!(
            texts(r"(?P<alg>Dilithium[23])"),
            vec![("Dilithium2".into(), true), ("Dilithium3".into(), true)]
        );
        let open = texts(r"(?P<alg>SECP\w+)");
        assert!(open.iter().all(|(_, e)| !e));
        let g = &group_samples(r"(?P<alg>ES\d{3}K?)", "alg").unwrap()[0];
        let filled: Vec<String> = g.samples.iter().map(|s| s.fill("256")).collect();
        assert_eq!(filled, vec!["ES256", "ES256K"]);
        let re = regex::Regex::new(&format!("^(?:{})$", g.regex)).unwrap();
        assert!(filled.iter().all(|f| re.is_match(f)));
        assert!(texts(r"(?P<alg>ML[-_]?KEM)").contains(&("MLKEM".into(), true)));
    }
}
