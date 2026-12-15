//! `pqtools explain`: what a rule, a finding or an algorithm means, why it
//! matters and how to fix it.
//!
//! The "automatic fix" part runs the real rewrite of [`crate::fix`] on an
//! example line, so the explanation shows exactly what `pqtools fix` does.

use crate::fix::{self, FixOptions};
use crate::i18n::{Lang, lookup, t, tf};
use crate::kb::{Algorithm, kb};
use crate::model::{AlgorithmRef, Finding, Operation, Primitive, QuantumStatus, ScanReport};
use crate::scan::rules::{Rule, RuleSet};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Rules produced by the built-in scanners and probes (not by rule packs).
pub const BUILTIN_RULES: &[&str] = &[
    "cert.public-key",
    "cert.signature",
    "cert.request",
    "cert.expired",
    "key.private",
    "key.public",
    "key.parameters",
    "key.secret",
    "key.pkcs8.weak-pbe",
    "keystore.pkcs12.legacy-pbe",
    "cms.signer",
    "ssh.hostkey",
    "ssh.kex.no-pq",
    "ssh.kex.pq",
    "ssh.algorithm.legacy",
    "ssh.pq-kex",
    "ssh.no-pq-kex",
    "ssh.pq-kex-sntrup-only",
    "ssh.legacy-algorithm",
    "ssh.host-key",
    "ssh.terrapin",
    "wireguard.peer-no-psk",
    "wireguard.peer-psk",
    "ipsec.ikev1",
    "ipsec.ke.no-pq",
    "ipsec.ke.pq",
    "ipsec.ke.weak-group",
    "tf.aws.lb-default-ssl-policy",
    "cfn.elb-default-ssl-policy",
    "dep.library",
    "dep.library-upgrade",
    "dep.library-pq",
    "dep.library-prestandard",
    "dep.runtime-outdated",
    "dep.runtime-pq",
    "dep.runtime-image-outdated",
    "dep.runtime-image-pq",
    "dep.base-image-unpinned",
    "tls.pq-kex",
    "tls.no-pq-kex",
    "tls.no-tls13",
    "tls.legacy-version",
    "tls.static-rsa",
    "tls.pq-not-preferred",
    "tls.pq-kex-draft",
    "tls.no-aes256-suite",
    "tls.pq-first-flight-failed",
    "tls.pq-key-agreement-broken",
    "net.pq-kex",
    "net.server-declined-pq",
    "net.classical-kex",
    "net.legacy-tls",
    "net.static-rsa",
    "net.pq-kex-draft",
    "net.ssh-pq-kex",
    "net.ssh-server-declined-pq",
    "net.ssh-classical-kex",
    "bin.go-godebug-disable-pq",
    "bin.go-godebug-weak",
];

#[derive(Debug, Clone, Serialize)]
pub struct Section {
    pub heading: String,
    pub lines: Vec<String>,
}

/// The rewrite `pqtools fix` makes, on an example.
#[derive(Debug, Clone, Serialize)]
pub struct FixExample {
    pub file: String,
    pub before: String,
    pub after: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validate: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Explanation {
    /// `rule`, `finding` or `algorithm`.
    pub kind: &'static str,
    pub id: String,
    pub title: String,
    pub facts: Vec<(String, String)>,
    pub sections: Vec<Section>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<FixExample>,
}

/// Looks `id` up as a rule, a finding of `report` or an algorithm. On failure
/// returns the message to show (with suggestions).
pub fn explain(
    id: &str,
    rules: &RuleSet,
    report: Option<&ScanReport>,
    opts: &FixOptions,
    lang: Lang,
) -> Result<Explanation, String> {
    let id = id.trim();
    let base_id = id.split('#').next().unwrap_or(id);
    if let Some(r) = rules.rules.iter().find(|r| r.id == id || r.id == base_id) {
        return Ok(rule(r, opts, lang));
    }
    if BUILTIN_RULES.contains(&id) {
        return Ok(builtin(id, opts, lang));
    }
    if BUILTIN_RULES.contains(&base_id) {
        return Ok(builtin(base_id, opts, lang));
    }
    let hexish = id.len() >= 6 && id.chars().all(|c| c.is_ascii_hexdigit());
    if let Some(r) = report {
        let hits: Vec<&Finding> = r
            .findings
            .iter()
            .filter(|f| {
                f.id.eq_ignore_ascii_case(id)
                    || (hexish
                        && f.id
                            .get(..id.len())
                            .is_some_and(|p| p.eq_ignore_ascii_case(id)))
            })
            .collect();
        match hits.as_slice() {
            [f] => return Ok(finding(f, rules, opts, lang)),
            many if many.len() > 1 => {
                let sample: Vec<&str> = many.iter().take(6).map(|f| f.id.as_str()).collect();
                return Err(format!(
                    "{}: {}",
                    tf(lang, "explain.not_found", &[("id", id)]),
                    sample.join(", ")
                ));
            }
            _ => {}
        }
    }
    if let Some(a) = kb().resolve(id).and_then(|r| kb().get(&r.id)) {
        return Ok(algorithm(a, lang));
    }
    let mut msg = tf(lang, "explain.not_found", &[("id", id)]);
    if hexish && report.is_none() {
        msg = format!("{msg}\n{}", t(lang, "explain.need_report"));
    }
    let needle = id.to_ascii_lowercase();
    let similar: Vec<&str> = rules
        .rules
        .iter()
        .map(|r| r.id.as_str())
        .chain(BUILTIN_RULES.iter().copied())
        .filter(|r| !needle.is_empty() && r.contains(needle.as_str()))
        .take(8)
        .collect();
    if !similar.is_empty() {
        msg = format!(
            "{msg}\n{}",
            tf(
                lang,
                "explain.did_you_mean",
                &[("list", &similar.join(", "))]
            )
        );
    }
    Err(msg)
}

/// A title template with its `{placeholders}` shown as an ellipsis.
fn template_title(s: &str) -> String {
    static PH: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\{[a-z_]+\}").unwrap());
    PH.replace_all(s, "…").into_owned()
}

fn fact(lang: Lang, key: &str, v: impl Into<String>) -> (String, String) {
    (t(lang, &format!("explain.{key}")), v.into())
}

fn status_text(s: QuantumStatus, lang: Lang) -> String {
    lookup(lang, &format!("status.{}", s.as_str())).unwrap_or_else(|| s.as_str().to_string())
}

/// "Why it matters" for a status, primitive and operation.
fn why(status: QuantumStatus, primitive: Primitive, op: Operation, lang: Lang) -> Section {
    let mut lines = vec![t(lang, &format!("explain.why_{}", status.as_str()))];
    if status.needs_action() && !primitive.is_symmetric() && primitive != Primitive::Hash {
        if primitive.is_key_establishment() || op.protects_confidentiality() {
            lines.push(t(lang, "explain.why_hndl"));
        } else if primitive == Primitive::Signature {
            lines.push(t(lang, "explain.why_signature"));
        }
    }
    Section {
        heading: t(lang, "explain.why"),
        lines,
    }
}

fn fix_section(rule_id: &str, opts: &FixOptions, lang: Lang) -> Option<FixExample> {
    fix::demo(rule_id, opts, lang).map(|d| FixExample {
        file: d.file.to_string(),
        before: d.before,
        after: d.after,
        summary: d.summary,
        requires: d.requires,
        validate: d.validate,
    })
}

/// How to accept the risk. Findings without a source line (compiled programs,
/// live endpoints, captured traffic) cannot carry an inline comment, so they
/// point to a `.pqtools.toml` exception instead.
fn suppress(rule_id: &str, lineless: bool, lang: Lang) -> Section {
    let key = if lineless {
        "explain.suppress_text#config"
    } else {
        "explain.suppress_text"
    };
    Section {
        heading: t(lang, "explain.suppress"),
        lines: vec![tf(lang, key, &[("rule", rule_id)])],
    }
}

/// How to fix: curated guidance for the rule, then the algorithm's remediation.
fn how(rule_id: &str, alg: Option<&Algorithm>, lang: Lang) -> Option<Section> {
    let mut lines = Vec::new();
    if let Some(g) = lookup(lang, &format!("explain.guide.{rule_id}")) {
        lines.push(g);
    }
    if let Some(g) = fix::manual_guidance(rule_id, lang)
        && !lines.contains(&g)
    {
        lines.push(g);
    }
    if let Some(a) = alg {
        let rep = a.replacement.get(lang);
        if !rep.is_empty() {
            lines.push(format!("{}: {rep}", t(lang, "explain.replacement")));
        }
        let rem = a.remediation.get(lang);
        if !rem.is_empty() {
            lines.push(rem.to_string());
        }
    }
    (!lines.is_empty()).then(|| Section {
        heading: t(lang, "explain.how"),
        lines,
    })
}

/// A rule pack rule.
fn rule(r: &Rule, opts: &FixOptions, lang: Lang) -> Explanation {
    let literal = !r.algorithm.contains('{');
    let alg = literal
        .then(|| kb().resolve(&r.algorithm).and_then(|x| kb().get(&x.id)))
        .flatten();
    let alg_name = match alg {
        Some(a) => a.name.clone(),
        None if literal => r.algorithm.clone(),
        None => t(lang, "explain.varies").replace("{alg}", &r.algorithm),
    };
    let title = match &r.title {
        Some(tt) => template_title(tt.get(lang)),
        None => {
            let mut ctx = BTreeMap::new();
            if let Some(api) = &r.api {
                ctx.insert("api".to_string(), api.clone());
            }
            let aref = AlgorithmRef {
                id: alg.map(|a| a.id.clone()).unwrap_or_default(),
                name: alg_name.clone(),
                param: r.param.clone(),
                bits: None,
            };
            crate::scan::finding::default_title(&r.id, &aref, r.operation, &ctx, lang)
        }
    };
    let mut facts = vec![
        fact(lang, "pack", r.pack.clone()),
        fact(
            lang,
            "languages",
            r.languages
                .iter()
                .map(|l| l.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        ),
        fact(lang, "operation", r.operation.as_str()),
        fact(lang, "algorithm", alg_name),
    ];
    if let Some(api) = &r.api {
        facts.push(fact(lang, "api", api.clone()));
    }
    let status = r.status.or(alg.map(|a| a.status));
    if let Some(s) = status {
        facts.push(fact(lang, "status", status_text(s, lang)));
    }
    let mut sections = Vec::new();
    if let Some(n) = &r.note {
        sections.push(Section {
            heading: t(lang, "explain.what"),
            lines: vec![n.get(lang).to_string()],
        });
    }
    if let Some(s) = status {
        let primitive = r
            .primitive
            .or(alg.map(Algorithm::default_primitive))
            .unwrap_or(Primitive::Unknown);
        sections.push(why(s, primitive, r.operation, lang));
    }
    sections.extend(how(&r.id, alg, lang));
    sections.push(suppress(&r.id, false, lang));
    Explanation {
        kind: "rule",
        id: r.id.clone(),
        title,
        facts,
        sections,
        fix: fix_section(&r.id, opts, lang),
    }
}

/// A rule of a built-in scanner or probe.
fn builtin(id: &str, opts: &FixOptions, lang: Lang) -> Explanation {
    let title = lookup(lang, &format!("rule.{id}"))
        .map(|t| template_title(&t))
        .unwrap_or_else(|| id.to_string());
    let mut sections = Vec::new();
    sections.extend(how(id, None, lang));
    const PROBE: &[&str] = &[
        "ssh.pq-kex",
        "ssh.no-pq-kex",
        "ssh.pq-kex-sntrup-only",
        "ssh.legacy-algorithm",
        "ssh.host-key",
        "ssh.terrapin",
    ];
    let source = if id.starts_with("net.") {
        "sniff"
    } else if id.starts_with("bin.") {
        "binaries"
    } else if id.starts_with("tls.") || PROBE.contains(&id) {
        "probe"
    } else if ["cert.", "key.", "keystore.", "cms."]
        .iter()
        .any(|p| id.starts_with(p))
    {
        "keys"
    } else if id.starts_with("dep.") {
        "deps"
    } else {
        "config"
    };
    sections.push(suppress(
        id,
        matches!(source, "sniff" | "binaries" | "probe"),
        lang,
    ));
    Explanation {
        kind: "rule",
        id: id.to_string(),
        title,
        facts: vec![fact(lang, "scanner", source)],
        sections,
        fix: fix_section(id, opts, lang),
    }
}

fn finding(f: &Finding, rules: &RuleSet, opts: &FixOptions, lang: Lang) -> Explanation {
    let mut facts = vec![fact(lang, "rule", f.rule_id.clone())];
    let loc = match (&f.location.path, f.location.line, &f.location.endpoint) {
        (Some(p), Some(l), _) => Some(format!("{p}:{l}")),
        (Some(p), None, _) => Some(p.clone()),
        (None, _, Some(e)) => Some(e.clone()),
        _ => None,
    };
    if let Some(l) = &loc {
        facts.push(fact(lang, "location", l.clone()));
    }
    facts.push(fact(lang, "algorithm", f.algorithm.name.clone()));
    facts.push(fact(lang, "primitive", f.primitive.as_str()));
    facts.push(fact(lang, "operation", f.operation.as_str()));
    facts.push(fact(lang, "status", status_text(f.status, lang)));
    facts.push(fact(
        lang,
        "severity",
        format!("{} ({}/100)", f.severity.as_str(), f.score),
    ));
    if let Some(d) = &f.deadline {
        facts.push(fact(lang, "deadline", d.clone()));
    }
    if let Some(s) = &f.suppressed {
        facts.push(fact(lang, "suppressed", s.clone()));
    }
    let mut sections = Vec::new();
    if let Some(s) = &f.location.snippet {
        sections.push(Section {
            heading: t(lang, "explain.what"),
            lines: vec![format!("`{}`", s.replace('`', "'"))],
        });
    }
    sections.push(why(f.status, f.primitive, f.operation, lang));
    let mut how_lines = Vec::new();
    if let Some(g) = lookup(lang, &format!("explain.guide.{}", f.rule_id)) {
        how_lines.push(g);
    }
    if let Some(g) = fix::manual_guidance(&f.rule_id, lang)
        && !how_lines.contains(&g)
    {
        how_lines.push(g);
    }
    if let Some(r) = &f.replacement {
        how_lines.push(format!("{}: {r}", t(lang, "explain.replacement")));
    }
    if let Some(r) = &f.remediation {
        how_lines.push(r.clone());
    }
    if fix::is_fixable(&f.rule_id)
        && let Some(p) = &f.location.path
    {
        how_lines.push(tf(
            lang,
            "explain.fix_cmd",
            &[("path", p), ("rule", &f.rule_id)],
        ));
    }
    if !how_lines.is_empty() {
        sections.push(Section {
            heading: t(lang, "explain.how"),
            lines: how_lines,
        });
    }
    sections.push(suppress(&f.rule_id, f.location.line.is_none(), lang));
    let _ = rules;
    Explanation {
        kind: "finding",
        id: f.id.clone(),
        title: f.title.clone(),
        facts,
        sections,
        fix: fix_section(&f.rule_id, opts, lang),
    }
}

fn algorithm(a: &Algorithm, lang: Lang) -> Explanation {
    let mut facts = vec![
        fact(lang, "family", a.family.clone()),
        fact(lang, "status", status_text(a.status, lang)),
        fact(lang, "primitive", a.primitives.join(", ")),
    ];
    let mut aliases: Vec<&str> = Vec::new();
    for al in &a.aliases {
        // `ml-kem-768@768`: the part after `@` is the parameter it implies.
        let name = al.split('@').next().unwrap_or(al);
        if name != a.id && !aliases.contains(&name) {
            aliases.push(name);
        }
    }
    if !aliases.is_empty() {
        aliases.truncate(10);
        facts.push(fact(lang, "aliases", aliases.join(", ")));
    }
    let mut sections = Vec::new();
    let summary = a.summary.get(lang);
    if !summary.is_empty() {
        sections.push(Section {
            heading: t(lang, "explain.about"),
            lines: vec![summary.to_string()],
        });
    }
    sections.push(why(a.status, a.default_primitive(), Operation::Usage, lang));
    sections.extend(how("", Some(a), lang));
    Explanation {
        kind: "algorithm",
        id: a.id.clone(),
        title: a.name.clone(),
        facts,
        sections,
        fix: None,
    }
}

// ------------------------------------------------------------------------------ rendering

pub fn render_text(e: &Explanation, lang: Lang, color: bool) -> String {
    use crate::report::console::terminal_safe as safe;
    let paint = |code: &str, s: &str| {
        if color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    };
    let mut o = String::new();
    let _ = writeln!(o, "{}", paint("1", &e.id));
    let _ = writeln!(o, "{}\n", safe(&e.title));
    let width = e
        .facts
        .iter()
        .map(|(k, _)| k.chars().count())
        .max()
        .unwrap_or(0);
    for (k, v) in &e.facts {
        let pad = width - k.chars().count();
        let _ = writeln!(o, "  {}{}  {}", paint("2", k), " ".repeat(pad), safe(v));
    }
    for s in &e.sections {
        let _ = writeln!(o, "\n{}", paint("1", &s.heading));
        for l in &s.lines {
            let _ = writeln!(o, "  {}", safe(l));
        }
    }
    if let Some(f) = &e.fix {
        let _ = writeln!(o, "\n{}", paint("1", &t(lang, "explain.auto")));
        let _ = writeln!(o, "  {} — {}", f.file, safe(&f.summary));
        for l in f.before.lines() {
            let _ = writeln!(o, "  {}", paint("31", &format!("- {}", safe(l))));
        }
        for l in f.after.lines() {
            let _ = writeln!(o, "  {}", paint("32", &format!("+ {}", safe(l))));
        }
        for r in &f.requires {
            let _ = writeln!(o, "  {}: {}", t(lang, "fix.requires"), safe(r));
        }
        if let Some(v) = &f.validate {
            let _ = writeln!(o, "  {}: {}", t(lang, "fix.validate"), safe(v));
        }
    }
    o
}

pub fn render_markdown(e: &Explanation, lang: Lang, level: usize) -> String {
    use crate::report::markdown::{cell, code};
    let h = "#".repeat(level);
    let mut o = String::new();
    let _ = writeln!(o, "{h} {}\n", code(&e.id));
    let _ = writeln!(o, "{}\n", cell(&e.title));
    if !e.facts.is_empty() {
        o.push_str("| | |\n|---|---|\n");
        for (k, v) in &e.facts {
            let _ = writeln!(o, "| {} | {} |", cell(k), cell(v));
        }
        o.push('\n');
    }
    for s in &e.sections {
        let _ = writeln!(o, "**{}**\n", cell(&s.heading));
        for l in &s.lines {
            let _ = writeln!(o, "{}\n", l.replace('\n', " "));
        }
    }
    if let Some(f) = &e.fix {
        let _ = writeln!(
            o,
            "**{}** — {}\n\n```diff",
            t(lang, "explain.auto"),
            cell(&f.summary)
        );
        for l in f.before.lines() {
            let _ = writeln!(o, "-{l}");
        }
        for l in f.after.lines() {
            let _ = writeln!(o, "+{l}");
        }
        o.push_str("```\n\n");
        for r in &f.requires {
            let _ = writeln!(o, "- {}: {}", t(lang, "fix.requires"), cell(r));
        }
        if let Some(v) = &f.validate {
            let _ = writeln!(o, "- {}: {}", t(lang, "fix.validate"), code(v));
        }
        if !f.requires.is_empty() || f.validate.is_some() {
            o.push('\n');
        }
    }
    o
}

/// Explanations of every pack rule and built-in rule.
pub fn all(rules: &RuleSet, opts: &FixOptions, lang: Lang) -> Vec<Explanation> {
    rules
        .rules
        .iter()
        .map(|r| rule(r, opts, lang))
        .chain(BUILTIN_RULES.iter().map(|id| builtin(id, opts, lang)))
        .collect()
}

/// Markdown reference of every rule, grouped by pack.
pub fn reference(rules: &RuleSet, opts: &FixOptions, lang: Lang) -> String {
    let mut o = format!(
        "# {}\n\n{}\n\n",
        t(lang, "explain.reference_title"),
        t(lang, "explain.reference_intro")
    );
    let mut packs: BTreeMap<&str, Vec<&Rule>> = BTreeMap::new();
    for r in &rules.rules {
        packs.entry(r.pack.as_str()).or_default().push(r);
    }
    let _ = writeln!(
        o,
        "{}\n",
        packs
            .iter()
            .map(|(p, rs)| format!("[{p}](#pack-{p}) ({})", rs.len()))
            .chain(std::iter::once(format!(
                "[{}](#built-in) ({})",
                t(lang, "explain.builtin"),
                BUILTIN_RULES.len()
            )))
            .collect::<Vec<_>>()
            .join(" · ")
    );
    for (p, rs) in &packs {
        let _ = writeln!(o, "<a id=\"pack-{p}\"></a>\n## {p}\n");
        for r in rs {
            o.push_str(&render_markdown(&rule(r, opts, lang), lang, 3));
        }
    }
    let _ = writeln!(
        o,
        "<a id=\"built-in\"></a>\n## {}\n",
        t(lang, "explain.builtin")
    );
    for id in BUILTIN_RULES {
        o.push_str(&render_markdown(&builtin(id, opts, lang), lang, 3));
    }
    // Each section ends with a blank line; the document ends with one newline.
    o.truncate(o.trim_end().len());
    o.push('\n');
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn rules() -> RuleSet {
        RuleSet::load(&[] as &[PathBuf]).unwrap()
    }

    #[test]
    fn rules_findings_and_algorithms_are_explained() {
        let rs = rules();
        let o = FixOptions::default();
        let e = explain("conf.nginx.ecdh-curve", &rs, None, &o, Lang::En).unwrap();
        assert_eq!(e.kind, "rule");
        let f = e.fix.as_ref().expect("nginx groups are fixable");
        assert!(f.after.contains("X25519MLKEM768:X25519"), "{}", f.after);
        assert_eq!(f.validate.as_deref(), Some("nginx -t"));
        let text = render_text(&e, Lang::En, false);
        assert!(text.contains("Harvest now, decrypt later"), "{text}");
        assert!(text.contains("pqtools:ignore[conf.nginx.ecdh-curve]"));

        // Built-in probe rule with curated guidance.
        let e = explain("tls.pq-first-flight-failed", &rs, None, &o, Lang::Tr).unwrap();
        assert!(
            e.sections
                .iter()
                .any(|s| s.lines.iter().any(|l| l.contains("ClientHello")))
        );

        // Algorithms by name or alias.
        let e = explain("RSA", &rs, None, &o, Lang::En).unwrap();
        assert_eq!(e.kind, "algorithm");
        assert_eq!(e.id, "rsa");

        // Unknown ids suggest similar rules.
        let err = explain("nginx", &rs, None, &o, Lang::En).unwrap_err();
        assert!(err.contains("conf.nginx.ecdh-curve"), "{err}");
        let err = explain("deadbeef12", &rs, None, &o, Lang::En).unwrap_err();
        assert!(err.contains("--report"), "{err}");
    }

    #[test]
    fn every_builtin_rule_has_a_title_and_the_reference_covers_all_rules() {
        let rs = rules();
        for id in BUILTIN_RULES {
            for lang in [Lang::En, Lang::Tr] {
                assert!(
                    lookup(lang, &format!("rule.{id}")).is_some(),
                    "rule.{id} has no {lang} title"
                );
            }
        }
        let md = reference(&rs, &FixOptions::default(), Lang::En);
        for r in &rs.rules {
            assert!(md.contains(&format!("### `{}`", r.id)), "{} missing", r.id);
        }
        assert!(md.contains("```diff\n-    ssl_ecdh_curve X25519:prime256v1;"));
    }
}
