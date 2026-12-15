//! Migration planner: turns findings into ordered waves of grouped work items.
//!
//! Waves follow the order most national guidance recommends:
//! 1. remove broken cryptography now,
//! 2. upgrade the libraries / runtimes that make PQC possible,
//! 3. move key establishment to hybrid ML-KEM (harvest-now-decrypt-later),
//! 4. migrate signatures and PKI,
//! 5. clean up everything else.

use crate::i18n::{Lang, t, tf};
use crate::model::{Category, Finding, Operation, Primitive, QuantumStatus, ScanReport, Severity};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt::Write;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WaveId {
    Broken,
    Enablers,
    KeyExchange,
    Signatures,
    Hygiene,
}

impl WaveId {
    pub const ALL: [WaveId; 5] = [
        WaveId::Broken,
        WaveId::Enablers,
        WaveId::KeyExchange,
        WaveId::Signatures,
        WaveId::Hygiene,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            WaveId::Broken => "broken",
            WaveId::Enablers => "enablers",
            WaveId::KeyExchange => "key-exchange",
            WaveId::Signatures => "signatures",
            WaveId::Hygiene => "hygiene",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Effort {
    S,
    M,
    L,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkItem {
    pub rule_id: String,
    pub algorithm: String,
    pub category: Category,
    pub replacement: Option<String>,
    pub remediation: Option<String>,
    pub example: String,
    pub findings: usize,
    pub files: usize,
    pub max_score: u8,
    pub severity: Severity,
    pub deadline: Option<String>,
    pub effort: Effort,
    pub locations: Vec<String>,
    pub finding_ids: Vec<String>,
    /// `pqtools fix` can rewrite these findings.
    #[serde(default)]
    pub auto_fix: bool,
    /// CODEOWNERS owners of the files, the one with most findings first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<String>,
    /// How much larger signatures, keys and key shares become.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_impact: Option<crate::sizes::SizeImpact>,
    /// The line found next to its post-quantum equivalent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_example: Option<crate::snippets::CodeExample>,
}

/// Owners of a group of findings, by number of findings (then name).
fn owners_of(fs: &[&Finding]) -> Vec<String> {
    let mut count: BTreeMap<&str, usize> = BTreeMap::new();
    for f in fs {
        for o in crate::owners::of(f) {
            *count.entry(o).or_default() += 1;
        }
    }
    let mut v: Vec<(&str, usize)> = count.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    v.into_iter().map(|(o, _)| o.to_string()).collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct Wave {
    pub id: WaveId,
    pub title: String,
    pub description: String,
    pub due: Option<String>,
    pub items: Vec<WorkItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Plan {
    pub profile: String,
    pub readiness_score: u8,
    pub grade: String,
    pub waves: Vec<Wave>,
    /// Readiness once each wave (and the ones before it) is done.
    pub projection: Vec<Projection>,
}

/// The readiness a report would have once a wave and every wave before it
/// are done: the wave's findings migrated (key establishment to hybrid,
/// everything else to its quantum-safe replacement) and its endpoints ready.
#[derive(Debug, Clone, Serialize)]
pub struct Projection {
    pub wave: WaveId,
    pub readiness_score: u8,
    pub grade: String,
    /// Findings that still need action afterwards.
    pub remaining: usize,
}

/// Marks the planned findings as migrated and computes the readiness after
/// each wave.
fn project(report: &ScanReport, waves: &[Wave]) -> Vec<Projection> {
    use std::collections::HashSet;
    let mut sim = report.clone();
    let mut out = Vec::new();
    for w in waves {
        let done: HashSet<&str> = w
            .items
            .iter()
            .flat_map(|i| i.finding_ids.iter().map(String::as_str))
            .collect();
        for f in sim.findings.iter_mut().filter(|f| {
            (!f.is_suppressed() || f.suppressed.as_deref() == Some("baseline"))
                && done.contains(f.id.as_str())
        }) {
            f.status = if f.primitive.is_key_establishment() || f.hndl {
                QuantumStatus::Hybrid
            } else {
                QuantumStatus::Safe
            };
        }
        // An endpoint is ready once none of its findings needs action.
        let open: HashSet<&str> = sim
            .findings
            .iter()
            .filter(|f| {
                (!f.is_suppressed() || f.suppressed.as_deref() == Some("baseline"))
                    && f.status.needs_action()
            })
            .flat_map(|f| {
                f.asset
                    .as_deref()
                    .into_iter()
                    .chain(f.location.endpoint.as_deref())
            })
            .collect();
        let ready: Vec<bool> = sim
            .endpoints
            .iter()
            .map(|e| {
                let hp = format!("{}:{}", e.host, e.port);
                let bracket_hp = (e.host.contains(':') && !e.host.starts_with('['))
                    .then(|| format!("[{}]:{}", e.host, e.port));
                e.pq_ready
                    || (e.reachable
                        && !open.contains(e.id.as_str())
                        && !open.contains(hp.as_str())
                        && !bracket_hp.as_deref().is_some_and(|k| open.contains(k)))
            })
            .collect();
        for (e, r) in sim.endpoints.iter_mut().zip(ready) {
            e.pq_ready = r;
        }
        let (score, grade, _) = crate::risk::readiness(&sim);
        out.push(Projection {
            wave: w.id,
            readiness_score: score,
            grade: grade.to_string(),
            remaining: sim
                .active_findings()
                .filter(|f| f.status.needs_action())
                .count(),
        });
    }
    out
}

pub const MAX_LOCATIONS: usize = 5;

pub fn wave_of(f: &Finding) -> WaveId {
    if f.status == QuantumStatus::Broken {
        WaveId::Broken
    } else if f.category == Category::Dependency {
        WaveId::Enablers
    } else if f.hndl
        || f.primitive.is_key_establishment()
        || matches!(
            f.operation,
            Operation::KeyAgreement | Operation::Encapsulate | Operation::Decapsulate
        )
    {
        WaveId::KeyExchange
    } else if f.primitive == Primitive::Signature
        || f.operation.is_signature()
        || f.category == Category::Certificate
    {
        WaveId::Signatures
    } else {
        WaveId::Hygiene
    }
}

fn base_effort(c: Category) -> Effort {
    match c {
        Category::Config | Category::Dependency | Category::Network => Effort::S,
        Category::Code | Category::Certificate | Category::Key | Category::Infrastructure => {
            Effort::M
        }
    }
}

fn effort(c: Category, findings: usize, files: usize) -> Effort {
    let e = base_effort(c);
    if files > 10 || findings > 25 {
        match e {
            Effort::S => Effort::M,
            _ => Effort::L,
        }
    } else {
        e
    }
}

fn loc_string(f: &Finding) -> String {
    match (&f.location.path, f.location.line) {
        (Some(p), Some(l)) => format!("{p}:{l}"),
        _ => f.location.display(),
    }
}

pub fn build(report: &ScanReport, lang: Lang) -> Plan {
    let profile = crate::kb::profiles::get(&report.scan.profile)
        .or_else(|| crate::kb::profiles::get("nist"))
        .expect("built-in nist profile");
    let mut groups: BTreeMap<(WaveId, String, String, String), Vec<&Finding>> = BTreeMap::new();
    for f in report.active_findings().filter(|f| f.status.needs_action()) {
        let key = (
            wave_of(f),
            f.rule_id.clone(),
            f.algorithm.name.clone(),
            f.replacement.clone().unwrap_or_default(),
        );
        groups.entry(key).or_default().push(f);
    }
    let mut waves: Vec<Wave> = WaveId::ALL
        .iter()
        .map(|w| Wave {
            id: *w,
            title: t(lang, &format!("plan.wave.{}", w.as_str())),
            description: t(lang, &format!("plan.desc.{}", w.as_str())),
            due: None,
            items: Vec::new(),
        })
        .collect();
    for ((wave, rule_id, algorithm, _), fs) in groups {
        let mut files: Vec<String> = fs
            .iter()
            .map(|f| {
                f.location
                    .path
                    .clone()
                    .or_else(|| f.location.endpoint.clone())
                    .unwrap_or_default()
            })
            .collect();
        files.sort();
        files.dedup();
        let lead = fs.iter().max_by_key(|f| f.score).copied().unwrap_or(fs[0]);
        let deadline = fs.iter().filter_map(|f| f.deadline.clone()).min();
        let auto_fix = crate::fix::is_fixable(&rule_id);
        let size_impact = crate::sizes::impact(lead, &fs, profile, lang);
        // The example's "before" is the highest-scoring finding that has a source line.
        let code_example = fs
            .iter()
            .filter(|f| f.location.snippet.is_some())
            .max_by_key(|f| f.score)
            .and_then(|f| crate::snippets::example(f, profile));
        let item = WorkItem {
            rule_id,
            algorithm,
            category: lead.category,
            replacement: lead.replacement.clone(),
            remediation: lead.remediation.clone(),
            example: lead.title.clone(),
            findings: fs.len(),
            files: files.len(),
            max_score: lead.score,
            severity: lead.severity,
            deadline,
            effort: effort(lead.category, fs.len(), files.len()),
            locations: fs
                .iter()
                .take(MAX_LOCATIONS)
                .map(|f| loc_string(f))
                .collect(),
            finding_ids: fs.iter().map(|f| f.id.clone()).collect(),
            auto_fix,
            owners: owners_of(&fs),
            size_impact,
            code_example,
        };
        let w = &mut waves[WaveId::ALL.iter().position(|x| *x == wave).unwrap_or(4)];
        w.items.push(item);
    }
    for w in &mut waves {
        w.items.sort_by(|a, b| {
            b.max_score
                .cmp(&a.max_score)
                .then(b.findings.cmp(&a.findings))
                .then(a.rule_id.cmp(&b.rule_id))
        });
        w.due = w.items.iter().filter_map(|i| i.deadline.clone()).min();
    }
    waves.retain(|w| !w.items.is_empty());
    let projection = project(report, &waves);
    Plan {
        profile: report.scan.profile.clone(),
        readiness_score: report.summary.readiness_score,
        grade: report.summary.grade.clone(),
        waves,
        projection,
    }
}

fn effort_name(lang: Lang, e: Effort) -> String {
    t(lang, &format!("plan.effort.{e:?}").to_lowercase())
}

pub fn render_text(p: &Plan, lang: Lang) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{} — {}: {}/100 ({})\n",
        t(lang, "report.plan"),
        t(lang, "report.readiness"),
        p.readiness_score,
        p.grade
    );
    if p.waves.is_empty() {
        let _ = writeln!(o, "{}", t(lang, "report.no_findings"));
        return o;
    }
    let _ = writeln!(o, "{}", projection_line(p, lang));
    let fixable: usize = p
        .waves
        .iter()
        .flat_map(|w| &w.items)
        .filter(|i| i.auto_fix)
        .map(|i| i.findings)
        .sum();
    if fixable > 0 {
        let _ = writeln!(
            o,
            "{}",
            tf(lang, "plan.auto_fix_total", &[("n", &fixable.to_string())])
        );
    }
    o.push('\n');
    for (i, w) in p.waves.iter().enumerate() {
        let after = p
            .projection
            .get(i)
            .map(|x| {
                format!(
                    "  → {}",
                    tf(
                        lang,
                        "plan.after",
                        &[
                            ("score", &x.readiness_score.to_string()),
                            ("grade", &x.grade)
                        ]
                    )
                )
            })
            .unwrap_or_default();
        let _ = writeln!(
            o,
            "{}. {}{}{after}",
            i + 1,
            w.title,
            w.due
                .as_deref()
                .map(|d| format!("  ({}: {d})", t(lang, "report.deadline")))
                .unwrap_or_default()
        );
        let _ = writeln!(o, "   {}", w.description);
        for it in &w.items {
            let _ = writeln!(
                o,
                "   - [{}] {} · {}{}{}",
                effort_name(lang, it.effort),
                it.algorithm,
                it.rule_id,
                it.replacement
                    .as_deref()
                    .map(|r| format!(" → {r}"))
                    .unwrap_or_default(),
                if it.auto_fix {
                    format!("  [{}]", t(lang, "plan.auto_fix"))
                } else {
                    String::new()
                }
            );
            let _ = writeln!(
                o,
                "     {}",
                tf(
                    lang,
                    "plan.counts",
                    &[
                        ("findings", &it.findings.to_string()),
                        ("files", &it.files.to_string())
                    ]
                )
            );
            let more = it.findings.saturating_sub(it.locations.len());
            let _ = writeln!(
                o,
                "     {}{}",
                it.locations.join(", "),
                if more > 0 {
                    format!(" (+{more})")
                } else {
                    String::new()
                }
            );
            if !it.owners.is_empty() {
                let _ = writeln!(
                    o,
                    "     {}: {}",
                    t(lang, "plan.owners"),
                    it.owners.join(", ")
                );
            }
            if let Some(s) = &it.size_impact {
                let _ = writeln!(
                    o,
                    "     {}: {}",
                    t(lang, "plan.size_label"),
                    crate::sizes::render(s, lang)
                );
                for w in &s.warnings {
                    let _ = writeln!(o, "       ! {w}");
                }
            }
            if let Some(e) = &it.code_example {
                let _ = writeln!(o, "     {} ({}):", t(lang, "plan.before"), e.language);
                for l in e.before.lines() {
                    let _ = writeln!(o, "       - {l}");
                }
                let _ = writeln!(o, "     {}:", t(lang, "plan.after_code"));
                for l in e.after.lines() {
                    let _ = writeln!(o, "       + {l}");
                }
            }
        }
        o.push('\n');
    }
    o
}

/// `Readiness after each wave: 1 → 22 (F) · 2 → 48 (D) ...`
fn projection_line(p: &Plan, lang: Lang) -> String {
    let steps: Vec<String> = p
        .projection
        .iter()
        .enumerate()
        .map(|(i, x)| format!("{} → {} ({})", i + 1, x.readiness_score, x.grade))
        .collect();
    format!("{}: {}", t(lang, "plan.projection"), steps.join(" · "))
}

pub fn render_markdown(p: &Plan, lang: Lang) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "# {}\n\n**{}: {}/100 — {} {}**\n",
        t(lang, "report.plan"),
        t(lang, "report.readiness"),
        p.readiness_score,
        t(lang, "report.grade"),
        p.grade
    );
    if p.waves.is_empty() {
        let _ = writeln!(o, "{}", t(lang, "report.no_findings"));
        return o;
    }
    let _ = writeln!(
        o,
        "| # | {} | {} | {} | {} |\n|---:|---|---:|---:|---|",
        t(lang, "plan.wave_label"),
        t(lang, "report.findings"),
        t(lang, "plan.readiness_after"),
        t(lang, "plan.remaining")
    );
    for (i, w) in p.waves.iter().enumerate() {
        let n: usize = w.items.iter().map(|it| it.findings).sum();
        if let Some(x) = p.projection.get(i) {
            let _ = writeln!(
                o,
                "| {} | {} | {n} | {}/100 ({}) | {} |",
                i + 1,
                crate::report::markdown::cell(&w.title),
                x.readiness_score,
                x.grade,
                x.remaining
            );
        }
    }
    o.push('\n');
    for (i, w) in p.waves.iter().enumerate() {
        let _ = writeln!(o, "## {}. {}\n", i + 1, w.title);
        let _ = writeln!(o, "{}", w.description);
        if let Some(d) = &w.due {
            let _ = writeln!(o, "\n**{}:** {d}", t(lang, "report.deadline"));
        }
        let _ = writeln!(
            o,
            "\n| {} | {} | {} | {} | {} | {} |\n|---|---|---|---|---:|---|",
            t(lang, "plan.effort_label"),
            t(lang, "report.algorithm"),
            t(lang, "report.rule"),
            t(lang, "report.replacement"),
            t(lang, "report.findings"),
            t(lang, "report.location")
        );
        for it in &w.items {
            let more = it.findings.saturating_sub(it.locations.len());
            let locs: Vec<String> = it
                .locations
                .iter()
                .map(|l| crate::report::markdown::code(l))
                .collect();
            let rule = if it.auto_fix {
                format!("{} ⚙", crate::report::markdown::code(&it.rule_id))
            } else {
                crate::report::markdown::code(&it.rule_id)
            };
            let owners = if it.owners.is_empty() {
                String::new()
            } else {
                format!(
                    "<br><sub>{}: {}</sub>",
                    t(lang, "plan.owners"),
                    crate::report::markdown::cell(&it.owners.join(", "))
                )
            };
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} | {}{}{owners} |",
                effort_name(lang, it.effort),
                crate::report::markdown::cell(&it.algorithm),
                rule,
                crate::report::markdown::cell(it.replacement.as_deref().unwrap_or("")),
                it.findings,
                locs.join("<br>"),
                if more > 0 {
                    format!("<br>+{more}")
                } else {
                    String::new()
                }
            );
        }
        o.push('\n');
        let detailed: Vec<&WorkItem> = w
            .items
            .iter()
            .filter(|it| it.size_impact.is_some() || it.code_example.is_some())
            .collect();
        if !detailed.is_empty() {
            let _ = writeln!(o, "### {}\n", t(lang, "plan.examples"));
            for it in detailed {
                let _ = writeln!(
                    o,
                    "**{}** · {}\n",
                    crate::report::markdown::cell(&it.algorithm),
                    crate::report::markdown::code(&it.rule_id)
                );
                if let Some(s) = &it.size_impact {
                    let _ = writeln!(
                        o,
                        "- {}: {}",
                        t(lang, "plan.size_label"),
                        crate::sizes::render(s, lang)
                    );
                    for warn in &s.warnings {
                        let _ = writeln!(o, "- ⚠ {warn}");
                    }
                    o.push('\n');
                }
                if let Some(e) = &it.code_example {
                    let fence = md_fence_lang(&e.language);
                    let _ = writeln!(
                        o,
                        "{} ({}):\n\n```{fence}\n{}\n```\n\n{}:\n\n```{fence}\n{}\n```\n",
                        t(lang, "plan.before"),
                        e.language,
                        e.before.replace("```", "``\u{200b}`"),
                        t(lang, "plan.after_code"),
                        e.after
                    );
                }
            }
        }
    }
    o
}

/// Info string for a fenced code block.
fn md_fence_lang(l: &str) -> &str {
    match l {
        "nginx" | "apache" | "haproxy" | "openssl" | "sshd" | "postgresql" => "",
        "envoy" => "yaml",
        "shell" => "sh",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmRef, Confidence, Location};

    fn finding(rule: &str, status: QuantumStatus, prim: Primitive, cat: Category) -> Finding {
        Finding {
            id: rule.into(),
            rule_id: rule.into(),
            category: cat,
            title: rule.into(),
            algorithm: AlgorithmRef {
                id: "rsa".into(),
                name: "RSA".into(),
                param: None,
                bits: None,
            },
            primitive: prim,
            operation: Operation::Usage,
            status,
            severity: Severity::High,
            score: 70,
            confidence: Confidence::High,
            hndl: false,
            location: Location::file("a.py", 1, 1),
            context: Default::default(),
            tags: vec![],
            deadline: Some("2030-12-31".into()),
            replacement: None,
            remediation: None,
            asset: None,
            suppressed: None,
        }
    }

    #[test]
    fn waves_are_ordered_and_grouped() {
        let mut r = ScanReport::new();
        r.findings = vec![
            finding(
                "a",
                QuantumStatus::Vulnerable,
                Primitive::Signature,
                Category::Code,
            ),
            finding(
                "a",
                QuantumStatus::Vulnerable,
                Primitive::Signature,
                Category::Code,
            ),
            finding("b", QuantumStatus::Broken, Primitive::Hash, Category::Code),
            finding(
                "c",
                QuantumStatus::Vulnerable,
                Primitive::Kem,
                Category::Config,
            ),
            finding(
                "d",
                QuantumStatus::Vulnerable,
                Primitive::Unknown,
                Category::Dependency,
            ),
            finding("e", QuantumStatus::Safe, Primitive::Kem, Category::Code),
        ];
        let p = build(&r, Lang::En);
        let ids: Vec<WaveId> = p.waves.iter().map(|w| w.id).collect();
        assert_eq!(
            ids,
            vec![
                WaveId::Broken,
                WaveId::Enablers,
                WaveId::KeyExchange,
                WaveId::Signatures
            ]
        );
        assert_eq!(p.waves[3].items[0].findings, 2);
        assert!(render_markdown(&p, Lang::Tr).contains("| O |"));

        // Projected readiness only grows and reaches 100 once every wave is done.
        assert_eq!(p.projection.len(), p.waves.len());
        let scores: Vec<u8> = p.projection.iter().map(|x| x.readiness_score).collect();
        assert!(scores.windows(2).all(|w| w[0] <= w[1]), "{scores:?}");
        assert_eq!(scores.last(), Some(&100));
        assert_eq!(p.projection.last().unwrap().remaining, 0);
        assert!(render_text(&p, Lang::En).contains("Readiness after each wave: 1 → "));

        // Baseline debt is not in the plan, so it keeps the projection below 100.
        let mut debt = finding(
            "z",
            QuantumStatus::Vulnerable,
            Primitive::Kem,
            Category::Code,
        );
        debt.suppressed = Some("baseline".into());
        r.findings.push(debt);
        let p = build(&r, Lang::En);
        assert!(p.projection.last().unwrap().readiness_score < 100);
    }
}
