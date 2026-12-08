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
    Plan {
        profile: report.scan.profile.clone(),
        readiness_score: report.summary.readiness_score,
        grade: report.summary.grade.clone(),
        waves,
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
    for (i, w) in p.waves.iter().enumerate() {
        let _ = writeln!(
            o,
            "{}. {}{}",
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
                "   - [{}] {} · {}{}",
                effort_name(lang, it.effort),
                it.algorithm,
                it.rule_id,
                it.replacement
                    .as_deref()
                    .map(|r| format!(" → {r}"))
                    .unwrap_or_default()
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
        }
        o.push('\n');
    }
    o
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
            let locs: Vec<String> = it.locations.iter().map(|l| format!("`{l}`")).collect();
            let _ = writeln!(
                o,
                "| {} | {} | `{}` | {} | {} | {}{} |",
                effort_name(lang, it.effort),
                it.algorithm.replace('|', "\\|"),
                it.rule_id,
                it.replacement.as_deref().unwrap_or("").replace('|', "\\|"),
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
    }
    o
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
    }
}
