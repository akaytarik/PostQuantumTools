//! Compare two JSON reports (e.g. main branch vs. pull request) and baselines.

use crate::i18n::{Lang, t};
use crate::model::{Finding, ScanReport};
use serde::Serialize;
use std::collections::HashSet;
use std::fmt::Write;

#[derive(Debug, Clone, Serialize)]
pub struct Diff {
    pub base_score: u8,
    pub head_score: u8,
    pub base_grade: String,
    pub head_grade: String,
    pub new: Vec<Finding>,
    pub fixed: Vec<Finding>,
    pub unchanged: usize,
}

fn actionable(r: &ScanReport) -> impl Iterator<Item = &Finding> {
    r.active_findings().filter(|f| f.status.needs_action())
}

/// Findings are matched by their stable fingerprint id (line-number independent).
pub fn compare(base: &ScanReport, head: &ScanReport) -> Diff {
    let base_ids: HashSet<&str> = actionable(base).map(|f| f.id.as_str()).collect();
    let head_ids: HashSet<&str> = actionable(head).map(|f| f.id.as_str()).collect();
    let new: Vec<Finding> = actionable(head)
        .filter(|f| !base_ids.contains(f.id.as_str()))
        .cloned()
        .collect();
    let fixed: Vec<Finding> = actionable(base)
        .filter(|f| !head_ids.contains(f.id.as_str()))
        .cloned()
        .collect();
    let unchanged = head_ids.intersection(&base_ids).count();
    Diff {
        base_score: base.summary.readiness_score,
        head_score: head.summary.readiness_score,
        base_grade: base.summary.grade.clone(),
        head_grade: head.summary.grade.clone(),
        new,
        fixed,
        unchanged,
    }
}

/// Marks findings already present in `baseline` as suppressed, so only new
/// findings count towards `--fail-on`. Only findings that need action are
/// suppressed: safe and hybrid findings stay visible in the inventory.
/// Returns how many were suppressed.
pub fn apply_baseline(report: &mut ScanReport, baseline: &ScanReport) -> usize {
    let ids: HashSet<&str> = baseline
        .findings
        .iter()
        .filter(|f| f.status.needs_action() || f.suppressed.as_deref() == Some("baseline"))
        .map(|f| f.id.as_str())
        .collect();
    let mut n = 0;
    for f in report.findings.iter_mut() {
        if f.suppressed.is_none() && f.status.needs_action() && ids.contains(f.id.as_str()) {
            f.suppressed = Some("baseline".into());
            n += 1;
        }
    }
    n
}

fn loc(f: &Finding) -> String {
    match (&f.location.path, f.location.line) {
        (Some(p), Some(l)) => format!("{p}:{l}"),
        _ => f.location.display(),
    }
}

fn delta(d: &Diff) -> String {
    let x = d.head_score as i32 - d.base_score as i32;
    format!(
        "{} ({}) → {} ({}), {}{}",
        d.base_score,
        d.base_grade,
        d.head_score,
        d.head_grade,
        if x >= 0 { "+" } else { "" },
        x
    )
}

pub fn render_text(d: &Diff, lang: Lang) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{}: {}", t(lang, "report.readiness"), delta(d));
    let _ = writeln!(
        o,
        "{}: {} · {}: {} · {}: {}\n",
        t(lang, "diff.new"),
        d.new.len(),
        t(lang, "diff.fixed"),
        d.fixed.len(),
        t(lang, "diff.unchanged"),
        d.unchanged
    );
    for (label, list, mark) in [("diff.new", &d.new, "+"), ("diff.fixed", &d.fixed, "-")] {
        if list.is_empty() {
            continue;
        }
        let _ = writeln!(o, "{}:", t(lang, label));
        for f in list {
            let _ = writeln!(
                o,
                "  {mark} {:<8} {:>3}  {}  ({})",
                t(lang, &format!("severity.{}", f.severity.as_str())),
                f.score,
                f.title,
                loc(f)
            );
        }
        o.push('\n');
    }
    o
}

pub fn render_markdown(d: &Diff, lang: Lang) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "### pqtools — {}\n\n**{}:** {}\n\n| {} | {} | {} |\n|---:|---:|---:|\n| {} | {} | {} |\n",
        t(lang, "diff.title"),
        t(lang, "report.readiness"),
        delta(d),
        t(lang, "diff.new"),
        t(lang, "diff.fixed"),
        t(lang, "diff.unchanged"),
        d.new.len(),
        d.fixed.len(),
        d.unchanged
    );
    for (label, list) in [("diff.new", &d.new), ("diff.fixed", &d.fixed)] {
        if list.is_empty() {
            continue;
        }
        let _ = writeln!(
            o,
            "<details{}><summary>{} ({})</summary>\n\n| {} | {} | {} |\n|---|---|---|",
            if label == "diff.new" { " open" } else { "" },
            t(lang, label),
            list.len(),
            t(lang, "report.severity"),
            t(lang, "report.title_col"),
            t(lang, "report.location")
        );
        for f in list.iter().take(100) {
            let _ = writeln!(
                o,
                "| {} | {} | {} |",
                t(lang, &format!("severity.{}", f.severity.as_str())),
                crate::report::markdown::cell(&f.title),
                crate::report::markdown::code(&loc(f))
            );
        }
        o.push_str("\n</details>\n\n");
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::QuantumStatus;

    #[test]
    fn diff_by_id() {
        let mut a = ScanReport::new();
        let mut b = ScanReport::new();
        let mk = |id: &str| {
            let mut f: Finding = serde_json::from_value(serde_json::json!({
                "id": id, "rule_id": "r", "category": "code", "title": id,
                "algorithm": {"id": "rsa", "name": "RSA"}, "primitive": "signature",
                "operation": "sign", "status": "vulnerable", "severity": "high", "score": 70,
                "confidence": "high", "location": {"path": "a.py", "line": 1}
            }))
            .unwrap();
            f.hndl = false;
            f
        };
        a.findings = vec![mk("1"), mk("2")];
        b.findings = vec![mk("2"), mk("3")];
        let d = compare(&a, &b);
        assert_eq!(d.new.len(), 1);
        assert_eq!(d.new[0].id, "3");
        assert_eq!(d.fixed[0].id, "1");
        assert_eq!(d.unchanged, 1);
        assert_eq!(apply_baseline(&mut b, &a), 1);
        assert!(b.findings[0].is_suppressed());

        // Safe findings present in the baseline stay unsuppressed.
        let mut safe = mk("4");
        safe.status = QuantumStatus::Safe;
        a.findings.push(safe.clone());
        let mut c = ScanReport::new();
        c.findings = vec![safe];
        assert_eq!(apply_baseline(&mut c, &a), 0);
        assert!(!c.findings[0].is_suppressed());

        let mut dup = ScanReport::new();
        let mut active = a.findings[0].clone();
        active.suppressed = None;
        dup.findings = vec![active];
        assert_eq!(apply_baseline(&mut dup, &a), 1);
        assert_eq!(apply_baseline(&mut dup, &a), 0);
    }
}
