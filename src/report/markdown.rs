//! Markdown report (pull-request comments, wikis, GitHub job summaries).

use crate::i18n::{Lang, t};
use crate::kb::{landscape, profiles};
use crate::model::ScanReport;
use std::fmt::Write;

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

pub const MAX_ROWS: usize = 100;

pub fn render(r: &ScanReport, lang: Lang) -> String {
    let s = &r.summary;
    let mut o = String::new();
    let _ = writeln!(o, "# {}\n", t(lang, "report.title"));
    let profile = profiles::get(&r.scan.profile);
    let _ = writeln!(
        o,
        "**{}: {}/100 — {} {}** · {}: {} · {}: {}\n",
        t(lang, "report.readiness"),
        s.readiness_score,
        t(lang, "report.grade"),
        s.grade,
        t(lang, "report.profile"),
        profile.map(|p| p.name).unwrap_or(&r.scan.profile),
        t(lang, "report.generated"),
        r.scan.finished_at
    );
    let _ = writeln!(o, "| {} | |\n|---|---|", t(lang, "report.summary"));
    let _ = writeln!(
        o,
        "| {} | {} ({} {}) |",
        t(lang, "report.findings"),
        s.total_findings - s.suppressed,
        s.suppressed,
        t(lang, "report.suppressed")
    );
    for sev in ["critical", "high", "medium", "low"] {
        if let Some(n) = s.by_severity.get(sev) {
            let _ = writeln!(o, "| {} | {} |", t(lang, &format!("severity.{sev}")), n);
        }
    }
    let _ = writeln!(o, "| {} | {} |", t(lang, "report.hndl"), s.hndl_exposed);
    if let Some(d) = &s.next_deadline {
        let _ = writeln!(o, "| {} | {} |", t(lang, "report.next_deadline"), d);
    }
    let _ = writeln!(
        o,
        "| {} | {} |",
        t(lang, "report.files"),
        r.scan.files_scanned
    );
    let _ = writeln!(
        o,
        "\n## {}\n\n| | {} | |\n|---|---:|---|",
        t(lang, "report.dimensions"),
        t(lang, "report.score")
    );
    for d in &s.dimensions {
        let sc = d.score.map(|x| x.to_string()).unwrap_or_else(|| "—".into());
        let _ = writeln!(
            o,
            "| {} | {} | {}/{} |",
            t(lang, &format!("dimension.{}", d.id)),
            sc,
            d.ready,
            d.total
        );
    }
    let actionable: Vec<_> = r
        .active_findings()
        .filter(|f| f.status.needs_action())
        .collect();
    let _ = writeln!(o, "\n## {}\n", t(lang, "report.findings"));
    if actionable.is_empty() {
        let _ = writeln!(o, "{}", t(lang, "report.no_findings"));
    } else {
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} | {} |\n|---|---:|---|---|---|---|",
            t(lang, "report.severity"),
            t(lang, "report.score"),
            t(lang, "report.algorithm"),
            t(lang, "report.location"),
            t(lang, "report.replacement"),
            t(lang, "report.deadline")
        );
        for f in actionable.iter().take(MAX_ROWS) {
            let loc = match (&f.location.path, f.location.line) {
                (Some(p), Some(l)) => format!("`{p}:{l}`"),
                _ => format!("`{}`", f.location.display()),
            };
            let _ = writeln!(
                o,
                "| {} | {} | {}<br><sub>{}</sub> | {} | {} | {} |",
                t(lang, &format!("severity.{}", f.severity.as_str())),
                f.score,
                cell(&f.algorithm.name),
                cell(&f.title),
                loc,
                cell(f.replacement.as_deref().unwrap_or("")),
                f.deadline.as_deref().unwrap_or("")
            );
        }
        if actionable.len() > MAX_ROWS {
            let _ = writeln!(
                o,
                "\n_{}_",
                crate::i18n::tf(
                    lang,
                    "report.more",
                    &[("n", &(actionable.len() - MAX_ROWS).to_string())]
                )
            );
        }
    }
    if !r.endpoints.is_empty() {
        let _ = writeln!(
            o,
            "\n## {}\n\n| Endpoint | | {} | Group |\n|---|---|---|---|",
            t(lang, "report.endpoints"),
            t(lang, "report.pq_ready")
        );
        for e in &r.endpoints {
            let _ = writeln!(
                o,
                "| `{}:{}` | {} | {} | {} |",
                e.host,
                e.port,
                e.protocol,
                if e.pq_ready {
                    format!("✅ {}", t(lang, "report.yes"))
                } else {
                    format!("❌ {}", t(lang, "report.no"))
                },
                cell(
                    e.negotiated_group
                        .as_deref()
                        .or(e.error.as_deref())
                        .unwrap_or("")
                )
            );
        }
    }
    if let Some(p) = profile {
        let _ = writeln!(o, "\n## {} — {}\n", t(lang, "report.milestones"), p.name);
        for m in p.milestones {
            let _ = writeln!(
                o,
                "- **{}** — {}",
                m.date,
                if lang == Lang::Tr { m.tr } else { m.en }
            );
        }
        let note = p.note(lang);
        if !note.is_empty() {
            let _ = writeln!(o, "\n> {note}");
        }
    }
    let _ = writeln!(o, "\n## {}\n", t(lang, "report.landscape"));
    for e in landscape::events().iter().take(5) {
        let _ = writeln!(
            o,
            "- **{}** — [{}]({}): {}",
            e.date,
            e.title.get(lang),
            e.source,
            e.impact.get(lang)
        );
    }
    let _ = writeln!(
        o,
        "\n<sub>pqtools {} · {}</sub>",
        r.tool.version,
        t(lang, "report.disclaimer")
    );
    o
}
