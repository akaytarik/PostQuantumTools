//! Markdown report (pull-request comments, wikis, GitHub job summaries).

use crate::i18n::{Lang, t};
use crate::kb::{landscape, profiles};
use crate::model::ScanReport;
use std::fmt::Write;

/// Escapes text for a Markdown table cell. Titles can carry certificate
/// subjects, file names and server banners from scanned files and probed
/// hosts, so table delimiters, raw HTML, links and emphasis are neutralised
/// (the output is posted as pull-request comments and job summaries).
pub fn cell(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '|' | '\\' | '`' | '*' | '[' | ']' => {
                o.push('\\');
                o.push(c);
            }
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '&' => o.push_str("&amp;"),
            c if c.is_control() => o.push(' '),
            c => o.push(c),
        }
    }
    o
}

/// Inline code for a table cell that stays one code span whatever it contains
/// (backticks in a path, pipes, control characters).
pub fn code(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .replace('|', "\\|");
    let mut longest = 0;
    let mut run = 0;
    for c in s.chars() {
        run = if c == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest + 1);
    let pad = if s.starts_with('`') || s.ends_with('`') {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{s}{pad}{fence}")
}

pub const MAX_ROWS: usize = 100;

/// The captured-traffic section of `pqtools sniff` reports.
fn traffic(o: &mut String, r: &ScanReport, lang: Lang) {
    use crate::i18n::tf;
    use crate::sniff::{TrafficView, human_bytes, percent};
    let (Some(ts), Some(v)) = (&r.traffic, TrafficView::of(r)) else {
        return;
    };
    let pct = |n: u64| tf(lang, "report.pct", &[("n", &n.to_string())]);
    let _ = writeln!(
        o,
        "\n## {}\n\n{}\n",
        t(lang, "report.traffic"),
        cell(&super::traffic_meta(ts, lang))
    );
    let _ = writeln!(o, "| | |\n|---|---:|");
    let mut rows: Vec<(String, String)> = vec![
        (t(lang, "report.traffic_sessions"), ts.sessions.to_string()),
        (
            t(lang, "report.traffic_pq_sessions"),
            format!("{} ({})", pct(v.pq_sessions_pct), ts.pq_sessions),
        ),
    ];
    if v.has_bytes {
        rows.push((t(lang, "report.traffic_bytes"), human_bytes(ts.bytes, lang)));
        rows.push((t(lang, "report.traffic_pq_bytes"), pct(v.pq_bytes_pct)));
        rows.push((
            t(lang, "report.traffic_harvest"),
            tf(
                lang,
                "report.traffic_harvest_value",
                &[
                    ("bytes", &human_bytes(ts.harvestable_bytes, lang)),
                    ("sessions", &ts.classical_sessions.to_string()),
                ],
            ),
        ));
    }
    for (k, n) in [
        ("report.traffic_server_declined", ts.server_declined),
        ("report.traffic_client_no_pq", ts.client_no_pq),
        ("report.traffic_cause_unknown", v.cause_unknown),
        ("report.traffic_outcome_unknown", ts.unknown_sessions),
        ("report.traffic_legacy", ts.legacy_tls),
        ("report.traffic_static_rsa", ts.static_rsa),
        ("report.traffic_draft", ts.draft_sessions),
    ] {
        if n > 0 {
            rows.push((t(lang, k), n.to_string()));
        }
    }
    for (k, val) in rows {
        let _ = writeln!(o, "| {} | {} |", cell(&k), cell(&val));
    }
    if v.servers_to_fix > 0 {
        let _ = writeln!(
            o,
            "\n**{}**",
            cell(&tf(
                lang,
                "report.traffic_fix_servers",
                &[
                    ("servers", &v.servers_to_fix.to_string()),
                    ("now", &pct(v.pq_sessions_pct)),
                    ("after", &pct(v.pq_pct_after_fix)),
                ]
            ))
        );
    }
    let protocols = super::protocols_in_order(ts);
    if !protocols.is_empty() {
        let _ = writeln!(
            o,
            "\n| {} | {} | {} | {} | {} |\n|---|---:|---:|---:|---:|",
            t(lang, "report.protocol"),
            t(lang, "report.traffic_sessions"),
            t(lang, "report.traffic_pq_sessions"),
            t(lang, "report.traffic_bytes"),
            t(lang, "report.traffic_pq_bytes")
        );
        for (p, c) in protocols {
            let (b, pb) = if v.has_bytes {
                (
                    human_bytes(c.bytes, lang),
                    pct(percent(c.pq_bytes, c.bytes)),
                )
            } else {
                ("—".into(), "—".into())
            };
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} |",
                super::protocol_label(p),
                c.sessions,
                pct(percent(c.pq_sessions, c.sessions)),
                b,
                pb
            );
        }
    }
    if !ts.top_exposed.is_empty() {
        let _ = writeln!(
            o,
            "\n### {}\n\n| {} | {} | {} | {} | {} |\n|---|---|---|---:|---:|",
            t(lang, "report.traffic_top"),
            t(lang, "report.endpoint"),
            t(lang, "report.traffic_server_name"),
            t(lang, "report.protocol"),
            t(lang, "report.traffic_sessions_col"),
            t(lang, "report.traffic_harvest")
        );
        for e in &ts.top_exposed {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} |",
                code(&e.endpoint),
                cell(e.server_name.as_deref().unwrap_or("—")),
                cell(&super::protocol_label(&e.protocol)),
                e.sessions,
                if v.has_bytes {
                    human_bytes(e.harvestable_bytes, lang)
                } else {
                    "—".into()
                }
            );
        }
    }
}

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
        cell(&s.grade),
        t(lang, "report.profile"),
        cell(profile.map(|p| p.name).unwrap_or(&r.scan.profile)),
        t(lang, "report.generated"),
        cell(&super::display_time(&r.scan.finished_at))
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
        let _ = writeln!(o, "| {} | {} |", t(lang, "report.next_deadline"), cell(d));
    }
    let _ = writeln!(
        o,
        "| {} | {} |",
        t(lang, "report.files"),
        r.scan.files_scanned
    );
    if let Some(c) = &r.scan.changed_since {
        let _ = writeln!(o, "| {} | {} |", t(lang, "report.changed_since"), code(c));
    }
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
    if !s.by_owner.is_empty() {
        let _ = writeln!(
            o,
            "\n## {}\n\n| {} | {} | {} | {} | HNDL | {} | {} |\n|---|---:|---:|---:|---:|---:|---|",
            t(lang, "report.owners"),
            t(lang, "report.owner"),
            t(lang, "report.findings"),
            crate::i18n::capitalize(lang, &t(lang, "severity.critical")),
            crate::i18n::capitalize(lang, &t(lang, "severity.high")),
            t(lang, "report.auto_fixable"),
            t(lang, "report.next_deadline")
        );
        for l in &s.by_owner {
            let name = if l.owner.is_empty() {
                format!("_{}_", t(lang, "report.unowned"))
            } else {
                code(&l.owner)
            };
            let _ = writeln!(
                o,
                "| {name} | {} | {} | {} | {} | {} | {} |",
                l.findings,
                l.critical,
                l.high,
                l.hndl,
                l.auto_fix,
                cell(l.next_deadline.as_deref().unwrap_or(""))
            );
        }
    }
    traffic(&mut o, r, lang);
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
            let mut loc = match (&f.location.path, f.location.line) {
                (Some(p), Some(l)) => code(&format!("{p}:{l}")),
                _ => code(&f.location.display()),
            };
            if let Some(w) = f.context.get(crate::owners::CONTEXT_KEY) {
                loc.push_str(&format!("<br><sub>{}</sub>", cell(w)));
            }
            let _ = writeln!(
                o,
                "| {} | {} | {}<br><sub>{}</sub> | {} | {} | {} |",
                t(lang, &format!("severity.{}", f.severity.as_str())),
                f.score,
                cell(&f.algorithm.name),
                cell(&f.title),
                loc,
                cell(f.replacement.as_deref().unwrap_or("")),
                cell(f.deadline.as_deref().unwrap_or(""))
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
            "\n## {}\n\n| {} | | {} | {} |\n|---|---|---|---|",
            t(lang, "report.endpoints"),
            t(lang, "report.endpoint"),
            t(lang, "report.pq_ready"),
            t(lang, "report.group")
        );
        for e in &r.endpoints {
            let endpoint = code(&format!("{}:{}", e.host, e.port));
            let mut ready = if e.pq_ready {
                format!("✅ {}", t(lang, "report.yes"))
            } else {
                format!("❌ {}", t(lang, "report.no"))
            };
            if let Some(ok) = e.hybrid_first_flight {
                let mark = if ok { "✅" } else { "❌" };
                let _ = write!(ready, " ({} {mark}", t(lang, "report.first_flight"));
                if e.pq_verified == Some(true) {
                    let _ = write!(ready, ", {} ✅", t(lang, "report.pq_verified"));
                }
                ready.push(')');
            }
            let group = cell(
                e.negotiated_group
                    .as_deref()
                    .or(e.error.as_deref())
                    .unwrap_or(""),
            );
            let _ = writeln!(
                o,
                "| {endpoint} | {} | {ready} | {group} |",
                cell(&e.protocol)
            );
        }
    }
    if let Some(p) = profile {
        let _ = writeln!(
            o,
            "\n## {} — {}\n",
            t(lang, "report.milestones"),
            cell(p.name)
        );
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
        cell(&r.tool.version),
        t(lang, "report.disclaimer")
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_cannot_break_tables_or_inject_markup() {
        let evil = "CN=x | y](https://evil.example) <img src=x> `a` *b*\nnext";
        let c = cell(evil);
        assert!(!c.contains('\n') && !c.contains("<img"));
        assert!(c.contains("\\|") && c.contains("\\]") && c.contains("\\`"));
        assert_eq!(
            cell("ECDHE-RSA-AES128-GCM-SHA256"),
            "ECDHE-RSA-AES128-GCM-SHA256"
        );
    }

    #[test]
    fn code_spans_survive_backticks_and_pipes() {
        assert_eq!(code("src/a.py:2"), "`src/a.py:2`");
        assert_eq!(code("a`b|c.py:2"), "``a`b\\|c.py:2``");
        assert_eq!(code("`x``"), "``` `x`` ```");
        assert_eq!(code("esc\u{1b}[31m.py"), "`esc [31m.py`");

        let mut r = ScanReport::new();
        r.scan.profile = "nist|custom\nline".into();
        r.summary.grade = "A<script>".into();
        let md = render(&r, Lang::En);
        assert!(md.contains("nist\\|custom line"));
        assert!(md.contains("A&lt;script&gt;"));
    }
}
