//! Human-readable terminal output.

use crate::i18n::{Lang, t, tf};
use crate::model::{ScanReport, Severity};
use std::fmt::Write;

pub struct Style {
    on: bool,
}

impl Style {
    pub fn new(on: bool) -> Self {
        Style { on }
    }
    fn paint(&self, code: &str, s: &str) -> String {
        if self.on {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    pub fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }
    pub fn sev(&self, sev: Severity, s: &str) -> String {
        let code = match sev {
            Severity::Critical => "1;31",
            Severity::High => "31",
            Severity::Medium => "33",
            Severity::Low => "36",
            Severity::Info => "32",
        };
        self.paint(code, s)
    }
    pub fn grade(&self, g: &str) -> String {
        let code = match g {
            "A" | "B" => "1;32",
            "C" | "D" => "1;33",
            _ => "1;31",
        };
        self.paint(code, g)
    }
}

/// Should color be used for stdout?
pub fn color_enabled(flag: Option<bool>) -> bool {
    use std::io::IsTerminal;
    flag.unwrap_or_else(|| {
        std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
    })
}

fn bar(score: u8, width: usize) -> String {
    let filled = (score as usize * width).div_ceil(100).min(width);
    format!("{}{}", "█".repeat(filled), "░".repeat(width - filled))
}

pub const MAX_ROWS: usize = 25;

pub fn render(r: &ScanReport, lang: Lang, color: bool) -> String {
    let st = Style::new(color);
    let s = &r.summary;
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{}",
        st.bold(&format!(
            "pqtools {} — {}",
            r.tool.version,
            t(lang, "report.title")
        ))
    );
    let profile = crate::kb::profiles::get(&r.scan.profile)
        .map(|p| p.name)
        .unwrap_or(&r.scan.profile);
    let _ = writeln!(o, "{}: {}", t(lang, "report.profile"), profile);
    if !r.scan.targets.is_empty() {
        let _ = writeln!(
            o,
            "{}: {}  ·  {}: {}  ·  {}: {} ms",
            t(lang, "report.targets"),
            r.scan.targets.join(", "),
            t(lang, "report.files"),
            r.scan.files_scanned,
            t(lang, "report.duration"),
            r.scan.duration_ms
        );
    }
    let _ = writeln!(o);
    let _ = writeln!(
        o,
        "  {} {}  {}/100  {} {}",
        st.bold(&t(lang, "report.readiness")),
        bar(s.readiness_score, 20),
        st.bold(&s.readiness_score.to_string()),
        t(lang, "report.grade"),
        st.grade(&s.grade)
    );
    for d in &s.dimensions {
        let label = t(lang, &format!("dimension.{}", d.id));
        match d.score {
            Some(sc) => {
                let _ = writeln!(
                    o,
                    "    {:<22} {} {:>3}  {}",
                    label,
                    bar(sc, 12),
                    sc,
                    st.dim(&format!("({}/{})", d.ready, d.total))
                );
            }
            None => {
                let _ = writeln!(
                    o,
                    "    {:<22} {}",
                    label,
                    st.dim(&t(lang, "report.not_applicable"))
                );
            }
        }
    }
    let active = s.total_findings - s.suppressed;
    let _ = writeln!(o);
    let mut sev_line = Vec::new();
    for sev in [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let n = s.by_severity.get(sev.as_str()).copied().unwrap_or(0);
        if n > 0 {
            sev_line.push(st.sev(
                sev,
                &format!("{} {}", n, t(lang, &format!("severity.{}", sev.as_str()))),
            ));
        }
    }
    let _ = writeln!(
        o,
        "  {}: {} {}{}  {}",
        st.bold(&t(lang, "report.findings")),
        active,
        t(lang, "report.active"),
        if s.suppressed > 0 {
            format!(" (+{} {})", s.suppressed, t(lang, "report.suppressed"))
        } else {
            String::new()
        },
        sev_line.join(" · ")
    );
    if s.hndl_exposed > 0 {
        let _ = writeln!(
            o,
            "  {}: {}",
            t(lang, "report.hndl"),
            st.sev(Severity::High, &s.hndl_exposed.to_string())
        );
    }
    if let Some(d) = &s.next_deadline {
        let _ = writeln!(o, "  {}: {}", t(lang, "report.next_deadline"), st.bold(d));
    }
    if !s.by_algorithm.is_empty() {
        let mut algs: Vec<_> = s.by_algorithm.iter().collect();
        algs.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let list: Vec<String> = algs
            .iter()
            .take(8)
            .map(|(a, n)| format!("{a} ×{n}"))
            .collect();
        let _ = writeln!(
            o,
            "  {}: {}",
            t(lang, "report.by_algorithm"),
            list.join(", ")
        );
    }
    let _ = writeln!(o);

    let actionable: Vec<_> = r
        .active_findings()
        .filter(|f| f.status.needs_action())
        .collect();
    if actionable.is_empty() {
        let _ = writeln!(
            o,
            "  {}",
            st.sev(Severity::Info, &t(lang, "report.no_findings"))
        );
    } else {
        let _ = writeln!(o, "{}", st.bold(&t(lang, "report.top_findings")));
        for f in actionable.iter().take(MAX_ROWS) {
            let sev = format!(
                "{:<8}",
                crate::i18n::upper(lang, &t(lang, &format!("severity.{}", f.severity.as_str())))
            );
            let _ = writeln!(
                o,
                "  {} {:>3}  {}",
                st.sev(f.severity, &sev),
                f.score,
                f.title
            );
            let mut meta = vec![f.location.display()];
            meta.push(t(lang, &format!("status.{}", f.status.as_str())));
            if f.hndl {
                meta.push("HNDL".into());
            }
            if let Some(d) = &f.deadline {
                meta.push(format!("{} {d}", t(lang, "report.deadline")));
            }
            let _ = writeln!(o, "               {}", st.dim(&meta.join("  ·  ")));
            if let Some(rep) = &f.replacement {
                let _ = writeln!(o, "               → {}", rep);
            }
        }
        if actionable.len() > MAX_ROWS {
            let _ = writeln!(
                o,
                "  {}",
                st.dim(&tf(
                    lang,
                    "report.more",
                    &[("n", &(actionable.len() - MAX_ROWS).to_string())]
                ))
            );
        }
    }
    if !r.endpoints.is_empty() {
        let _ = writeln!(o);
        let _ = writeln!(o, "{}", st.bold(&t(lang, "report.endpoints")));
        for e in &r.endpoints {
            let status = if !e.reachable {
                st.dim(e.error.as_deref().unwrap_or("unreachable"))
            } else if e.pq_ready {
                st.sev(
                    Severity::Info,
                    &format!("✔ {}", e.negotiated_group.as_deref().unwrap_or("PQ")),
                )
            } else {
                st.sev(
                    Severity::High,
                    &format!("✘ {}", e.negotiated_group.as_deref().unwrap_or("classical")),
                )
            };
            let _ = writeln!(
                o,
                "  {:<36} {:<4} {}",
                format!("{}:{}", e.host, e.port),
                e.protocol,
                status
            );
        }
    }
    if !r.issues.is_empty() {
        let _ = writeln!(o);
        let _ = writeln!(
            o,
            "{} ({})",
            st.bold(&t(lang, "report.issues")),
            r.issues.len()
        );
        for i in r.issues.iter().take(10) {
            let _ = writeln!(o, "  {}: {}", i.target, st.dim(&i.message));
        }
    }
    o
}
