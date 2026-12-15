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

/// Replaces characters that a terminal would interpret: C0/C1 control codes
/// (ANSI escape sequences, carriage returns) and bidirectional overrides.
/// File names, certificate subjects and probed server banners are
/// attacker-controlled and must not be able to rewrite the terminal.
pub fn terminal_safe(s: &str) -> std::borrow::Cow<'_, str> {
    let bad = |c: char| {
        (c.is_control() && c != '\n' && c != '\t')
            || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
    };
    if s.chars().any(bad) {
        std::borrow::Cow::Owned(
            s.chars()
                .map(|c| if bad(c) { '\u{FFFD}' } else { c })
                .collect(),
        )
    } else {
        std::borrow::Cow::Borrowed(s)
    }
}

pub fn render(r: &ScanReport, lang: Lang, color: bool) -> String {
    let st = Style::new(color);
    let s = &r.summary;
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{}",
        st.bold(&format!(
            "pqtools {} — {}",
            terminal_safe(&r.tool.version),
            t(lang, "report.title")
        ))
    );
    let profile = crate::kb::profiles::get(&r.scan.profile)
        .map(|p| p.name)
        .unwrap_or(&r.scan.profile);
    let _ = writeln!(
        o,
        "{}: {}",
        t(lang, "report.profile"),
        terminal_safe(profile)
    );
    if !r.scan.targets.is_empty() {
        let targets: Vec<_> = r.scan.targets.iter().map(|t| terminal_safe(t)).collect();
        let _ = writeln!(
            o,
            "{}: {}  ·  {}: {}  ·  {}: {} ms",
            t(lang, "report.targets"),
            targets.join(", "),
            t(lang, "report.files"),
            r.scan.files_scanned,
            t(lang, "report.duration"),
            r.scan.duration_ms
        );
    }
    if let Some(c) = &r.scan.changed_since {
        let _ = writeln!(
            o,
            "{}: {}",
            t(lang, "report.changed_since"),
            terminal_safe(c)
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
        st.grade(&terminal_safe(&s.grade))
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
        let _ = writeln!(
            o,
            "  {}: {}",
            t(lang, "report.next_deadline"),
            st.bold(&terminal_safe(d))
        );
    }
    if s.hndl_exposed > 0 {
        let e = crate::exposure::analyse(r, Default::default(), lang);
        if e.harvest_findings > 0 {
            let _ = writeln!(
                o,
                "  {}: {}  {}",
                t(lang, "exposure.title"),
                crate::exposure::headline(&e, lang),
                st.dim("(pqtools exposure)")
            );
        }
    }
    if !s.by_algorithm.is_empty() {
        let mut algs: Vec<_> = s.by_algorithm.iter().collect();
        algs.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let list: Vec<String> = algs
            .iter()
            .take(8)
            .map(|(a, n)| format!("{} ×{n}", terminal_safe(a)))
            .collect();
        let _ = writeln!(
            o,
            "  {}: {}",
            t(lang, "report.by_algorithm"),
            list.join(", ")
        );
    }
    if !s.by_owner.is_empty() {
        let hot_label = t(lang, "report.critical_high").to_lowercase();
        let list: Vec<String> = s
            .by_owner
            .iter()
            .take(6)
            .map(|l| {
                let name = terminal_safe(&super::owner_name(l, lang)).into_owned();
                let hot = l.critical + l.high;
                if hot > 0 {
                    format!(
                        "{name} ×{} ({})",
                        l.findings,
                        st.sev(Severity::High, &format!("{hot} {hot_label}"))
                    )
                } else {
                    format!("{name} ×{}", l.findings)
                }
            })
            .collect();
        let more = s.by_owner.len().saturating_sub(6);
        let _ = writeln!(
            o,
            "  {}: {}{}",
            t(lang, "report.owners"),
            list.join(" · "),
            if more > 0 {
                format!(" · +{more}")
            } else {
                String::new()
            }
        );
    }
    let _ = writeln!(o);
    traffic(&mut o, r, &st, lang);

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
                terminal_safe(&f.title)
            );
            let mut meta = vec![terminal_safe(&f.location.display()).into_owned()];
            meta.push(t(lang, &format!("status.{}", f.status.as_str())));
            if f.hndl {
                meta.push("HNDL".into());
            }
            if let Some(d) = &f.deadline {
                meta.push(format!(
                    "{} {}",
                    t(lang, "report.deadline"),
                    terminal_safe(d)
                ));
            }
            if let Some(w) = f.context.get(crate::owners::CONTEXT_KEY) {
                meta.push(terminal_safe(w).into_owned());
            }
            let _ = writeln!(o, "               {}", st.dim(&meta.join("  ·  ")));
            if let Some(rep) = &f.replacement {
                let _ = writeln!(o, "               → {}", terminal_safe(rep));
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
                st.dim(&terminal_safe(e.error.as_deref().unwrap_or("unreachable")))
            } else if e.pq_ready {
                st.sev(
                    Severity::Info,
                    &format!(
                        "✔ {}",
                        terminal_safe(e.negotiated_group.as_deref().unwrap_or("PQ"))
                    ),
                )
            } else {
                st.sev(
                    Severity::High,
                    &format!(
                        "✘ {}",
                        terminal_safe(e.negotiated_group.as_deref().unwrap_or("classical"))
                    ),
                )
            };
            let flight = match (e.hybrid_first_flight, e.client_hello_bytes) {
                (Some(true), Some(n)) if e.pq_verified == Some(true) => st.dim(&format!(
                    " · {} ✔ {n} B · {} ✔",
                    t(lang, "report.first_flight"),
                    t(lang, "report.pq_verified")
                )),
                (Some(true), Some(n)) => {
                    st.dim(&format!(" · {} ✔ {n} B", t(lang, "report.first_flight")))
                }
                (Some(false), _) => st.sev(
                    Severity::High,
                    &format!(" · {} ✘", t(lang, "report.first_flight")),
                ),
                _ => String::new(),
            };
            let share = match &e.traffic {
                Some(x) => st.dim(&format!(
                    " · {}",
                    tf(
                        lang,
                        "report.traffic_endpoint_share",
                        &[
                            (
                                "pct",
                                &tf(
                                    lang,
                                    "report.pct",
                                    &[(
                                        "n",
                                        &crate::sniff::percent(x.pq_sessions, x.sessions)
                                            .to_string()
                                    )]
                                )
                            ),
                            ("n", &x.sessions.to_string()),
                        ]
                    )
                )),
                None => String::new(),
            };
            let name = match e.traffic.as_ref().and_then(|x| x.server_names.first()) {
                Some(sni) => format!(
                    "{}:{} ({})",
                    terminal_safe(&e.host),
                    e.port,
                    terminal_safe(sni)
                ),
                None => format!("{}:{}", terminal_safe(&e.host), e.port),
            };
            let _ = writeln!(
                o,
                "  {:<36} {:<4} {}{}{}",
                name,
                terminal_safe(&e.protocol),
                status,
                flight,
                share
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
            let _ = writeln!(
                o,
                "  {}: {}",
                terminal_safe(&i.target),
                st.dim(&terminal_safe(&i.message))
            );
        }
    }
    o
}

/// The captured-traffic summary of `pqtools sniff`.
fn traffic(o: &mut String, r: &ScanReport, st: &Style, lang: Lang) {
    let (Some(tr), Some(v)) = (&r.traffic, crate::sniff::TrafficView::of(r)) else {
        return;
    };
    use crate::sniff::human_bytes;
    let _ = writeln!(
        o,
        "{}  {}",
        st.bold(&t(lang, "report.traffic")),
        st.dim(&terminal_safe(&super::traffic_meta(tr, lang)))
    );
    let pq = t(lang, "report.traffic_pq");
    let pct = |n: u64| tf(lang, "report.pct", &[("n", &n.to_string())]);
    let _ = writeln!(
        o,
        "  {:<10} {}  {} · {} {pq}",
        t(lang, "report.traffic_sessions"),
        bar(v.pq_sessions_pct as u8, 20),
        tr.sessions,
        pct(v.pq_sessions_pct)
    );
    if v.has_bytes {
        let _ = writeln!(
            o,
            "  {:<10} {}  {} · {} {pq}",
            t(lang, "report.traffic_bytes"),
            bar(v.pq_bytes_pct as u8, 20),
            human_bytes(tr.bytes, lang),
            pct(v.pq_bytes_pct)
        );
    }
    let harvest = if v.has_bytes {
        tf(
            lang,
            "report.traffic_harvest_value",
            &[
                ("bytes", &human_bytes(tr.harvestable_bytes, lang)),
                ("sessions", &tr.classical_sessions.to_string()),
            ],
        )
    } else {
        format!(
            "{} ({})",
            tr.classical_sessions,
            t(lang, "report.traffic_no_bytes")
        )
    };
    let sev = if tr.classical_sessions > 0 {
        Severity::High
    } else {
        Severity::Info
    };
    let _ = writeln!(
        o,
        "  {}: {}",
        t(lang, "report.traffic_harvest"),
        st.sev(sev, &harvest)
    );
    for (key, n) in [
        ("report.traffic_server_declined", tr.server_declined),
        ("report.traffic_client_no_pq", tr.client_no_pq),
        ("report.traffic_cause_unknown", v.cause_unknown),
        ("report.traffic_outcome_unknown", tr.unknown_sessions),
    ] {
        if n > 0 {
            let _ = writeln!(o, "    {:<52} {n:>7}", t(lang, key));
        }
    }
    let notes: Vec<String> = [
        ("report.traffic_legacy", tr.legacy_tls),
        ("report.traffic_static_rsa", tr.static_rsa),
        ("report.traffic_draft", tr.draft_sessions),
    ]
    .iter()
    .filter(|(_, n)| *n > 0)
    .map(|(k, n)| format!("{}: {n}", t(lang, k)))
    .collect();
    if !notes.is_empty() {
        let _ = writeln!(o, "    {}", st.dim(&notes.join(" · ")));
    }
    if v.servers_to_fix > 0 {
        let _ = writeln!(
            o,
            "  → {}",
            st.bold(&tf(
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
    if !tr.by_protocol.is_empty() {
        let list: Vec<String> = super::protocols_in_order(tr)
            .into_iter()
            .map(|(p, c)| {
                format!(
                    "{} {} ({} {pq})",
                    terminal_safe(&super::protocol_label(p)),
                    c.sessions,
                    pct(crate::sniff::percent(c.pq_sessions, c.sessions))
                )
            })
            .collect();
        let _ = writeln!(
            o,
            "  {}: {}",
            t(lang, "report.traffic_by_protocol"),
            list.join(" · ")
        );
    }
    if !tr.key_exchange.is_empty() {
        let mut k: Vec<(&String, &u64)> = tr.key_exchange.iter().collect();
        k.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let list: Vec<String> = k
            .iter()
            .take(6)
            .map(|(n, c)| format!("{} ×{c}", terminal_safe(n)))
            .collect();
        let _ = writeln!(
            o,
            "  {}: {}",
            t(lang, "report.traffic_kex"),
            list.join(", ")
        );
    }
    if !tr.top_exposed.is_empty() {
        let _ = writeln!(o, "  {}:", t(lang, "report.traffic_top"));
        for e in &tr.top_exposed {
            let name = match &e.server_name {
                Some(n) => format!("{} ({})", terminal_safe(&e.endpoint), terminal_safe(n)),
                None => terminal_safe(&e.endpoint).into_owned(),
            };
            let bytes = if v.has_bytes {
                human_bytes(e.harvestable_bytes, lang)
            } else {
                "—".into()
            };
            let _ = writeln!(
                o,
                "    {:<44} {:<4} {:>10}  {}",
                name,
                terminal_safe(&e.protocol),
                bytes,
                st.dim(&tf(
                    lang,
                    "report.traffic_classical_n",
                    &[("n", &e.sessions.to_string())]
                ))
            );
        }
    }
    if tr.other_bytes > 0 {
        let _ = writeln!(
            o,
            "  {}",
            st.dim(&format!(
                "{}: {}",
                t(lang, "report.traffic_other"),
                human_bytes(tr.other_bytes, lang)
            ))
        );
    }
    let _ = writeln!(o);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_escapes_from_scanned_data_are_neutralised() {
        assert_eq!(terminal_safe("src/a.py"), "src/a.py");
        assert_eq!(
            terminal_safe("esc\u{1b}[31mRED.py"),
            "esc\u{FFFD}[31mRED.py"
        );
        assert_eq!(terminal_safe("a\rb\u{202E}c"), "a\u{FFFD}b\u{FFFD}c");
        let mut r = ScanReport::new();
        let mut d = crate::scan::finding::Draft::new(
            "t",
            crate::model::Category::Certificate,
            crate::kb::kb().algorithm_ref("rsa", None, Some(2048)),
            crate::model::Operation::Certificate,
        );
        d.title = Some("Certificate CN=\u{1b}]0;pwned\u{7} is RSA".into());
        d.location.path = Some("x\u{1b}[2J.py".into());
        d.location.line = Some(1);
        r.findings.push(crate::scan::finding::finish(d, Lang::En));
        crate::risk::Engine::new(crate::config::Config::default(), Lang::En)
            .unwrap()
            .assess(&mut r);
        let out = render(&r, Lang::En, false);
        assert!(!out.contains('\u{1b}') && !out.contains('\u{7}'), "{out}");
    }
}
