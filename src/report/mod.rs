//! Report writers.

pub mod cbom;
pub mod console;
pub mod csv;
pub mod html;
pub mod markdown;
pub mod sarif;

use crate::i18n::Lang;
use crate::model::ScanReport;
use anyhow::{Result, bail};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Console,
    Json,
    Cbom,
    Sarif,
    Html,
    Markdown,
    Csv,
}

impl Format {
    pub const NAMES: &'static [&'static str] = &[
        "console", "json", "cbom", "sarif", "html", "markdown", "csv",
    ];

    pub fn parse(s: &str) -> Result<Format> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "console" | "text" | "table" => Format::Console,
            "json" => Format::Json,
            "cbom" | "cyclonedx" | "cdx" => Format::Cbom,
            "sarif" => Format::Sarif,
            "html" => Format::Html,
            "markdown" | "md" => Format::Markdown,
            "csv" => Format::Csv,
            other => bail!(
                "unknown format '{other}' (available: {})",
                Self::NAMES.join(", ")
            ),
        })
    }

    /// Infers the format from an output file name.
    pub fn from_path(p: &Path) -> Option<Format> {
        let name = p.file_name()?.to_string_lossy().to_ascii_lowercase();
        Some(
            if name.ends_with(".cdx.json")
                || name.ends_with(".cbom.json")
                || name.contains("cbom") && name.ends_with(".json")
            {
                Format::Cbom
            } else if name.ends_with(".sarif") || name.ends_with(".sarif.json") {
                Format::Sarif
            } else if name.ends_with(".json") {
                Format::Json
            } else if name.ends_with(".html") || name.ends_with(".htm") {
                Format::Html
            } else if name.ends_with(".md") || name.ends_with(".markdown") {
                Format::Markdown
            } else if name.ends_with(".csv") {
                Format::Csv
            } else if name.ends_with(".txt") {
                Format::Console
            } else {
                return None;
            },
        )
    }
}

/// Renders a report.
pub fn render(report: &ScanReport, format: Format, lang: Lang, color: bool) -> Result<String> {
    Ok(match format {
        Format::Console => console::render(report, lang, color),
        Format::Json => serde_json::to_string_pretty(report)? + "\n",
        Format::Cbom => serde_json::to_string_pretty(&cbom::build(report))? + "\n",
        Format::Sarif => serde_json::to_string_pretty(&sarif::build(report, lang))? + "\n",
        Format::Html => html::render(report, lang),
        Format::Markdown => markdown::render(report, lang),
        Format::Csv => csv::render(report),
    })
}

/// Loads a JSON report written by `pqtools scan --format json`.
/// A report timestamp for people: `2026-12-09T09:43:33.256479679Z` becomes
/// `2026-12-09 09:43 UTC`. Anything that is not RFC 3339 is shown unchanged.
pub fn display_time(rfc3339: &str) -> String {
    use time::format_description::well_known::Rfc3339;
    use time::{OffsetDateTime, UtcOffset, macros::format_description};
    OffsetDateTime::parse(rfc3339, &Rfc3339)
        .ok()
        .and_then(|t| {
            t.to_offset(UtcOffset::UTC)
                .format(format_description!(
                    "[year]-[month]-[day] [hour]:[minute] UTC"
                ))
                .ok()
        })
        .unwrap_or_else(|| rfc3339.to_string())
}

/// "first → last" of captured traffic, or the single time when they match.
pub fn traffic_span(t: &crate::model::TrafficSummary) -> String {
    match (&t.first_seen, &t.last_seen) {
        (Some(a), Some(b)) if display_time(a) != display_time(b) => {
            format!("{} → {}", display_time(a), display_time(b))
        }
        (Some(a), _) | (None, Some(a)) => display_time(a),
        (None, None) => "—".into(),
    }
}

/// "2 source(s) · 1 234 packets · first → last" (packets only for captures).
pub fn traffic_meta(t: &crate::model::TrafficSummary, lang: crate::i18n::Lang) -> String {
    use crate::i18n::tf;
    let mut parts = vec![tf(
        lang,
        "report.traffic_sources",
        &[("n", &t.sources.len().to_string())],
    )];
    if t.packets > 0 {
        parts.push(tf(
            lang,
            "report.traffic_packets",
            &[("n", &t.packets.to_string())],
        ));
    }
    parts.push(traffic_span(t));
    parts.join(" · ")
}

/// Per-protocol counts in display order: TLS, QUIC, SSH, then any other.
pub fn protocols_in_order(
    t: &crate::model::TrafficSummary,
) -> Vec<(&String, &crate::model::TrafficCounts)> {
    let rank = |p: &str| match p {
        "tls" => 0,
        "quic" => 1,
        "ssh" => 2,
        _ => 3,
    };
    let mut v: Vec<_> = t.by_protocol.iter().collect();
    v.sort_by_key(|(p, _)| (rank(p), (*p).clone()));
    v
}

/// Display name of a traffic protocol key (`tls` → `TLS`).
pub fn protocol_label(p: &str) -> String {
    p.to_ascii_uppercase()
}

/// Display name of an owner row (`unowned` for files no rule assigns).
pub fn owner_name(l: &crate::model::OwnerLoad, lang: crate::i18n::Lang) -> String {
    if l.owner.is_empty() {
        crate::i18n::t(lang, "report.unowned")
    } else {
        l.owner.clone()
    }
}

/// Reads a pqtools JSON report without mutating process-wide custom profile state.
pub fn load_json_raw(path: &Path) -> Result<ScanReport> {
    let s = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
    serde_json::from_str(&s)
        .map_err(|e| anyhow::anyhow!("{} is not a pqtools JSON report: {e}", path.display()))
}

pub fn load_json(path: &Path) -> Result<ScanReport> {
    let report = load_json_raw(path)?;
    // A report assessed with `[risk.custom_profile]` carries its definition.
    if let Some(def) = report
        .scan
        .risk
        .as_ref()
        .and_then(|r| r.custom_profile.as_ref())
    {
        crate::kb::profiles::register_custom(def)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    #[test]
    fn timestamps_are_shown_to_the_minute_in_utc() {
        assert_eq!(
            super::display_time("2026-12-09T09:43:33.256479679Z"),
            "2026-12-09 09:43 UTC"
        );
        assert_eq!(
            super::display_time("2026-12-09T12:43:00+03:00"),
            "2026-12-09 09:43 UTC"
        );
        assert_eq!(super::display_time("yesterday"), "yesterday");
    }
}
