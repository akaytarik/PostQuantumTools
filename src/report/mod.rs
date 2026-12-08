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
pub fn load_json(path: &Path) -> Result<ScanReport> {
    let s = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
    serde_json::from_str(&s)
        .map_err(|e| anyhow::anyhow!("{} is not a pqtools JSON report: {e}", path.display()))
}
