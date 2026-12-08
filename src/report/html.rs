//! Self-contained HTML report.

use crate::i18n::Lang;
use crate::model::ScanReport;

pub fn render(r: &ScanReport, lang: Lang) -> String {
    // Placeholder until the full dashboard lands: Markdown wrapped in <pre>.
    let md = super::markdown::render(r, lang);
    let esc = md
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>pqtools</title></head><body><pre>{esc}</pre></body></html>\n"
    )
}
