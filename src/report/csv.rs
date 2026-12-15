//! CSV export (one row per finding).

use crate::model::ScanReport;

use std::fmt::Write as _;

fn needs_formula_guard(s: &str) -> bool {
    s.starts_with(['=', '+', '-', '@', '\t', '\r'])
        || s.trim_start().starts_with(['=', '+', '-', '@'])
}

fn write_cell(out: &mut String, s: &str) {
    let prefix = if needs_formula_guard(s) { "'" } else { "" };
    if s.contains([',', '"', '\n', '\r']) {
        out.push('"');
        out.push_str(prefix);
        for ch in s.chars() {
            if ch == '"' {
                out.push_str("\"\"");
            } else {
                out.push(ch);
            }
        }
        out.push('"');
    } else {
        out.push_str(prefix);
        out.push_str(s);
    }
}

pub fn render(r: &ScanReport) -> String {
    let mut o = String::from(
        "id,severity,score,status,algorithm,primitive,operation,category,rule,path,line,endpoint,hndl,deadline,replacement,suppressed,title,owners\n",
    );
    for f in &r.findings {
        write_cell(&mut o, &f.id);
        o.push(',');
        write_cell(&mut o, f.severity.as_str());
        o.push(',');
        let _ = write!(o, "{}", f.score);
        o.push(',');
        write_cell(&mut o, f.status.as_str());
        o.push(',');
        write_cell(&mut o, &f.algorithm.name);
        o.push(',');
        write_cell(&mut o, f.primitive.as_str());
        o.push(',');
        write_cell(&mut o, f.operation.as_str());
        o.push(',');
        write_cell(&mut o, f.category.as_str());
        o.push(',');
        write_cell(&mut o, &f.rule_id);
        o.push(',');
        write_cell(&mut o, f.location.path.as_deref().unwrap_or(""));
        o.push(',');
        if let Some(l) = f.location.line {
            let _ = write!(o, "{l}");
        }
        o.push(',');
        write_cell(&mut o, f.location.endpoint.as_deref().unwrap_or(""));
        o.push(',');
        let _ = write!(o, "{}", f.hndl);
        o.push(',');
        write_cell(&mut o, f.deadline.as_deref().unwrap_or(""));
        o.push(',');
        write_cell(&mut o, f.replacement.as_deref().unwrap_or(""));
        o.push(',');
        write_cell(&mut o, f.suppressed.as_deref().unwrap_or(""));
        o.push(',');
        write_cell(&mut o, &f.title);
        o.push(',');
        write_cell(
            &mut o,
            f.context
                .get(crate::owners::CONTEXT_KEY)
                .map(String::as_str)
                .unwrap_or(""),
        );
        o.push('\n');
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guards_formula_prefixes_with_optional_leading_whitespace() {
        let mut out = String::new();
        write_cell(&mut out, "=1+1");
        out.push('|');
        write_cell(&mut out, "  +cmd");
        out.push('|');
        write_cell(&mut out, "\t@SUM(A1)");
        out.push('|');
        write_cell(&mut out, "\t@SUM(A1,B1)");
        out.push('|');
        write_cell(&mut out, "plain");
        assert_eq!(out, "'=1+1|'  +cmd|'\t@SUM(A1)|\"'\t@SUM(A1,B1)\"|plain");
    }
}
