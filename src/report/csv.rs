//! CSV export (one row per finding).

use crate::model::ScanReport;

fn esc(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub fn render(r: &ScanReport) -> String {
    let mut o = String::from(
        "id,severity,score,status,algorithm,primitive,operation,category,rule,path,line,endpoint,hndl,deadline,replacement,suppressed,title,owners\n",
    );
    for f in &r.findings {
        let row = [
            f.id.clone(),
            f.severity.as_str().into(),
            f.score.to_string(),
            f.status.as_str().into(),
            f.algorithm.name.clone(),
            f.primitive.as_str().into(),
            f.operation.as_str().into(),
            f.category.as_str().into(),
            f.rule_id.clone(),
            f.location.path.clone().unwrap_or_default(),
            f.location.line.map(|l| l.to_string()).unwrap_or_default(),
            f.location.endpoint.clone().unwrap_or_default(),
            f.hndl.to_string(),
            f.deadline.clone().unwrap_or_default(),
            f.replacement.clone().unwrap_or_default(),
            f.suppressed.clone().unwrap_or_default(),
            f.title.clone(),
            f.context
                .get(crate::owners::CONTEXT_KEY)
                .cloned()
                .unwrap_or_default(),
        ];
        o.push_str(&row.iter().map(|c| esc(c)).collect::<Vec<_>>().join(","));
        o.push('\n');
    }
    o
}
