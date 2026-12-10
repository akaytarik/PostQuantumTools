//! Self-contained HTML dashboard: one file, no external assets, works offline,
//! light and dark mode, sortable/filterable findings table.

use crate::i18n::{Lang, t, tf};
use crate::kb::{landscape, profiles};
use crate::model::{Finding, ScanReport, Severity};
use std::collections::BTreeMap;
use std::fmt::Write;

/// Escape text for HTML element content and attribute values.
pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Only http(s) links are rendered as anchors.
fn safe_url(u: &str) -> Option<String> {
    (u.starts_with("https://") || u.starts_with("http://")).then(|| esc(u))
}

const STYLE: &str = r#"
.viz-root{color-scheme:light;
 --page:#f9f9f9;--surface:#ffffff;--ink:#191919;--ink2:#666666;--grid:#e7e7e7;--axis:#c2c2c2;
 --border:rgba(11,11,11,.10);--accent:#257de0;--accent-track:#cce3fd;--bar:#257de0;
 --good:#0aac23;--warning:#fbb315;--serious:#f18a59;--critical:#dc3c3d;--neutral:#9c9c9c;
 --good-ink:#006c10;--wash:rgba(37,125,224,.08)}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])) .viz-root{color-scheme:dark;
 --page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;--axis:#474747;
 --border:rgba(255,255,255,.10);--accent:#338ced;--accent-track:#0e3d7e;--bar:#338ced;
 --neutral:#6f6f6f;--good-ink:#53c556;--wash:rgba(51,140,237,.12)}}
:root[data-theme="dark"] .viz-root{color-scheme:dark;
 --page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;--axis:#474747;
 --border:rgba(255,255,255,.10);--accent:#338ced;--accent-track:#0e3d7e;--bar:#338ced;
 --neutral:#6f6f6f;--good-ink:#53c556;--wash:rgba(51,140,237,.12)}
*{box-sizing:border-box}
body{margin:0}
.viz-root{background:var(--page);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;min-height:100vh;padding:24px}
.wrap{max-width:1180px;margin:0 auto}
header{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:8px;margin-bottom:16px}
h1{font-size:22px;margin:0;font-weight:600}
h2{font-size:15px;margin:0 0 12px;font-weight:600}
.sub{color:var(--ink2);font-size:13px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:16px 18px;margin-bottom:16px}
.grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));margin-bottom:16px}
.grid>.card{margin:0}
.hero{display:flex;flex-wrap:wrap;gap:28px;align-items:center}
.hero-num{font-size:56px;font-weight:600;line-height:1}
.hero-num small{font-size:18px;color:var(--ink2);font-weight:400}
.grade{display:inline-block;margin-left:10px;font-size:15px;font-weight:600;padding:2px 10px;border-radius:999px;border:1px solid var(--border);vertical-align:middle}
.meter{height:8px;border-radius:999px;background:var(--accent-track);overflow:hidden;margin-top:10px;width:260px;max-width:100%}
.meter>i{display:block;height:100%;border-radius:999px}
.tiles{display:flex;flex-wrap:wrap;gap:24px;flex:1}
.tile .lbl{color:var(--ink2);font-size:12px}
.tile .val{font-size:24px;font-weight:600}
.rows{display:grid;grid-template-columns:minmax(110px,max-content) 1fr 56px;gap:8px 12px;align-items:center}
.rows .name{color:var(--ink);font-size:13px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.rows .num{color:var(--ink2);font-size:13px;font-variant-numeric:tabular-nums;text-align:right}
.lane{position:relative;height:14px;border-left:1px solid var(--axis)}
.bar{position:absolute;left:0;top:0;height:14px;background:var(--bar);border-radius:0 4px 4px 0;min-width:2px;outline:none}
.track{position:absolute;inset:0;background:var(--accent-track);border-radius:0 4px 4px 0}
.bar:hover,.bar:focus-visible,.seg:hover,.seg:focus-visible{filter:brightness(1.08);box-shadow:0 0 0 2px var(--surface),0 0 0 3px var(--ink2)}
.na{color:var(--ink2);font-size:12px}
.segbar{display:flex;gap:2px;height:28px;margin:4px 0 12px}
.seg{border-radius:4px;color:#fff;font-size:12px;font-weight:600;display:flex;align-items:center;padding-left:6px;white-space:nowrap;overflow:visible;outline:none;min-width:2px}
.seg.dark-ink{color:#0b0b0b}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;font-size:12px;color:var(--ink2)}
.key{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:6px;vertical-align:-1px}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;vertical-align:0}
.s-critical{background:var(--critical)}.s-high{background:var(--serious)}.s-medium{background:var(--warning)}.s-low{background:var(--neutral)}.s-info{background:var(--good)}
.filters{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:10px;align-items:center}
.filters input,.filters select{font:inherit;color:var(--ink);background:var(--surface);border:1px solid var(--axis);border-radius:6px;padding:5px 8px}
.filters input{flex:1;min-width:200px}
.tbl-wrap{overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:13px}
th{text-align:left;font-weight:600;color:var(--ink2);border-bottom:1px solid var(--axis);padding:6px 8px;white-space:nowrap;cursor:pointer;user-select:none}
th[aria-sort=ascending]::after{content:" ▲";font-size:10px}
th[aria-sort=descending]::after{content:" ▼";font-size:10px}
td{border-bottom:1px solid var(--grid);padding:6px 8px;vertical-align:top}
tr:hover td{background:var(--wash)}
td.n{font-variant-numeric:tabular-nums;text-align:right}
code{font:12px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere}
td.nw{white-space:nowrap}
.muted{color:var(--ink2)}
.small{font-size:12px}
.ok{color:var(--good-ink);font-weight:600}
.tag{display:inline-block;font-size:11px;border:1px solid var(--border);border-radius:4px;padding:0 5px;margin-left:4px;color:var(--ink2)}
ul.events{margin:0;padding-left:18px}
ul.events li{margin-bottom:8px}
a{color:var(--accent)}
details summary{cursor:pointer;color:var(--ink2);font-size:12px;margin-top:8px}
#tip{position:fixed;pointer-events:none;z-index:10;background:var(--surface);color:var(--ink);border:1px solid var(--border);border-radius:6px;padding:6px 9px;font-size:12px;box-shadow:0 4px 14px rgba(0,0,0,.18);display:none;max-width:320px}
footer{color:var(--ink2);font-size:12px;margin-top:8px}
@media (forced-colors:active){.bar,.seg,.meter>i{forced-color-adjust:none;border:1px solid CanvasText}}
@media print{.filters,#tip{display:none}.viz-root{padding:0}}
"#;

const SCRIPT: &str = r#"
(function(){
 var tip=document.getElementById('tip');
 function show(e){var el=e.target.closest('[data-tip]');if(!el){tip.style.display='none';return;}
  tip.textContent=el.getAttribute('data-tip');tip.style.display='block';
  var r=el.getBoundingClientRect(),x=(e.clientX||r.left+r.width/2)+12,y=(e.clientY||r.top)+12;
  var w=tip.offsetWidth,h=tip.offsetHeight;
  if(x+w>innerWidth-8)x=innerWidth-w-8; if(y+h>innerHeight-8)y=(e.clientY||r.top)-h-12;
  tip.style.left=x+'px';tip.style.top=y+'px';}
 document.addEventListener('mousemove',show);
 document.addEventListener('focusin',show);
 document.addEventListener('focusout',function(){tip.style.display='none';});
 document.querySelectorAll('table.sortable').forEach(function(tb){
  tb.querySelectorAll('th').forEach(function(th,i){th.tabIndex=0;
   function sort(){var body=tb.tBodies[0],rows=[].slice.call(body.rows);
    var asc=th.getAttribute('aria-sort')!=='ascending';
    tb.querySelectorAll('th').forEach(function(o){o.removeAttribute('aria-sort');});
    th.setAttribute('aria-sort',asc?'ascending':'descending');
    rows.sort(function(a,b){var x=a.cells[i].getAttribute('data-v')||a.cells[i].textContent,
     y=b.cells[i].getAttribute('data-v')||b.cells[i].textContent,nx=parseFloat(x),ny=parseFloat(y);
     var c=(!isNaN(nx)&&!isNaN(ny))?nx-ny:x.localeCompare(y);return asc?c:-c;});
    rows.forEach(function(r){body.appendChild(r);});}
   th.addEventListener('click',sort);
   th.addEventListener('keydown',function(e){if(e.key==='Enter'||e.key===' '){e.preventDefault();sort();}});
  });
 });
 var q=document.getElementById('q'),fs=document.getElementById('fsev'),fc=document.getElementById('fcat'),cnt=document.getElementById('count');
 if(q){function apply(){var s=q.value.toLowerCase(),sv=fs.value,ct=fc.value,n=0,rows=document.querySelectorAll('#findings tbody tr');
   rows.forEach(function(r){var ok=(!sv||r.dataset.sev===sv)&&(!ct||r.dataset.cat===ct)&&(!s||r.textContent.toLowerCase().indexOf(s)>=0);
    r.style.display=ok?'':'none';if(ok)n++;});
   cnt.textContent=cnt.dataset.tpl.replace('{shown}',n).replace('{total}',rows.length);}
  q.addEventListener('input',apply);fs.addEventListener('change',apply);fc.addEventListener('change',apply);apply();}
})();
"#;

fn sev_class(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "s-critical",
        Severity::High => "s-high",
        Severity::Medium => "s-medium",
        Severity::Low => "s-low",
        Severity::Info => "s-info",
    }
}

/// Meter colour carries the state; the number beside it carries the value.
fn meter_color(score: u8) -> &'static str {
    match score {
        70.. => "var(--accent)",
        40..=69 => "var(--warning)",
        _ => "var(--critical)",
    }
}

/// Paths break after a slash, not mid-name.
fn path_html(p: &str) -> String {
    esc(p).replace('/', "/<wbr>")
}

fn location_html(f: &Finding) -> String {
    let loc = match (&f.location.path, f.location.line) {
        (Some(p), Some(l)) => format!("<code>{}:{}</code>", path_html(p), l),
        _ => format!("<code>{}</code>", path_html(&f.location.display())),
    };
    match f.context.get(crate::owners::CONTEXT_KEY) {
        Some(w) => format!("{loc}<div class=\"muted small\">{}</div>", esc(w)),
        None => loc,
    }
}

/// Horizontal bars with a shared 0..max scale. `rows` = (label, value, tooltip).
fn bar_rows(o: &mut String, rows: &[(String, usize, String)]) {
    let max = rows.iter().map(|r| r.1).max().unwrap_or(1).max(1);
    o.push_str("<div class=\"rows\">");
    for (label, v, tipt) in rows {
        let w = (*v as f64 / max as f64 * 100.0).max(0.5);
        let _ = write!(
            o,
            "<div class=\"name\" title=\"{l}\">{l}</div><div class=\"lane\"><span class=\"bar\" tabindex=\"0\" role=\"img\" aria-label=\"{l}: {v}\" data-tip=\"{t}\" style=\"width:{w:.1}%\"></span></div><div class=\"num\">{v}</div>",
            l = esc(label),
            t = esc(tipt),
        );
    }
    o.push_str("</div>");
}

/// The CRQC timeline model (`pqtools exposure`): when a CRQC may exist and
/// what each year of migration delay costs harvest-exposed data.
fn exposure_card(o: &mut String, r: &ScanReport, lang: Lang) {
    use crate::exposure::{analyse, band, pct, point_labels};
    let e = analyse(r, Default::default(), lang);
    if e.findings.is_empty() {
        return;
    }
    let tr = |k: &str| esc(&t(lang, k));
    let _ = write!(
        o,
        "<section class=\"card\" id=\"exposure\"><h2>{}</h2><p class=\"muted small\">{}</p>",
        tr("exposure.title"),
        esc(&crate::i18n::tf(
            lang,
            "exposure.model",
            &[
                ("source", e.survey.source),
                ("y1", "10"),
                (
                    "p1",
                    &crate::exposure::range(
                        lang,
                        crate::exposure::Band {
                            low: e.survey.horizons[0].1,
                            mid: 0.0,
                            high: e.survey.horizons[0].2
                        }
                    )
                ),
                ("y2", "15"),
                (
                    "p2",
                    &crate::exposure::range(
                        lang,
                        crate::exposure::Band {
                            low: e.survey.horizons[1].1,
                            mid: 0.0,
                            high: e.survey.horizons[1].2
                        }
                    )
                ),
            ]
        ))
    );
    if e.harvest_findings > 0 {
        let _ = write!(
            o,
            "<p><b>{}</b></p>",
            esc(&crate::exposure::headline(&e, lang))
        );
    }
    let _ = write!(
        o,
        "<h2 style=\"margin-top:14px\">{}</h2><div class=\"rows\" style=\"grid-template-columns:minmax(110px,max-content) 1fr max-content\">",
        tr("exposure.arrival")
    );
    for y in &e.crqc_by_year {
        let label = crate::i18n::tf(lang, "exposure.by_year", &[("year", &y.year.to_string())]);
        let b = y.probability;
        let _ = write!(
            o,
            "<div class=\"name\">{l}</div><div class=\"lane\"><span class=\"bar\" tabindex=\"0\" role=\"img\" aria-label=\"{l}: {v}\" data-tip=\"{v}\" style=\"width:{w:.1}%\"></span></div><div class=\"num\" style=\"white-space:nowrap\">{v}</div>",
            l = esc(&label),
            v = esc(&band(lang, b)),
            w = (b.mid * 100.0).max(0.5),
        );
    }
    let _ = write!(
        o,
        "</div><p class=\"muted small\">{}</p>",
        esc(&crate::i18n::tf(
            lang,
            "exposure.median",
            &[
                ("year", &format!("{}", e.median_year.floor())),
                ("p10", &format!("{}", e.p10_year.floor())),
                ("p90", &format!("{}", e.p90_year.floor())),
            ]
        ))
    );
    if !e.delay.is_empty() {
        let labels = point_labels(&e, lang);
        let _ = write!(
            o,
            "<h2 style=\"margin-top:14px\">{}</h2><div class=\"tbl-wrap\"><table><thead><tr><th>{}</th>",
            tr("exposure.harvest"),
            tr("exposure.done_by")
        );
        for l in &labels {
            let _ = write!(o, "<th style=\"text-align:right\">{}</th>", esc(l));
        }
        o.push_str("</tr></thead><tbody>");
        for row in &e.delay {
            let _ = write!(
                o,
                "<tr><td>{}</td>",
                esc(&crate::i18n::tf(
                    lang,
                    "exposure.secrets",
                    &[
                        ("years", &row.shelf_life.to_string()),
                        ("n", &row.findings.to_string())
                    ]
                ))
            );
            for b in &row.by_migration {
                let _ = write!(
                    o,
                    "<td class=\"n\" title=\"{}\">{}</td>",
                    esc(&band(lang, *b)),
                    esc(&pct(lang, b.mid))
                );
            }
            o.push_str("</tr>");
        }
        o.push_str("</tbody></table></div>");
        if let Some((years, slope)) = crate::exposure::delay_slope(&e) {
            let _ = write!(
                o,
                "<p class=\"small\">{}</p>",
                esc(&crate::i18n::tf(
                    lang,
                    "exposure.delay",
                    &[
                        ("points", &crate::exposure::decimal(lang, slope)),
                        ("years", &years.to_string())
                    ]
                ))
            );
        }
    }
    let _ = write!(
        o,
        "<p class=\"muted small\">{} <code>pqtools exposure report.json</code></p></section>",
        esc(&crate::i18n::tf(
            lang,
            "exposure.disclaimer",
            &[("today", &e.today)]
        ))
    );
}

/// Captured traffic (`pqtools sniff`): shares, the harvestable volume, why
/// sessions were classical and the most exposed endpoints.
fn traffic_card(o: &mut String, r: &ScanReport, lang: Lang) {
    use crate::sniff::{TrafficView, human_bytes, percent};
    let (Some(ts), Some(v)) = (&r.traffic, TrafficView::of(r)) else {
        return;
    };
    let tr = |k: &str| esc(&t(lang, k));
    let pct = |n: u64| tf(lang, "report.pct", &[("n", &n.to_string())]);
    let _ = write!(
        o,
        "<section class=\"card\" id=\"traffic\"><h2>{}</h2><p class=\"muted\">{}</p><div class=\"tiles\">",
        tr("report.traffic"),
        esc(&super::traffic_meta(ts, lang))
    );
    let mut tiles: Vec<(String, String)> = vec![
        (t(lang, "report.traffic_sessions"), ts.sessions.to_string()),
        (
            t(lang, "report.traffic_pq_sessions"),
            pct(v.pq_sessions_pct),
        ),
    ];
    if v.has_bytes {
        tiles.push((t(lang, "report.traffic_pq_bytes"), pct(v.pq_bytes_pct)));
        tiles.push((
            t(lang, "report.traffic_harvest"),
            human_bytes(ts.harvestable_bytes),
        ));
    }
    tiles.push((
        t(lang, "report.traffic_server_declined"),
        ts.server_declined.to_string(),
    ));
    for (l, val) in &tiles {
        let _ = write!(
            o,
            "<div class=\"tile\"><div class=\"lbl\">{}</div><div class=\"val\">{}</div></div>",
            esc(l),
            esc(val)
        );
    }
    o.push_str("</div>");
    // Every session in exactly one part.
    let parts: [(&str, u64, &str, &str); 6] = [
        ("report.traffic_pq_sessions", ts.pq_sessions, "s-info", ""),
        ("report.traffic_draft", ts.draft_sessions, "s-low", ""),
        (
            "report.traffic_server_declined",
            ts.server_declined,
            "s-critical",
            "",
        ),
        ("report.traffic_client_no_pq", ts.client_no_pq, "s-high", ""),
        (
            "report.traffic_cause_unknown",
            v.cause_unknown,
            "s-medium",
            " dark-ink",
        ),
        (
            "report.traffic_outcome_unknown",
            ts.unknown_sessions,
            "s-low",
            "",
        ),
    ];
    if ts.sessions > 0 {
        let _ = write!(
            o,
            "<h2 style=\"margin-top:18px\">{}</h2><div class=\"segbar\" role=\"img\" aria-label=\"{}\">",
            tr("report.traffic_sessions"),
            tr("report.traffic_sessions")
        );
        for (k, n, class, ink) in parts {
            if n == 0 {
                continue;
            }
            let share = n as f64 / ts.sessions as f64 * 100.0;
            let label = if share >= 7.0 {
                n.to_string()
            } else {
                String::new()
            };
            let tip = format!("{}: {n} ({})", t(lang, k), pct(percent(n, ts.sessions)));
            let _ = write!(
                o,
                "<div class=\"seg {class}{ink}\" tabindex=\"0\" data-tip=\"{tip}\" aria-label=\"{tip}\" style=\"flex:{n} 1 0\">{label}</div>",
                tip = esc(&tip),
            );
        }
        o.push_str("</div><div class=\"legend\">");
        for (k, n, class, _) in parts {
            if n > 0 {
                let _ = write!(
                    o,
                    "<span><span class=\"key {class}\"></span>{} ({n})</span>",
                    tr(k)
                );
            }
        }
        o.push_str("</div>");
    }
    let notes: Vec<String> = [
        ("report.traffic_legacy", ts.legacy_tls),
        ("report.traffic_static_rsa", ts.static_rsa),
    ]
    .iter()
    .filter(|(_, n)| *n > 0)
    .map(|(k, n)| format!("{}: {n}", t(lang, k)))
    .collect();
    if !notes.is_empty() {
        let _ = write!(o, "<p class=\"muted\">{}</p>", esc(&notes.join(" · ")));
    }
    if v.servers_to_fix > 0 {
        let _ = write!(
            o,
            "<p><strong>{}</strong></p>",
            esc(&tf(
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
    if !v.has_bytes && ts.sessions > 0 {
        let _ = write!(
            o,
            "<p class=\"muted\">{}: {}</p>",
            tr("report.traffic_bytes"),
            tr("report.traffic_no_bytes")
        );
    }
    // Per protocol.
    let protocols = super::protocols_in_order(ts);
    if !protocols.is_empty() {
        let _ = write!(
            o,
            "<h2 style=\"margin-top:18px\">{}</h2><div class=\"tbl-wrap\"><table><thead><tr><th>{}</th><th>{}</th><th>{}</th>",
            tr("report.traffic_by_protocol"),
            tr("report.protocol"),
            tr("report.traffic_sessions"),
            tr("report.traffic_pq_sessions"),
        );
        if v.has_bytes {
            let _ = write!(
                o,
                "<th>{}</th><th>{}</th>",
                tr("report.traffic_bytes"),
                tr("report.traffic_pq_bytes")
            );
        }
        o.push_str("</tr></thead><tbody>");
        for (p, c) in protocols {
            let _ = write!(
                o,
                "<tr><td>{}</td><td>{}</td><td>{}</td>",
                esc(&super::protocol_label(p)),
                c.sessions,
                esc(&pct(percent(c.pq_sessions, c.sessions)))
            );
            if v.has_bytes {
                let _ = write!(
                    o,
                    "<td>{}</td><td>{}</td>",
                    esc(&human_bytes(c.bytes)),
                    esc(&pct(percent(c.pq_bytes, c.bytes)))
                );
            }
            o.push_str("</tr>");
        }
        o.push_str("</tbody></table></div>");
    }
    if !ts.top_exposed.is_empty() {
        let _ = write!(
            o,
            "<h2 style=\"margin-top:18px\">{}</h2><div class=\"tbl-wrap\"><table><thead><tr><th>Endpoint</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            tr("report.traffic_top"),
            tr("report.traffic_server_name"),
            tr("report.protocol"),
            tr("report.traffic_sessions_col"),
            tr("report.traffic_harvest"),
        );
        for e in &ts.top_exposed {
            let _ = write!(
                o,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&e.endpoint),
                esc(e.server_name.as_deref().unwrap_or("—")),
                esc(&super::protocol_label(&e.protocol)),
                e.sessions,
                if v.has_bytes {
                    esc(&human_bytes(e.harvestable_bytes))
                } else {
                    "—".into()
                }
            );
        }
        o.push_str("</tbody></table></div>");
    }
    if !ts.key_exchange.is_empty() {
        let mut k: Vec<(String, usize, String)> = ts
            .key_exchange
            .iter()
            .map(|(n, c)| (n.clone(), *c as usize, format!("{n}: {c}")))
            .collect();
        k.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let _ = write!(
            o,
            "<h2 style=\"margin-top:18px\">{}</h2>",
            tr("report.traffic_kex")
        );
        bar_rows(o, &k);
    }
    o.push_str("</section>");
}

pub fn render(r: &ScanReport, lang: Lang) -> String {
    let s = &r.summary;
    let profile = profiles::get(&r.scan.profile);
    let active: Vec<&Finding> = r.active_findings().collect();
    let tr = |k: &str| esc(&t(lang, k));
    let mut o = String::with_capacity(64 * 1024);

    let _ = write!(
        o,
        "<!DOCTYPE html>\n<html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"generator\" content=\"pqtools {}\"><title>{} — pqtools</title><style>{}</style></head><body><div class=\"viz-root\"><div class=\"wrap\">",
        lang.code(),
        esc(&r.tool.version),
        tr("report.title"),
        STYLE
    );

    // Header.
    let _ = write!(
        o,
        "<header><div><h1>{}</h1><div class=\"sub\">{}: {}</div></div><div class=\"sub\">{}: {} · {}: {} · pqtools {}</div></header>",
        tr("report.title"),
        tr("report.targets"),
        esc(&r.scan.targets.join(", ")),
        tr("report.profile"),
        esc(profile.map(|p| p.name).unwrap_or(&r.scan.profile)),
        tr("report.generated"),
        esc(&super::display_time(&r.scan.finished_at)),
        esc(&r.tool.version)
    );

    // Hero + stat tiles.
    let crit_high = s.by_severity.get("critical").copied().unwrap_or(0)
        + s.by_severity.get("high").copied().unwrap_or(0);
    let _ = write!(
        o,
        "<section class=\"card hero\" aria-label=\"{rd}\"><div><div class=\"tile\"><div class=\"lbl\">{rd}</div></div><div class=\"hero-num\">{sc}<small>/100</small><span class=\"grade\">{gl} {g}</span></div><div class=\"meter\" role=\"meter\" aria-valuemin=\"0\" aria-valuemax=\"100\" aria-valuenow=\"{sc}\" aria-label=\"{rd}\"><i style=\"width:{sc}%;background:{mc}\"></i></div></div><div class=\"tiles\">",
        rd = tr("report.readiness"),
        sc = s.readiness_score,
        gl = tr("report.grade"),
        g = esc(&s.grade),
        mc = meter_color(s.readiness_score),
    );
    let mut tiles: Vec<(String, String)> = vec![
        (
            format!(
                "{} ({})",
                t(lang, "report.findings"),
                t(lang, "report.active")
            ),
            active.len().to_string(),
        ),
        (t(lang, "report.critical_high"), crit_high.to_string()),
        (t(lang, "report.hndl"), s.hndl_exposed.to_string()),
        (
            t(lang, "report.next_deadline"),
            s.next_deadline.clone().unwrap_or_else(|| "—".into()),
        ),
        (t(lang, "report.files"), r.scan.files_scanned.to_string()),
    ];
    if let Some(c) = &r.scan.changed_since {
        tiles.push((t(lang, "report.changed_since"), c.clone()));
    }
    for (l, v) in &tiles {
        let _ = write!(
            o,
            "<div class=\"tile\"><div class=\"lbl\">{}</div><div class=\"val\">{}</div></div>",
            esc(l),
            esc(v)
        );
    }
    if !r.endpoints.is_empty() {
        let ready = r.endpoints.iter().filter(|e| e.pq_ready).count();
        let _ = write!(
            o,
            "<div class=\"tile\"><div class=\"lbl\">{} — {}</div><div class=\"val\">{}/{}</div></div>",
            tr("report.endpoints"),
            tr("report.pq_ready"),
            ready,
            r.endpoints.len()
        );
    }
    o.push_str("</div></section>");

    traffic_card(&mut o, r, lang);

    // Readiness by area + severity split.
    o.push_str("<div class=\"grid\">");
    let _ = write!(
        o,
        "<section class=\"card\"><h2>{}</h2><div class=\"rows\">",
        tr("report.dimensions")
    );
    for d in &s.dimensions {
        let name = t(lang, &format!("dimension.{}", d.id));
        match d.score {
            Some(sc) => {
                let tip = format!(
                    "{name}: {sc}/100 — {}",
                    tf(
                        lang,
                        "report.ready_of",
                        &[
                            ("ready", &d.ready.to_string()),
                            ("total", &d.total.to_string())
                        ]
                    )
                );
                let _ = write!(
                    o,
                    "<div class=\"name\">{n}</div><div class=\"lane\"><span class=\"track\"></span><span class=\"bar\" tabindex=\"0\" role=\"img\" aria-label=\"{t}\" data-tip=\"{t}\" style=\"width:{w}%;background:{c}\"></span></div><div class=\"num\">{sc}</div>",
                    n = esc(&name),
                    t = esc(&tip),
                    w = sc.max(1),
                    c = meter_color(sc),
                );
            }
            None => {
                let _ = write!(
                    o,
                    "<div class=\"name\">{}</div><div class=\"na\">{}</div><div class=\"num\">—</div>",
                    esc(&name),
                    tr("report.not_applicable")
                );
            }
        }
    }
    o.push_str("</div></section>");

    // Severity: tall segmented bar (one whole split into parts).
    let _ = write!(
        o,
        "<section class=\"card\"><h2>{}</h2>",
        tr("report.by_severity")
    );
    let total_sev: usize = Severity::ALL
        .iter()
        .map(|sv| s.by_severity.get(sv.as_str()).copied().unwrap_or(0))
        .sum();
    if total_sev == 0 {
        let _ = write!(o, "<p class=\"muted\">{}</p>", tr("report.no_findings"));
    } else {
        let _ = write!(
            o,
            "<div class=\"segbar\" role=\"img\" aria-label=\"{}\">",
            tr("report.by_severity")
        );
        for sv in Severity::ALL {
            let n = s.by_severity.get(sv.as_str()).copied().unwrap_or(0);
            if n == 0 {
                continue;
            }
            let pct = n as f64 / total_sev as f64 * 100.0;
            let name = t(lang, &format!("severity.{}", sv.as_str()));
            let label = if pct >= 7.0 {
                n.to_string()
            } else {
                String::new()
            };
            let ink = if matches!(sv, Severity::Medium) {
                " dark-ink"
            } else {
                ""
            };
            let _ = write!(
                o,
                "<div class=\"seg {c}{ink}\" tabindex=\"0\" data-tip=\"{tip}\" aria-label=\"{tip}\" style=\"flex:{n} 1 0\">{label}</div>",
                c = sev_class(sv),
                tip = esc(&format!("{name}: {n} ({pct:.0}%)")),
            );
        }
        o.push_str("</div><div class=\"legend\">");
        for sv in Severity::ALL {
            let n = s.by_severity.get(sv.as_str()).copied().unwrap_or(0);
            if n == 0 {
                continue;
            }
            let _ = write!(
                o,
                "<span><span class=\"key {}\"></span>{}</span>",
                sev_class(sv),
                esc(&t(lang, &format!("severity.{}", sv.as_str())))
            );
        }
        o.push_str("</div>");
        let mut cats: Vec<(String, usize, String)> = s
            .by_category
            .iter()
            .filter(|(_, n)| **n > 0)
            .map(|(c, n)| {
                let name = t(lang, &format!("category.{c}"));
                (name.clone(), *n, format!("{name}: {n}"))
            })
            .collect();
        cats.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        if !cats.is_empty() {
            let _ = write!(
                o,
                "<h2 style=\"margin-top:18px\">{}</h2>",
                tr("report.by_category")
            );
            bar_rows(&mut o, &cats);
        }
    }
    o.push_str("</section></div>");

    // Vulnerable algorithms.
    if !s.by_algorithm.is_empty() {
        let mut algs: Vec<(String, usize, String)> = s
            .by_algorithm
            .iter()
            .map(|(a, n)| (a.clone(), *n, format!("{a}: {n}")))
            .collect();
        algs.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let extra = algs.len().saturating_sub(12);
        if extra > 0 {
            let rest: usize = algs[11..].iter().map(|a| a.1).sum();
            algs.truncate(11);
            let other = format!("{} ({})", t(lang, "report.other"), extra + 1);
            algs.push((other.clone(), rest, format!("{other}: {rest}")));
        }
        let _ = write!(
            o,
            "<section class=\"card\"><h2>{}</h2>",
            tr("report.by_algorithm")
        );
        bar_rows(&mut o, &algs);
        o.push_str("</section>");
    }

    // Open work per CODEOWNERS owner.
    if !s.by_owner.is_empty() {
        let _ = write!(
            o,
            "<section class=\"card\" id=\"owners\"><h2>{}</h2><div class=\"tbl-wrap\"><table><thead><tr><th>{}</th><th style=\"text-align:right\">{}</th><th style=\"text-align:right\">{}</th><th style=\"text-align:right\">{}</th><th style=\"text-align:right\">HNDL</th><th style=\"text-align:right\">{}</th><th>{}</th></tr></thead><tbody>",
            tr("report.owners"),
            tr("report.owner"),
            tr("report.findings"),
            esc(&crate::i18n::capitalize(
                lang,
                &t(lang, "severity.critical")
            )),
            esc(&crate::i18n::capitalize(lang, &t(lang, "severity.high"))),
            tr("report.auto_fixable"),
            tr("report.next_deadline")
        );
        for l in &s.by_owner {
            let name = if l.owner.is_empty() {
                format!("<i class=\"muted\">{}</i>", tr("report.unowned"))
            } else {
                format!("<code>{}</code>", esc(&l.owner))
            };
            let _ = write!(
                o,
                "<tr><td>{name}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"nw\">{}</td></tr>",
                l.findings,
                l.critical,
                l.high,
                l.hndl,
                l.auto_fix,
                esc(l.next_deadline.as_deref().unwrap_or("—"))
            );
        }
        o.push_str("</tbody></table></div><p class=\"muted small\"><code>pqtools report report.json --owner @org/team -o team.html</code></p></section>");
    }

    // Quantum exposure model.
    exposure_card(&mut o, r, lang);

    // Migration plan summary.
    let plan = crate::plan::build(r, lang);
    if !plan.waves.is_empty() {
        let _ = write!(
            o,
            "<section class=\"card\"><h2>{}</h2><div class=\"tbl-wrap\"><table><thead><tr><th>#</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            tr("report.plan"),
            tr("report.summary"),
            tr("report.findings"),
            tr("plan.effort_label"),
            tr("report.deadline"),
            tr("plan.readiness_after")
        );
        for (i, w) in plan.waves.iter().enumerate() {
            let n: usize = w.items.iter().map(|it| it.findings).sum();
            let mut efforts = [0usize; 3];
            for it in &w.items {
                efforts[it.effort as usize] += 1;
            }
            let effort = ["s", "m", "l"]
                .iter()
                .zip(efforts)
                .filter(|(_, c)| *c > 0)
                .map(|(e, c)| format!("{}×{c}", t(lang, &format!("plan.effort.{e}"))))
                .collect::<Vec<_>>()
                .join(" · ");
            let after = match plan.projection.get(i) {
                Some(x) => format!(
                    "{sc}/100 ({g})<div class=\"meter\" role=\"meter\" aria-valuemin=\"0\" aria-valuemax=\"100\" aria-valuenow=\"{sc}\" aria-label=\"{label}\" style=\"width:110px;margin-top:4px\"><i style=\"width:{sc}%;background:{c}\"></i></div>",
                    sc = x.readiness_score,
                    g = esc(&x.grade),
                    label = esc(&tr("plan.readiness_after")),
                    c = meter_color(x.readiness_score),
                ),
                None => "—".into(),
            };
            let fixable: usize = w
                .items
                .iter()
                .filter(|it| it.auto_fix)
                .map(|it| it.findings)
                .sum();
            let auto = if fixable > 0 {
                format!(
                    "<div class=\"small\">⚙ {}</div>",
                    esc(&tf(
                        lang,
                        "plan.auto_fix_wave",
                        &[("n", &fixable.to_string())]
                    ))
                )
            } else {
                String::new()
            };
            let _ = write!(
                o,
                "<tr><td class=\"n\">{}</td><td><b>{}</b><div class=\"muted small\">{}</div>{auto}</td><td class=\"n\">{}</td><td class=\"nw\">{}</td><td class=\"nw\">{}</td><td class=\"nw\">{after}</td></tr>",
                i + 1,
                esc(&w.title),
                esc(&w.description),
                n,
                esc(&effort),
                esc(w.due.as_deref().unwrap_or("—"))
            );
        }
        let _ = write!(
            o,
            "</tbody></table></div><p class=\"muted small\"><code>pqtools plan -f markdown -o plan.md</code> · <code>pqtools fix --apply</code> · <code>pqtools explain &lt;rule&gt;</code></p></section>"
        );
    }

    // Findings table.
    let _ = write!(
        o,
        "<section class=\"card\"><h2>{}</h2>",
        tr("report.findings")
    );
    if active.is_empty() {
        let _ = write!(o, "<p class=\"muted\">{}</p>", tr("report.no_findings"));
    } else {
        let mut cats: BTreeMap<&str, ()> = BTreeMap::new();
        for f in &active {
            cats.insert(f.category.as_str(), ());
        }
        let _ = write!(
            o,
            "<div class=\"filters\"><input id=\"q\" type=\"search\" placeholder=\"{}\" aria-label=\"{}\"><select id=\"fsev\" aria-label=\"{}\"><option value=\"\">{} — {}</option>",
            tr("report.search"),
            tr("report.search"),
            tr("report.severity"),
            tr("report.severity"),
            tr("report.all")
        );
        for sv in Severity::ALL {
            let _ = write!(
                o,
                "<option value=\"{}\">{}</option>",
                sv.as_str(),
                esc(&t(lang, &format!("severity.{}", sv.as_str())))
            );
        }
        let _ = write!(
            o,
            "</select><select id=\"fcat\" aria-label=\"{}\"><option value=\"\">{} — {}</option>",
            tr("report.category"),
            tr("report.category"),
            tr("report.all")
        );
        for c in cats.keys() {
            let _ = write!(
                o,
                "<option value=\"{c}\">{}</option>",
                esc(&t(lang, &format!("category.{c}")))
            );
        }
        let _ = write!(
            o,
            "</select><span id=\"count\" class=\"muted small\" data-tpl=\"{}\"></span></div>",
            esc(&t(lang, "report.showing"))
        );
        let _ = write!(
            o,
            "<div class=\"tbl-wrap\"><table id=\"findings\" class=\"sortable\"><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            tr("report.severity"),
            tr("report.score"),
            tr("report.title_col"),
            tr("report.location"),
            tr("report.category"),
            tr("report.replacement"),
            tr("report.deadline")
        );
        for f in &active {
            let sev_name = t(lang, &format!("severity.{}", f.severity.as_str()));
            let status = t(lang, &format!("status.{}", f.status.as_str()));
            let mut tags = String::new();
            if f.hndl {
                tags.push_str("<span class=\"tag\">HNDL</span>");
            }
            let remediation = f
                .remediation
                .as_deref()
                .map(|r| {
                    format!(
                        "<details><summary>{}</summary><div class=\"small\">{}</div></details>",
                        tr("report.remediation"),
                        esc(r)
                    )
                })
                .unwrap_or_default();
            let _ = write!(
                o,
                "<tr data-sev=\"{sv}\" data-cat=\"{cat}\"><td class=\"nw\" data-v=\"{rank}\"><span class=\"dot {cls}\"></span>{sevn}</td><td class=\"n\">{score}</td><td>{title}{tags}<div class=\"muted small\">{alg} · {status} · <code>{rule}</code></div>{remediation}</td><td>{loc}</td><td>{catn}</td><td>{repl}</td><td class=\"nw\" data-v=\"{dl}\">{dl}</td></tr>",
                sv = f.severity.as_str(),
                cat = f.category.as_str(),
                rank = 5 - Severity::ALL
                    .iter()
                    .position(|x| *x == f.severity)
                    .unwrap_or(4),
                cls = sev_class(f.severity),
                sevn = esc(&sev_name),
                score = f.score,
                title = esc(&f.title),
                alg = esc(&f.algorithm.name),
                status = esc(&status),
                rule = esc(&f.rule_id),
                loc = location_html(f),
                catn = esc(&t(lang, &format!("category.{}", f.category.as_str()))),
                repl = esc(f.replacement.as_deref().unwrap_or("")),
                dl = esc(f.deadline.as_deref().unwrap_or("")),
            );
        }
        o.push_str("</tbody></table></div>");
    }
    o.push_str("</section>");

    // Endpoints.
    if !r.endpoints.is_empty() {
        let _ = write!(
            o,
            "<section class=\"card\"><h2>{}</h2><div class=\"tbl-wrap\"><table class=\"sortable\"><thead><tr><th>Endpoint</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            tr("report.endpoints"),
            tr("report.protocol"),
            tr("report.pq_ready"),
            tr("report.group"),
            tr("report.versions")
        );
        for e in &r.endpoints {
            let mut ready = if e.pq_ready {
                format!("<span class=\"ok\">✓ {}</span>", tr("report.yes"))
            } else {
                format!("✕ {}", tr("report.no"))
            };
            match (e.hybrid_first_flight, e.client_hello_bytes) {
                (Some(true), Some(n)) => {
                    let _ = write!(
                        ready,
                        "<br><small class=\"muted\">{} ✓ {n} B</small>",
                        tr("report.first_flight")
                    );
                    if e.pq_verified == Some(true) {
                        let _ = write!(
                            ready,
                            "<br><small class=\"muted\">{} ✓</small>",
                            tr("report.pq_verified")
                        );
                    }
                }
                (Some(false), _) => {
                    let _ = write!(ready, "<br><small>{} ✕</small>", tr("report.first_flight"));
                }
                _ => {}
            }
            let mut name = format!("<code>{}:{}</code>", esc(&e.host), e.port);
            if let Some(x) = &e.traffic {
                let share = tf(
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
                                    &crate::sniff::percent(x.pq_sessions, x.sessions).to_string(),
                                )],
                            ),
                        ),
                        ("n", &x.sessions.to_string()),
                    ],
                );
                let _ = write!(ready, "<br><small class=\"muted\">{}</small>", esc(&share));
                if let Some(sni) = x.server_names.first() {
                    let _ = write!(name, "<br><small class=\"muted\">{}</small>", esc(sni));
                }
            }
            let group = if e.pq_groups.is_empty() {
                e.negotiated_group
                    .clone()
                    .or_else(|| e.error.clone())
                    .unwrap_or_default()
            } else {
                e.pq_groups.join(", ")
            };
            let _ = write!(
                o,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                name,
                esc(&e.protocol),
                ready,
                esc(&group),
                esc(&e.versions.join(", "))
            );
        }
        o.push_str("</tbody></table></div></section>");
    }

    // Certificates.
    if !r.certificates.is_empty() {
        let _ = write!(
            o,
            "<section class=\"card\"><h2>{}</h2><div class=\"tbl-wrap\"><table class=\"sortable\"><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            tr("report.certificates"),
            tr("report.subject"),
            tr("report.issuer"),
            tr("report.public_key"),
            tr("report.signature"),
            tr("report.valid_until"),
            tr("report.location")
        );
        for c in &r.certificates {
            let loc = c
                .locations
                .first()
                .map(|l| format!("<code>{}</code>", esc(&l.display())))
                .unwrap_or_default();
            let _ = write!(
                o,
                "<tr><td>{}{}</td><td>{}</td><td>{}</td><td>{}</td><td data-v=\"{na}\">{na}</td><td>{}</td></tr>",
                esc(&c.subject),
                if c.is_ca {
                    "<span class=\"tag\">CA</span>"
                } else {
                    ""
                },
                esc(&c.issuer),
                esc(&c.public_key.name),
                esc(&c.signature.name),
                loc,
                na = esc(&c.not_after),
            );
        }
        o.push_str("</tbody></table></div></section>");
    }

    // Keys.
    if !r.keys.is_empty() {
        let _ = write!(
            o,
            "<section class=\"card\"><h2>{}</h2><div class=\"tbl-wrap\"><table class=\"sortable\"><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            tr("report.keys"),
            tr("report.algorithm"),
            tr("report.kind"),
            tr("report.format"),
            tr("report.location")
        );
        for k in &r.keys {
            let loc = k
                .locations
                .first()
                .map(|l| format!("<code>{}</code>", esc(&l.display())))
                .unwrap_or_default();
            let _ = write!(
                o,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&k.algorithm.name),
                esc(&k.kind),
                esc(&k.format),
                loc
            );
        }
        o.push_str("</tbody></table></div></section>");
    }

    // Libraries.
    if !r.libraries.is_empty() {
        let _ = write!(
            o,
            "<section class=\"card\"><h2>{}</h2><div class=\"tbl-wrap\"><table class=\"sortable\"><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            tr("report.libraries"),
            tr("report.ecosystem"),
            tr("report.title_col"),
            tr("report.version"),
            tr("report.pqc_support"),
            tr("report.location")
        );
        for l in &r.libraries {
            let _ = write!(
                o,
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td><td><code>{}</code></td></tr>",
                esc(&l.ecosystem),
                esc(&l.name),
                esc(l.version.as_deref().unwrap_or("")),
                esc(&l.pqc_support),
                esc(&l.manifest)
            );
        }
        o.push_str("</tbody></table></div></section>");
    }

    // Profile milestones + landscape.
    o.push_str("<div class=\"grid\">");
    if let Some(p) = profile {
        let _ = write!(
            o,
            "<section class=\"card\"><h2>{} — {}</h2><ul class=\"events\">",
            tr("report.milestones"),
            esc(p.name)
        );
        for m in p.milestones {
            let _ = write!(
                o,
                "<li><b>{}</b> — {}</li>",
                esc(m.date),
                esc(if lang == Lang::Tr { m.tr } else { m.en })
            );
        }
        o.push_str("</ul>");
        let note = p.note(lang);
        if !note.is_empty() {
            let _ = write!(o, "<p class=\"muted small\">{}</p>", esc(note));
        }
        o.push_str("</section>");
    }
    let _ = write!(
        o,
        "<section class=\"card\"><h2>{}</h2><ul class=\"events\">",
        tr("report.landscape")
    );
    for e in landscape::events().iter().take(6) {
        let title = match safe_url(&e.source) {
            Some(u) => format!(
                "<a href=\"{u}\" rel=\"noopener noreferrer\">{}</a>",
                esc(e.title.get(lang))
            ),
            None => esc(e.title.get(lang)),
        };
        let _ = write!(
            o,
            "<li><b>{}</b> — {}<div class=\"muted small\">{}</div></li>",
            esc(&e.date),
            title,
            esc(e.impact.get(lang))
        );
    }
    o.push_str("</ul></section></div>");

    // Scan issues.
    if !r.issues.is_empty() {
        let _ = write!(
            o,
            "<section class=\"card\"><h2>{}</h2><div class=\"tbl-wrap\"><table><thead><tr><th>{}</th><th>{}</th></tr></thead><tbody>",
            tr("report.issues"),
            tr("report.location"),
            tr("report.message")
        );
        for i in &r.issues {
            let _ = write!(
                o,
                "<tr><td><code>{}</code></td><td>{}</td></tr>",
                esc(&i.target),
                esc(&i.message)
            );
        }
        o.push_str("</tbody></table></div></section>");
    }

    let _ = writeln!(
        o,
        "<footer>pqtools {} · {} · {}: {} ms</footer></div><div id=\"tip\" role=\"tooltip\"></div></div><script>{}</script></body></html>",
        esc(&r.tool.version),
        tr("report.disclaimer"),
        tr("report.duration"),
        r.scan.duration_ms,
        SCRIPT
    );
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_renders_empty_report() {
        assert_eq!(
            esc("<a href=\"x\">&'"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;"
        );
        assert!(safe_url("javascript:alert(1)").is_none());
        let html = render(&ScanReport::new(), Lang::En);
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("</html>"));
        assert!(!html.contains("{}"));
    }
}
