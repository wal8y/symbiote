use std::fmt::Write;

use super::doc::{Block, Cell, Doc, Kpi, Table, Tone};

const HTML_ROW_LIMIT: usize = 500;

pub fn esc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

const STYLE: &str = r#"
:root{--ink:#1f1733;--muted:#6b6380;--deep:#3b0764;--brand:#7c3aed;--wash:#f6f1ff;--line:#e4d8fb;--zebra:#faf7ff}
*{box-sizing:border-box}
body{margin:0;background:#efeaf8;color:var(--ink);font:13px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.page{max-width:980px;margin:24px auto;background:#fff;box-shadow:0 1px 3px rgba(59,7,100,.12),0 10px 40px rgba(59,7,100,.08)}
.cover{position:relative;overflow:hidden;background:linear-gradient(120deg,#2e0652 0%,#3b0764 55%,#581c87 100%);color:#fff;padding:34px 40px 30px;border-bottom:4px solid var(--brand)}
.cover:after{content:"";position:absolute;right:-60px;top:-40px;width:260px;height:260px;border-radius:50%;background:radial-gradient(circle,rgba(192,132,252,.35),rgba(192,132,252,0) 70%)}
.eyebrow{font-size:11px;letter-spacing:.32em;font-weight:700;color:#d8b4fe;text-transform:uppercase}
.cover h1{margin:10px 0 6px;font-size:30px;line-height:1.15;letter-spacing:-.01em}
.cover .period{color:#e9d5ff;font-size:14px}
.cover .meta{color:#c4b5fd;font-size:12px;margin-top:6px}
.content{padding:26px 40px 34px}
.headline{background:var(--wash);border-left:3px solid var(--brand);padding:12px 16px;margin:0 0 22px;font-size:14px}
h2{font-size:17px;color:var(--deep);margin:26px 0 12px;padding-bottom:8px;border-bottom:1px solid var(--line);position:relative}
h2:after{content:"";position:absolute;left:0;bottom:-2px;width:34px;height:3px;background:var(--brand)}
h3{font-size:12.5px;margin:18px 0 8px;color:var(--ink)}
.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:6px 0 10px}
.kpi{background:var(--wash);border:1px solid var(--line);border-left:3px solid var(--tone);padding:10px 12px}
.kpi .l{font-size:10px;font-weight:700;letter-spacing:.06em;text-transform:uppercase;color:var(--muted)}
.kpi .v{font-size:22px;font-weight:800;margin-top:2px;font-variant-numeric:tabular-nums}
.kpi .h{font-size:11px;color:var(--muted)}
p.text{margin:6px 0 10px;color:#3d3552}
svg{display:block;max-width:100%;height:auto}
svg text{font-family:inherit}
.bars{display:grid;grid-template-columns:minmax(120px,240px) 1fr 70px;gap:5px 10px;align-items:center;font-size:12px}
.bars .track{height:11px;background:#f3effb}
.bars .fill{height:11px}
.bars .n{text-align:right;font-weight:700;font-variant-numeric:tabular-nums}
.bars .lbl{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.legend{display:flex;flex-wrap:wrap;gap:14px;font-size:11.5px;margin-top:6px}
.legend i{display:inline-block;width:10px;height:10px;margin-right:6px;vertical-align:-1px}
.stack{display:flex;height:16px;background:#f3effb}
.stack span{display:block;height:16px}
table{width:100%;border-collapse:collapse;font-size:11.5px;margin:4px 0}
thead th{background:var(--deep);color:#fff;text-align:left;font-size:10px;letter-spacing:.06em;text-transform:uppercase;padding:7px 8px}
tbody td{padding:6px 8px;border-bottom:1px solid #eee8fa;vertical-align:top;overflow-wrap:break-word}
.tw{overflow-x:auto}
.tw td:first-child{white-space:nowrap}
.tw td:last-child{overflow-wrap:anywhere;min-width:140px}
tbody tr:nth-child(even) td{background:var(--zebra)}
.note{font-size:11px;color:var(--muted);margin:4px 0 0}
.tactic{display:grid;grid-template-columns:150px 1fr;gap:10px;border:1px solid var(--line);background:#fcfaff;padding:8px 10px;margin-bottom:6px}
.tactic b{font-size:12px}
.tactic small{display:block;color:var(--muted);font-size:10.5px}
.chips{display:flex;flex-wrap:wrap;gap:4px;align-items:flex-start;align-content:flex-start}
.chip{font-size:10.5px;font-weight:700;padding:2px 7px;border:1px solid #d6ccea;color:var(--muted);background:#fff}
.chip.on{color:#fff;border-color:transparent}
footer{display:flex;justify-content:space-between;color:var(--muted);font-size:11px;border-top:1px solid var(--line);padding:12px 40px 18px}
footer b{color:var(--brand)}
@media (max-width:760px){.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}.content,.cover{padding-left:18px;padding-right:18px}}
@media print{
  @page{size:A4;margin:14mm 12mm}
  body{background:#fff;font-size:11px}
  .page{box-shadow:none;margin:0;max-width:none}
  .cover,.kpi,.chip.on,thead th,.fill,.stack span,.legend i,tbody tr:nth-child(even) td{-webkit-print-color-adjust:exact;print-color-adjust:exact}
  h2,h3{break-after:avoid}
  .kpis,.tactic,svg,.bars{break-inside:avoid}
  tr{break-inside:avoid}
  thead{display:table-header-group}
}
"#;

fn short(value: f64) -> String {
    if value.abs() >= 1_000_000.0 {
        format!("{:.1}M", value / 1_000_000.0)
    } else if value.abs() >= 10_000.0 {
        format!("{:.0}k", value / 1000.0)
    } else if value.abs() >= 1000.0 {
        format!("{:.1}k", value / 1000.0)
    } else if value.fract().abs() > 0.001 {
        format!("{value:.1}")
    } else {
        format!("{value:.0}")
    }
}

fn kpis(out: &mut String, items: &[Kpi]) {
    out.push_str("<div class=\"kpis\">");
    for k in items {
        let _ = write!(
            out,
            "<div class=\"kpi\" style=\"--tone:{}\"><div class=\"l\">{}</div><div class=\"v\">{}</div>{}</div>",
            k.tone.hex(),
            esc(&k.label),
            esc(&k.value),
            k.hint.as_deref().map(|h| format!("<div class=\"h\">{}</div>", esc(h))).unwrap_or_default()
        );
    }
    out.push_str("</div>");
}

fn bars(out: &mut String, title: &str, items: &[(String, f64, Tone)], unit: &str) {
    let _ = write!(out, "<h3>{}</h3>", esc(title));
    if items.is_empty() {
        out.push_str("<p class=\"note\">Nothing recorded in this period.</p>");
        return;
    }
    let max = items.iter().map(|i| i.1).fold(0.0_f64, f64::max).max(1.0);
    out.push_str("<div class=\"bars\">");
    for (label, value, tone) in items.iter().take(15) {
        let width = (value / max * 100.0).clamp(0.6, 100.0);
        let shown = if unit.is_empty() { short(*value) } else { format!("{} {}", short(*value), esc(unit)) };
        let _ = write!(
            out,
            "<div class=\"lbl\" title=\"{0}\">{0}</div><div class=\"track\"><div class=\"fill\" style=\"width:{width:.1}%;background:{1}\"></div></div><div class=\"n\">{2}</div>",
            esc(label),
            tone.hex(),
            shown
        );
    }
    out.push_str("</div>");
}

fn nice_max(max: f64) -> f64 {
    let magnitude = 10f64.powf(max.log10().floor());
    for step in [1.0, 2.0, 2.5, 5.0, 10.0] {
        if step * magnitude >= max {
            return step * magnitude;
        }
    }
    10.0 * magnitude
}

fn trend(out: &mut String, title: &str, labels: &[String], series: &[(String, Vec<f64>, Tone)]) {
    let _ = write!(out, "<h3>{}</h3>", esc(title));
    let (w, h, left, right, top, bottom) = (900.0, 220.0, 46.0, 890.0, 10.0, 190.0);
    let max = nice_max(series.iter().flat_map(|s| s.1.iter().copied()).fold(0.0_f64, f64::max).max(1.0));
    let n = labels.len().max(1);
    let x_at = |i: usize| if n <= 1 { (left + right) / 2.0 } else { left + (right - left) * i as f64 / (n - 1) as f64 };
    let y_at = |v: f64| bottom - (bottom - top) * v / max;
    let _ = write!(out, "<svg viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"{}\">", esc(title));
    for step in 0..=4 {
        let value = max * f64::from(step) / 4.0;
        let y = y_at(value);
        let _ = write!(
            out,
            "<line x1=\"{left}\" x2=\"{right}\" y1=\"{y:.1}\" y2=\"{y:.1}\" stroke=\"{}\" stroke-width=\"1\"/><text x=\"{}\" y=\"{:.1}\" font-size=\"11\" fill=\"#6b6380\" text-anchor=\"end\">{}</text>",
            if step == 0 { "#c4b5fd" } else { "#eee8fa" },
            left - 6.0,
            y + 4.0,
            short(value)
        );
    }
    let every = (n / 10).max(1);
    for (i, label) in labels.iter().enumerate() {
        if i % every == 0 || i + 1 == n {
            let anchor = if n > 1 && i == 0 { "start" } else if n > 1 && i + 1 == n { "end" } else { "middle" };
            let _ = write!(out, "<text x=\"{:.1}\" y=\"{}\" font-size=\"11\" fill=\"#6b6380\" text-anchor=\"{anchor}\">{}</text>", x_at(i), bottom + 20.0, esc(label));
        }
    }
    for (name, values, tone) in series {
        let points: Vec<String> = values.iter().enumerate().map(|(i, v)| format!("{:.1},{:.1}", x_at(i), y_at(*v))).collect();
        if series.len() == 1 && values.len() > 1 {
            let _ = write!(
                out,
                "<polygon points=\"{:.1},{bottom} {} {:.1},{bottom}\" fill=\"{}\" fill-opacity=\".14\"/>",
                x_at(0),
                points.join(" "),
                x_at(values.len() - 1),
                tone.hex()
            );
        }
        let _ = write!(out, "<polyline points=\"{}\" fill=\"none\" stroke=\"{}\" stroke-width=\"2.4\" stroke-linejoin=\"round\" stroke-linecap=\"round\"><title>{}</title></polyline>", points.join(" "), tone.hex(), esc(name));
        if values.len() <= 31 {
            for (i, v) in values.iter().enumerate() {
                let _ = write!(out, "<circle cx=\"{:.1}\" cy=\"{:.1}\" r=\"3\" fill=\"{}\"><title>{}: {}</title></circle>", x_at(i), y_at(*v), tone.hex(), esc(labels.get(i).map(String::as_str).unwrap_or("")), short(*v));
            }
        }
    }
    out.push_str("</svg><div class=\"legend\">");
    for (name, _, tone) in series {
        let _ = write!(out, "<span><i style=\"background:{}\"></i>{}</span>", tone.hex(), esc(name));
    }
    out.push_str("</div>");
}

fn split(out: &mut String, title: &str, parts: &[(String, f64, Tone)]) {
    let _ = write!(out, "<h3>{}</h3><div class=\"stack\">", esc(title));
    let total: f64 = parts.iter().map(|p| p.1).sum();
    if total > 0.0 {
        for (name, value, tone) in parts {
            let _ = write!(out, "<span title=\"{}\" style=\"width:{:.2}%;background:{}\"></span>", esc(name), value / total * 100.0, tone.hex());
        }
    }
    out.push_str("</div><div class=\"legend\">");
    for (name, value, tone) in parts {
        let pct = if total > 0.0 { value * 100.0 / total } else { 0.0 };
        let _ = write!(out, "<span><i style=\"background:{}\"></i>{} <b>{}</b> ({pct:.1}%)</span>", tone.hex(), esc(name), short(*value));
    }
    out.push_str("</div>");
}

fn table(out: &mut String, t: &Table) {
    let _ = write!(out, "<h3>{}</h3>", esc(&t.title));
    if t.rows.is_empty() {
        out.push_str("<p class=\"note\">No rows in this period.</p>");
        return;
    }
    out.push_str("<div class=\"tw\"><table><thead><tr>");
    for column in &t.columns {
        let _ = write!(out, "<th>{}</th>", esc(column));
    }
    out.push_str("</tr></thead><tbody>");
    let limit = t.limit.min(HTML_ROW_LIMIT);
    for row in t.rows.iter().take(limit) {
        out.push_str("<tr>");
        for cell in row {
            let shown: String = cell.chars().take(2000).collect();
            let _ = write!(out, "<td>{}</td>", esc(&shown));
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></div>");
    if t.rows.len() > limit {
        let _ = write!(out, "<p class=\"note\">Showing {limit} of {} rows. The CSV export <code>{}.csv</code> has every row.</p>", t.rows.len(), esc(&t.id));
    }
}

fn matrix(out: &mut String, title: &str, columns: &[(String, Vec<Cell>)]) {
    let _ = write!(out, "<h3>{}</h3>", esc(title));
    let max = columns.iter().flat_map(|c| c.1.iter().map(|x| x.observed)).max().unwrap_or(0).max(1) as f64;
    for (tactic, cells) in columns {
        let seen = cells.iter().filter(|c| c.observed > 0).count();
        let _ = write!(out, "<div class=\"tactic\"><div><b>{}</b><small>{seen} of {} techniques seen</small></div><div class=\"chips\">", esc(tactic), cells.len());
        for cell in cells {
            if cell.observed > 0 {
                let t = 0.35 + 0.65 * (cell.observed as f64 / max).min(1.0);
                let _ = write!(
                    out,
                    "<span class=\"chip on\" style=\"background:rgba(109,40,217,{t:.2})\" title=\"{} \u{b7} {} alerts\">{} \u{d7}{}</span>",
                    esc(&cell.name),
                    cell.observed,
                    esc(&cell.id),
                    cell.observed
                );
            } else {
                let _ = write!(out, "<span class=\"chip\" title=\"{} \u{b7} detection available, not observed\">{}</span>", esc(&cell.name), esc(&cell.id));
            }
        }
        out.push_str("</div></div>");
    }
}

pub fn render(doc: &Doc) -> String {
    let mut out = String::with_capacity(64 * 1024);
    let _ = write!(
        out,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"generator\" content=\"Symbiote\"><title>{} \u{b7} {}</title><style>{}</style></head><body><div class=\"page\">",
        esc(&doc.title),
        esc(&doc.period_label),
        STYLE
    );
    let _ = write!(
        out,
        "<header class=\"cover\"><div class=\"eyebrow\">Symbiote \u{b7} security report</div><h1>{}</h1><div class=\"period\">{}</div><div class=\"meta\">Generated {} \u{b7} times in {}</div></header><main class=\"content\"><p class=\"headline\">{}</p>",
        esc(&doc.title),
        esc(&doc.period_label),
        esc(&doc.generated),
        esc(&doc.timezone),
        esc(&doc.headline)
    );
    for section in &doc.sections {
        let _ = write!(out, "<section><h2>{}</h2>", esc(&section.title));
        for block in &section.blocks {
            match block {
                Block::Kpis(items) => kpis(&mut out, items),
                Block::Text(text) => {
                    let _ = write!(out, "<p class=\"text\">{}</p>", esc(text));
                }
                Block::Bars { title, items, unit } => bars(&mut out, title, items, unit),
                Block::Trend { title, labels, series } => trend(&mut out, title, labels, series),
                Block::Split { title, parts } => split(&mut out, title, parts),
                Block::Table(t) => table(&mut out, t),
                Block::Matrix { title, columns } => matrix(&mut out, title, columns),
            }
        }
        out.push_str("</section>");
    }
    let _ = write!(
        out,
        "</main><footer><span>Symbiote \u{b7} {}</span><span>Generated <b>{}</b></span></footer></div></body></html>",
        esc(doc.kind.label()),
        esc(&doc.generated)
    );
    out
}
