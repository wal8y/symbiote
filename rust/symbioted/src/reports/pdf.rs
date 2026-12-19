use super::doc::{Block, Cell, Doc, Kpi, Table, Tone};
use super::pdfdoc::{fit, text_width, wrap, Pdf, Rgb, PAGE_H, PAGE_W};

const MARGIN: f64 = 40.0;
const WIDTH: f64 = PAGE_W - 2.0 * MARGIN;
const BOTTOM: f64 = PAGE_H - 52.0;
const INK: Rgb = (0x1f, 0x17, 0x33);
const MUTED: Rgb = (0x6b, 0x63, 0x80);
const DEEP: Rgb = (0x3b, 0x07, 0x64);
const BRAND: Rgb = (0x7c, 0x3a, 0xed);
const WASH: Rgb = (0xf6, 0xf1, 0xff);
const LINE: Rgb = (0xe4, 0xd8, 0xfb);
const WHITE: Rgb = (0xff, 0xff, 0xff);
const PDF_ROW_LIMIT: usize = 220;

struct Layout {
    pdf: Pdf,
    y: f64,
    title: String,
}

impl Layout {
    fn new_page(&mut self) {
        self.pdf.add_page();
        let title = self.title.clone();
        let mut c = self.pdf.current();
        c.rect(0.0, 0.0, PAGE_W, 6.0, Some(BRAND), None);
        c.text(MARGIN, 26.0, 8.0, true, BRAND, "SYMBIOTE");
        c.text_right(PAGE_W - MARGIN, 26.0, 8.0, false, MUTED, &fit(&title, 8.0, false, 360.0));
        c.line(MARGIN, 33.0, PAGE_W - MARGIN, 33.0, 0.5, LINE);
        self.y = 50.0;
    }

    fn ensure(&mut self, height: f64) {
        if self.y + height > BOTTOM {
            self.new_page();
        }
    }
}

fn tone(t: Tone) -> Rgb {
    t.rgb()
}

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

fn cover(l: &mut Layout, doc: &Doc) {
    l.pdf.add_page();
    let mut c = l.pdf.current();
    c.rect(0.0, 0.0, PAGE_W, 150.0, Some(DEEP), None);
    c.rect(0.0, 146.0, PAGE_W, 4.0, Some(BRAND), None);
    c.polygon(&[(PAGE_W - 170.0, 0.0), (PAGE_W, 0.0), (PAGE_W, 146.0), (PAGE_W - 60.0, 146.0)], (0x58, 0x1c, 0x87));
    c.text(MARGIN, 42.0, 9.0, true, (0xd8, 0xb4, 0xfe), "S Y M B I O T E   \u{b7}   S E C U R I T Y   R E P O R T");
    c.text(MARGIN, 80.0, 24.0, true, WHITE, &fit(&doc.title, 24.0, true, WIDTH - 120.0));
    c.text(MARGIN, 104.0, 10.5, false, (0xe9, 0xd5, 0xff), &fit(&doc.period_label, 10.5, false, WIDTH));
    c.text(MARGIN, 124.0, 8.5, false, (0xc4, 0xb5, 0xfd), &format!("Generated {} \u{b7} times in {}", doc.generated, doc.timezone));
    l.y = 172.0;
    let lines = wrap(&doc.headline, 10.0, false, WIDTH - 24.0);
    let height = 16.0 + lines.len() as f64 * 13.0;
    let mut c = l.pdf.current();
    c.rect(MARGIN, l.y, WIDTH, height, Some(WASH), None);
    c.rect(MARGIN, l.y, 3.0, height, Some(BRAND), None);
    for (i, line) in lines.iter().enumerate() {
        c.text(MARGIN + 14.0, l.y + 19.0 + i as f64 * 13.0, 10.0, false, INK, line);
    }
    l.y += height + 18.0;
}

fn section_title(l: &mut Layout, title: &str) {
    l.ensure(120.0);
    let y = l.y;
    let mut c = l.pdf.current();
    c.text(MARGIN, y + 14.0, 13.0, true, DEEP, title);
    c.rect(MARGIN, y + 20.0, 28.0, 2.5, Some(BRAND), None);
    c.line(MARGIN + 30.0, y + 21.25, PAGE_W - MARGIN, y + 21.25, 0.5, LINE);
    l.y += 32.0;
}

fn block_title(l: &mut Layout, title: &str) {
    let y = l.y;
    l.pdf.current().text(MARGIN, y + 9.0, 9.5, true, INK, title);
    l.y += 16.0;
}

fn kpis(l: &mut Layout, items: &[Kpi]) {
    let per_row = 4usize;
    let gap = 8.0;
    let w = (WIDTH - gap * (per_row as f64 - 1.0)) / per_row as f64;
    let h = 58.0;
    for row in items.chunks(per_row) {
        l.ensure(h + 8.0);
        let y = l.y;
        let mut c = l.pdf.current();
        for (i, kpi) in row.iter().enumerate() {
            let x = MARGIN + i as f64 * (w + gap);
            c.rect(x, y, w, h, Some(WASH), Some((LINE, 0.6)));
            c.rect(x, y, 3.0, h, Some(tone(kpi.tone)), None);
            c.text(x + 10.0, y + 15.0, 6.8, true, MUTED, &fit(&kpi.label.to_uppercase(), 6.8, true, w - 16.0));
            c.text(x + 10.0, y + 36.0, 16.0, true, INK, &fit(&kpi.value, 16.0, true, w - 16.0));
            if let Some(hint) = &kpi.hint {
                c.text(x + 10.0, y + 50.0, 6.8, false, MUTED, &fit(hint, 6.8, false, w - 16.0));
            }
        }
        l.y += h + 8.0;
    }
    l.y += 6.0;
}

fn text_block(l: &mut Layout, text: &str) {
    for line in wrap(text, 9.0, false, WIDTH) {
        l.ensure(13.0);
        let y = l.y;
        l.pdf.current().text(MARGIN, y + 9.0, 9.0, false, INK, &line);
        l.y += 12.5;
    }
    l.y += 6.0;
}

fn bars(l: &mut Layout, title: &str, items: &[(String, f64, Tone)], unit: &str) {
    l.ensure(40.0);
    block_title(l, title);
    if items.is_empty() {
        text_block(l, "Nothing recorded in this period.");
        return;
    }
    let max = items.iter().map(|i| i.1).fold(0.0_f64, f64::max).max(1.0);
    let label_w = 170.0;
    let value_w = 60.0;
    let bar_w = WIDTH - label_w - value_w - 10.0;
    for (label, value, t) in items.iter().take(14) {
        l.ensure(16.0);
        let y = l.y;
        let mut c = l.pdf.current();
        c.text(MARGIN, y + 9.5, 8.0, false, INK, &fit(label, 8.0, false, label_w - 8.0));
        c.rect(MARGIN + label_w, y + 2.0, bar_w, 9.0, Some((0xf3, 0xef, 0xfb)), None);
        c.rect(MARGIN + label_w, y + 2.0, (value / max * bar_w).max(1.5), 9.0, Some(tone(*t)), None);
        let text = if unit.is_empty() { short(*value) } else { format!("{} {unit}", short(*value)) };
        c.text_right(PAGE_W - MARGIN, y + 9.5, 8.0, true, INK, &text);
        l.y += 15.0;
    }
    l.y += 10.0;
}

fn trend(l: &mut Layout, title: &str, labels: &[String], series: &[(String, Vec<f64>, Tone)]) {
    let h = 130.0;
    l.ensure(h + 50.0);
    block_title(l, title);
    let top = l.y;
    let left = MARGIN + 34.0;
    let right = PAGE_W - MARGIN;
    let bottom = top + h;
    let max = series.iter().flat_map(|s| s.1.iter().copied()).fold(0.0_f64, f64::max).max(1.0);
    let nice = nice_max(max);
    let mut c = l.pdf.current();
    for step in 0..=4 {
        let value = nice * f64::from(step) / 4.0;
        let y = bottom - h * f64::from(step) / 4.0;
        c.line(left, y, right, y, 0.4, if step == 0 { (0xc4, 0xb5, 0xfd) } else { (0xee, 0xe8, 0xfa) });
        c.text_right(left - 5.0, y + 2.5, 6.5, false, MUTED, &short(value));
    }
    let n = labels.len().max(1);
    let x_at = |i: usize| if n <= 1 { (left + right) / 2.0 } else { left + (right - left) * i as f64 / (n - 1) as f64 };
    let every = (n / 8).max(1);
    for (i, label) in labels.iter().enumerate() {
        if i % every == 0 || i + 1 == n {
            let w = text_width(label, 6.5, false);
            c.text((x_at(i) - w / 2.0).clamp(left - 10.0, right - w), bottom + 11.0, 6.5, false, MUTED, label);
        }
    }
    for (_, values, t) in series {
        let points: Vec<(f64, f64)> = values.iter().enumerate().map(|(i, v)| (x_at(i), bottom - v / nice * h)).collect();
        if points.len() > 1 {
            let mut area = points.clone();
            area.push((x_at(values.len() - 1), bottom));
            area.push((x_at(0), bottom));
            let (r, g, b) = tone(*t);
            let wash = (blend(r), blend(g), blend(b));
            if series.len() == 1 {
                c.polygon(&area, wash);
            }
            c.polyline(&points, 1.6, tone(*t));
        }
        for (x, y) in &points {
            if points.len() <= 31 {
                c.rect(x - 1.6, y - 1.6, 3.2, 3.2, Some(tone(*t)), None);
            }
        }
    }
    let mut x = left;
    for (name, _, t) in series {
        c.rect(x, bottom + 19.0, 8.0, 8.0, Some(tone(*t)), None);
        c.text(x + 12.0, bottom + 26.0, 7.5, false, INK, name);
        x += 24.0 + text_width(name, 7.5, false);
    }
    l.y = bottom + 40.0;
}

fn blend(channel: u8) -> u8 {
    (f64::from(channel) * 0.18 + 255.0 * 0.82).round() as u8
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

fn split(l: &mut Layout, title: &str, parts: &[(String, f64, Tone)]) {
    l.ensure(56.0);
    block_title(l, title);
    let total: f64 = parts.iter().map(|p| p.1).sum();
    let y = l.y;
    let mut c = l.pdf.current();
    if total <= 0.0 {
        c.rect(MARGIN, y, WIDTH, 14.0, Some((0xf3, 0xef, 0xfb)), None);
    } else {
        let mut x = MARGIN;
        for (_, value, t) in parts {
            let w = value / total * WIDTH;
            c.rect(x, y, w, 14.0, Some(tone(*t)), None);
            x += w;
        }
    }
    let mut x = MARGIN;
    for (name, value, t) in parts {
        let pct = if total > 0.0 { value * 100.0 / total } else { 0.0 };
        let label = format!("{name}  {}  ({pct:.1}%)", short(*value));
        c.rect(x, y + 22.0, 8.0, 8.0, Some(tone(*t)), None);
        c.text(x + 12.0, y + 29.0, 7.5, false, INK, &label);
        x += 28.0 + text_width(&label, 7.5, false);
    }
    l.y += 44.0;
}

fn column_widths(table: &Table, rows: &[Vec<String>]) -> Vec<f64> {
    let n = table.columns.len().max(1);
    let natural: Vec<f64> = (0..n)
        .map(|i| {
            let head = text_width(&table.columns.get(i).map(|c| c.to_uppercase()).unwrap_or_default(), 7.0, true);
            let cells = rows.iter().take(60).map(|r| text_width(r.get(i).map(String::as_str).unwrap_or(""), 7.2, false)).fold(0.0_f64, f64::max);
            (head.max(cells) + 10.0).clamp(28.0, 220.0)
        })
        .collect();
    let sum: f64 = natural.iter().sum();
    if sum <= WIDTH {
        return natural.iter().map(|w| w / sum * WIDTH).collect();
    }
    let mut cap = natural.iter().copied().fold(0.0_f64, f64::max);
    for _ in 0..60 {
        let used: f64 = natural.iter().map(|w| w.min(cap)).sum();
        if used <= WIDTH {
            break;
        }
        cap *= 0.95;
    }
    let capped: Vec<f64> = natural.iter().map(|w| w.min(cap)).collect();
    let total: f64 = capped.iter().sum();
    capped.iter().map(|w| w / total * WIDTH).collect()
}

fn table_header(l: &mut Layout, table: &Table, widths: &[f64]) {
    let y = l.y;
    let mut c = l.pdf.current();
    c.rect(MARGIN, y, WIDTH, 15.0, Some(DEEP), None);
    let mut x = MARGIN;
    for (i, w) in widths.iter().enumerate() {
        let head = table.columns.get(i).map(String::as_str).unwrap_or("");
        c.text(x + 5.0, y + 10.5, 7.0, true, WHITE, &fit(&head.to_uppercase(), 7.0, true, w - 8.0));
        x += w;
    }
    l.y += 15.0;
}

fn project(table: &Table) -> Table {
    if table.pdf_columns.is_empty() {
        return table.clone();
    }
    let pick = |cells: &[String]| table.pdf_columns.iter().map(|i| cells.get(*i).cloned().unwrap_or_default()).collect::<Vec<_>>();
    Table {
        id: table.id.clone(),
        title: table.title.clone(),
        columns: pick(&table.columns),
        rows: table.rows.iter().take(table.limit.min(PDF_ROW_LIMIT)).map(|r| pick(r)).collect(),
        limit: table.limit,
        pdf_columns: Vec::new(),
    }
}

fn table(l: &mut Layout, full: &Table) {
    let projected = project(full);
    let table = &projected;
    l.ensure(60.0);
    block_title(l, &table.title);
    let limit = table.limit.min(PDF_ROW_LIMIT);
    let rows: Vec<Vec<String>> = table.rows.iter().take(limit).cloned().collect();
    if rows.is_empty() {
        text_block(l, "No rows in this period.");
        return;
    }
    let widths = column_widths(table, &rows);
    table_header(l, table, &widths);
    for (index, row) in rows.iter().enumerate() {
        if l.y + 13.0 > BOTTOM {
            l.new_page();
            table_header(l, table, &widths);
        }
        let y = l.y;
        let mut c = l.pdf.current();
        if index % 2 == 1 {
            c.rect(MARGIN, y, WIDTH, 13.0, Some((0xfa, 0xf7, 0xff)), None);
        }
        let mut x = MARGIN;
        for (i, w) in widths.iter().enumerate() {
            let cell = row.get(i).map(String::as_str).unwrap_or("");
            c.text(x + 5.0, y + 9.2, 7.2, false, INK, &fit(cell, 7.2, false, w - 8.0));
            x += w;
        }
        c.line(MARGIN, y + 13.0, PAGE_W - MARGIN, y + 13.0, 0.3, (0xee, 0xe8, 0xfa));
        l.y += 13.0;
    }
    if full.rows.len() > rows.len() || !full.pdf_columns.is_empty() {
        l.ensure(14.0);
        let y = l.y;
        let note = if full.rows.len() > rows.len() {
            format!("Showing {} of {} rows. The CSV export has every row and column.", rows.len(), full.rows.len())
        } else {
            "Some columns are left out here; the HTML report and the CSV export have all of them.".to_string()
        };
        l.pdf.current().text(MARGIN, y + 10.0, 7.0, false, MUTED, &note);
        l.y += 14.0;
    }
    l.y += 12.0;
}

fn matrix(l: &mut Layout, title: &str, columns: &[(String, Vec<Cell>)]) {
    l.ensure(40.0);
    block_title(l, title);
    let label_w = 118.0;
    let max = columns.iter().flat_map(|c| c.1.iter().map(|x| x.observed)).max().unwrap_or(0).max(1) as f64;
    for (tactic, cells) in columns {
        let mut rows: Vec<Vec<(String, &Cell, f64)>> = vec![Vec::new()];
        let mut used = 0.0;
        for cell in cells {
            let text = if cell.observed > 0 { format!("{} \u{d7}{}", cell.id, cell.observed) } else { cell.id.clone() };
            let w = text_width(&text, 6.8, true) + 10.0;
            if used + w > WIDTH - label_w && used > 0.0 {
                rows.push(Vec::new());
                used = 0.0;
            }
            used += w + 4.0;
            if let Some(last) = rows.last_mut() {
                last.push((text, cell, w));
            }
        }
        let height = rows.len() as f64 * 16.0 + 4.0;
        l.ensure(height + 4.0);
        let y = l.y;
        let mut c = l.pdf.current();
        c.rect(MARGIN, y, WIDTH, height, Some((0xfc, 0xfa, 0xff)), Some((LINE, 0.5)));
        let observed = cells.iter().filter(|x| x.observed > 0).count();
        c.text(MARGIN + 6.0, y + 11.0, 7.6, true, INK, &fit(tactic, 7.6, true, label_w - 10.0));
        c.text(MARGIN + 6.0, y + 20.5, 6.5, false, MUTED, &format!("{observed} of {} seen", cells.len()));
        for (r, row) in rows.iter().enumerate() {
            let mut x = MARGIN + label_w;
            for (text, cell, w) in row {
                let top = y + 4.0 + r as f64 * 16.0;
                if cell.observed > 0 {
                    let t = 0.35 + 0.65 * (cell.observed as f64 / max).min(1.0);
                    let mix = |a: u8, b: u8| (f64::from(a) * t + f64::from(b) * (1.0 - t)).round() as u8;
                    let fill = (mix(0x6d, 0xc4), mix(0x28, 0xb5), mix(0xd9, 0xfd));
                    c.rect(x, top, *w, 12.0, Some(fill), None);
                    c.text(x + 5.0, top + 8.6, 6.8, true, WHITE, text);
                } else {
                    c.rect(x, top, *w, 12.0, Some(WHITE), Some(((0xd6, 0xcc, 0xea), 0.5)));
                    c.text(x + 5.0, top + 8.6, 6.8, true, MUTED, text);
                }
                x += w + 4.0;
            }
        }
        l.y += height + 4.0;
    }
    l.y += 10.0;
}

pub fn render(doc: &Doc) -> Vec<u8> {
    let mut l = Layout { pdf: Pdf::new(&doc.title), y: 0.0, title: format!("{} \u{b7} {}", doc.title, doc.period_label) };
    cover(&mut l, doc);
    for section in &doc.sections {
        section_title(&mut l, &section.title);
        for block in &section.blocks {
            match block {
                Block::Kpis(items) => kpis(&mut l, items),
                Block::Text(text) => text_block(&mut l, text),
                Block::Bars { title, items, unit } => bars(&mut l, title, items, unit),
                Block::Trend { title, labels, series } => trend(&mut l, title, labels, series),
                Block::Split { title, parts } => split(&mut l, title, parts),
                Block::Table(t) => table(&mut l, t),
                Block::Matrix { title, columns } => matrix(&mut l, title, columns),
            }
        }
        l.y += 8.0;
    }
    let total = l.pdf.page_count();
    let footer = format!("Symbiote \u{b7} {} \u{b7} generated {}", doc.kind.label(), doc.generated);
    for index in 0..total {
        if let Some(mut c) = l.pdf.select(index) {
            c.line(MARGIN, PAGE_H - 34.0, PAGE_W - MARGIN, PAGE_H - 34.0, 0.4, LINE);
            c.text(MARGIN, PAGE_H - 22.0, 7.0, false, MUTED, &fit(&footer, 7.0, false, WIDTH - 80.0));
            c.text_right(PAGE_W - MARGIN, PAGE_H - 22.0, 7.0, true, BRAND, &format!("Page {} of {}", index + 1, total));
        }
    }
    l.pdf.finish()
}
