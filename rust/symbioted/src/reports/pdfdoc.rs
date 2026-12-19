use std::io::Write;

use flate2::write::ZlibEncoder;
use flate2::Compression;

pub const PAGE_W: f64 = 595.28;
pub const PAGE_H: f64 = 841.89;

const REGULAR: [u16; 95] = [
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278,
    584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944,
    667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500,
    278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
];

const BOLD: [u16; 95] = [
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333,
    584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944,
    667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556,
    333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
];

pub type Rgb = (u8, u8, u8);

pub fn win_ansi(ch: char) -> u8 {
    match ch {
        ' '..='~' => ch as u8,
        '\u{a0}'..='\u{ff}' => ch as u32 as u8,
        '\u{2013}' => 0x96,
        '\u{2014}' => 0x97,
        '\u{2022}' => 0x95,
        '\u{2026}' => 0x85,
        '\u{2018}' => 0x91,
        '\u{2019}' => 0x92,
        '\u{201c}' => 0x93,
        '\u{201d}' => 0x94,
        '\u{20ac}' => 0x80,
        '\u{2122}' => 0x99,
        '\t' | '\n' | '\r' => b' ',
        _ => b'?',
    }
}

fn glyph_width(code: u8, bold: bool) -> u16 {
    let table = if bold { &BOLD } else { &REGULAR };
    match code {
        32..=126 => table[(code - 32) as usize],
        0x96 => 556,
        0x97 | 0x85 | 0x99 => 1000,
        0x95 => 350,
        0x91 | 0x92 => if bold { 278 } else { 222 },
        0x93 | 0x94 => if bold { 500 } else { 333 },
        0xb7 => 278,
        0xd7 => 584,
        0xa0..=0xbf => 400,
        0xc0..=0xff => 556,
        _ => 556,
    }
}

pub fn text_width(text: &str, size: f64, bold: bool) -> f64 {
    text.chars().map(|ch| f64::from(glyph_width(win_ansi(ch), bold))).sum::<f64>() * size / 1000.0
}

pub fn fit(text: &str, size: f64, bold: bool, max: f64) -> String {
    if text_width(text, size, bold) <= max {
        return text.to_string();
    }
    let ellipsis = text_width("\u{2026}", size, bold);
    let mut out = String::new();
    let mut used = 0.0;
    for ch in text.chars() {
        let w = f64::from(glyph_width(win_ansi(ch), bold)) * size / 1000.0;
        if used + w + ellipsis > max {
            break;
        }
        used += w;
        out.push(ch);
    }
    out.push('\u{2026}');
    out
}

pub fn wrap(text: &str, size: f64, bold: bool, max: f64) -> Vec<String> {
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut line = String::new();
        for word in paragraph.split_whitespace() {
            let candidate = if line.is_empty() { word.to_string() } else { format!("{line} {word}") };
            if text_width(&candidate, size, bold) <= max || line.is_empty() {
                line = if text_width(&candidate, size, bold) > max { fit(&candidate, size, bold, max) } else { candidate };
            } else {
                lines.push(std::mem::take(&mut line));
                line = if text_width(word, size, bold) > max { fit(word, size, bold, max) } else { word.to_string() };
            }
        }
        lines.push(line);
    }
    lines
}

fn num(value: f64) -> String {
    let rounded = (value * 100.0).round() / 100.0;
    if rounded == rounded.trunc() {
        format!("{}", rounded as i64)
    } else {
        format!("{rounded:.2}")
    }
}

fn color(rgb: Rgb) -> String {
    format!("{} {} {}", num(f64::from(rgb.0) / 255.0), num(f64::from(rgb.1) / 255.0), num(f64::from(rgb.2) / 255.0))
}

pub struct Pdf {
    pages: Vec<Vec<u8>>,
    title: String,
}

impl Pdf {
    pub fn new(title: &str) -> Pdf {
        Pdf { pages: Vec::new(), title: title.to_string() }
    }

    pub fn add_page(&mut self) {
        self.pages.push(Vec::new());
    }

    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    pub fn select(&mut self, index: usize) -> Option<Canvas<'_>> {
        self.pages.get_mut(index).map(|ops| Canvas { ops })
    }

    pub fn current(&mut self) -> Canvas<'_> {
        if self.pages.is_empty() {
            self.pages.push(Vec::new());
        }
        let last = self.pages.len() - 1;
        Canvas { ops: &mut self.pages[last] }
    }

    pub fn finish(self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut offsets: Vec<usize> = Vec::new();
        out.extend_from_slice(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");
        let page_count = self.pages.len().max(1);
        let first_page = 5;
        let mut objects: Vec<Vec<u8>> = Vec::new();
        objects.push(b"<< /Type /Catalog /Pages 2 0 R >>".to_vec());
        let kids: Vec<String> = (0..page_count).map(|i| format!("{} 0 R", first_page + i * 2)).collect();
        objects.push(format!("<< /Type /Pages /Kids [{}] /Count {} >>", kids.join(" "), page_count).into_bytes());
        objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec());
        objects.push(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>".to_vec());
        let pages = if self.pages.is_empty() { vec![Vec::new()] } else { self.pages };
        for (i, ops) in pages.iter().enumerate() {
            let content_id = first_page + i * 2 + 1;
            objects.push(
                format!(
                    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {} {}] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>",
                    num(PAGE_W),
                    num(PAGE_H),
                    content_id
                )
                .into_bytes(),
            );
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            let compressed = encoder.write_all(ops).and_then(|_| encoder.finish());
            let mut stream = Vec::new();
            match compressed {
                Ok(data) => {
                    stream.extend_from_slice(format!("<< /Length {} /Filter /FlateDecode >>\nstream\n", data.len()).as_bytes());
                    stream.extend_from_slice(&data);
                }
                Err(_) => {
                    stream.extend_from_slice(format!("<< /Length {} >>\nstream\n", ops.len()).as_bytes());
                    stream.extend_from_slice(ops);
                }
            }
            stream.extend_from_slice(b"\nendstream");
            objects.push(stream);
        }
        let info_id = objects.len() + 1;
        let stamp = chrono::Utc::now().format("D:%Y%m%d%H%M%SZ").to_string();
        let mut info = b"<< /Producer (Symbiote) /Creator (Symbiote reports) /Title ".to_vec();
        info.extend_from_slice(&literal(&self.title));
        info.extend_from_slice(format!(" /CreationDate ({stamp}) >>").as_bytes());
        objects.push(info);
        for (index, body) in objects.iter().enumerate() {
            offsets.push(out.len());
            out.extend_from_slice(format!("{} 0 obj\n", index + 1).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\nendobj\n");
        }
        let xref = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1).as_bytes());
        for offset in &offsets {
            out.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(format!("trailer\n<< /Size {} /Root 1 0 R /Info {} 0 R >>\nstartxref\n{}\n%%EOF\n", objects.len() + 1, info_id, xref).as_bytes());
        out
    }
}

fn literal(text: &str) -> Vec<u8> {
    let mut out = vec![b'('];
    for ch in text.chars() {
        let code = win_ansi(ch);
        if matches!(code, b'(' | b')' | b'\\') {
            out.push(b'\\');
        }
        out.push(code);
    }
    out.push(b')');
    out
}

pub struct Canvas<'a> {
    ops: &'a mut Vec<u8>,
}

impl Canvas<'_> {
    fn push(&mut self, text: &str) {
        self.ops.extend_from_slice(text.as_bytes());
        self.ops.push(b'\n');
    }

    pub fn rect(&mut self, x: f64, top: f64, w: f64, h: f64, fill: Option<Rgb>, stroke: Option<(Rgb, f64)>) {
        if w <= 0.0 || h <= 0.0 {
            return;
        }
        let y = PAGE_H - top - h;
        let mut op = String::from("q");
        if let Some(fill) = fill {
            op.push_str(&format!(" {} rg", color(fill)));
        }
        if let Some((rgb, width)) = stroke {
            op.push_str(&format!(" {} RG {} w", color(rgb), num(width)));
        }
        op.push_str(&format!(" {} {} {} {} re", num(x), num(y), num(w), num(h)));
        let paint = match (fill.is_some(), stroke.is_some()) {
            (true, true) => "B",
            (true, false) => "f",
            (false, true) => "S",
            (false, false) => "n",
        };
        self.push(&format!("{op} {paint} Q"));
    }

    pub fn line(&mut self, x1: f64, top1: f64, x2: f64, top2: f64, width: f64, rgb: Rgb) {
        self.push(&format!(
            "q {} RG {} w {} {} m {} {} l S Q",
            color(rgb),
            num(width),
            num(x1),
            num(PAGE_H - top1),
            num(x2),
            num(PAGE_H - top2)
        ));
    }

    pub fn polyline(&mut self, points: &[(f64, f64)], width: f64, rgb: Rgb) {
        let Some((first, rest)) = points.split_first() else { return };
        let mut op = format!("q {} RG {} w 1 j 1 J {} {} m", color(rgb), num(width), num(first.0), num(PAGE_H - first.1));
        for (x, top) in rest {
            op.push_str(&format!(" {} {} l", num(*x), num(PAGE_H - top)));
        }
        op.push_str(" S Q");
        self.push(&op);
    }

    pub fn polygon(&mut self, points: &[(f64, f64)], fill: Rgb) {
        let Some((first, rest)) = points.split_first() else { return };
        let mut op = format!("q {} rg {} {} m", color(fill), num(first.0), num(PAGE_H - first.1));
        for (x, top) in rest {
            op.push_str(&format!(" {} {} l", num(*x), num(PAGE_H - top)));
        }
        op.push_str(" h f Q");
        self.push(&op);
    }

    pub fn text(&mut self, x: f64, baseline: f64, size: f64, bold: bool, rgb: Rgb, text: &str) {
        let mut op = format!("BT /{} {} Tf {} rg {} {} Td ", if bold { "F2" } else { "F1" }, num(size), color(rgb), num(x), num(PAGE_H - baseline)).into_bytes();
        op.extend_from_slice(&literal(text));
        op.extend_from_slice(b" Tj ET\n");
        self.ops.extend_from_slice(&op);
    }

    pub fn text_right(&mut self, right: f64, baseline: f64, size: f64, bold: bool, rgb: Rgb, text: &str) {
        let w = text_width(text, size, bold);
        self.text(right - w, baseline, size, bold, rgb, text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_a_structurally_valid_pdf() {
        let mut pdf = Pdf::new("Test (report) \\ x");
        pdf.add_page();
        pdf.current().text(40.0, 60.0, 12.0, true, (0, 0, 0), "Hello (Symbiote) \u{2014} caf\u{e9}");
        pdf.current().rect(40.0, 80.0, 100.0, 20.0, Some((124, 58, 237)), Some(((0, 0, 0), 0.5)));
        pdf.add_page();
        pdf.current().polyline(&[(40.0, 100.0), (80.0, 120.0), (120.0, 90.0)], 1.0, (255, 0, 0));
        let bytes = pdf.finish();
        let text = String::from_utf8_lossy(&bytes);
        assert!(bytes.starts_with(b"%PDF-1.4"));
        assert!(text.ends_with("%%EOF\n"));
        assert!(text.contains("/Count 2"));
        let tail = String::from_utf8_lossy(&bytes[bytes.len() - 40..]).into_owned();
        let xref: usize = tail.split("startxref\n").nth(1).unwrap().lines().next().unwrap().trim().parse().unwrap();
        assert!(bytes[xref..].starts_with(b"xref"));
        let table = String::from_utf8_lossy(&bytes[xref..]).into_owned();
        let count: usize = table.lines().nth(1).unwrap().split(' ').nth(1).unwrap().parse().unwrap();
        for (n, entry) in table.lines().skip(3).take(count - 1).enumerate() {
            let offset: usize = entry[..10].parse().unwrap();
            assert!(bytes[offset..].starts_with(format!("{} 0 obj", n + 1).as_bytes()), "object {} offset", n + 1);
        }
        assert!(text.contains("(Test \\(report\\) \\\\ x)"));
    }

    #[test]
    fn measures_and_fits_text() {
        assert!((text_width("AAAA", 10.0, false) - 26.68).abs() < 0.01);
        assert!(text_width("W", 10.0, true) > text_width("i", 10.0, true));
        let fitted = fit("a very long label that will not fit", 8.0, false, 60.0);
        assert!(fitted.ends_with('\u{2026}'));
        assert!(text_width(&fitted, 8.0, false) <= 60.0);
        let lines = wrap("one two three four five six seven", 10.0, false, 60.0);
        assert!(lines.len() > 1);
        assert!(lines.iter().all(|l| text_width(l, 10.0, false) <= 60.0));
        assert_eq!(win_ansi('\u{2014}'), 0x97);
        assert_eq!(win_ansi('\u{4e2d}'), b'?');
    }
}
