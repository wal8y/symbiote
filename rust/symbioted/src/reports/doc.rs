use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Executive,
    SocOps,
    Mitre,
    Compliance,
}

pub const KINDS: [Kind; 4] = [Kind::Executive, Kind::SocOps, Kind::Mitre, Kind::Compliance];

impl Kind {
    pub fn parse(text: &str) -> Option<Kind> {
        match text.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "executive" | "executive_summary" => Some(Kind::Executive),
            "soc_ops" | "soc" | "soc_operations" | "operations" => Some(Kind::SocOps),
            "mitre" | "mitre_attack" | "attack" | "coverage" => Some(Kind::Mitre),
            "compliance" | "evidence" | "compliance_evidence" => Some(Kind::Compliance),
            _ => None,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Kind::Executive => "executive",
            Kind::SocOps => "soc_ops",
            Kind::Mitre => "mitre",
            Kind::Compliance => "compliance",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Executive => "Executive summary",
            Kind::SocOps => "SOC operations",
            Kind::Mitre => "MITRE ATT&CK coverage",
            Kind::Compliance => "Compliance evidence pack",
        }
    }

    pub fn blurb(self) -> &'static str {
        match self {
            Kind::Executive => "Posture and threat level trend, top attacks, blocked vs allowed traffic, incidents, MTTD/MTTR, deception catches and AI usage.",
            Kind::SocOps => "Alerts by rule and severity, analyst activity from the audit trail, and SLA breaches.",
            Kind::Mitre => "ATT&CK techniques observed in alerts against the detections Symbiote has for each tactic.",
            Kind::Compliance => "Audit trail export and a user and access review list for evidence requests.",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Brand,
    Soft,
    Good,
    Warn,
    Bad,
    Muted,
}

impl Tone {
    pub fn rgb(self) -> (u8, u8, u8) {
        match self {
            Tone::Brand => (0x7c, 0x3a, 0xed),
            Tone::Soft => (0xc0, 0x84, 0xfc),
            Tone::Good => (0x10, 0xb9, 0x81),
            Tone::Warn => (0xf5, 0x9e, 0x0b),
            Tone::Bad => (0xef, 0x44, 0x44),
            Tone::Muted => (0x94, 0xa3, 0xb8),
        }
    }

    pub fn hex(self) -> String {
        let (r, g, b) = self.rgb();
        format!("#{r:02x}{g:02x}{b:02x}")
    }
}

#[derive(Debug, Clone)]
pub struct Kpi {
    pub label: String,
    pub value: String,
    pub hint: Option<String>,
    pub tone: Tone,
}

impl Kpi {
    pub fn new(label: &str, value: impl Into<String>, hint: Option<String>, tone: Tone) -> Kpi {
        Kpi { label: label.to_string(), value: value.into(), hint, tone }
    }
}

#[derive(Debug, Clone)]
pub struct Table {
    pub id: String,
    pub title: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub limit: usize,
    pub pdf_columns: Vec<usize>,
}

#[derive(Debug, Clone)]
pub struct Cell {
    pub id: String,
    pub name: String,
    pub observed: i64,
}

#[derive(Debug, Clone)]
pub enum Block {
    Kpis(Vec<Kpi>),
    Text(String),
    Bars { title: String, items: Vec<(String, f64, Tone)>, unit: String },
    Trend { title: String, labels: Vec<String>, series: Vec<(String, Vec<f64>, Tone)> },
    Split { title: String, parts: Vec<(String, f64, Tone)> },
    Table(Table),
    Matrix { title: String, columns: Vec<(String, Vec<Cell>)> },
}

#[derive(Debug, Clone)]
pub struct Section {
    pub title: String,
    pub blocks: Vec<Block>,
}

#[derive(Debug, Clone)]
pub struct Doc {
    pub kind: Kind,
    pub title: String,
    pub period_label: String,
    pub generated: String,
    pub timezone: String,
    pub headline: String,
    pub sections: Vec<Section>,
}

impl Doc {
    pub fn tables(&self) -> impl Iterator<Item = &Table> {
        self.sections.iter().flat_map(|s| s.blocks.iter()).filter_map(|b| match b {
            Block::Table(t) => Some(t),
            _ => None,
        })
    }

    pub fn kpis(&self) -> Vec<&Kpi> {
        self.sections.iter().flat_map(|s| s.blocks.iter()).filter_map(|b| match b {
            Block::Kpis(k) => Some(k.iter()),
            _ => None,
        }).flatten().collect()
    }
}

fn risky_formula(cell: &str) -> bool {
    matches!(cell.chars().next(), Some('=' | '+' | '-' | '@' | '\t' | '\r')) && cell.trim().parse::<f64>().is_err()
}

pub fn csv_cell(cell: &str) -> String {
    let safe = if risky_formula(cell) { format!("'{cell}") } else { cell.to_string() };
    if safe.contains([',', '"', '\n', '\r']) || safe.starts_with(' ') || safe.ends_with(' ') {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

pub fn csv(table: &Table) -> Vec<u8> {
    let mut out = String::with_capacity(64 * (table.rows.len() + 1));
    out.push('\u{feff}');
    let line = |cells: &[String]| cells.iter().map(|c| csv_cell(c)).collect::<Vec<_>>().join(",");
    out.push_str(&line(&table.columns));
    out.push_str("\r\n");
    for row in &table.rows {
        out.push_str(&line(row));
        out.push_str("\r\n");
    }
    out.into_bytes()
}

pub fn duration_label(secs: Option<f64>) -> String {
    let Some(secs) = secs.filter(|s| s.is_finite() && *s >= 0.0) else { return "n/a".into() };
    let secs = secs.round() as i64;
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m {}s", s / 60, s % 60),
        s if s < 86_400 => format!("{}h {}m", s / 3600, (s % 3600) / 60),
        s => format!("{}d {}h", s / 86_400, (s % 86_400) / 3600),
    }
}

pub fn count(n: i64) -> String {
    let digits = n.abs().to_string();
    let mut out = String::new();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    if n < 0 {
        format!("-{out}")
    } else {
        out
    }
}

pub fn pct(part: i64, whole: i64) -> String {
    if whole <= 0 {
        return "0%".into();
    }
    let value = part as f64 * 100.0 / whole as f64;
    if value > 0.0 && value < 0.1 {
        "<0.1%".into()
    } else {
        format!("{value:.1}%")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_escapes_quotes_commas_newlines_and_formulas() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("line1\nline2"), "\"line1\nline2\"");
        assert_eq!(csv_cell("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_cell("@cmd"), "'@cmd");
        assert_eq!(csv_cell("-42"), "-42");
        assert_eq!(csv_cell("+1.5"), "+1.5");
        let table = Table { id: "t".into(), title: "T".into(), columns: vec!["a".into(), "b".into()], rows: vec![vec!["1".into(), "x,y".into()]], limit: 10, pdf_columns: vec![] };
        assert_eq!(String::from_utf8(csv(&table)).unwrap(), "\u{feff}a,b\r\n1,\"x,y\"\r\n");
    }

    #[test]
    fn formats_numbers_and_durations() {
        assert_eq!(count(1234567), "1,234,567");
        assert_eq!(count(-1000), "-1,000");
        assert_eq!(count(12), "12");
        assert_eq!(duration_label(Some(59.4)), "59s");
        assert_eq!(duration_label(Some(3725.0)), "1h 2m");
        assert_eq!(duration_label(None), "n/a");
        assert_eq!(pct(1, 3), "33.3%");
        assert_eq!(pct(1, 0), "0%");
    }

    #[test]
    fn parses_kind_aliases() {
        assert_eq!(Kind::parse("SOC-ops"), Some(Kind::SocOps));
        assert_eq!(Kind::parse("mitre"), Some(Kind::Mitre));
        assert_eq!(Kind::parse("nope"), None);
    }
}
