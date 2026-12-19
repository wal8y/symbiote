use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;

use crate::ioc::{detect, normalize};

pub const MAX_IOCS_PER_RUN: usize = 500_000;

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct ParsedIoc {
    pub kind: String,
    pub value: String,
    pub confidence: i64,
    pub tags: String,
    pub description: Option<String>,
    pub first_seen: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Default)]
pub struct Parsed {
    pub iocs: Vec<ParsedIoc>,
    pub rejected: usize,
    pub next: Option<String>,
    pub cursor: Option<String>,
}

impl Parsed {
    fn push(&mut self, kind: &str, value: &str, confidence: i64, tags: &str, description: Option<String>, first_seen: Option<String>, expires_at: Option<String>) {
        if self.iocs.len() >= MAX_IOCS_PER_RUN {
            self.rejected += 1;
            return;
        }
        match normalize(kind, value) {
            Some((kind, value)) => self.iocs.push(ParsedIoc { kind, value, confidence, tags: clip(tags, 300), description: description.map(|d| clip(&d, 500)), first_seen, expires_at }),
            None => self.rejected += 1,
        }
    }
}

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

pub struct FeedKind {
    pub id: &'static str,
    pub label: &'static str,
    pub default_url: &'static str,
    pub needs_key: bool,
    pub key_label: &'static str,
    pub full_snapshot: bool,
    pub license: &'static str,
    pub interval_secs: i64,
}

pub const FEED_KINDS: &[FeedKind] = &[
    FeedKind { id: "feodo", label: "abuse.ch Feodo Tracker IP blocklist", default_url: "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", needs_key: false, key_label: "", full_snapshot: true, license: "CC0 (abuse.ch)", interval_secs: 3600 },
    FeedKind { id: "urlhaus", label: "abuse.ch URLhaus recent URLs", default_url: "https://urlhaus.abuse.ch/downloads/csv_recent/", needs_key: false, key_label: "", full_snapshot: true, license: "CC0 (abuse.ch)", interval_secs: 1800 },
    FeedKind { id: "threatfox", label: "abuse.ch ThreatFox IOCs", default_url: "https://threatfox-api.abuse.ch/api/v1/", needs_key: true, key_label: "abuse.ch Auth-Key", full_snapshot: false, license: "CC0 (abuse.ch); free Auth-Key required", interval_secs: 3600 },
    FeedKind { id: "otx", label: "AlienVault OTX subscribed pulses", default_url: "https://otx.alienvault.com/api/v1/pulses/subscribed", needs_key: true, key_label: "OTX API key", full_snapshot: false, license: "OTX terms; your own API key", interval_secs: 3600 },
    FeedKind { id: "misp", label: "MISP attributes (restSearch)", default_url: "", needs_key: true, key_label: "MISP auth key", full_snapshot: false, license: "Your MISP instance's sharing rules", interval_secs: 3600 },
    FeedKind { id: "taxii", label: "STIX 2.1 / TAXII 2.1 collection", default_url: "", needs_key: false, key_label: "Bearer token or user:password", full_snapshot: false, license: "Per TAXII server", interval_secs: 3600 },
    FeedKind { id: "csv", label: "Generic CSV list", default_url: "", needs_key: false, key_label: "Optional bearer token", full_snapshot: true, license: "Per list", interval_secs: 3600 },
    FeedKind { id: "txt", label: "Generic text list (one indicator per line)", default_url: "", needs_key: false, key_label: "Optional bearer token", full_snapshot: true, license: "Per list", interval_secs: 3600 },
];

pub fn feed_kind(id: &str) -> Option<&'static FeedKind> {
    FEED_KINDS.iter().find(|k| k.id == id)
}

pub fn parse_lines(text: &str, kind: &str, source_tag: &str, confidence: i64) -> Parsed {
    let mut out = Parsed::default();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') || line.starts_with("//") {
            continue;
        }
        let token = line.split(|c: char| c.is_whitespace() || c == ';').next().unwrap_or("");
        if kind == "auto" {
            match detect(token) {
                Some((k, v)) => out.push(&k, &v, confidence, source_tag, None, None, None),
                None => out.rejected += 1,
            }
        } else {
            out.push(kind, token, confidence, source_tag, None, None, None);
        }
    }
    out
}

pub fn csv_split(line: &str, delimiter: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            c if c == delimiter && !quoted => out.push(std::mem::take(&mut cur).trim().to_string()),
            c => cur.push(c),
        }
    }
    out.push(cur.trim().to_string());
    out
}

#[derive(Debug, Clone)]
pub struct CsvSpec {
    pub delimiter: char,
    pub column: Option<usize>,
    pub column_name: Option<String>,
    pub kind: String,
    pub header: bool,
    pub tags_column: Option<usize>,
    pub confidence: i64,
}

impl CsvSpec {
    pub fn from_config(config: &Value) -> Self {
        let column_value = config.get("column");
        CsvSpec {
            delimiter: config.get("delimiter").and_then(Value::as_str).and_then(|d| if d == "\\t" { Some('\t') } else { d.chars().next() }).unwrap_or(','),
            column: column_value.and_then(Value::as_u64).map(|n| n as usize).or_else(|| column_value.and_then(Value::as_str).and_then(|s| s.parse().ok())),
            column_name: column_value.and_then(Value::as_str).filter(|s| s.parse::<usize>().is_err()).map(|s| s.trim().to_ascii_lowercase()),
            kind: config.get("iocKind").and_then(Value::as_str).filter(|k| *k == "auto" || crate::ioc::is_kind(k)).unwrap_or("auto").to_string(),
            header: config.get("header").and_then(Value::as_bool).unwrap_or(false),
            tags_column: config.get("tagsColumn").and_then(Value::as_u64).map(|n| n as usize),
            confidence: config.get("confidence").and_then(Value::as_i64).unwrap_or(70).clamp(0, 100),
        }
    }
}

pub fn parse_csv(text: &str, spec: &CsvSpec, source_tag: &str) -> Parsed {
    let mut out = Parsed::default();
    let mut column = spec.column.unwrap_or(0);
    let mut first = true;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('#') {
            if first && spec.column_name.is_some() {
                let names = csv_split(trimmed.trim_start_matches('#'), spec.delimiter);
                if let Some(i) = names.iter().position(|n| Some(n.to_ascii_lowercase()) == spec.column_name) {
                    column = i;
                    first = false;
                }
            }
            continue;
        }
        let cells = csv_split(trimmed, spec.delimiter);
        if first && (spec.header || spec.column_name.is_some()) {
            first = false;
            if let Some(name) = &spec.column_name {
                if let Some(i) = cells.iter().position(|n| n.to_ascii_lowercase() == *name) {
                    column = i;
                }
            }
            continue;
        }
        first = false;
        let Some(value) = cells.get(column) else {
            out.rejected += 1;
            continue;
        };
        let tags = spec.tags_column.and_then(|i| cells.get(i)).map(|t| format!("{source_tag},{t}")).unwrap_or_else(|| source_tag.to_string());
        if spec.kind == "auto" {
            match detect(value) {
                Some((k, v)) => out.push(&k, &v, spec.confidence, &tags, None, None, None),
                None => out.rejected += 1,
            }
        } else {
            out.push(&spec.kind, value, spec.confidence, &tags, None, None, None);
        }
    }
    out
}

fn abuse_time(text: &str) -> Option<String> {
    let t = text.trim();
    if t.len() >= 19 {
        let iso = format!("{}T{}Z", &t[..10], &t[11..19]);
        chrono::DateTime::parse_from_rfc3339(&iso).ok().map(|d| d.with_timezone(&chrono::Utc).to_rfc3339())
    } else {
        None
    }
}

pub fn parse_urlhaus(text: &str) -> Parsed {
    let mut out = Parsed::default();
    if !text.contains(',') {
        let mut plain = parse_lines(text, "url", "urlhaus", 90);
        plain.iocs.iter_mut().for_each(|i| i.tags = "urlhaus".into());
        return plain;
    }
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cells = csv_split(line, ',');
        if cells.len() < 3 {
            out.rejected += 1;
            continue;
        }
        let status = cells.get(3).map(String::as_str).unwrap_or("");
        let threat = cells.get(5).cloned().unwrap_or_default();
        let tags = cells.get(6).cloned().unwrap_or_default();
        let confidence = if status == "online" { 95 } else { 75 };
        let tag_text = [String::from("urlhaus"), threat.clone(), tags.replace('|', ",")].iter().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join(",");
        out.push("url", &cells[2], confidence, &tag_text, (!threat.is_empty()).then(|| format!("URLhaus: {threat} ({status})")), cells.get(1).and_then(|t| abuse_time(t)), None);
    }
    out
}

pub fn parse_threatfox(body: &Value) -> Result<Parsed, String> {
    let status = body.get("query_status").and_then(Value::as_str).unwrap_or("");
    if status == "no_result" {
        return Ok(Parsed::default());
    }
    if status != "ok" {
        return Err(format!("ThreatFox answered {}", if status.is_empty() { "an unexpected response" } else { status }));
    }
    let mut out = Parsed::default();
    for item in body.get("data").and_then(Value::as_array).into_iter().flatten() {
        let ioc = item.get("ioc").and_then(Value::as_str).unwrap_or("");
        let kind = match item.get("ioc_type").and_then(Value::as_str).unwrap_or("") {
            "ip:port" => "ip",
            "domain" => "domain",
            "url" => "url",
            "md5_hash" => "md5",
            "sha256_hash" => "sha256",
            "sha1_hash" => "sha1",
            _ => {
                out.rejected += 1;
                continue;
            }
        };
        let value = if kind == "ip" { ioc.rsplit_once(':').map(|(h, _)| h).unwrap_or(ioc) } else { ioc };
        let malware = item.get("malware_printable").and_then(Value::as_str).unwrap_or("");
        let threat = item.get("threat_type").and_then(Value::as_str).unwrap_or("");
        let mut tags = vec!["threatfox".to_string()];
        tags.extend(item.get("tags").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string));
        let confidence = item.get("confidence_level").and_then(Value::as_i64).unwrap_or(50);
        out.push(kind, value, confidence, &tags.join(","), Some(format!("ThreatFox: {malware} {threat}").trim().to_string()), item.get("first_seen").and_then(Value::as_str).and_then(abuse_time), None);
    }
    Ok(out)
}

fn otx_kind(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "IPv4" | "IPv6" => "ip",
        "CIDR" => "cidr",
        "domain" | "hostname" => "domain",
        "URL" | "URI" => "url",
        "FileHash-SHA256" => "sha256",
        "FileHash-SHA1" => "sha1",
        "FileHash-MD5" => "md5",
        "email" => "email",
        "JA3" => "ja3",
        _ => return None,
    })
}

fn iso(text: Option<&str>) -> Option<String> {
    let t = text?.trim();
    if t.is_empty() {
        return None;
    }
    if let Ok(d) = chrono::DateTime::parse_from_rfc3339(t) {
        return Some(d.with_timezone(&chrono::Utc).to_rfc3339());
    }
    chrono::NaiveDateTime::parse_from_str(t.split('.').next().unwrap_or(t), "%Y-%m-%dT%H:%M:%S").ok().map(|d| d.and_utc().to_rfc3339())
}

pub fn parse_otx(body: &Value) -> Parsed {
    let mut out = Parsed::default();
    for pulse in body.get("results").and_then(Value::as_array).into_iter().flatten() {
        let name = pulse.get("name").and_then(Value::as_str).unwrap_or("OTX pulse");
        let mut tags = vec!["otx".to_string()];
        tags.extend(pulse.get("tags").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).take(5).map(str::to_string));
        let tags = tags.join(",");
        for ind in pulse.get("indicators").and_then(Value::as_array).into_iter().flatten() {
            if ind.get("is_active").and_then(Value::as_i64) == Some(0) {
                continue;
            }
            let Some(kind) = ind.get("type").and_then(Value::as_str).and_then(otx_kind) else {
                out.rejected += 1;
                continue;
            };
            let value = ind.get("indicator").and_then(Value::as_str).unwrap_or("");
            out.push(kind, value, 70, &tags, Some(format!("OTX: {name}")), iso(ind.get("created").and_then(Value::as_str)), iso(ind.get("expiration").and_then(Value::as_str)));
        }
    }
    out.next = body.get("next").and_then(Value::as_str).map(str::to_string);
    out
}

fn misp_kind(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "ip-src" | "ip-dst" | "ip-src|port" | "ip-dst|port" => "ip",
        "domain" | "hostname" | "domain|ip" => "domain",
        "url" | "uri" | "link" => "url",
        "sha256" | "filename|sha256" => "sha256",
        "sha1" | "filename|sha1" => "sha1",
        "md5" | "filename|md5" => "md5",
        "email" | "email-src" | "email-dst" => "email",
        "ja3-fingerprint-md5" => "ja3",
        _ => return None,
    })
}

pub fn parse_misp(body: &Value) -> Parsed {
    let mut out = Parsed::default();
    let attrs = body.pointer("/response/Attribute").or_else(|| body.get("Attribute")).and_then(Value::as_array);
    for attr in attrs.into_iter().flatten() {
        let raw_type = attr.get("type").and_then(Value::as_str).unwrap_or("");
        let Some(kind) = misp_kind(raw_type) else {
            out.rejected += 1;
            continue;
        };
        let raw = attr.get("value").and_then(Value::as_str).unwrap_or("");
        let value = if raw_type.starts_with("filename|") {
            raw.rsplit('|').next().unwrap_or(raw)
        } else {
            raw.split('|').next().unwrap_or(raw)
        };
        let info = attr.pointer("/Event/info").and_then(Value::as_str).unwrap_or("MISP event");
        let mut tags = vec!["misp".to_string()];
        tags.extend(attr.get("Tag").and_then(Value::as_array).into_iter().flatten().filter_map(|t| t.get("name").and_then(Value::as_str)).take(5).map(str::to_string));
        let first = attr.get("timestamp").and_then(|t| t.as_str().and_then(|s| s.parse::<i64>().ok()).or_else(|| t.as_i64())).and_then(|ts| chrono::DateTime::from_timestamp(ts, 0)).map(|d| d.to_rfc3339());
        let confidence = if attr.get("to_ids").and_then(Value::as_bool).unwrap_or(true) { 80 } else { 50 };
        out.push(kind, value, confidence, &tags.join(","), Some(format!("MISP: {info}")), first, None);
    }
    out
}

static STIX_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(ipv4-addr|ipv6-addr|domain-name|url|email-addr):value\s*(=|ISSUBSET)\s*'((?:[^'\\]|\\.)*)'").unwrap_or_else(|_| unreachable!("static regex"))
});
static STIX_HASH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"file:hashes\.(?:'(SHA-256|SHA-1|MD5|SHA256|SHA1)'|(SHA256|SHA1|MD5))\s*=\s*'([0-9a-fA-F]+)'").unwrap_or_else(|_| unreachable!("static regex"))
});

fn stix_kind(object: &str, value: &str) -> &'static str {
    match object {
        "ipv4-addr" | "ipv6-addr" => {
            if value.contains('/') {
                "cidr"
            } else {
                "ip"
            }
        }
        "domain-name" => "domain",
        "url" => "url",
        _ => "email",
    }
}

pub fn parse_stix_objects(objects: &[Value], source: &str) -> Parsed {
    let mut out = Parsed::default();
    for obj in objects {
        let typ = obj.get("type").and_then(Value::as_str).unwrap_or("");
        let confidence = obj.get("confidence").and_then(Value::as_i64).unwrap_or(60);
        let labels: Vec<String> = obj.get("labels").or_else(|| obj.get("indicator_types")).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).take(5).map(str::to_string).collect();
        let tags = std::iter::once(source.to_string()).chain(labels).collect::<Vec<_>>().join(",");
        match typ {
            "indicator" => {
                if obj.get("revoked").and_then(Value::as_bool) == Some(true) {
                    continue;
                }
                if obj.get("pattern_type").and_then(Value::as_str).is_some_and(|p| p != "stix") {
                    out.rejected += 1;
                    continue;
                }
                let pattern = obj.get("pattern").and_then(Value::as_str).unwrap_or("");
                let name = obj.get("name").and_then(Value::as_str).map(|n| format!("STIX: {n}"));
                let first = iso(obj.get("valid_from").and_then(Value::as_str));
                let until = iso(obj.get("valid_until").and_then(Value::as_str));
                let mut found = false;
                for cap in STIX_VALUE.captures_iter(pattern) {
                    let value = cap[3].replace("\\'", "'").replace("\\\\", "\\");
                    out.push(stix_kind(&cap[1], &value), &value, confidence, &tags, name.clone(), first.clone(), until.clone());
                    found = true;
                }
                for cap in STIX_HASH.captures_iter(pattern) {
                    let algo = cap.get(1).or_else(|| cap.get(2)).map(|m| m.as_str().replace('-', "").to_ascii_lowercase()).unwrap_or_default();
                    out.push(&algo, &cap[3], confidence, &tags, name.clone(), first.clone(), until.clone());
                    found = true;
                }
                if !found {
                    out.rejected += 1;
                }
            }
            "ipv4-addr" | "ipv6-addr" | "domain-name" | "url" | "email-addr" => {
                let value = obj.get("value").and_then(Value::as_str).unwrap_or("");
                out.push(stix_kind(typ, value), value, confidence, &tags, None, None, None);
            }
            "file" => {
                for (algo, key) in [("sha256", "SHA-256"), ("sha1", "SHA-1"), ("md5", "MD5")] {
                    if let Some(h) = obj.pointer(&format!("/hashes/{key}")).and_then(Value::as_str) {
                        out.push(algo, h, confidence, &tags, None, None, None);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

pub fn parse_taxii_envelope(body: &Value, source: &str) -> Parsed {
    let objects = body.get("objects").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut out = parse_stix_objects(&objects, source);
    if body.get("more").and_then(Value::as_bool) == Some(true) {
        out.next = body.get("next").and_then(|n| n.as_str().map(str::to_string).or_else(|| n.as_i64().map(|i| i.to_string())));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn feodo_and_text_lists() {
        let text = "# Feodo Tracker\n# comment\n1.2.3.4\n5.6.7.8 ; botnet\nnot-an-ip\n\n";
        let p = parse_lines(text, "ip", "feodo", 90);
        assert_eq!(p.iocs.iter().map(|i| i.value.as_str()).collect::<Vec<_>>(), vec!["1.2.3.4", "5.6.7.8"]);
        assert_eq!(p.rejected, 1);
        let auto = parse_lines("evil.example\nhttp://bad.example/x\n10.0.0.0/8\n", "auto", "list", 50);
        assert_eq!(auto.iocs.iter().map(|i| i.kind.as_str()).collect::<Vec<_>>(), vec!["domain", "url", "cidr"]);
    }

    #[test]
    fn urlhaus_csv() {
        let text = "################\n# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter\n\"3141\",\"2026-12-17 10:11:12\",\"http://198.51.100.4:8080/bins/x.arm\",\"online\",\"2026-12-17 10:11:12\",\"malware_download\",\"elf,mirai\",\"https://urlhaus.abuse.ch/url/3141/\",\"anon\"\n";
        let p = parse_urlhaus(text);
        assert_eq!(p.iocs.len(), 1);
        assert_eq!(p.iocs[0].value, "198.51.100.4:8080/bins/x.arm");
        assert_eq!(p.iocs[0].confidence, 95);
        assert!(p.iocs[0].tags.contains("mirai"));
        assert!(p.iocs[0].first_seen.as_deref().unwrap().starts_with("2026-12-17T10:11:12"));
    }

    #[test]
    fn generic_csv_with_named_column() {
        let spec = CsvSpec::from_config(&json!({"column": "indicator", "iocKind": "auto", "tagsColumn": 2}));
        let p = parse_csv("indicator,first,family\n203.0.113.9,2026,qakbot\n\"evil.example\",2026,emotet\n", &spec, "csv");
        assert_eq!(p.iocs.len(), 2);
        assert_eq!(p.iocs[1].kind, "domain");
        assert_eq!(p.iocs[0].tags, "csv,qakbot");
        let semi = CsvSpec::from_config(&json!({"column": 1, "delimiter": ";", "iocKind": "ip"}));
        assert_eq!(parse_csv("a;1.1.1.1\nb;nope\n", &semi, "x").iocs.len(), 1);
    }

    #[test]
    fn threatfox_otx_misp() {
        let tf = json!({"query_status": "ok", "data": [
            {"ioc": "198.51.100.7:443", "ioc_type": "ip:port", "threat_type": "botnet_cc", "malware_printable": "Cobalt Strike", "confidence_level": 100, "first_seen": "2026-12-17 01:02:03 UTC", "tags": ["cs"]},
            {"ioc": "evil.example", "ioc_type": "domain", "confidence_level": 50},
            {"ioc": "x", "ioc_type": "unknown"}
        ]});
        let p = parse_threatfox(&tf).unwrap();
        assert_eq!(p.iocs[0].value, "198.51.100.7");
        assert_eq!(p.iocs[0].confidence, 100);
        assert_eq!((p.iocs.len(), p.rejected), (2, 1));
        assert!(parse_threatfox(&json!({"query_status": "unknown_auth_key"})).unwrap_err().contains("unknown_auth_key"));
        let otx = json!({"results": [{"name": "Pulse A", "tags": ["apt"], "indicators": [
            {"indicator": "203.0.113.50", "type": "IPv4", "created": "2026-12-01T00:00:00", "expiration": "2027-01-01T00:00:00"},
            {"indicator": "bad.example", "type": "hostname"},
            {"indicator": "CVE-2021-1", "type": "CVE"}
        ]}], "next": "https://otx/api?page=2"});
        let p = parse_otx(&otx);
        assert_eq!(p.iocs.len(), 2);
        assert!(p.iocs[0].expires_at.as_deref().unwrap().starts_with("2027-01-01"));
        assert_eq!(p.next.as_deref(), Some("https://otx/api?page=2"));
        let misp = json!({"response": {"Attribute": [
            {"type": "ip-dst|port", "value": "192.0.2.10|8080", "timestamp": "1765000000", "Event": {"info": "Campaign"}, "Tag": [{"name": "tlp:white"}]},
            {"type": "filename|sha256", "value": "x.exe|" , "to_ids": true},
            {"type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e"}
        ]}});
        let p = parse_misp(&misp);
        assert_eq!(p.iocs[0].value, "192.0.2.10");
        assert!(p.iocs[0].tags.contains("tlp:white"));
        assert_eq!(p.iocs[1].kind, "md5");
        assert_eq!(p.rejected, 1);
    }

    #[test]
    fn stix_patterns_and_envelope() {
        let env = json!({"more": true, "next": "abc", "objects": [
            {"type": "indicator", "pattern_type": "stix", "pattern": "[ipv4-addr:value = '198.51.100.9'] OR [domain-name:value = 'c2.example']", "valid_until": "2027-02-01T00:00:00Z", "confidence": 85},
            {"type": "indicator", "pattern": "[file:hashes.'SHA-256' = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA']"},
            {"type": "indicator", "pattern": "[url:value = 'http://x.example/it\\'s']"},
            {"type": "indicator", "pattern_type": "sigma", "pattern": "x"},
            {"type": "ipv4-addr", "value": "203.0.113.0/24"},
            {"type": "malware", "name": "x"}
        ]});
        let p = parse_taxii_envelope(&env, "taxii");
        let kinds: Vec<(&str, &str)> = p.iocs.iter().map(|i| (i.kind.as_str(), i.value.as_str())).collect();
        assert!(kinds.contains(&("ip", "198.51.100.9")));
        assert!(kinds.contains(&("domain", "c2.example")));
        assert!(kinds.contains(&("sha256", &"a".repeat(64))));
        assert!(kinds.contains(&("url", "x.example/it's")));
        assert!(kinds.contains(&("cidr", "203.0.113.0/24")));
        assert_eq!(p.iocs[0].confidence, 85);
        assert!(p.iocs[0].expires_at.is_some());
        assert_eq!(p.next.as_deref(), Some("abc"));
        assert_eq!(p.rejected, 1);
    }
}
