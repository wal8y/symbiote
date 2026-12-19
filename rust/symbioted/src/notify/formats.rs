use serde_json::{json, Map, Value};

use super::schema::{flatten, severity_number, syslog_severity, to_ecs, Record};

pub const VENDOR: &str = "Symbiote";
pub const PRODUCT: &str = "Symbiote";
pub const SD_ID: &str = "symbiote@32473";
pub const UDP_MAX: usize = 8192;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

pub fn cef_header_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\|"),
            '\r' | '\n' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

pub fn cef_ext_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '=' => out.push_str("\\="),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

fn epoch_ms(stamp: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(stamp).map(|d| d.timestamp_millis()).unwrap_or_else(|_| chrono::Utc::now().timestamp_millis())
}

fn pairs(record: &Record) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = vec![
        ("rt", epoch_ms(&record.timestamp).to_string()),
        ("externalId", record.id.clone()),
        ("act", record.event_name()),
        ("cs4Label", "stream".into()),
        ("cs4", record.stream.as_str().into()),
        ("msg", record.message.chars().take(1023).collect()),
    ];
    if let Some(rule) = &record.rule {
        out.push(("cs1Label", "rule".into()));
        out.push(("cs1", rule.clone()));
    }
    if let Some(cat) = &record.category {
        out.push(("cat", cat.clone()));
    }
    if !record.tactics.is_empty() {
        out.push(("cs2Label", "mitreTactics".into()));
        out.push(("cs2", record.tactics.join(",")));
    }
    if !record.techniques.is_empty() {
        out.push(("cs3Label", "mitreTechniques".into()));
        out.push(("cs3", record.techniques.join(",")));
    }
    if let Some(ip) = &record.ip {
        out.push(("src", ip.clone()));
    }
    if let Some(country) = record.geo.as_ref().and_then(|g| g.country.clone()) {
        out.push(("cs6Label", "country".into()));
        out.push(("cs6", country));
    }
    if let Some(service) = &record.service {
        out.push(("dvchost", service.clone()));
    }
    if let Some(req) = &record.request {
        if let Some(m) = &req.method {
            out.push(("requestMethod", m.clone()));
        }
        if let Some(p) = &req.path {
            out.push(("request", p.clone()));
        }
        if let Some(s) = req.status {
            out.push(("cn2Label", "status".into()));
            out.push(("cn2", s.to_string()));
        }
        if let Some(ua) = &req.user_agent {
            out.push(("requestClientApplication", ua.clone()));
        }
        out.push(("outcome", if req.blocked { "blocked".into() } else { "allowed".into() }));
    }
    if let Some(risk) = record.risk {
        out.push(("cn1Label", "riskScore".into()));
        out.push(("cn1", risk.to_string()));
    }
    if let Some(actor) = &record.actor {
        out.push(("suser", actor.clone()));
    }
    if let Some(status) = &record.status {
        out.push(("cs5Label", "status".into()));
        out.push(("cs5", status.clone()));
    }
    out
}

pub fn to_cef(record: &Record) -> String {
    let signature = record.rule.clone().unwrap_or_else(|| record.event_name());
    let ext = pairs(record).into_iter().map(|(k, v)| format!("{k}={}", cef_ext_escape(&v))).collect::<Vec<_>>().join(" ");
    format!(
        "CEF:0|{}|{}|{}|{}|{}|{}|{}",
        cef_header_escape(VENDOR),
        cef_header_escape(PRODUCT),
        cef_header_escape(version()),
        cef_header_escape(&signature),
        cef_header_escape(&record.title.chars().take(512).collect::<String>()),
        severity_number(&record.severity),
        ext
    )
}

pub const LEEF_DELIM: char = '^';

pub fn leef_value_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            LEEF_DELIM => out.push_str("\\^"),
            '\t' | '\r' | '\n' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

fn leef_key(cef: &str) -> Option<&'static str> {
    Some(match cef {
        "externalId" => "externalId",
        "act" => "action",
        "cs4" => "stream",
        "msg" => "msg",
        "cs1" => "rule",
        "cat" => "cat",
        "cs2" => "mitreTactics",
        "cs3" => "mitreTechniques",
        "src" => "src",
        "cs6" => "srcCountry",
        "dvchost" => "service",
        "requestMethod" => "method",
        "request" => "url",
        "cn2" => "status",
        "requestClientApplication" => "userAgent",
        "outcome" => "outcome",
        "cn1" => "riskScore",
        "suser" => "usrName",
        "cs5" => "alertStatus",
        _ => return None,
    })
}

pub fn to_leef(record: &Record) -> String {
    let event_id = record.rule.clone().unwrap_or_else(|| record.event_name());
    let stamp = chrono::DateTime::parse_from_rfc3339(&record.timestamp).map(|d| d.with_timezone(&chrono::Utc)).unwrap_or_else(|_| chrono::Utc::now());
    let mut fields = vec![
        format!("devTime={}", stamp.format("%b %d %Y %H:%M:%S%.3f UTC")),
        "devTimeFormat=MMM dd yyyy HH:mm:ss.SSS z".to_string(),
        format!("sev={}", severity_number(&record.severity)),
        format!("severity={}", record.severity),
        format!("title={}", leef_value_escape(&record.title)),
    ];
    if let Some(org) = record.geo.as_ref().and_then(|g| g.org.clone()) {
        fields.push(format!("srcOrg={}", leef_value_escape(&org)));
    }
    for (k, v) in pairs(record) {
        if let Some(key) = leef_key(k) {
            fields.push(format!("{key}={}", leef_value_escape(&v)));
        }
    }
    format!(
        "LEEF:2.0|{}|{}|{}|{}|{}|{}",
        cef_header_escape(VENDOR),
        cef_header_escape(PRODUCT),
        cef_header_escape(version()),
        cef_header_escape(&event_id),
        LEEF_DELIM,
        fields.join(&LEEF_DELIM.to_string())
    )
}

pub fn sd_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' | '\\' | ']' => {
                out.push('\\');
                out.push(c);
            }
            '\r' | '\n' => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

fn header_token(text: &str, max: usize) -> String {
    let cleaned: String = text.chars().filter(|c| (33..=126).contains(&(*c as u32))).take(max).collect();
    if cleaned.is_empty() { "-".into() } else { cleaned }
}

pub fn local_hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "symbiote".into())
}

pub struct SyslogOpts<'a> {
    pub facility: u8,
    pub hostname: &'a str,
    pub app: &'a str,
}

pub fn rfc5424(record: &Record, body: &str, opts: &SyslogOpts) -> String {
    let pri = u16::from(opts.facility.min(23)) * 8 + u16::from(syslog_severity(&record.severity));
    let stamp = chrono::DateTime::parse_from_rfc3339(&record.timestamp)
        .map(|d| d.with_timezone(&chrono::Utc))
        .unwrap_or_else(|_| chrono::Utc::now())
        .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
    let mut sd = format!("[{SD_ID} stream=\"{}\" severity=\"{}\" id=\"{}\"", record.stream.as_str(), record.severity, sd_escape(&record.id));
    if let Some(rule) = &record.rule {
        sd.push_str(&format!(" rule=\"{}\"", sd_escape(rule)));
    }
    sd.push(']');
    format!(
        "<{pri}>1 {stamp} {} {} {} {} {sd} {body}",
        header_token(opts.hostname, 255),
        header_token(opts.app, 48),
        std::process::id(),
        header_token(record.stream.as_str(), 32),
    )
}

pub fn octet_frame(message: &str) -> String {
    format!("{} {message}", message.len())
}

pub fn lf_frame(message: &str) -> String {
    format!("{}\n", message.replace(['\n', '\r'], " "))
}

pub fn clip_bytes(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

pub fn syslog_body(record: &Record, format: &str) -> String {
    match format {
        "leef" => to_leef(record),
        "json" => to_ecs(record).to_string(),
        _ => to_cef(record),
    }
}

pub fn to_gelf(record: &Record, host: &str) -> Value {
    let ts = chrono::DateTime::parse_from_rfc3339(&record.timestamp).map(|d| d.timestamp_millis() as f64 / 1000.0).unwrap_or(0.0);
    let mut out = Map::new();
    out.insert("version".into(), json!("1.1"));
    out.insert("host".into(), json!(host));
    out.insert("short_message".into(), json!(record.title.chars().take(250).collect::<String>()));
    out.insert("full_message".into(), json!(record.message));
    out.insert("timestamp".into(), json!(ts));
    out.insert("level".into(), json!(syslog_severity(&record.severity)));
    let mut flat = Vec::new();
    flatten(&to_ecs(record), "", "_", &mut flat);
    for (key, value) in flat {
        let key: String = key.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' { c } else { '_' }).collect();
        if key == "message" || key.is_empty() || key == "id" {
            continue;
        }
        let name = if key == "_timestamp" { "_event_timestamp".to_string() } else { format!("_{key}") };
        if name == "_id" {
            continue;
        }
        out.insert(name, value);
    }
    Value::Object(out)
}

pub fn hec_event(record: &Record, host: &str, index: Option<&str>, sourcetype: Option<&str>) -> Value {
    let time = chrono::DateTime::parse_from_rfc3339(&record.timestamp).map(|d| d.timestamp_millis() as f64 / 1000.0).unwrap_or(0.0);
    let mut out = json!({
        "time": time,
        "host": host,
        "source": "symbiote",
        "sourcetype": sourcetype.filter(|s| !s.is_empty()).map(str::to_string).unwrap_or_else(|| format!("symbiote:{}", record.stream.as_str())),
        "event": to_ecs(record),
    });
    if let Some(index) = index.filter(|s| !s.is_empty()) {
        out["index"] = json!(index);
    }
    out
}

pub fn hec_batch(records: &[Record], host: &str, index: Option<&str>, sourcetype: Option<&str>) -> String {
    records.iter().map(|r| hec_event(r, host, index, sourcetype).to_string()).collect::<Vec<_>>().join("\n")
}

pub fn bulk_ndjson(records: &[Record], index: &str) -> String {
    let mut out = String::new();
    for record in records {
        out.push_str(&json!({"create": {"_index": index}}).to_string());
        out.push('\n');
        out.push_str(&to_ecs(record).to_string());
        out.push('\n');
    }
    out
}

pub fn bulk_errors(response: &Value) -> Option<String> {
    if response["errors"].as_bool() != Some(true) {
        return None;
    }
    let items = response["items"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let failed: Vec<&Value> = items.iter().filter_map(|i| i.as_object().and_then(|o| o.values().next())).filter(|v| v["error"].is_object()).collect();
    let reason = failed.first().and_then(|v| v["error"]["reason"].as_str().or_else(|| v["error"]["type"].as_str())).unwrap_or("unknown error");
    Some(format!("{} of {} documents rejected: {}", failed.len(), items.len(), reason.chars().take(200).collect::<String>()))
}

pub fn json_lines(records: &[Record]) -> String {
    records.iter().map(|r| to_ecs(r).to_string()).collect::<Vec<_>>().join("\n") + "\n"
}

pub fn sentinel_row(record: &Record) -> Value {
    let ecs = to_ecs(record);
    json!({
        "TimeGenerated": record.timestamp,
        "EventId": record.id,
        "Action": record.event_name(),
        "Stream": record.stream.as_str(),
        "Severity": record.severity,
        "SeverityNumber": severity_number(&record.severity),
        "Title": record.title,
        "Message": record.message,
        "Rule": record.rule,
        "Category": record.category,
        "MitreTactics": record.tactics,
        "MitreTechniques": record.techniques,
        "SourceIp": record.ip,
        "Country": record.geo.as_ref().and_then(|g| g.country.clone()),
        "AsOrg": record.geo.as_ref().and_then(|g| g.org.clone()),
        "Service": record.service,
        "HttpMethod": record.request.as_ref().and_then(|r| r.method.clone()),
        "UrlPath": record.request.as_ref().and_then(|r| r.path.clone()),
        "HttpStatus": record.request.as_ref().and_then(|r| r.status),
        "UserAgent": record.request.as_ref().and_then(|r| r.user_agent.clone()),
        "Outcome": ecs["event"]["outcome"],
        "RiskScore": record.risk,
        "Actor": record.actor,
        "Status": record.status,
        "Ecs": ecs,
    })
}

#[cfg(test)]
mod tests {
    use super::super::schema::{from_alert, Geo, Stream};
    use super::*;

    fn record() -> Record {
        let mut r = from_alert(
            "created",
            &json!({"id": "a|1", "title": "Bad | thing\nhere", "description": "a=b \\ c\nnext", "severity": "critical", "status": "new",
                    "ipAddress": "203.0.113.8", "rule": "sqli", "category": "waf", "mitreTechniques": ["T1190"], "mitreTactics": ["Initial Access"],
                    "service": "billing", "path": "/x?y=1", "riskScore": 90, "detectedAt": "2026-03-04T05:06:07.890Z", "rawActivity": {"method": "GET", "status": 403, "blocked": true}}),
        )
        .unwrap_or_else(|| unreachable!());
        r.geo = Some(Geo { country: Some("NL".into()), org: Some("Ex^ample".into()), ..Geo::default() });
        r
    }

    #[test]
    fn cef_escapes_header_and_extension() {
        assert_eq!(cef_header_escape("a|b\\c"), "a\\|b\\\\c");
        assert_eq!(cef_ext_escape("k=v\\x\ny\r"), "k\\=v\\\\x\\ny\\r");
        let line = to_cef(&record());
        assert!(line.starts_with("CEF:0|Symbiote|Symbiote|"));
        assert!(line.contains("|sqli|Bad \\| thing here|10|rt="), "{line}");
        assert!(line.contains("msg=a\\=b \\\\ c\\nnext"));
        assert!(line.contains("src=203.0.113.8"));
        assert!(line.contains("cs3Label=mitreTechniques cs3=T1190"));
        assert!(line.contains("rt=1772600767890 "));
        assert!(line.contains("request=/x "));
        assert!(line.contains("cs6=NL"));
        assert!(!line.contains('\n'));
    }

    #[test]
    fn leef_uses_caret_delimiter_and_escapes_it() {
        let line = to_leef(&record());
        assert!(line.starts_with("LEEF:2.0|Symbiote|Symbiote|"));
        let header: Vec<&str> = line.splitn(7, '|').collect();
        assert_eq!(header[4], "sqli");
        assert_eq!(header[5], "^");
        assert!(line.contains("^src=203.0.113.8^"));
        assert!(line.contains("srcOrg=Ex\\^ample"));
        assert!(line.contains("devTime=Mar 04 2026 05:06:07.890 UTC"));
        assert!(line.contains("sev=10"));
        assert!(!line.contains('\n'));
    }

    #[test]
    fn rfc5424_header_and_framing() {
        let r = record();
        let msg = rfc5424(&r, "BODY", &SyslogOpts { facility: 10, hostname: "my host", app: "symbiote" });
        assert!(msg.starts_with("<82>1 2026-03-04T05:06:07.890Z myhost symbiote "), "{msg}");
        assert!(msg.contains(" alerts [symbiote@32473 stream=\"alerts\" severity=\"critical\" id=\"a|1\" rule=\"sqli\"] BODY"));
        assert_eq!(sd_escape("a\"b]c\\"), "a\\\"b\\]c\\\\");
        let framed = octet_frame("héllo");
        assert_eq!(framed, "6 héllo");
        assert_eq!(lf_frame("a\nb"), "a b\n");
        assert_eq!(clip_bytes("héllo", 2), "h");
    }

    #[test]
    fn gelf_has_required_fields_and_underscored_extras() {
        let g = to_gelf(&record(), "node1");
        assert_eq!(g["version"], "1.1");
        assert_eq!(g["host"], "node1");
        assert_eq!(g["level"], 2);
        assert_eq!(g["_source_ip"], "203.0.113.8");
        assert_eq!(g["_threat_technique_id"], "T1190");
        assert!(g.get("_id").is_none());
        assert!(g["timestamp"].as_f64().unwrap_or(0.0) > 1.7e9);
        assert!(g.as_object().map(|m| m.keys().all(|k| ["version", "host", "short_message", "full_message", "timestamp", "level"].contains(&k.as_str()) || k.starts_with('_'))).unwrap_or(false));
    }

    #[test]
    fn splunk_hec_batch_is_concatenated_events() {
        let mut second = record();
        second.stream = Stream::Audit;
        let batch = hec_batch(&[record(), second], "node1", Some("security"), None);
        let lines: Vec<Value> = batch.lines().map(|l| serde_json::from_str(l).unwrap_or(Value::Null)).collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["sourcetype"], "symbiote:alerts");
        assert_eq!(lines[1]["sourcetype"], "symbiote:audit");
        assert_eq!(lines[0]["index"], "security");
        assert_eq!(lines[0]["event"]["source"]["ip"], "203.0.113.8");
        assert!((lines[0]["time"].as_f64().unwrap_or(0.0) - 1772600767.89).abs() < 0.01);
    }

    #[test]
    fn bulk_ndjson_pairs_actions_and_documents() {
        let body = bulk_ndjson(&[record(), record()], "logs-symbiote-default");
        assert!(body.ends_with('\n'));
        let lines: Vec<Value> = body.lines().map(|l| serde_json::from_str(l).unwrap_or(Value::Null)).collect();
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0]["create"]["_index"], "logs-symbiote-default");
        assert_eq!(lines[1]["ecs"]["version"], "8.11.0");
        let err = json!({"errors": true, "items": [{"create": {"status": 201}}, {"create": {"status": 400, "error": {"type": "mapper_parsing_exception", "reason": "bad field"}}}]});
        assert_eq!(bulk_errors(&err).as_deref(), Some("1 of 2 documents rejected: bad field"));
        assert!(bulk_errors(&json!({"errors": false})).is_none());
    }

    #[test]
    fn sentinel_rows_use_table_columns() {
        let row = sentinel_row(&record());
        assert_eq!(row["TimeGenerated"], "2026-03-04T05:06:07.890Z");
        assert_eq!(row["SourceIp"], "203.0.113.8");
        assert_eq!(row["Outcome"], "failure");
        assert_eq!(json_lines(&[record()]).lines().count(), 1);
    }
}
