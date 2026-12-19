use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

pub const ECS_VERSION: &str = "8.11.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stream {
    Alerts,
    Incidents,
    Audit,
    Requests,
    Host,
    Notice,
}

impl Stream {
    pub const SELECTABLE: [Stream; 5] = [Stream::Alerts, Stream::Incidents, Stream::Audit, Stream::Requests, Stream::Host];

    pub fn as_str(self) -> &'static str {
        match self {
            Stream::Alerts => "alerts",
            Stream::Incidents => "incidents",
            Stream::Audit => "audit",
            Stream::Requests => "requests",
            Stream::Host => "host",
            Stream::Notice => "notice",
        }
    }

    pub fn parse(text: &str) -> Option<Stream> {
        match text {
            "alerts" | "alert" | "alert.created" | "alert.test" => Some(Stream::Alerts),
            "incidents" | "incident" => Some(Stream::Incidents),
            "audit" => Some(Stream::Audit),
            "requests" | "request" => Some(Stream::Requests),
            "host" => Some(Stream::Host),
            "notice" => Some(Stream::Notice),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Geo {
    pub country: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub asn: Option<u32>,
    pub org: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct RequestInfo {
    pub method: Option<String>,
    pub path: Option<String>,
    pub status: Option<i64>,
    pub user_agent: Option<String>,
    pub blocked: bool,
    pub risk: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Record {
    pub stream: Stream,
    pub action: String,
    pub id: String,
    pub timestamp: String,
    pub severity: String,
    pub title: String,
    pub message: String,
    pub rule: Option<String>,
    pub category: Option<String>,
    pub tactics: Vec<String>,
    pub techniques: Vec<String>,
    pub ip: Option<String>,
    pub geo: Option<Geo>,
    pub service: Option<String>,
    pub request: Option<RequestInfo>,
    pub actor: Option<String>,
    pub status: Option<String>,
    pub risk: Option<i64>,
    pub link: Option<String>,
    #[serde(skip)]
    pub raw: Value,
}

impl Record {
    pub fn new(stream: Stream, action: &str, id: &str, severity: &str, title: &str) -> Self {
        Record {
            stream,
            action: action.to_string(),
            id: id.to_string(),
            timestamp: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            severity: norm_severity(severity).to_string(),
            title: title.to_string(),
            message: title.to_string(),
            rule: None,
            category: None,
            tactics: Vec::new(),
            techniques: Vec::new(),
            ip: None,
            geo: None,
            service: None,
            request: None,
            actor: None,
            status: None,
            risk: None,
            link: None,
            raw: Value::Null,
        }
    }

    pub fn event_name(&self) -> String {
        let base = match self.stream {
            Stream::Alerts | Stream::Host => "alert",
            Stream::Incidents => "incident",
            Stream::Audit => "audit",
            Stream::Requests => "request",
            Stream::Notice => "notice",
        };
        format!("{base}.{}", self.action)
    }

    pub fn is_resolution(&self) -> bool {
        self.action == "resolved"
    }
}

pub fn norm_severity(text: &str) -> &'static str {
    match text.trim().to_ascii_lowercase().as_str() {
        "critical" | "crit" | "fatal" | "emergency" => "critical",
        "high" | "error" | "severe" => "high",
        "medium" | "moderate" | "warning" | "warn" => "medium",
        "low" => "low",
        _ => "info",
    }
}

pub fn severity_rank(sev: &str) -> u8 {
    match norm_severity(sev) {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub fn severity_number(sev: &str) -> u8 {
    match norm_severity(sev) {
        "critical" => 10,
        "high" => 8,
        "medium" => 5,
        "low" => 3,
        _ => 1,
    }
}

pub fn syslog_severity(sev: &str) -> u8 {
    match norm_severity(sev) {
        "critical" => 2,
        "high" => 3,
        "medium" => 4,
        "low" => 5,
        _ => 6,
    }
}

fn s(value: &Value, key: &str) -> Option<String> {
    value.get(key).and_then(Value::as_str).map(str::trim).filter(|t| !t.is_empty()).map(|t| t.chars().take(2000).collect())
}

fn strings(value: &Value, key: &str) -> Vec<String> {
    value.get(key).and_then(Value::as_array).map(|items| items.iter().filter_map(Value::as_str).take(32).map(str::to_string).collect()).unwrap_or_default()
}

fn query_secrets() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?i)\b((?:pass(?:word|wd)?|pwd|token|access_token|id_token|secret|api[_-]?key|apikey|auth|authorization|session|sessionid|sid|jwt|code)=)[^&\s#\x22']+")
            .unwrap_or_else(|_| unreachable!("static pattern"))
    })
}

pub fn scrub(text: &str) -> String {
    let masked = crate::redact::redact_str(text);
    query_secrets().replace_all(&masked, "${1}***").into_owned()
}

pub fn scrub_json(value: &Value) -> Value {
    match crate::redact::redact(value) {
        Value::String(text) => Value::String(scrub(&text)),
        Value::Array(items) => Value::Array(items.iter().map(scrub_json).collect()),
        Value::Object(map) => Value::Object(map.iter().map(|(k, v)| (k.clone(), scrub_json(v))).collect()),
        other => other,
    }
}

pub fn clean_path(path: &str) -> String {
    let base = path.split(['?', '#']).next().unwrap_or("");
    crate::redact::redact_str(base).chars().take(512).collect()
}

pub fn from_alert(action: &str, alert: &Value) -> Option<Record> {
    let id = s(alert, "id")?;
    let rule = s(alert, "rule").or_else(|| alert["anomalyTypes"].get(0).and_then(Value::as_str).map(str::to_string));
    let stream = if rule.as_deref().is_some_and(|r| r.starts_with("host.")) { Stream::Host } else { Stream::Alerts };
    let status = s(alert, "status");
    let action = if action != "created" && matches!(status.as_deref(), Some("resolved" | "false_positive")) { "resolved" } else { action };
    let title = s(alert, "title").or_else(|| s(alert, "message")).unwrap_or_else(|| "Symbiote alert".into());
    let mut record = Record::new(stream, action, &id, alert["severity"].as_str().unwrap_or("medium"), &title);
    record.message = scrub(&s(alert, "description").or_else(|| s(alert, "message")).unwrap_or_else(|| title.clone()));
    record.rule = rule;
    record.category = s(alert, "category");
    record.tactics = strings(alert, "mitreTactics");
    record.techniques = strings(alert, "mitreTechniques");
    record.ip = s(alert, "ipAddress").or_else(|| s(alert, "ip"));
    record.service = s(alert, "service");
    record.status = status;
    record.risk = alert["riskScore"].as_i64();
    if let Some(stamp) = s(alert, "updatedAt").filter(|_| action != "created").or_else(|| s(alert, "detectedAt")).or_else(|| s(alert, "createdAt")) {
        record.timestamp = stamp;
    }
    let path = s(alert, "path");
    if path.is_some() && stream == Stream::Alerts {
        let raw = &alert["rawActivity"];
        record.request = Some(RequestInfo {
            method: s(raw, "method"),
            path: path.as_deref().map(clean_path),
            status: raw["status"].as_i64(),
            user_agent: s(raw, "userAgent").map(|u| u.chars().take(300).collect()),
            blocked: raw["blocked"].as_bool().unwrap_or(false),
            risk: record.risk,
        });
    }
    record.raw = scrub_json(alert);
    Some(record)
}

pub fn from_incident(action: &str, incident: &Value) -> Option<Record> {
    let id = s(incident, "id")?;
    let title = s(incident, "title").unwrap_or_else(|| "Symbiote incident".into());
    let status = s(incident, "status");
    let action = if action != "created" && matches!(status.as_deref(), Some("resolved" | "closed")) { "resolved" } else { action };
    let mut record = Record::new(Stream::Incidents, action, &id, incident["severity"].as_str().unwrap_or("medium"), &title);
    record.message = scrub(&s(incident, "summary").unwrap_or_else(|| title.clone()));
    record.tactics = strings(incident, "mitreTactics");
    record.status = status;
    record.category = s(incident, "kind");
    record.actor = s(incident, "assignedTo");
    record.ip = incident["core"]["ip"].as_str().map(str::to_string);
    record.rule = incident["core"]["rule"].as_str().map(str::to_string);
    if let Some(stamp) = s(incident, "updatedAt") {
        record.timestamp = stamp;
    }
    record.raw = scrub_json(incident);
    Some(record)
}

pub fn audit_severity(action: &str) -> &'static str {
    let lower = action.to_ascii_lowercase();
    if lower.contains("fail") || lower.contains("denied") || lower.contains("lock") {
        "medium"
    } else if lower.starts_with("user.") || lower.starts_with("auth.") || lower.contains("delete") || lower.contains("secret") || lower.contains("key") {
        "low"
    } else {
        "info"
    }
}

pub fn from_audit(row: &Value) -> Option<Record> {
    let id = s(row, "id")?;
    let action = s(row, "action")?;
    let mut record = Record::new(Stream::Audit, "recorded", &id, audit_severity(&action), &action);
    record.rule = Some(action.clone());
    record.category = action.split('.').next().map(str::to_string);
    record.actor = s(row, "actor");
    record.ip = s(row, "ipAddress");
    let target = match (s(row, "resourceType"), s(row, "resourceId")) {
        (Some(t), Some(i)) => format!(" on {t} {i}"),
        (Some(t), None) => format!(" on {t}"),
        _ => String::new(),
    };
    record.message = format!("{} {}{}", record.actor.clone().unwrap_or_else(|| "system".into()), action, target);
    if let Some(stamp) = s(row, "createdAt") {
        record.timestamp = stamp;
    }
    record.raw = crate::redact::redact(row);
    Some(record)
}

pub fn from_request(event: &symbiote_store::EventRow) -> Record {
    let flagged = event.blocked || event.risk_score > 0 || event.rule.is_some();
    let severity = if event.blocked {
        "high"
    } else if event.risk_score >= 70 {
        "high"
    } else if event.risk_score >= 40 || event.rule.is_some() {
        "medium"
    } else if flagged {
        "low"
    } else {
        "info"
    };
    let path = clean_path(&event.path);
    let title = format!("{} {} {}", event.method, path, event.status.map(|s| s.to_string()).unwrap_or_else(|| "-".into()));
    let mut record = Record::new(Stream::Requests, if event.blocked { "blocked" } else if flagged { "flagged" } else { "observed" }, &event.id, severity, &title);
    record.rule = event.rule.clone();
    record.category = Some("web".into());
    record.ip = event.src_ip.clone();
    record.service = Some(event.service.clone());
    record.risk = Some(event.risk_score);
    record.timestamp = event.occurred_at.clone();
    record.request = Some(RequestInfo {
        method: Some(event.method.clone()),
        path: Some(path),
        status: event.status,
        user_agent: event.user_agent.as_deref().map(|u| u.chars().take(300).collect()),
        blocked: event.blocked,
        risk: Some(event.risk_score),
    });
    record.message = record.title.clone();
    record
}

pub fn with_geo(record: &mut Record, intel: &symbiote_intel::Intel) {
    let Some(ip) = record.ip.as_deref() else { return };
    let Some(info) = intel.lookup_str(ip) else { return };
    if info.private {
        return;
    }
    let geo = Geo { country: info.country, country_name: info.country_name, city: info.city, asn: info.asn, org: info.org };
    if geo != Geo::default() {
        record.geo = Some(geo);
    }
}

fn put(map: &mut Map<String, Value>, path: &[&str], value: Value) {
    if value.is_null() {
        return;
    }
    let Some((last, head)) = path.split_last() else { return };
    let mut cursor = map;
    for key in head {
        let entry = cursor.entry((*key).to_string()).or_insert_with(|| Value::Object(Map::new()));
        if !entry.is_object() {
            *entry = Value::Object(Map::new());
        }
        let Value::Object(next) = entry else { return };
        cursor = next;
    }
    cursor.insert((*last).to_string(), value);
}

fn opt<T: Serialize>(value: &Option<T>) -> Value {
    value.as_ref().map(|v| json!(v)).unwrap_or(Value::Null)
}

pub fn ecs_category(record: &Record) -> (&'static str, &'static str, &'static str) {
    match record.stream {
        Stream::Alerts => ("alert", "intrusion_detection", "info"),
        Stream::Host => ("alert", "host", "info"),
        Stream::Incidents => ("alert", "threat", "indicator"),
        Stream::Audit => ("event", "configuration", "change"),
        Stream::Requests => ("event", "web", if record.request.as_ref().is_some_and(|r| r.blocked) { "denied" } else { "access" }),
        Stream::Notice => ("event", "process", "info"),
    }
}

pub fn to_ecs(record: &Record) -> Value {
    let mut m = Map::new();
    let (kind, category, kind_type) = ecs_category(record);
    put(&mut m, &["@timestamp"], json!(record.timestamp));
    put(&mut m, &["ecs", "version"], json!(ECS_VERSION));
    put(&mut m, &["message"], json!(record.message));
    put(&mut m, &["event", "kind"], json!(kind));
    put(&mut m, &["event", "category"], json!([category]));
    put(&mut m, &["event", "type"], json!([kind_type]));
    put(&mut m, &["event", "action"], json!(record.event_name()));
    put(&mut m, &["event", "id"], json!(record.id));
    put(&mut m, &["event", "module"], json!("symbiote"));
    put(&mut m, &["event", "dataset"], json!(format!("symbiote.{}", record.stream.as_str())));
    put(&mut m, &["event", "severity"], json!(severity_number(&record.severity)));
    put(&mut m, &["event", "risk_score"], opt(&record.risk));
    put(&mut m, &["event", "reference"], opt(&record.link));
    if let Some(req) = &record.request {
        put(&mut m, &["event", "outcome"], json!(if req.blocked { "failure" } else { "success" }));
        put(&mut m, &["http", "request", "method"], opt(&req.method));
        put(&mut m, &["http", "response", "status_code"], opt(&req.status));
        put(&mut m, &["url", "path"], opt(&req.path));
        put(&mut m, &["user_agent", "original"], opt(&req.user_agent));
    }
    put(&mut m, &["log", "level"], json!(record.severity));
    put(&mut m, &["rule", "name"], opt(&record.rule));
    put(&mut m, &["rule", "category"], opt(&record.category));
    if !record.tactics.is_empty() || !record.techniques.is_empty() {
        put(&mut m, &["threat", "framework"], json!("MITRE ATT&CK"));
        if !record.tactics.is_empty() {
            put(&mut m, &["threat", "tactic", "name"], json!(record.tactics));
        }
        if !record.techniques.is_empty() {
            put(&mut m, &["threat", "technique", "id"], json!(record.techniques));
        }
    }
    put(&mut m, &["source", "ip"], opt(&record.ip));
    if let Some(geo) = &record.geo {
        put(&mut m, &["source", "geo", "country_iso_code"], opt(&geo.country));
        put(&mut m, &["source", "geo", "country_name"], opt(&geo.country_name));
        put(&mut m, &["source", "geo", "city_name"], opt(&geo.city));
        put(&mut m, &["source", "as", "number"], opt(&geo.asn));
        put(&mut m, &["source", "as", "organization", "name"], opt(&geo.org));
    }
    put(&mut m, &["service", "name"], opt(&record.service));
    put(&mut m, &["user", "name"], opt(&record.actor));
    put(&mut m, &["observer", "vendor"], json!("Symbiote"));
    put(&mut m, &["observer", "product"], json!("Symbiote"));
    put(&mut m, &["observer", "type"], json!("waf"));
    put(&mut m, &["observer", "version"], json!(env!("CARGO_PKG_VERSION")));
    put(&mut m, &["symbiote", "stream"], json!(record.stream.as_str()));
    put(&mut m, &["symbiote", "severity"], json!(record.severity));
    put(&mut m, &["symbiote", "title"], json!(record.title));
    put(&mut m, &["symbiote", "status"], opt(&record.status));
    Value::Object(m)
}

pub fn flatten(value: &Value, prefix: &str, sep: &str, out: &mut Vec<(String, Value)>) {
    match value {
        Value::Object(map) => {
            for (key, item) in map {
                let name = if prefix.is_empty() { key.clone() } else { format!("{prefix}{sep}{key}") };
                flatten(item, &name, sep, out);
            }
        }
        Value::Array(items) if items.iter().all(|i| !i.is_object()) => {
            let joined = items.iter().map(|i| i.as_str().map(str::to_string).unwrap_or_else(|| i.to_string())).collect::<Vec<_>>().join(",");
            out.push((prefix.to_string(), Value::String(joined)));
        }
        _ => out.push((prefix.to_string(), value.clone())),
    }
}

pub fn field_table() -> Value {
    json!([
        {"field": "@timestamp", "cef": "rt", "leef": "devTime", "gelf": "timestamp", "sentinel": "TimeGenerated", "note": "When the event happened (RFC 3339, UTC)"},
        {"field": "event.id", "cef": "externalId", "leef": "externalId", "gelf": "_event_id", "sentinel": "EventId", "note": "Alert, incident, audit or request id. PagerDuty dedup key."},
        {"field": "event.action", "cef": "act", "leef": "action", "gelf": "_event_action", "sentinel": "Action", "note": "alert.created, alert.updated, alert.resolved, incident.created, audit.recorded, request.blocked ..."},
        {"field": "event.dataset", "cef": "cs4 (stream)", "leef": "stream", "gelf": "_stream", "sentinel": "Stream", "note": "symbiote.alerts | incidents | audit | requests | host"},
        {"field": "event.severity", "cef": "Severity (header)", "leef": "sev", "gelf": "level (syslog)", "sentinel": "SeverityNumber", "note": "1 info, 3 low, 5 medium, 8 high, 10 critical"},
        {"field": "log.level", "cef": "Severity (header)", "leef": "severity", "gelf": "_log_level", "sentinel": "Severity", "note": "info, low, medium, high, critical"},
        {"field": "message", "cef": "msg", "leef": "msg", "gelf": "full_message", "sentinel": "Message", "note": "Redacted description"},
        {"field": "symbiote.title", "cef": "Name (header)", "leef": "EventID (header)", "gelf": "short_message", "sentinel": "Title", "note": "Short human title"},
        {"field": "rule.name", "cef": "cs1 (rule)", "leef": "rule", "gelf": "_rule_name", "sentinel": "Rule", "note": "Detection rule"},
        {"field": "rule.category", "cef": "cat", "leef": "cat", "gelf": "_rule_category", "sentinel": "Category", "note": "waf, behavior, host, auth ..."},
        {"field": "threat.tactic.name", "cef": "cs2 (mitreTactics)", "leef": "mitreTactics", "gelf": "_threat_tactic_name", "sentinel": "MitreTactics", "note": "MITRE ATT&CK tactics"},
        {"field": "threat.technique.id", "cef": "cs3 (mitreTechniques)", "leef": "mitreTechniques", "gelf": "_threat_technique_id", "sentinel": "MitreTechniques", "note": "MITRE ATT&CK technique ids"},
        {"field": "source.ip", "cef": "src", "leef": "src", "gelf": "_source_ip", "sentinel": "SourceIp", "note": "Client address"},
        {"field": "source.geo.country_iso_code", "cef": "cs6 (country)", "leef": "srcCountry", "gelf": "_source_geo_country_iso_code", "sentinel": "Country", "note": "From the bundled IP database"},
        {"field": "source.as.organization.name", "cef": "-", "leef": "srcOrg", "gelf": "_source_as_organization_name", "sentinel": "AsOrg", "note": "Network owner"},
        {"field": "service.name", "cef": "dvchost", "leef": "service", "gelf": "_service_name", "sentinel": "Service", "note": "Protected service"},
        {"field": "http.request.method", "cef": "requestMethod", "leef": "method", "gelf": "_http_request_method", "sentinel": "HttpMethod", "note": "Request summary"},
        {"field": "url.path", "cef": "request", "leef": "url", "gelf": "_url_path", "sentinel": "UrlPath", "note": "Path only, query string dropped, credentials masked"},
        {"field": "http.response.status_code", "cef": "cn2 (status)", "leef": "status", "gelf": "_http_response_status_code", "sentinel": "HttpStatus", "note": "Upstream status"},
        {"field": "user_agent.original", "cef": "requestClientApplication", "leef": "userAgent", "gelf": "_user_agent_original", "sentinel": "UserAgent", "note": "Clipped to 300 chars"},
        {"field": "event.outcome", "cef": "outcome", "leef": "outcome", "gelf": "_event_outcome", "sentinel": "Outcome", "note": "failure when the request was blocked"},
        {"field": "event.risk_score", "cef": "cn1 (riskScore)", "leef": "riskScore", "gelf": "_event_risk_score", "sentinel": "RiskScore", "note": "0-100"},
        {"field": "user.name", "cef": "suser", "leef": "usrName", "gelf": "_user_name", "sentinel": "Actor", "note": "Audit actor or incident assignee"},
        {"field": "symbiote.status", "cef": "cs5 (status)", "leef": "status", "gelf": "_symbiote_status", "sentinel": "Status", "note": "Alert or incident status"}
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert() -> Value {
        json!({
            "id": "a-1", "title": "SQL injection attempt", "description": "union select on /login?pw=x",
            "severity": "high", "status": "new", "service": "billing", "ipAddress": "203.0.113.8",
            "mitreTactics": ["Initial Access"], "mitreTechniques": ["T1190"], "riskScore": 82,
            "rule": "sqli", "category": "waf", "path": "/login?password=hunter2", "detectedAt": "2026-01-02T03:04:05Z",
            "rawActivity": {"method": "POST", "status": 403, "blocked": true, "userAgent": "sqlmap/1.7"}
        })
    }

    #[test]
    fn alert_maps_to_ecs_fields() {
        let record = from_alert("created", &alert()).unwrap_or_else(|| unreachable!());
        let ecs = to_ecs(&record);
        assert_eq!(ecs["@timestamp"], "2026-01-02T03:04:05Z");
        assert_eq!(ecs["event"]["kind"], "alert");
        assert_eq!(ecs["event"]["action"], "alert.created");
        assert_eq!(ecs["event"]["severity"], 8);
        assert_eq!(ecs["event"]["dataset"], "symbiote.alerts");
        assert_eq!(ecs["source"]["ip"], "203.0.113.8");
        assert_eq!(ecs["threat"]["technique"]["id"][0], "T1190");
        assert_eq!(ecs["threat"]["tactic"]["name"][0], "Initial Access");
        assert_eq!(ecs["rule"]["name"], "sqli");
        assert_eq!(ecs["url"]["path"], "/login");
        assert_eq!(ecs["http"]["request"]["method"], "POST");
        assert_eq!(ecs["event"]["outcome"], "failure");
        assert_eq!(ecs["service"]["name"], "billing");
        assert!(!ecs.to_string().contains("hunter2"));
        assert!(!record.raw.to_string().contains("hunter2"));
        assert_eq!(scrub("GET /a?token=abc123&q=1 and password=x"), "GET /a?token=***&q=1 and password=***");
    }

    #[test]
    fn resolved_status_becomes_a_resolve_action_and_host_rules_get_their_stream() {
        let mut a = alert();
        a["status"] = json!("resolved");
        let record = from_alert("updated", &a).unwrap_or_else(|| unreachable!());
        assert!(record.is_resolution());
        a["rule"] = json!("host.miner");
        let host = from_alert("created", &a).unwrap_or_else(|| unreachable!());
        assert_eq!(host.stream, Stream::Host);
        assert_eq!(to_ecs(&host)["event"]["category"][0], "host");
    }

    #[test]
    fn audit_rows_are_redacted_and_named() {
        let row = json!({"id": "x", "action": "integration.create", "actor": "admin@x.test", "resourceType": "integration", "resourceId": "i1", "metadata": {"token": "abc"}, "createdAt": "2026-01-01T00:00:00Z"});
        let record = from_audit(&row).unwrap_or_else(|| unreachable!());
        assert_eq!(record.message, "admin@x.test integration.create on integration i1");
        assert!(!record.raw.to_string().contains("abc"));
        assert_eq!(to_ecs(&record)["event"]["kind"], "event");
    }

    #[test]
    fn stream_names_round_trip() {
        for s in Stream::SELECTABLE {
            assert_eq!(Stream::parse(s.as_str()), Some(s));
        }
        assert_eq!(Stream::parse("alert.created"), Some(Stream::Alerts));
        assert_eq!(norm_severity("WARNING"), "medium");
        assert_eq!(syslog_severity("critical"), 2);
    }
}
