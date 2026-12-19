use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use chrono::{DateTime, Duration, Utc};
use serde_json::{json, Map, Value};
use symbiote_core::{inspect, InspectInput};
use symbiote_intel::Intel;

use crate::redact::{clip_json, redact};

const HEURISTICS: &[(&str, &[&str])] = &[
    ("userId", &["user_id", "userid", "user", "uid", "account_id", "accountid", "member_id"]),
    ("email", &["email", "email_address", "user_email", "mail"]),
    ("ip", &["ip", "ip_address", "remote_addr", "client_ip", "ipaddr", "remote_ip"]),
    ("userAgent", &["user_agent", "useragent", "ua", "browser"]),
    ("timestamp", &["created_at", "timestamp", "time", "logged_at", "event_time", "date", "occurred_at", "ts"]),
    ("endpoint", &["endpoint", "url", "path", "request_path", "request_url", "route", "uri"]),
    ("method", &["method", "http_method", "request_method"]),
    ("status", &["status", "status_code", "http_status", "response_code", "result"]),
    ("action", &["action", "activity", "event_type", "activity_type", "type", "event", "operation"]),
    ("location", &["location", "country", "city", "geo", "region"]),
    ("device", &["device", "device_type", "platform", "os"]),
];

const USER_TABLE_KEYWORDS: &[&str] = &["user", "account", "member", "customer", "profile", "auth", "identity", "person"];
const SESSION_TABLE_KEYWORDS: &[&str] = &["session", "token", "login", "auth_log", "access_log", "request_log", "activity", "audit", "event", "log"];

pub fn map_columns(columns: &[String]) -> Map<String, Value> {
    let lower: Vec<String> = columns.iter().map(|c| c.to_lowercase()).collect();
    let mut mapping = Map::new();
    for (field, candidates) in HEURISTICS {
        if let Some(index) = lower.iter().position(|c| candidates.iter().any(|cand| c == cand || c.contains(cand))) {
            mapping.insert((*field).to_string(), Value::String(columns[index].clone()));
        }
    }
    mapping
}

pub fn score_table(name: &str, mapping: &Map<String, Value>) -> &'static str {
    let name = name.to_lowercase();
    let is_user_table = USER_TABLE_KEYWORDS.iter().any(|kw| name.contains(kw));
    let is_session_table = SESSION_TABLE_KEYWORDS.iter().any(|kw| name.contains(kw));
    let has = |key: &str| mapping.contains_key(key);
    let has_user = has("userId") || has("email");
    let has_ts = has("timestamp");
    let has_activity = has("action") || has("endpoint") || has("status");
    if is_session_table && has_ts && (has_user || has_activity) {
        return "activity";
    }
    if is_user_table && has_user {
        return "users";
    }
    if has_ts && has_activity && has_user {
        return "activity";
    }
    if has_ts && has_activity {
        return "partial";
    }
    if is_user_table || is_session_table {
        return "weak";
    }
    "none"
}

pub fn build_scan_result(kind: &str, tables: Vec<Value>) -> Value {
    let relevance = |t: &Value| t["relevance"].as_str().unwrap_or("").to_string();
    let activity: Vec<&Value> = tables.iter().filter(|t| matches!(relevance(t).as_str(), "activity" | "partial")).collect();
    let users: Vec<&Value> = tables.iter().filter(|t| relevance(t) == "users").collect();
    let recommended = activity.first().or(users.first()).map(|t| t["table"].clone()).unwrap_or(Value::Null);
    let monitor: Vec<Value> = activity
        .iter()
        .map(|t| {
            json!({
                "table": t["table"],
                "mapping": t["mapping"],
                "relevance": t["relevance"],
                "rowCount": t["rowCount"],
                "enabled": true,
            })
        })
        .collect();
    json!({
        "type": kind,
        "scannedAt": Utc::now().to_rfc3339(),
        "summary": {
            "total": tables.len(),
            "activityTables": activity.len(),
            "userTables": users.len(),
            "recommended": recommended,
            "autoConfigured": !activity.is_empty(),
        },
        "monitorConfig": monitor,
        "tables": tables,
    })
}

fn field<'a>(row: &'a Map<String, Value>, mapping: &Map<String, Value>, name: &str) -> Option<&'a Value> {
    let column = mapping.get(name)?.as_str()?;
    row.get(column).filter(|v| !v.is_null())
}

fn as_text(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::String(_) | Value::Null => None,
        Value::Object(map) => map.get("$date").and_then(|d| as_text(Some(d))).or_else(|| map.get("$oid").and_then(|d| as_text(Some(d)))).or_else(|| Some(Value::Object(map.clone()).to_string())),
        other => Some(other.to_string().trim_matches('"').to_string()),
    }
}

pub fn parse_time(value: Option<&Value>) -> Option<DateTime<Utc>> {
    match value? {
        Value::Number(n) => {
            let raw = n.as_f64()?;
            let millis = if raw > 1e12 { raw } else { raw * 1000.0 };
            DateTime::from_timestamp_millis(millis as i64)
        }
        Value::Object(map) => {
            let inner = map.get("$date")?;
            match inner {
                Value::Object(m) => m.get("$numberLong").and_then(Value::as_str).and_then(|s| s.parse::<i64>().ok()).and_then(DateTime::from_timestamp_millis),
                other => parse_time(Some(other)),
            }
        }
        Value::String(text) => {
            let text = text.trim();
            DateTime::parse_from_rfc3339(text)
                .map(|d| d.with_timezone(&Utc))
                .ok()
                .or_else(|| DateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f%#z").ok().map(|d| d.with_timezone(&Utc)))
                .or_else(|| chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f").ok().map(|d| d.and_utc()))
                .or_else(|| chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S%.f").ok().map(|d| d.and_utc()))
                .or_else(|| chrono::NaiveDate::parse_from_str(text, "%Y-%m-%d").ok().and_then(|d| d.and_hms_opt(0, 0, 0)).map(|d| d.and_utc()))
        }
        _ => None,
    }
}

pub fn classify(action: &str, status: &str) -> String {
    let lower = action.to_lowercase();
    let status_or_action = if status.is_empty() { lower.clone() } else { status.to_lowercase() };
    if ["login", "signin", "authenticate"].iter().any(|k| lower.contains(k)) && !["fail", "error", "denied"].iter().any(|k| lower.contains(k)) {
        if ["fail", "error", "denied", "401", "403"].iter().any(|k| status_or_action.contains(k)) {
            return "failed_login".into();
        }
        return "login".into();
    }
    if lower.contains("logout") || lower.contains("signout") {
        return "logout".into();
    }
    if ["fail", "error", "denied"].iter().any(|k| status_or_action.contains(k) || lower.contains(k)) {
        return "failed_login".into();
    }
    if lower.contains("register") || lower.contains("signup") {
        return "register".into();
    }
    action.to_string()
}

pub fn normalize_row(row: &Map<String, Value>, mapping: &Map<String, Value>, source_id: &str, table: &str) -> Value {
    let get = |name: &str| as_text(field(row, mapping, name));
    let user_id = get("userId").or_else(|| get("email")).unwrap_or_else(|| "unknown".into());
    let action = get("action").unwrap_or_else(|| "db_event".into());
    let status = get("status").unwrap_or_default();
    let timestamp = parse_time(field(row, mapping, "timestamp")).unwrap_or_else(Utc::now);
    let raw = clip_json(&redact(&Value::Object(row.clone())), 2048);
    let mut activity = json!({
        "userId": user_id,
        "accountId": source_id,
        "activityType": classify(&action, &status),
        "ipAddress": get("ip").unwrap_or_default(),
        "userAgent": get("userAgent").unwrap_or_default(),
        "timestamp": timestamp.to_rfc3339(),
        "endpoint": get("endpoint").or_else(|| get("action")).unwrap_or_else(|| table.to_string()),
        "method": get("method").unwrap_or_else(|| "GET".into()),
        "status": status,
        "metadata": {"sourceId": source_id, "table": table, "rawRow": raw},
    });
    if let Some(location) = get("location") {
        activity["location"] = json!({"raw": location});
    }
    if let Some(device) = get("device") {
        activity["deviceInfo"] = json!({"deviceType": device});
    }
    if let Some(rt) = row.get("response_time").and_then(Value::as_f64) {
        activity["responseTime"] = json!(rt);
    }
    activity
}

#[derive(Default)]
struct Profile {
    failures: VecDeque<DateTime<Utc>>,
    ips: HashSet<String>,
    seen: u64,
    last_country: Option<(String, DateTime<Utc>)>,
    last_touch: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct IpTrack {
    failed_users: VecDeque<(DateTime<Utc>, String)>,
    failures: VecDeque<DateTime<Utc>>,
}

#[derive(Default)]
pub struct Detector {
    users: HashMap<String, Profile>,
    ips: HashMap<String, IpTrack>,
}

const MAX_KEYS: usize = 20_000;

fn severity_weight(severity: &str) -> i64 {
    match severity {
        "critical" => 45,
        "high" => 30,
        "medium" => 18,
        _ => 6,
    }
}

pub fn threat_level(score: i64) -> &'static str {
    match score {
        s if s >= 80 => "critical",
        s if s >= 55 => "high",
        s if s >= 25 => "medium",
        _ => "low",
    }
}

impl Detector {
    fn trim(&mut self) {
        if self.users.len() > MAX_KEYS {
            let mut stamps: Vec<(String, DateTime<Utc>)> = self.users.iter().map(|(k, p)| (k.clone(), p.last_touch.unwrap_or_default())).collect();
            stamps.sort_by_key(|(_, t)| *t);
            for (key, _) in stamps.into_iter().take(MAX_KEYS / 2) {
                self.users.remove(&key);
            }
        }
        if self.ips.len() > MAX_KEYS {
            self.ips.clear();
        }
    }

    pub fn analyze(&mut self, activity: &Value, intel: Option<&Intel>) -> Value {
        self.trim();
        let now = parse_time(activity.get("timestamp")).unwrap_or_else(Utc::now);
        let user = activity["userId"].as_str().unwrap_or("unknown").to_string();
        let ip = activity["ipAddress"].as_str().unwrap_or("").to_string();
        let kind = activity["activityType"].as_str().unwrap_or("").to_string();
        let endpoint = activity["endpoint"].as_str().unwrap_or("").to_string();
        let agent = activity["userAgent"].as_str().unwrap_or("").to_string();
        let mut anomalies: Vec<Value> = Vec::new();

        let (path, query) = endpoint.split_once('?').unwrap_or((endpoint.as_str(), ""));
        let outcome = inspect(&InspectInput { path, query, body: "", user_agent: &agent, ai_prefixes: &[], block_threshold: 100 });
        if outcome.analysis.flagged && outcome.analysis.risk_score >= 30 {
            let rule = outcome.rule.clone().unwrap_or_else(|| "injection".into());
            anomalies.push(json!({"type": "injection_attempt", "severity": "high", "detail": format!("{rule} pattern in {endpoint}")}));
        }

        let info = ip.parse::<IpAddr>().ok().and_then(|addr| intel.map(|i| i.lookup(addr)));
        if let Some(info) = &info {
            if info.tor || info.listed {
                anomalies.push(json!({"type": if info.tor { "tor_exit_node" } else { "listed_ip" }, "severity": "medium", "detail": format!("{ip} is {}", if info.tor { "a Tor exit" } else { "on a block list" })}));
            }
        }

        let window = Duration::minutes(5);
        if kind == "failed_login" {
            let profile = self.users.entry(user.clone()).or_default();
            profile.failures.push_back(now);
            while profile.failures.front().is_some_and(|t| now - *t > window) || profile.failures.len() > 64 {
                profile.failures.pop_front();
            }
            if profile.failures.len() >= 5 {
                anomalies.push(json!({"type": "brute_force", "severity": "high", "detail": format!("{} failed logins for {user} in 5 minutes", profile.failures.len())}));
            }
            if !ip.is_empty() {
                let track = self.ips.entry(ip.clone()).or_default();
                track.failures.push_back(now);
                track.failed_users.push_back((now, user.clone()));
                while track.failed_users.front().is_some_and(|(t, _)| now - *t > Duration::minutes(10)) || track.failed_users.len() > 256 {
                    track.failed_users.pop_front();
                }
                while track.failures.front().is_some_and(|t| now - *t > window) || track.failures.len() > 256 {
                    track.failures.pop_front();
                }
                let distinct: HashSet<&String> = track.failed_users.iter().map(|(_, u)| u).collect();
                if distinct.len() >= 5 {
                    anomalies.push(json!({"type": "credential_stuffing", "severity": "critical", "detail": format!("{ip} failed logins for {} accounts in 10 minutes", distinct.len())}));
                } else if track.failures.len() >= 10 {
                    anomalies.push(json!({"type": "brute_force", "severity": "high", "detail": format!("{} failed logins from {ip} in 5 minutes", track.failures.len())}));
                }
            }
        }

        let profile = self.users.entry(user.clone()).or_default();
        profile.seen += 1;
        profile.last_touch = Some(now);
        if !ip.is_empty() && user != "unknown" {
            if profile.seen > 5 && !profile.ips.contains(&ip) && kind == "login" {
                anomalies.push(json!({"type": "new_ip_for_user", "severity": "low", "detail": format!("{user} signed in from {ip} for the first time")}));
            }
            if profile.ips.len() < 64 {
                profile.ips.insert(ip.clone());
            }
            if let Some(country) = info.as_ref().filter(|i| !i.private).and_then(|i| i.country.clone()) {
                if let Some((previous, at)) = &profile.last_country {
                    if previous != &country && now - *at < Duration::minutes(30) && (now - *at) >= Duration::zero() {
                        anomalies.push(json!({"type": "impossible_travel", "severity": "high", "detail": format!("{user} seen in {previous} and {country} within 30 minutes")}));
                    }
                }
                profile.last_country = Some((country, now));
            }
        }

        let score = anomalies.iter().map(|a| severity_weight(a["severity"].as_str().unwrap_or("low"))).sum::<i64>().min(100);
        let worst = anomalies.iter().map(|a| severity_weight(a["severity"].as_str().unwrap_or("low"))).max().unwrap_or(0);
        let level = match worst {
            45 => "critical",
            30 if threat_level(score) != "critical" => "high",
            _ => threat_level(score),
        };
        let serious = anomalies.iter().any(|a| a["severity"].as_str() != Some("low"));
        let key = if user != "unknown" { user } else if !ip.is_empty() { ip } else { "unknown".into() };
        json!({
            "isThreat": serious,
            "anomalies": anomalies,
            "riskScore": score,
            "threatLevel": level,
            "profileKey": key,
            "requestCount": profile.seen,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cols(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn maps_columns_like_the_node_scanner() {
        let mapping = map_columns(&cols(&["id", "user_id", "ip_address", "user_agent", "created_at", "path", "status_code", "event_type"]));
        assert_eq!(mapping["userId"], "user_id");
        assert_eq!(mapping["ip"], "ip_address");
        assert_eq!(mapping["userAgent"], "user_agent");
        assert_eq!(mapping["timestamp"], "created_at");
        assert_eq!(mapping["endpoint"], "path");
        assert_eq!(mapping["status"], "status_code");
        assert_eq!(mapping["action"], "event_type");
        assert_eq!(score_table("login_events", &mapping), "activity");
    }

    #[test]
    fn scores_tables() {
        let users = map_columns(&cols(&["id", "email", "name"]));
        assert_eq!(score_table("customers", &users), "users");
        assert_eq!(score_table("products", &map_columns(&cols(&["id", "sku"]))), "none");
        assert_eq!(score_table("orders", &map_columns(&cols(&["id", "created_at", "status"]))), "partial");
        assert_eq!(score_table("auth_tokens", &map_columns(&cols(&["id", "value"]))), "weak");
        let scan = build_scan_result("postgres", vec![
            json!({"table": "login_events", "relevance": "activity", "mapping": {}, "rowCount": 3}),
            json!({"table": "customers", "relevance": "users", "mapping": {}, "rowCount": 1}),
        ]);
        assert_eq!(scan["summary"]["total"], 2);
        assert_eq!(scan["summary"]["activityTables"], 1);
        assert_eq!(scan["summary"]["recommended"], "login_events");
        assert_eq!(scan["monitorConfig"][0]["table"], "login_events");
    }

    #[test]
    fn normalizes_rows_and_redacts_raw_values() {
        let mapping = map_columns(&cols(&["user_id", "ip", "created_at", "action", "password_hash"]));
        let row: Map<String, Value> = serde_json::from_value(json!({
            "user_id": 7, "ip": "203.0.113.9", "created_at": "2026-01-02 03:04:05+00", "action": "login_failed", "password_hash": "x"
        }))
        .unwrap_or_default();
        let activity = normalize_row(&row, &mapping, "src", "auth_log");
        assert_eq!(activity["userId"], "7");
        assert_eq!(activity["activityType"], "failed_login");
        assert_eq!(activity["timestamp"], "2026-01-02T03:04:05+00:00");
        assert_eq!(activity["metadata"]["rawRow"]["password_hash"], crate::redact::MASK);
    }

    #[test]
    fn detects_brute_force_and_stuffing() {
        let mut detector = Detector::default();
        let now = Utc::now().to_rfc3339();
        let mut last = Value::Null;
        for _ in 0..5 {
            last = detector.analyze(&json!({"userId": "alice", "ipAddress": "203.0.113.5", "activityType": "failed_login", "timestamp": now, "endpoint": "/login"}), None);
        }
        assert_eq!(last["isThreat"], true);
        assert!(last["anomalies"].as_array().is_some_and(|a| a.iter().any(|x| x["type"] == "brute_force")));
        let mut stuffing = Value::Null;
        for user in ["a", "b", "c", "d", "e"] {
            stuffing = detector.analyze(&json!({"userId": user, "ipAddress": "198.51.100.7", "activityType": "failed_login", "timestamp": now, "endpoint": "/login"}), None);
        }
        assert!(stuffing["anomalies"].as_array().is_some_and(|a| a.iter().any(|x| x["type"] == "credential_stuffing")));
        assert_eq!(stuffing["threatLevel"], "critical");
    }

    #[test]
    fn flags_injection_in_endpoints_and_ignores_benign_rows() {
        let mut detector = Detector::default();
        let ok = detector.analyze(&json!({"userId": "bob", "activityType": "view", "endpoint": "/orders/12"}), None);
        assert_eq!(ok["isThreat"], false);
        let bad = detector.analyze(&json!({"userId": "bob", "activityType": "view", "endpoint": "/search?q=1' UNION SELECT password FROM users--"}), None);
        assert_eq!(bad["isThreat"], true);
    }
}
