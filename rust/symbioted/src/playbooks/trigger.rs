use std::net::IpAddr;

use serde_json::Value;

use super::model::{split_list, Conditions, Definition, Filters, Rule};
use super::template;

#[derive(Debug, Clone, Default)]
pub struct Event {
    pub kind: String,
    pub action: String,
    pub alert: Option<Value>,
    pub incident: Option<Value>,
}

impl Event {
    pub fn subject(&self) -> Option<(&'static str, String)> {
        if let Some(id) = self.incident.as_ref().filter(|_| self.kind == "incident").and_then(|i| i["id"].as_str()) {
            return Some(("incident", id.to_string()));
        }
        self.alert.as_ref().and_then(|a| a["id"].as_str()).map(|id| ("alert", id.to_string()))
    }
}

pub fn rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub fn glob(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ti;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn in_cidr(ip: &str, cidr: &str) -> bool {
    let Ok(addr) = ip.trim().parse::<IpAddr>() else { return false };
    let Some((start, end)) = symbiote_intel::ranges::parse_cidr(cidr.trim()) else { return false };
    let x = symbiote_intel::ranges::to_u128(addr);
    (start..=end).contains(&x)
}

fn text_of(value: &Value, key: &str) -> String {
    template::to_text(&value[key])
}

fn strings(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items.iter().map(template::to_text).collect(),
        Value::Null => Vec::new(),
        other => vec![template::to_text(other)],
    }
}

pub fn family_match(kind: &str, alert: &Value) -> bool {
    let rule = text_of(alert, "rule");
    let category = text_of(alert, "category");
    let source = text_of(alert, "source");
    let service = text_of(alert, "service");
    let tags = strings(&alert["tags"]);
    match kind {
        "alert" => true,
        "behavior" => rule.starts_with("behavior.") || source == "behavioral_dna" || category == "behavior",
        "arcade" => matches!(rule.as_str(), "arcade_trap" | "honeypot" | "honeytoken") || category == "deception",
        "host" => rule.starts_with("host.") || service.starts_with("host:") || service.starts_with("node:") || category == "host",
        "intel" => {
            let r = rule.to_lowercase();
            r.starts_with("sigma") || r.starts_with("intel") || r.starts_with("ioc") || r.starts_with("threat_intel") || matches!(r.as_str(), "spamhaus_drop" | "tor_exit" | "crowdsec_ban")
                || matches!(category.as_str(), "intel" | "threat_intel" | "sigma")
                || tags.iter().any(|t| t == "threat-intel" || t == "sigma" || t == "ioc")
        }
        _ => false,
    }
}

fn filters_match(f: &Filters, alert: &Value) -> bool {
    let severity = text_of(alert, "severity");
    if !f.severities.is_empty() && !f.severities.iter().any(|s| s == &severity) {
        return false;
    }
    if let Some(min) = f.min_severity.as_deref().filter(|s| !s.is_empty()) {
        if rank(&severity) < rank(min) {
            return false;
        }
    }
    let rules: Vec<&str> = split_list(&f.rules).collect();
    if !rules.is_empty() && !rules.iter().any(|g| glob(g, &text_of(alert, "rule"))) {
        return false;
    }
    if !f.categories.is_empty() && !f.categories.iter().any(|c| c == &text_of(alert, "category")) {
        return false;
    }
    let techniques: Vec<&str> = split_list(&f.techniques).collect();
    if !techniques.is_empty() {
        let have = strings(&alert["mitreTechniques"]);
        if !techniques.iter().any(|want| have.iter().any(|t| t.eq_ignore_ascii_case(want) || t.to_uppercase().starts_with(&format!("{}.", want.to_uppercase())))) {
            return false;
        }
    }
    if !f.sources.is_empty() && !f.sources.iter().any(|s| s == &text_of(alert, "source")) {
        return false;
    }
    let ips: Vec<&str> = split_list(&f.ips).collect();
    if !ips.is_empty() {
        let ip = text_of(alert, "ip");
        if ip.is_empty() || !ips.iter().any(|c| in_cidr(&ip, c)) {
            return false;
        }
    }
    let services: Vec<&str> = split_list(&f.services).collect();
    if !services.is_empty() && !services.iter().any(|g| glob(g, &text_of(alert, "service"))) {
        return false;
    }
    let text = f.text.trim().to_lowercase();
    if !text.is_empty() {
        let hay = format!("{} {} {} {}", text_of(alert, "title"), text_of(alert, "description"), text_of(alert, "message"), text_of(alert, "path")).to_lowercase();
        if !hay.contains(&text) {
            return false;
        }
    }
    if !f.statuses.is_empty() && !f.statuses.iter().any(|s| s == &text_of(alert, "status")) {
        return false;
    }
    if !f.verdicts.is_empty() && !f.verdicts.iter().any(|v| v == &text_of(alert, "verdict")) {
        return false;
    }
    true
}

fn incident_filters_match(f: &Filters, incident: &Value) -> bool {
    let severity = text_of(incident, "severity");
    if !f.severities.is_empty() && !f.severities.iter().any(|s| s == &severity) {
        return false;
    }
    if let Some(min) = f.min_severity.as_deref().filter(|s| !s.is_empty()) {
        if rank(&severity) < rank(min) {
            return false;
        }
    }
    if !f.statuses.is_empty() && !f.statuses.iter().any(|s| s == &text_of(incident, "status")) {
        return false;
    }
    let text = f.text.trim().to_lowercase();
    if !text.is_empty() && !format!("{} {}", text_of(incident, "title"), text_of(incident, "summary")).to_lowercase().contains(&text) {
        return false;
    }
    true
}

pub fn matches(def: &Definition, event: &Event) -> bool {
    let kind = def.trigger.kind.as_str();
    let events = &def.trigger.events;
    let wants = |action: &str| if events.is_empty() { action == "created" } else { events.iter().any(|e| e == action) };
    match event.kind.as_str() {
        "alert" => {
            let Some(alert) = &event.alert else { return false };
            if kind == "incident" || kind == "schedule" || kind == "manual" {
                return false;
            }
            wants(&event.action) && family_match(kind, alert) && filters_match(&def.trigger.filters, alert)
        }
        "incident" => {
            let Some(incident) = &event.incident else { return false };
            if kind != "incident" {
                return false;
            }
            let action_ok = wants(&event.action) || (event.action == "status_changed" && (events.iter().any(|e| e == "updated")));
            action_ok && incident_filters_match(&def.trigger.filters, incident)
        }
        _ => false,
    }
}

fn number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        Value::Bool(b) => Some(if *b { 1.0 } else { 0.0 }),
        _ => None,
    }
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Bool(b) => *b,
        Value::Null => false,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Value::String(s) => matches!(s.trim().to_lowercase().as_str(), "true" | "yes" | "1" | "on"),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

fn list_of(value: &Value) -> Vec<String> {
    match value {
        Value::Array(items) => items.iter().map(template::to_text).map(|s| s.trim().to_lowercase()).collect(),
        other => split_list(&template::to_text(other)).map(|s| s.to_lowercase()).collect(),
    }
}

pub fn eval_rule(rule: &Rule, context: &Value) -> bool {
    let path = template::path_of(&rule.field);
    let actual = template::lookup(context, &path).cloned().unwrap_or(Value::Null);
    let mut missing = Vec::new();
    let expected = template::render_value(&rule.value, context, &mut missing, 0).unwrap_or(Value::Null);
    let a = template::to_text(&actual);
    let e = template::to_text(&expected);
    let (al, el) = (a.to_lowercase(), e.to_lowercase());
    let compare = |f: fn(f64, f64) -> bool| -> bool {
        if let (Some(x), Some(y)) = (number(&actual), number(&expected)) {
            return f(x, y);
        }
        let (x, y) = (rank(&al) as f64, rank(&el) as f64);
        (x > 0.0 || y > 0.0) && f(x, y)
    };
    match rule.op.as_str() {
        "eq" => al == el || (number(&actual).is_some() && number(&actual) == number(&expected)),
        "neq" => !(al == el || (number(&actual).is_some() && number(&actual) == number(&expected))),
        "contains" => match &actual {
            Value::Array(items) => items.iter().any(|i| template::to_text(i).to_lowercase() == el),
            _ => al.contains(&el),
        },
        "not_contains" => match &actual {
            Value::Array(items) => !items.iter().any(|i| template::to_text(i).to_lowercase() == el),
            _ => !al.contains(&el),
        },
        "starts_with" => al.starts_with(&el),
        "ends_with" => al.ends_with(&el),
        "in" => list_of(&expected).contains(&al),
        "not_in" => !list_of(&expected).contains(&al),
        "gt" => compare(|x, y| x > y),
        "gte" => compare(|x, y| x >= y),
        "lt" => compare(|x, y| x < y),
        "lte" => compare(|x, y| x <= y),
        "matches" => glob(&e, &a),
        "exists" => !a.trim().is_empty(),
        "not_exists" => a.trim().is_empty(),
        "cidr" => split_list(&e).any(|c| in_cidr(&a, c)),
        "is_true" => truthy(&actual),
        "is_false" => !truthy(&actual),
        _ => false,
    }
}

pub fn eval(cond: &Conditions, context: &Value) -> bool {
    if cond.rules.is_empty() {
        return true;
    }
    if cond.mode == "any" {
        cond.rules.iter().any(|r| eval_rule(r, context))
    } else {
        cond.rules.iter().all(|r| eval_rule(r, context))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::playbooks::model::parse;
    use serde_json::json;

    fn alert() -> Value {
        json!({"id": "a1", "rule": "behavior.brute_force", "severity": "critical", "category": "behavior", "source": "behavioral_dna",
               "ip": "203.0.113.9", "service": "demo", "title": "Brute force against login", "mitreTechniques": ["T1110.004"], "tags": ["x"]})
    }

    fn def(trigger: Value) -> Definition {
        parse(&json!({"name": "t", "trigger": trigger, "steps": []})).unwrap()
    }

    fn ev(action: &str) -> Event {
        Event { kind: "alert".into(), action: action.into(), alert: Some(alert()), incident: None }
    }

    #[test]
    fn alert_triggers_filter_on_every_field() {
        assert!(matches(&def(json!({"type": "alert"})), &ev("created")));
        assert!(!matches(&def(json!({"type": "alert"})), &ev("updated")));
        assert!(matches(&def(json!({"type": "alert", "events": ["updated"]})), &ev("updated")));
        assert!(matches(&def(json!({"type": "behavior", "filters": {"rules": "behavior.brute*, credential*", "minSeverity": "high"}})), &ev("created")));
        assert!(!matches(&def(json!({"type": "behavior", "filters": {"rules": "crs_*"}})), &ev("created")));
        assert!(!matches(&def(json!({"type": "host"})), &ev("created")));
        assert!(matches(&def(json!({"type": "alert", "filters": {"techniques": "T1110"}})), &ev("created")));
        assert!(!matches(&def(json!({"type": "alert", "filters": {"techniques": "T1190"}})), &ev("created")));
        assert!(matches(&def(json!({"type": "alert", "filters": {"ips": "203.0.113.0/24"}})), &ev("created")));
        assert!(!matches(&def(json!({"type": "alert", "filters": {"ips": "10.0.0.0/8"}})), &ev("created")));
        assert!(matches(&def(json!({"type": "alert", "filters": {"text": "LOGIN", "services": "de*", "categories": ["behavior"], "sources": ["behavioral_dna"]}})), &ev("created")));
        assert!(!matches(&def(json!({"type": "alert", "filters": {"severities": ["low"]}})), &ev("created")));
        assert!(!matches(&def(json!({"type": "incident"})), &ev("created")));
        assert!(!matches(&def(json!({"type": "schedule"})), &ev("created")));
    }

    #[test]
    fn incident_triggers_and_status_changes() {
        let d = def(json!({"type": "incident", "events": ["status_changed"], "filters": {"statuses": ["resolved"]}}));
        let mk = |action: &str, status: &str| Event { kind: "incident".into(), action: action.into(), alert: None, incident: Some(json!({"id": "i", "status": status, "severity": "high"})) };
        assert!(matches(&d, &mk("status_changed", "resolved")));
        assert!(!matches(&d, &mk("status_changed", "open")));
        assert!(!matches(&d, &mk("created", "resolved")));
    }

    #[test]
    fn conditions_compare_text_numbers_lists_and_networks() {
        let ctx = json!({"alert": alert(), "steps": {"enrich": {"country": "DE", "tor": false, "asn": 64500}}});
        let rule = |field: &str, op: &str, value: Value| Rule { field: field.into(), op: op.into(), value };
        assert!(eval_rule(&rule("alert.severity", "eq", json!("Critical")), &ctx));
        assert!(eval_rule(&rule("alert.severity", "gte", json!("high")), &ctx));
        assert!(!eval_rule(&rule("alert.severity", "lt", json!("high")), &ctx));
        assert!(eval_rule(&rule("steps.enrich.asn", "gt", json!(100)), &ctx));
        assert!(eval_rule(&rule("steps.enrich.country", "in", json!("DE, FR")), &ctx));
        assert!(eval_rule(&rule("alert.tags", "contains", json!("x")), &ctx));
        assert!(eval_rule(&rule("alert.ip", "cidr", json!("203.0.113.0/24")), &ctx));
        assert!(eval_rule(&rule("steps.enrich.tor", "is_false", Value::Null), &ctx));
        assert!(eval_rule(&rule("alert.rule", "matches", json!("behavior.*")), &ctx));
        assert!(eval_rule(&rule("alert.nothing", "not_exists", Value::Null), &ctx));
        assert!(eval_rule(&rule("{{alert.ip}}", "eq", json!("{{alert.ip}}")), &ctx));
        let any = Conditions { mode: "any".into(), rules: vec![rule("alert.severity", "eq", json!("low")), rule("alert.service", "eq", json!("demo"))] };
        assert!(eval(&any, &ctx));
        let all = Conditions { mode: "all".into(), ..any };
        assert!(!eval(&all, &ctx));
    }

    #[test]
    fn glob_handles_wildcards() {
        assert!(glob("sigma*", "sigma.web_shell"));
        assert!(glob("*brute*", "behavior.brute_force"));
        assert!(glob("a?c", "abc"));
        assert!(!glob("a?c", "abbc"));
    }
}
