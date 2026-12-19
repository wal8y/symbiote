use std::collections::HashMap;

use serde_json::{json, Value};
use symbiote_intel::ioc::{detect, host_of, normalize};
use symbiote_intel::ranges::{parse_cidr, to_u128};
use symbiote_sigma::{compile_many, symbiote_record, web_record, Phase, Problem, Record, Rule, RuleSet, Source, WebRequest};
use symbiote_store::{require, Capability, IocRow, NewIoc, ReplayEvent, Store, User, MANUAL_FEED};

use crate::actions::ActionError;

pub const VERSION_SETTING: &str = "detections.version";

pub async fn bump_version(store: &Store) {
    let _ = store.set_setting(VERSION_SETTING, &chrono::Utc::now().timestamp_millis().to_string()).await;
}

fn parts(detail: &Value) -> Vec<&Value> {
    detail.get("parts").and_then(Value::as_array).map(|a| a.iter().collect()).unwrap_or_default()
}

pub fn replay_record(ev: &ReplayEvent) -> Record {
    let detail: Value = ev.detail.as_deref().and_then(|d| serde_json::from_str(d).ok()).unwrap_or(Value::Null);
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut body = String::new();
    let mut cookies = Vec::new();
    for part in parts(&detail) {
        let name = part.get("name").and_then(Value::as_str).unwrap_or("");
        let value = part.get("raw").or_else(|| part.get("value")).and_then(Value::as_str).unwrap_or("");
        match part.get("location").and_then(Value::as_str).unwrap_or("") {
            "header" => headers.push((name.to_string(), value.to_string())),
            "cookie" => cookies.push(format!("{name}={value}")),
            "body" if body.len() < 65_536 => {
                if !body.is_empty() {
                    body.push('&');
                }
                if name.is_empty() || name == "body" || name == "json" || name == "text" {
                    body.push_str(value);
                } else {
                    body.push_str(&format!("{name}={value}"));
                }
            }
            _ => {}
        }
    }
    if !cookies.is_empty() && !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("cookie")) {
        headers.push(("cookie".into(), cookies.join("; ")));
    }
    if let Some(ua) = ev.user_agent.as_deref().filter(|u| !u.is_empty()) {
        if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("user-agent")) {
            headers.push(("user-agent".into(), ua.to_string()));
        }
    }
    let size = detail.get("body_size").and_then(Value::as_u64).unwrap_or(body.len() as u64) as usize;
    web_record(&WebRequest {
        ip: ev.src_ip.as_deref().unwrap_or(""),
        method: &ev.method,
        path: &ev.path,
        query: ev.query.as_deref().unwrap_or(""),
        headers: &headers,
        body: &body,
        body_len: size,
        status: ev.status.and_then(|s| u16::try_from(s).ok()),
        service: Some(&ev.service),
    })
}

pub fn alert_record(rule: &str, severity: &str, ip: Option<&str>, path: Option<&str>, service: &str, message: &str, title: Option<&str>) -> Record {
    let event_type = if rule == "honeypot" || rule == "honeytoken" {
        rule.to_string()
    } else if rule == "arcade_trap" {
        "arcade".into()
    } else if rule.starts_with("behavior.") {
        "behavior".into()
    } else if rule.starts_with("host.") {
        "host".into()
    } else {
        "alert".into()
    };
    symbiote_record(&[
        ("event_type", event_type),
        ("rule", rule.to_string()),
        ("severity", severity.to_string()),
        ("src_ip", ip.unwrap_or("").to_string()),
        ("path", path.unwrap_or("").to_string()),
        ("service", service.to_string()),
        ("message", message.to_string()),
        ("title", title.unwrap_or("").to_string()),
    ])
}

fn problem_json(problem: &Problem) -> Value {
    serde_json::to_value(problem).unwrap_or(Value::Null)
}

pub async fn test_rules(store: &Store, yaml: &str, hours: i64, limit: i64, extra: Vec<Record>) -> Result<Value, ActionError> {
    let compiled = compile_many(yaml).map_err(|d| ActionError::BadRequest(format!("line {}: {}", d.line, d.message)))?;
    let mut rules: Vec<(Rule, usize)> = Vec::new();
    let mut problems = Vec::new();
    for (i, item) in compiled.into_iter().enumerate() {
        match item {
            Ok(rule) => rules.push((rule, i)),
            Err(fail) => problems.push(json!({"index": i, "title": fail.meta.as_ref().map(|m| m.title.clone()), "problem": problem_json(&fail.problem)})),
        }
    }
    if rules.is_empty() {
        return Ok(json!({"valid": false, "problems": problems, "matched": 0, "scanned": 0, "samples": []}));
    }
    let hours = hours.clamp(1, 24 * 30);
    let since = (chrono::Utc::now() - chrono::Duration::hours(hours)).to_rfc3339();
    let titles: Vec<String> = rules.iter().map(|(r, _)| r.meta.title.clone()).collect();
    let needs: Vec<Source> = rules.iter().map(|(r, _)| r.source).collect();
    let set = RuleSet::new(rules);
    let mut scanned = 0usize;
    let mut matched = 0usize;
    let mut per_rule: HashMap<usize, usize> = HashMap::new();
    let mut samples = Vec::new();
    let mut tally = |rec: &Record, label: Value, samples: &mut Vec<Value>| {
        scanned += 1;
        let hits: Vec<usize> = set.evaluate(rec, Phase::All).map(|(_, i)| *i).collect();
        if !hits.is_empty() {
            matched += 1;
            for i in &hits {
                *per_rule.entry(*i).or_insert(0) += 1;
            }
            if samples.len() < 25 {
                let mut label = label;
                label["rules"] = json!(hits);
                samples.push(label);
            }
        }
    };
    if needs.contains(&Source::Web) {
        for ev in store.replay_events(&since, limit.clamp(1, 50_000)).await? {
            let rec = replay_record(&ev);
            tally(&rec, json!({"source": "webserver", "id": ev.id, "at": ev.occurred_at, "method": ev.method, "path": ev.path, "query": ev.query, "ip": ev.src_ip, "status": ev.status}), &mut samples);
        }
    }
    if needs.contains(&Source::Symbiote) {
        for alert in store.list_alerts(200).await? {
            if alert.created_at < since || alert.rule.starts_with("sigma.") {
                continue;
            }
            let rec = alert_record(&alert.rule, &alert.severity, None, alert.path.as_deref(), &alert.service, &alert.message, None);
            tally(&rec, json!({"source": "symbiote", "id": alert.id, "at": alert.created_at, "rule": alert.rule, "message": alert.message}), &mut samples);
        }
    }
    for rec in extra.iter().filter(|r| needs.contains(&r.source)) {
        tally(rec, json!({"source": rec.source.label(), "line": rec.text()}), &mut samples);
    }
    let rules_out: Vec<Value> = titles.iter().enumerate().map(|(i, t)| json!({"index": i, "title": t, "matched": per_rule.get(&i).copied().unwrap_or(0)})).collect();
    Ok(json!({"valid": problems.is_empty(), "problems": problems, "hours": hours, "scanned": scanned, "matched": matched, "rules": rules_out, "samples": samples}))
}

pub async fn list_sigma_rules(store: &Store, caller: &User, query: &str, enabled_only: bool) -> Result<Value, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let q = query.trim().to_lowercase();
    let rows: Vec<Value> = store
        .list_sigma_rules()
        .await?
        .into_iter()
        .filter(|r| !enabled_only || r.enabled)
        .filter(|r| q.is_empty() || r.title.to_lowercase().contains(&q) || r.id.to_lowercase().contains(&q) || r.tags.iter().any(|t| t.to_lowercase().contains(&q)))
        .take(500)
        .map(|r| {
            json!({"id": r.id, "rule": format!("sigma.{}", r.id), "title": r.title, "level": r.level, "origin": r.origin, "logsource": r.logsource, "enabled": r.enabled,
                   "action": r.action, "tags": r.tags, "problem": r.problem, "hits": r.hits, "lastHitAt": r.last_hit_at})
        })
        .collect();
    Ok(json!({"count": rows.len(), "rules": rows}))
}

pub async fn test_sigma_rule(store: &Store, caller: &User, yaml: &str, id: &str, hours: i64) -> Result<Value, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let text = if !yaml.trim().is_empty() {
        yaml.to_string()
    } else if !id.trim().is_empty() {
        store.get_sigma_rule(id.trim()).await?.ok_or_else(|| ActionError::NotFound("rule not found".into()))?.yaml
    } else {
        return Err(ActionError::BadRequest("pass yaml or id".into()));
    };
    test_rules(store, &text, hours, 20_000, Vec::new()).await
}

fn ioc_json(row: &IocRow, feeds: &HashMap<String, (String, String)>) -> Value {
    let (name, action) = feeds.get(&row.feed_id).cloned().unwrap_or_else(|| (row.feed_id.clone(), "alert".into()));
    json!({"id": row.id, "kind": row.kind, "value": row.value, "feed": row.feed_id, "feedName": name, "action": action, "source": row.source,
           "confidence": row.confidence, "tags": row.tags, "description": row.description, "firstSeen": row.first_seen, "lastSeen": row.last_seen, "expiresAt": row.expires_at})
}

pub async fn lookup_rows(store: &Store, value: &str) -> Result<Vec<IocRow>, ActionError> {
    let (kind, norm) = detect(value).ok_or_else(|| ActionError::BadRequest("not an IP, CIDR, domain, URL, hash or email".into()))?;
    let mut candidates = vec![norm.clone()];
    let mut ip_check = None;
    match kind.as_str() {
        "ip" => ip_check = norm.parse().ok(),
        "domain" => {
            let mut rest = norm.as_str();
            while let Some((_, tail)) = rest.split_once('.') {
                if tail.contains('.') {
                    candidates.push(tail.to_string());
                }
                rest = tail;
            }
        }
        "url" => {
            if let Some((without, _)) = norm.split_once('?') {
                candidates.push(without.to_string());
            }
            if let Some(host) = host_of(&norm) {
                if let Ok(ip) = host.parse() {
                    ip_check = Some(ip);
                    candidates.push(host);
                } else if let Some((_, d)) = normalize("domain", &host) {
                    let mut rest = d.clone();
                    candidates.push(d);
                    while let Some((_, tail)) = rest.clone().split_once('.') {
                        if tail.contains('.') {
                            candidates.push(tail.to_string());
                        }
                        rest = tail.to_string();
                    }
                }
            }
        }
        _ => {}
    }
    let mut rows = store.iocs_by_value(&candidates).await?;
    if let Some(ip) = ip_check {
        let x = to_u128(ip);
        for row in store.iocs_of_kind("cidr", 200_000).await? {
            if parse_cidr(&row.value).is_some_and(|(a, b)| a <= x && x <= b) {
                rows.push(row);
            }
        }
    }
    rows.dedup_by_key(|r| r.id);
    Ok(rows)
}

pub async fn lookup_ioc(store: &Store, caller: &User, value: &str) -> Result<Value, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let rows = lookup_rows(store, value).await?;
    let feeds: HashMap<String, (String, String)> = store.list_feeds().await?.into_iter().map(|f| (f.id, (f.name, f.action))).collect();
    let detected = detect(value).map(|(k, v)| json!({"kind": k, "value": v}));
    Ok(json!({"query": value, "normalized": detected, "matches": rows.iter().map(|r| ioc_json(r, &feeds)).collect::<Vec<_>>()}))
}

pub struct ManualIoc<'a> {
    pub value: &'a str,
    pub kind: &'a str,
    pub confidence: i64,
    pub tags: &'a str,
    pub description: Option<&'a str>,
    pub expires_days: Option<i64>,
}

pub async fn add_manual_ioc(store: &Store, input: &ManualIoc<'_>) -> Result<Value, ActionError> {
    let kind = if input.kind.trim().is_empty() { "auto" } else { input.kind.trim() };
    let (kind, value) = normalize(kind, input.value).ok_or_else(|| ActionError::BadRequest(format!("'{}' is not a valid {kind} indicator", input.value.trim())))?;
    let expires_at = input.expires_days.filter(|d| *d > 0).map(|d| (chrono::Utc::now() + chrono::Duration::days(d.min(3650))).to_rfc3339());
    let ioc = NewIoc {
        kind: kind.clone(),
        value: value.clone(),
        source: "manual".into(),
        confidence: input.confidence.clamp(0, 100),
        tags: input.tags.chars().take(300).collect(),
        description: input.description.map(|d| d.chars().take(500).collect()),
        first_seen: None,
        expires_at: expires_at.clone(),
    };
    store.upsert_iocs(MANUAL_FEED, &[ioc], None).await?;
    store.finish_feed_run(MANUAL_FEED, &symbiote_store::FeedRun { status: "ok".into(), ok: true, ..Default::default() }).await?;
    bump_version(store).await;
    Ok(json!({"kind": kind, "value": value, "feed": MANUAL_FEED, "expiresAt": expires_at}))
}

pub async fn add_ioc(store: &Store, caller: &User, input: &ManualIoc<'_>) -> Result<Value, ActionError> {
    require(caller, Capability::AttachService)?;
    add_manual_ioc(store, input).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn replays_events_and_looks_up_iocs() {
        let dir = std::env::temp_dir().join(format!("symbiote-mcp-det-{}", std::process::id()));
        let store = Store::open(&dir).await.unwrap();
        let ev = store
            .record_event(
                symbiote_store::NewEvent {
                    service: "demo".into(),
                    method: "GET".into(),
                    path: "/login".into(),
                    query: Some("id=1".into()),
                    status: Some(200),
                    src_ip: Some("198.51.100.5".into()),
                    user_agent: Some("sqlmap/1.8".into()),
                    body_hash: None,
                    rule: None,
                    risk_score: 0,
                    blocked: false,
                    failure: false,
                    mark: "ok".into(),
                    occurred_at: None,
                },
                1000,
            )
            .await
            .unwrap();
        assert!(!ev.id.is_empty());
        let yaml = "title: ua\nlogsource:\n    category: webserver\ndetection:\n    sel:\n        cs-user-agent|contains: sqlmap\n    condition: sel\n";
        let out = test_rules(&store, yaml, 24, 1000, Vec::new()).await.unwrap();
        assert_eq!(out["matched"], 1);
        add_manual_ioc(&store, &ManualIoc { value: "203.0.113.0/24", kind: "", confidence: 90, tags: "test", description: None, expires_days: Some(1) }).await.unwrap();
        add_manual_ioc(&store, &ManualIoc { value: "evil.example", kind: "domain", confidence: 90, tags: "", description: None, expires_days: None }).await.unwrap();
        assert_eq!(lookup_rows(&store, "203.0.113.77").await.unwrap().len(), 1);
        assert_eq!(lookup_rows(&store, "http://a.b.evil.example/x").await.unwrap().len(), 1);
        assert!(lookup_rows(&store, "notevil.example").await.unwrap().is_empty());
        assert!(add_manual_ioc(&store, &ManualIoc { value: "nonsense value", kind: "", confidence: 1, tags: "", description: None, expires_days: None }).await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
