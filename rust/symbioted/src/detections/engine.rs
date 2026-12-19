use std::net::IpAddr;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use symbiote_intel::ioc::{host_of, IocEntry};
use symbiote_sigma::{auth_record, web_record, AuthLine, Phase, Record, Source, WebRequest};

use super::{hub, iocs_now, rules_now, Action};
use crate::bus::topics;
use crate::state::AppState;

pub struct Seen<'a> {
    pub ip: &'a str,
    pub forwarded: Vec<String>,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
    pub text: &'a str,
    pub service: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct Verdict {
    pub rule: String,
    pub severity: String,
    pub message: String,
    pub path: String,
}

pub struct Checked {
    pub block: Option<Verdict>,
    pub record: Option<Record>,
}

const MAX_FILE_HASH_BYTES: usize = 32 * 1024 * 1024;

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

pub fn multipart_hashes(content_type: &str, body: &[u8]) -> Vec<(String, String)> {
    let Some(boundary) = content_type.split(';').filter_map(|p| p.trim().strip_prefix("boundary=")).next().map(|b| b.trim_matches('"').to_string()) else {
        return Vec::new();
    };
    if boundary.is_empty() || boundary.len() > 200 || body.len() > MAX_FILE_HASH_BYTES {
        return Vec::new();
    }
    let delim = format!("--{boundary}");
    let delim = delim.as_bytes();
    let mut out = Vec::new();
    let mut pos = 0usize;
    let find = |hay: &[u8], needle: &[u8], from: usize| -> Option<usize> {
        if from >= hay.len() {
            return None;
        }
        hay[from..].windows(needle.len()).position(|w| w == needle).map(|i| i + from)
    };
    while let Some(start) = find(body, delim, pos) {
        let head_start = start + delim.len();
        if body.get(head_start..head_start + 2) == Some(b"--") {
            break;
        }
        let Some(head_end) = find(body, b"\r\n\r\n", head_start) else { break };
        let head = String::from_utf8_lossy(&body[head_start..head_end]).to_string();
        let data_start = head_end + 4;
        let next = find(body, delim, data_start).unwrap_or(body.len());
        let data_end = next.saturating_sub(2).max(data_start);
        let filename = head
            .split(';')
            .filter_map(|p| p.trim().strip_prefix("filename="))
            .next()
            .map(|f| f.lines().next().unwrap_or("").trim().trim_matches('"').to_string());
        if let Some(name) = filename {
            let digest = Sha256::digest(&body[data_start..data_end]);
            out.push((name, hex::encode(digest)));
        }
        if out.len() >= 16 {
            break;
        }
        pos = next;
    }
    out
}

fn throttled(state: &AppState, key: &str) -> bool {
    let h = hub(state);
    let Ok(mut map) = h.throttle.lock() else { return false };
    let now = Instant::now();
    if map.len() > 10_000 {
        map.retain(|_, at| now.duration_since(*at) < Duration::from_secs(30));
    }
    match map.get(key) {
        Some(at) if now.duration_since(*at) < Duration::from_secs(30) => true,
        _ => {
            map.insert(key.to_string(), now);
            false
        }
    }
}

pub async fn raise(state: &AppState, service: &str, verdict: &Verdict) {
    let path = (!verdict.path.is_empty()).then_some(verdict.path.as_str());
    if let Err(err) = state.store.open_alert(service, path, &verdict.rule, &verdict.severity, &verdict.message, None, None).await {
        tracing::warn!("detections: open alert {}: {err}", verdict.rule);
    }
}

fn spawn_alert(state: &AppState, service: String, verdict: Verdict, ip: &str) {
    if throttled(state, &format!("{}|{}|{}", verdict.rule, ip, verdict.path)) {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        let service = if service.is_empty() { state.store.proxied_service().await.ok().flatten().map(|s| s.name).unwrap_or_else(|| "proxy".into()) } else { service };
        raise(&state, &service, &verdict).await
    });
}

fn note_hit(state: &AppState, id: &str, rule: &str, action: Action, summary: &str) {
    state.bus.publish(topics::THREAT, json!({"kind": "detection", "rule": rule, "action": action, "summary": summary}));
    let state = state.clone();
    let id = id.to_string();
    tokio::spawn(async move {
        let _ = state.store.record_sigma_hit(&id).await;
    });
}

fn ioc_rule(kind: &str) -> &'static str {
    match kind {
        "ip" | "cidr" => "intel.ioc_ip",
        "domain" => "intel.ioc_domain",
        "url" => "intel.ioc_url",
        "sha256" | "sha1" | "md5" => "intel.ioc_hash",
        "email" => "intel.ioc_email",
        _ => "intel.ioc_ja3",
    }
}

fn describe(e: &IocEntry) -> String {
    format!("{} {} ({}, confidence {}{})", e.kind, e.value, e.source, e.confidence, if e.tags.is_empty() { String::new() } else { format!(", tags {}", e.tags.chars().take(80).collect::<String>()) })
}

fn ioc_hits(state: &AppState, seen: &Seen<'_>) -> Vec<(String, IocEntry)> {
    let index = iocs_now(state);
    if index.is_empty() {
        return Vec::new();
    }
    let mut hits: Vec<(String, IocEntry)> = Vec::new();
    let mut add = |what: String, list: Vec<IocEntry>| {
        for e in list {
            if hits.len() < 16 && !hits.iter().any(|(_, h)| h.id == e.id) {
                hits.push((what.clone(), e));
            }
        }
    };
    for (label, raw) in std::iter::once(("client IP", seen.ip)).chain(seen.forwarded.iter().map(|f| ("forwarded IP", f.as_str()))) {
        if let Ok(ip) = raw.trim().trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            add(format!("{label} {ip}"), index.ip(ip));
        }
    }
    let host = header(seen.headers, "host").and_then(|h| host_of(&format!("x://{h}")));
    if let Some(host) = &host {
        add(format!("Host {host}"), index.domain(host));
        let target = if seen.query.is_empty() { format!("http://{host}{}", seen.path) } else { format!("http://{host}{}?{}", seen.path, seen.query) };
        add(format!("request URL {target}"), index.url(&target));
    }
    if let Some(referer) = header(seen.headers, "referer") {
        add(format!("Referer {referer}"), index.url(referer));
        if let Some(rh) = host_of(referer) {
            add(format!("Referer host {rh}"), index.domain(&rh));
        }
    }
    if let Some(ct) = header(seen.headers, "content-type").filter(|c| c.trim_start().to_ascii_lowercase().starts_with("multipart/")) {
        for (name, digest) in multipart_hashes(ct, seen.body) {
            add(format!("uploaded file {name} sha256 {digest}"), index.hash(&digest));
        }
    }
    hits
}

fn record_for(seen: &Seen<'_>, status: Option<u16>) -> Record {
    web_record(&WebRequest {
        ip: seen.ip,
        method: seen.method,
        path: seen.path,
        query: seen.query,
        headers: seen.headers,
        body: seen.text,
        body_len: seen.body.len(),
        status,
        service: seen.service,
    })
}

fn sigma_message(title: &str, ctx_rule: &str, level: &str, rec: &Record, extra: &str) -> String {
    use symbiote_sigma::logsource::web;
    let ip = rec.get(web::CLIENT_IP).unwrap_or("-");
    let method = rec.get(web::METHOD).unwrap_or("-");
    let uri: String = rec.get(web::URI).unwrap_or("-").chars().take(300).collect();
    let ua: String = rec.get(web::USER_AGENT).unwrap_or("-").chars().take(160).collect();
    format!("Sigma \"{title}\" ({level}, {ctx_rule}) matched {method} {uri} from {ip}{extra}; user agent {ua}")
}

pub fn check_request(state: &AppState, seen: &Seen<'_>) -> Checked {
    let started = Instant::now();
    let service = seen.service.unwrap_or("").to_string();
    let mut block: Option<Verdict> = None;
    for (what, entry) in ioc_hits(state, seen) {
        let verdict = Verdict {
            rule: ioc_rule(&entry.kind).to_string(),
            severity: if entry.confidence >= 75 { "high".into() } else { "medium".into() },
            message: format!("Threat intel match from {}: {what} is listed as {}", seen.ip, describe(&entry)),
            path: seen.path.to_string(),
        };
        if entry.block && block.is_none() {
            block = Some(verdict);
        } else if entry.block {
            continue;
        } else {
            spawn_alert(state, service.clone(), verdict, seen.ip);
        }
    }
    let rules = rules_now(state);
    let mut record = None;
    if rules.has(Source::Web) {
        let rec = record_for(seen, None);
        for (rule, ctx) in rules.evaluate(&rec, Phase::Request) {
            let verdict = Verdict { rule: ctx.rule.clone(), severity: ctx.severity.to_string(), message: sigma_message(&ctx.title, &ctx.rule, &rule.meta.level, &rec, ""), path: seen.path.to_string() };
            note_hit(state, &ctx.id, &ctx.rule, ctx.action, &verdict.message);
            match ctx.action {
                Action::Block if block.is_none() => block = Some(verdict),
                Action::Block | Action::Alert => spawn_alert(state, service.clone(), verdict, seen.ip),
                Action::Log => {}
            }
        }
        if rules.has_phase(Source::Web, Phase::Response) {
            record = Some(rec);
        }
    }
    if let Ok(mut lat) = hub(state).latency.lock() {
        lat.push(started.elapsed().as_nanos());
    }
    Checked { block, record }
}

pub fn check_response(state: &AppState, record: Option<Record>, ip: &str, path: &str, service: Option<&str>, status: u16) -> Option<Verdict> {
    let record = record?;
    let rules = rules_now(state);
    let mut rec = record;
    rec.set(symbiote_sigma::logsource::web::STATUS, status.to_string());
    let service = service.unwrap_or("").to_string();
    let mut block = None;
    for (rule, ctx) in rules.evaluate(&rec, Phase::Response) {
        let verdict = Verdict { rule: ctx.rule.clone(), severity: ctx.severity.to_string(), message: sigma_message(&ctx.title, &ctx.rule, &rule.meta.level, &rec, &format!(" (upstream answered {status})")), path: path.to_string() };
        note_hit(state, &ctx.id, &ctx.rule, ctx.action, &verdict.message);
        match ctx.action {
            Action::Block if block.is_none() => block = Some(verdict),
            Action::Block | Action::Alert => spawn_alert(state, service.clone(), verdict, ip),
            Action::Log => {}
        }
    }
    block
}

pub fn ioc_matches_ip(state: &AppState, ip: &str) -> Vec<IocEntry> {
    match ip.trim().parse::<IpAddr>() {
        Ok(addr) => iocs_now(state).ip(addr),
        Err(_) => Vec::new(),
    }
}

fn evaluate_other(state: &AppState, rec: &Record, service: &str, path: Option<&str>, ip: &str) {
    let rules = rules_now(state);
    if !rules.has(rec.source) {
        return;
    }
    for (rule, ctx) in rules.evaluate(rec, Phase::All) {
        let text: String = rec.text().chars().take(400).collect();
        let message = format!("Sigma \"{}\" ({}, {}) matched {} event{}: {text}", ctx.title, rule.meta.level, ctx.rule, rec.source.label(), if ip.is_empty() { String::new() } else { format!(" from {ip}") });
        note_hit(state, &ctx.id, &ctx.rule, ctx.action, &message);
        if ctx.action != Action::Log {
            let verdict = Verdict { rule: ctx.rule.clone(), severity: ctx.severity.to_string(), message, path: path.unwrap_or("").to_string() };
            spawn_alert(state, service.to_string(), verdict, ip);
        }
    }
}

pub fn auth_lines(state: &AppState, lines: Vec<String>) {
    if lines.is_empty() {
        return;
    }
    let service = "host:local";
    for line in lines.into_iter().take(5_000) {
        let parsed = symbiote_host::parse_auth_line(&line);
        let result = parsed.as_ref().map(|p| match p.kind {
            symbiote_host::AuthKind::Failure => "failure",
            symbiote_host::AuthKind::InvalidUser => "invalid_user",
            symbiote_host::AuthKind::Success => "success",
        });
        let rec = auth_record(&AuthLine {
            line: &line,
            user: parsed.as_ref().and_then(|p| p.user.as_deref()),
            ip: parsed.as_ref().map(|p| p.ip.as_str()),
            result,
            method: parsed.as_ref().and_then(|p| p.method.as_deref()),
        });
        let ip = parsed.as_ref().map(|p| p.ip.clone()).unwrap_or_default();
        evaluate_other(state, &rec, service, None, &ip);
        if let Ok(mut ring) = hub(state).auth_lines.lock() {
            if ring.len() >= 2_000 {
                ring.pop_front();
            }
            ring.push_back(rec);
        }
    }
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

pub fn spawn_listeners(state: &AppState) {
    let worker = state.clone();
    crate::jobs::spawn(state, "detections-events", async move {
        let mut rx = worker.bus.subscribe();
        loop {
            let event = match rx.recv().await {
                Ok(e) => e,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(_) => break,
            };
            let rules = rules_now(&worker);
            if !rules.has(Source::Symbiote) {
                continue;
            }
            match event.topic.as_ref() {
                topics::ALERT if str_of(&event.data, "action") == "created" => {
                    let alert = &event.data["alert"];
                    let rule = alert.get("anomalyTypes").and_then(|a| a.get(0)).and_then(Value::as_str).unwrap_or("");
                    if rule.is_empty() || rule.starts_with("sigma.") || rule.starts_with("intel.") {
                        continue;
                    }
                    let path = alert.pointer("/rawActivity/path").and_then(Value::as_str);
                    let ip = str_of(alert, "ipAddress");
                    let rec = symbiote_mcp::detections::alert_record(rule, str_of(alert, "severity"), Some(ip), path, str_of(alert, "service"), str_of(alert, "description"), Some(str_of(alert, "title")));
                    evaluate_other(&worker, &rec, str_of(alert, "service"), path, ip);
                }
                topics::THREAT if event.data.get("anomalies").is_some() => {
                    let d = &event.data;
                    let anomalies: Vec<&str> = d["anomalies"].as_array().into_iter().flatten().filter_map(|a| a.get("type").and_then(Value::as_str)).collect();
                    let rec = symbiote_sigma::symbiote_record(&[
                        ("event_type", "behavior".into()),
                        ("rule", anomalies.first().map(|a| format!("behavior.{a}")).unwrap_or_default()),
                        ("severity", str_of(d, "severity").to_string()),
                        ("src_ip", str_of(d, "ip").to_string()),
                        ("path", str_of(d, "endpoint").to_string()),
                        ("method", str_of(d, "method").to_string()),
                        ("service", str_of(d, "service").to_string()),
                        ("anomaly", anomalies.join(",")),
                        ("threat_level", str_of(d, "threatLevel").to_string()),
                        ("risk_score", d.get("riskScore").map(|v| v.to_string()).unwrap_or_default()),
                    ]);
                    let service = str_of(d, "service").to_string();
                    evaluate_other(&worker, &rec, if service.is_empty() { "behavior" } else { &service }, Some(str_of(d, "endpoint")), str_of(d, "ip"));
                }
                _ => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_multipart_files() {
        let body = b"--XyZ\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nhello\r\n--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\nPAYLOAD\r\n--XyZ--\r\n";
        let hashes = multipart_hashes("multipart/form-data; boundary=XyZ", body);
        assert_eq!(hashes.len(), 1);
        assert_eq!(hashes[0].0, "a.bin");
        assert_eq!(hashes[0].1, hex::encode(Sha256::digest(b"PAYLOAD")));
        assert!(multipart_hashes("multipart/form-data", body).is_empty());
    }
}
