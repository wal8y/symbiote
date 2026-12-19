use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use reqwest::Method;
use serde_json::{json, Value};
use symbiote_store::DestinationRow;

use super::chat::{self, Message};
use super::email::{self, Mail, Smtp};
use super::formats::{self, SyslogOpts};
use super::kinds::{self, Kind, Mode};
use super::router::Routing;
use super::schema::{to_ecs, Record, Stream};
use super::transport::{self, HttpCall, Outcome};
use super::Notice;
use crate::state::AppState;

#[derive(Clone)]
pub struct Dest {
    pub row: DestinationRow,
    pub spec: Kind,
    pub streams: Vec<Stream>,
    pub routing: Routing,
}

impl Dest {
    pub fn from_row(row: DestinationRow) -> Option<Dest> {
        let spec = kinds::get(&row.kind)?;
        let mut streams: Vec<Stream> = row.events.iter().filter_map(|e| Stream::parse(e)).filter(|s| *s != Stream::Notice).collect();
        streams.sort_by_key(|s| s.as_str());
        streams.dedup();
        let routing = Routing::from_json(&row.config["routing"]);
        Some(Dest { row, spec, streams, routing })
    }

    pub fn cfg(&self, key: &str) -> String {
        match &self.row.config[key] {
            Value::String(s) => s.trim().to_string(),
            Value::Number(n) => n.to_string(),
            _ => String::new(),
        }
    }

    pub fn cfg_or(&self, key: &str, default: &str) -> String {
        let v = self.cfg(key);
        if v.is_empty() { self.spec.fields.iter().find(|f| f.key == key).map(|f| f.default).filter(|d| !d.is_empty()).unwrap_or(default).to_string() } else { v }
    }

    pub fn port(&self, default: u16) -> u16 {
        self.cfg("port").parse::<u16>().ok().filter(|p| *p > 0).unwrap_or(default)
    }

    pub fn url(&self) -> String {
        if self.row.url.is_empty() { self.spec.default_url.unwrap_or("").to_string() } else { self.row.url.clone() }
    }

    pub fn secret(&self) -> String {
        self.row.secret.clone().unwrap_or_default()
    }

    pub fn wants(&self, record: &Record) -> bool {
        self.row.enabled && self.spec.mode != Mode::Enrich && self.routing.accepts(&self.streams, record)
    }
}

pub enum Payload<'a> {
    Records(&'a [Record], usize),
    Notice(&'a Notice),
}

fn bearer(secret: &str) -> Option<(String, String)> {
    let s = secret.trim();
    if s.is_empty() {
        None
    } else if s.starts_with("Bearer ") {
        Some(("authorization".into(), s.to_string()))
    } else {
        Some(("authorization".into(), format!("Bearer {s}")))
    }
}

fn json_headers() -> Vec<(String, String)> {
    vec![("content-type".into(), "application/json".into())]
}

async fn post(dest: &Dest, url: &str, headers: Vec<(String, String)>, body: Vec<u8>) -> Outcome {
    transport::http(HttpCall { method: Method::POST, url, headers, body, allow_private: dest.row.allow_private, name: &dest.row.name, timeout: Duration::from_secs(10) }).await
}

pub fn notice_record(notice: &Notice) -> Record {
    let id = format!("notice-{}", uuid::Uuid::new_v4());
    let mut r = Record::new(Stream::Notice, "sent", &id, &notice.severity, &notice.subject);
    r.message = notice.text.clone();
    r.link = notice.link.clone();
    r
}

pub fn notice_message(notice: &Notice) -> Message {
    Message {
        title: notice.subject.clone(),
        text: notice.text.clone(),
        severity: super::schema::norm_severity(&notice.severity).to_string(),
        link: notice.link.clone(),
        fields: notice.fields.clone(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        dedup: None,
        resolve: false,
        source: None,
    }
}

fn message_for(payload: &Payload<'_>, link: Option<&str>) -> Message {
    match payload {
        Payload::Notice(n) => notice_message(n),
        Payload::Records([one], 0) => chat::from_record(one),
        Payload::Records(many, dropped) => chat::digest(many, *dropped, link),
    }
}

fn records_for(payload: &Payload<'_>) -> Vec<Record> {
    match payload {
        Payload::Notice(n) => vec![notice_record(n)],
        Payload::Records(r, _) => r.to_vec(),
    }
}

pub async fn deliver(state: &AppState, dest: &Dest, payload: Payload<'_>) -> Outcome {
    let link = state.store.setting("notify.base_url").await.ok().flatten().filter(|s| !s.is_empty());
    match dest.spec.mode {
        Mode::Chat => chat_send(dest, &message_for(&payload, link.as_deref())).await,
        Mode::Email => email_send(dest, &payload, link.as_deref()).await,
        Mode::Page | Mode::Event | Mode::Ticket => {
            let mut last = Outcome::sent(None);
            for record in records_for(&payload) {
                last = match dest.spec.mode {
                    Mode::Page => page_send(dest, &record, &payload).await,
                    Mode::Event => webhook_send(dest, &record).await,
                    _ => ticket_send(dest, &record).await,
                };
                if !last.ok {
                    break;
                }
            }
            last
        }
        Mode::Siem => siem_send(state, dest, &records_for(&payload)).await,
        Mode::Enrich => Outcome::failed("enrichment keys do not receive events", false),
    }
}

async fn chat_send(dest: &Dest, msg: &Message) -> Outcome {
    let (url, body) = match dest.row.kind.as_str() {
        "slack" => (dest.url(), chat::slack(msg)),
        "teams" => (dest.url(), chat::teams(msg)),
        "discord" => (dest.url(), chat::discord(msg)),
        "telegram" => {
            let token = dest.secret();
            if token.is_empty() || !token.chars().all(|c| c.is_ascii_alphanumeric() || c == ':' || c == '_' || c == '-') {
                return Outcome::failed("bot token is missing or malformed", false);
            }
            (format!("{}/bot{token}/sendMessage", dest.url().trim_end_matches('/')), chat::telegram(msg, &dest.cfg("chatId")))
        }
        _ => return Outcome::failed("unknown chat kind", false),
    };
    post(dest, &url, json_headers(), body.to_string().into_bytes()).await
}

async fn email_send(dest: &Dest, payload: &Payload<'_>, link: Option<&str>) -> Outcome {
    let password = dest.secret();
    let host = dest.cfg("host");
    let security = dest.cfg_or("security", "starttls");
    let default_port = match security.as_str() {
        "tls" => 465,
        "none" => 25,
        _ => 587,
    };
    let username = dest.cfg("username");
    let from = dest.cfg("from");
    let to = dest.cfg("to");
    let smtp = Smtp { host: &host, port: dest.port(default_port), security: &security, username: &username, password: &password, from: &from, to: &to, allow_private: dest.row.allow_private };
    match payload {
        Payload::Notice(n) => {
            let fallback;
            let html = match &n.html {
                Some(h) => h.as_str(),
                None => {
                    fallback = chat::email_html(&notice_message(n));
                    fallback.as_str()
                }
            };
            email::send(&smtp, &Mail { subject: &n.subject, text: &n.text, html: Some(html), attachments: &n.attachments }).await
        }
        _ => {
            let msg = message_for(payload, link);
            let subject = format!("[Symbiote {}] {}", msg.severity.to_uppercase(), msg.title);
            email::send(&smtp, &Mail { subject: &subject, text: &chat::email_text(&msg), html: Some(&chat::email_html(&msg)), attachments: &[] }).await
        }
    }
}

async fn page_send(dest: &Dest, record: &Record, payload: &Payload<'_>) -> Outcome {
    let msg = match payload {
        Payload::Notice(n) => notice_message(n),
        _ => chat::from_record(record),
    };
    match dest.row.kind.as_str() {
        "pagerduty" => {
            let out = post(dest, &dest.url(), json_headers(), chat::pagerduty(&msg, &dest.secret()).to_string().into_bytes()).await;
            if out.ok && out.body.as_ref().is_some_and(|b| b["status"].as_str().is_some_and(|s| s != "success")) {
                return Outcome::failed(format!("PagerDuty: {}", out.body.as_ref().map(|b| b["message"].to_string()).unwrap_or_default()), false);
            }
            out
        }
        "opsgenie" => {
            let mut headers = json_headers();
            headers.push(("authorization".into(), format!("GenieKey {}", dest.secret())));
            let base = dest.url().trim_end_matches('/').to_string();
            if msg.resolve {
                let alias: String = url::form_urlencoded::byte_serialize(msg.dedup.as_deref().unwrap_or("").as_bytes()).collect();
                post(dest, &format!("{base}/{alias}/close?identifierType=alias"), headers, chat::opsgenie(&msg).to_string().into_bytes()).await
            } else {
                post(dest, &base, headers, chat::opsgenie(&msg).to_string().into_bytes()).await
            }
        }
        _ => Outcome::failed("unknown paging kind", false),
    }
}

async fn webhook_send(dest: &Dest, record: &Record) -> Outcome {
    let now = chrono::Utc::now();
    let data = if record.raw.is_null() { to_ecs(record) } else { record.raw.clone() };
    let body = json!({"event": record.event_name(), "sentAt": now.to_rfc3339(), "data": data, "record": to_ecs(record)}).to_string();
    let mut headers = json_headers();
    headers.push(("x-symbiote-event".into(), record.event_name()));
    if let Some(h) = bearer(&dest.secret()) {
        headers.push(h);
    }
    if let Some(key) = dest.row.signing_key.as_deref() {
        let ts = now.timestamp();
        headers.push(("x-symbiote-timestamp".into(), ts.to_string()));
        headers.push(("x-symbiote-signature".into(), crate::destinations::signature(key, ts, &body)));
        headers.push(("x-symbiote-delivery".into(), uuid::Uuid::new_v4().to_string()));
    }
    post(dest, &dest.url(), headers, body.into_bytes()).await
}

async fn ticket_send(dest: &Dest, record: &Record) -> Outcome {
    if record.is_resolution() {
        return Outcome::sent(None);
    }
    let hook = crate::destinations::Hook { kind: dest.row.kind.clone(), url: dest.row.url.clone(), secret: dest.row.secret.clone(), config: dest.row.config.as_object().cloned().unwrap_or_default() };
    let alert = if record.raw.is_object() { record.raw.clone() } else { json!({"id": record.id, "title": record.title, "description": record.message, "severity": record.severity, "service": record.service, "ipAddress": record.ip}) };
    let delivery = crate::destinations::build_delivery(&hook, &record.event_name(), &alert, &chrono::Utc::now().to_rfc3339());
    post(dest, &delivery.url, delivery.headers, delivery.body.to_string().into_bytes()).await
}

fn index_name(raw: &str) -> String {
    let cleaned: String = raw.trim().to_ascii_lowercase().chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).take(200).collect();
    if cleaned.is_empty() || cleaned.starts_with(['-', '_', '+', '.']) { "logs-symbiote-default".into() } else { cleaned }
}

async fn siem_send(state: &AppState, dest: &Dest, records: &[Record]) -> Outcome {
    if records.is_empty() {
        return Outcome::sent(None);
    }
    let host = formats::local_hostname();
    match dest.row.kind.as_str() {
        "splunk" => {
            let url = crate::destinations::join_url(&dest.url(), "/services/collector/event");
            let index = dest.cfg("index");
            let sourcetype = dest.cfg("sourcetype");
            let body = formats::hec_batch(records, &host, Some(&index), Some(&sourcetype));
            let mut headers = json_headers();
            headers.push(("authorization".into(), format!("Splunk {}", dest.secret())));
            let out = post(dest, &url, headers, body.into_bytes()).await;
            if out.ok && out.body.as_ref().is_some_and(|b| b["code"].as_i64().is_some_and(|c| c != 0)) {
                return Outcome::failed(format!("Splunk HEC: {}", out.body.as_ref().map(|b| b["text"].to_string()).unwrap_or_default()), false);
            }
            out
        }
        "elastic" => {
            let base = dest.url();
            let url = if base.trim_end_matches('/').ends_with("/_bulk") { base.clone() } else { format!("{}/_bulk", base.trim_end_matches('/')) };
            let body = formats::bulk_ndjson(records, &index_name(&dest.cfg_or("index", "logs-symbiote-default")));
            let mut headers = vec![("content-type".into(), "application/x-ndjson".into())];
            let secret = dest.secret();
            if secret.starts_with("ApiKey ") || secret.starts_with("Basic ") || secret.starts_with("Bearer ") {
                headers.push(("authorization".into(), secret));
            } else if secret.contains(':') {
                headers.push(("authorization".into(), format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(secret.as_bytes()))));
            } else if !secret.is_empty() {
                headers.push(("authorization".into(), format!("ApiKey {secret}")));
            }
            let out = post(dest, &url, headers, body.into_bytes()).await;
            match out.body.as_ref().and_then(formats::bulk_errors) {
                Some(err) if out.ok => Outcome { ok: false, status: out.status, error: Some(err), retry: false, body: None },
                _ => out,
            }
        }
        "syslog" => syslog_send(dest, records, &host).await,
        "gelf" => gelf_send(dest, records, &host).await,
        "sentinel" => sentinel_send(state, dest, records).await,
        "jsonlines" => {
            let mut headers = vec![("content-type".into(), "application/x-ndjson".into())];
            if let Some(h) = bearer(&dest.secret()) {
                headers.push(h);
            }
            post(dest, &dest.url(), headers, formats::json_lines(records).into_bytes()).await
        }
        _ => Outcome::failed("unknown SIEM kind", false),
    }
}

async fn syslog_send(dest: &Dest, records: &[Record], host: &str) -> Outcome {
    let transport_kind = dest.cfg_or("transport", "udp");
    let format = dest.cfg_or("format", "cef");
    let framing = dest.cfg_or("framing", "octet");
    let facility = dest.cfg("facility").parse::<u8>().ok().filter(|f| *f <= 23).unwrap_or(10);
    let target = dest.cfg("host");
    let port = dest.port(if transport_kind == "tls" { 6514 } else { 514 });
    let addr = match transport::resolve_host(&target, port, dest.row.allow_private).await {
        Ok(a) => a,
        Err(err) => return Outcome::failed(err, false),
    };
    let opts = SyslogOpts { facility, hostname: host, app: "symbiote" };
    let lines: Vec<String> = records.iter().map(|r| formats::rfc5424(r, &formats::syslog_body(r, &format), &opts)).collect();
    match transport_kind.as_str() {
        "tcp" | "tls" => {
            let payload: String = lines.iter().map(|l| if framing == "lf" { formats::lf_frame(l) } else { formats::octet_frame(l) }).collect();
            let name = target.trim_start_matches('[').trim_end_matches(']').to_string();
            transport::stream(addr, (transport_kind == "tls").then_some(name.as_str()), payload.as_bytes()).await
        }
        _ => {
            let grams: Vec<Vec<u8>> = lines.iter().map(|l| formats::clip_bytes(l, formats::UDP_MAX).as_bytes().to_vec()).collect();
            transport::udp(addr, &grams).await
        }
    }
}

async fn gelf_send(dest: &Dest, records: &[Record], host: &str) -> Outcome {
    let transport_kind = dest.cfg_or("transport", "http");
    let docs: Vec<String> = records.iter().map(|r| formats::to_gelf(r, host).to_string()).collect();
    if transport_kind == "http" {
        let mut last = Outcome::sent(None);
        for doc in docs {
            last = post(dest, &dest.url(), json_headers(), doc.into_bytes()).await;
            if !last.ok {
                break;
            }
        }
        return last;
    }
    let addr = match transport::resolve_host(&dest.cfg("host"), dest.port(12201), dest.row.allow_private).await {
        Ok(a) => a,
        Err(err) => return Outcome::failed(err, false),
    };
    if transport_kind == "tcp" {
        let mut payload = Vec::new();
        for doc in docs {
            payload.extend_from_slice(doc.as_bytes());
            payload.push(0);
        }
        transport::stream(addr, None, &payload).await
    } else {
        let grams: Vec<Vec<u8>> = docs.iter().map(|d| formats::clip_bytes(d, formats::UDP_MAX).as_bytes().to_vec()).collect();
        transport::udp(addr, &grams).await
    }
}

#[derive(Default)]
struct TokenCache {
    tokens: Mutex<HashMap<String, (String, Instant)>>,
}

async fn sentinel_token(state: &AppState, dest: &Dest) -> Result<String, Outcome> {
    let cache = state.ext.get::<TokenCache>();
    let key = format!("{}:{}", dest.row.id, dest.row.updated_at);
    if let Some((token, until)) = cache.tokens.lock().unwrap_or_else(|e| e.into_inner()).get(&key).cloned() {
        if Instant::now() < until {
            return Ok(token);
        }
    }
    let tenant = dest.cfg("tenantId");
    if tenant.is_empty() || !tenant.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
        return Err(Outcome::failed("tenant id is missing or malformed", false));
    }
    let authority = dest.cfg_or("authorityHost", "https://login.microsoftonline.com");
    let url = format!("{}/{tenant}/oauth2/v2.0/token", authority.trim_end_matches('/'));
    let form: String = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &dest.cfg("clientId"))
        .append_pair("client_secret", &dest.secret())
        .append_pair("scope", "https://monitor.azure.com//.default")
        .append_pair("grant_type", "client_credentials")
        .finish();
    let out = post(dest, &url, vec![("content-type".into(), "application/x-www-form-urlencoded".into())], form.into_bytes()).await;
    if !out.ok {
        return Err(Outcome { error: out.error.map(|e| format!("token request: {e}")), ..out });
    }
    let body = out.body.unwrap_or(Value::Null);
    let Some(token) = body["access_token"].as_str().map(str::to_string) else {
        return Err(Outcome::failed("token response had no access_token", false));
    };
    let ttl = body["expires_in"].as_u64().unwrap_or(3600).clamp(120, 86_400);
    let mut map = cache.tokens.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() > 64 {
        map.clear();
    }
    map.insert(key, (token.clone(), Instant::now() + Duration::from_secs(ttl - 60)));
    Ok(token)
}

async fn sentinel_send(state: &AppState, dest: &Dest, records: &[Record]) -> Outcome {
    let token = match sentinel_token(state, dest).await {
        Ok(t) => t,
        Err(out) => return out,
    };
    let dcr = dest.cfg("dcrId");
    let stream: String = url::form_urlencoded::byte_serialize(dest.cfg_or("streamName", "Custom-SymbioteEvents_CL").as_bytes()).collect();
    if dcr.is_empty() || !dcr.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Outcome::failed("DCR immutable id is missing or malformed", false);
    }
    let url = format!("{}/dataCollectionRules/{dcr}/streams/{stream}?api-version=2023-01-01", dest.url().trim_end_matches('/'));
    let rows: Vec<Value> = records.iter().map(formats::sentinel_row).collect();
    let mut headers = json_headers();
    headers.push(("authorization".into(), format!("Bearer {token}")));
    post(dest, &url, headers, Value::Array(rows).to_string().into_bytes()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_names_are_sanitized() {
        assert_eq!(index_name("Logs-Symbiote/../x"), "logs-symbiote..x");
        assert_eq!(index_name("_bad"), "logs-symbiote-default");
        assert_eq!(index_name(""), "logs-symbiote-default");
    }
}
