use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use symbiote_store::{DestinationPatch, DestinationRow, NewDestination};

use super::deliver::{Dest, Payload};
use super::dispatch;
use super::formats;
use super::kinds::{self, Kind, Mode};
use super::router::Routing;
use super::schema::{self, Stream};
use crate::api::{done, ok, ApiError, ApiResult};
use crate::audit::{self, Actor};
use crate::auth::RequireAdmin;
use crate::integrations::{blocked_ip, parse_target};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/integrations/catalog", get(catalog))
        .route("/api/integrations/schema", get(schema_route))
        .route("/api/integrations/settings", get(settings).put(save_settings))
        .route("/api/integrations/health", get(health))
        .route("/api/integrations/webhooks", get(list).post(create))
        .route("/api/integrations/webhooks/{id}", get(one).patch(update).delete(remove))
        .route("/api/integrations/webhooks/{id}/test", post(test))
        .route("/api/integrations/webhooks/{id}/reset", post(reset))
        .route("/api/integrations/webhooks/{id}/deliveries", get(deliveries))
        .route("/api/integrations/webhooks/{id}/signing-secret", get(signing_secret))
}

fn public(state: &AppState, row: &DestinationRow) -> Value {
    let spec = kinds::get(&row.kind);
    let dest = Dest::from_row(row.clone());
    let url = if row.url_sealed { symbiote_store::mask_url(&row.url) } else { row.url.clone() };
    let mut config = row.config.clone();
    if let Some(map) = config.as_object_mut() {
        map.remove("routing");
    }
    json!({
        "id": row.id,
        "name": row.name,
        "kind": row.kind,
        "group": spec.as_ref().map(|k| k.group),
        "mode": spec.as_ref().map(|k| k.mode),
        "url": url,
        "urlSealed": row.url_sealed,
        "config": config,
        "events": row.events,
        "streams": dest.as_ref().map(|d| d.streams.iter().map(|s| s.as_str()).collect::<Vec<_>>()).unwrap_or_default(),
        "routing": dest.as_ref().map(|d| d.routing.to_json()).unwrap_or(Value::Null),
        "enabled": row.enabled,
        "hasSecret": row.secret.is_some(),
        "signed": spec.as_ref().is_some_and(|k| k.signed) && row.signing_key.is_some(),
        "allowPrivate": row.allow_private,
        "lastStatus": row.last_status,
        "lastError": row.last_error,
        "lastDeliveryAt": row.last_delivery_at,
        "delivered": row.delivered,
        "deadLetters": row.dead_letters,
        "createdAt": row.created_at,
        "updatedAt": row.updated_at,
        "health": dispatch::hub(state).stats_for(&row.id).json(),
    })
}

async fn catalog(RequireAdmin(_): RequireAdmin) -> ApiResult {
    Ok(ok(kinds::catalog()))
}

async fn schema_route(RequireAdmin(_): RequireAdmin) -> ApiResult {
    let sample = schema::from_alert(
        "created",
        &json!({"id": "7f9c2b1e", "title": "SQL injection attempt", "description": "UNION SELECT in the id parameter", "severity": "high", "status": "new",
                "service": "shop", "ipAddress": "203.0.113.24", "rule": "sqli", "category": "waf", "mitreTactics": ["Initial Access"], "mitreTechniques": ["T1190"],
                "riskScore": 85, "path": "/products", "detectedAt": "2026-05-04T10:20:30.000Z", "rawActivity": {"method": "GET", "status": 403, "blocked": true, "userAgent": "sqlmap/1.8"}}),
    );
    let (cef, leef, syslog, ecs) = match &sample {
        Some(r) => (
            formats::to_cef(r),
            formats::to_leef(r),
            formats::rfc5424(r, &formats::to_cef(r), &formats::SyslogOpts { facility: 10, hostname: "symbiote-host", app: "symbiote" }),
            schema::to_ecs(r),
        ),
        None => Default::default(),
    };
    Ok(ok(json!({
        "streams": [
            {"id": "alerts", "label": "Alerts", "hint": "Detections: created, and resolved when an analyst closes them"},
            {"id": "incidents", "label": "Incidents", "hint": "Incident created, updated, resolved"},
            {"id": "host", "label": "Host detections", "hint": "Miners, SSH brute force, file integrity, disk and memory"},
            {"id": "audit", "label": "Audit log", "hint": "Every admin and analyst action"},
            {"id": "requests", "label": "Proxy requests", "hint": "Raw request events; flagged or blocked only by default"},
        ],
        "ecsVersion": schema::ECS_VERSION,
        "fields": schema::field_table(),
        "examples": {"cef": cef, "leef": leef, "syslog": syslog, "ecs": ecs},
    })))
}

async fn settings(State(state): State<AppState>, RequireAdmin(_): RequireAdmin) -> ApiResult {
    let base = state.store.setting("notify.base_url").await?.unwrap_or_default();
    Ok(ok(json!({"baseUrl": base})))
}

async fn save_settings(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Json(body): Json<Value>) -> ApiResult {
    let raw = body["baseUrl"].as_str().unwrap_or("").trim().trim_end_matches('/').to_string();
    if raw.is_empty() {
        state.store.delete_setting("notify.base_url").await?;
    } else {
        let parsed = parse_target(&raw)?;
        if raw.len() > 512 {
            return Err(ApiError::bad("URL is too long"));
        }
        state.store.set_setting("notify.base_url", parsed.as_str().trim_end_matches('/')).await?;
    }
    audit::record(&state, Actor::from(&user), "integration.settings", None, json!({"baseUrl": raw})).await;
    settings(State(state), RequireAdmin(user)).await
}

async fn health(State(state): State<AppState>, RequireAdmin(_): RequireAdmin) -> ApiResult {
    let rows = state.store.list_destinations().await?;
    let hub = dispatch::hub(&state);
    let items: Vec<Value> = rows
        .iter()
        .filter(|r| kinds::get(&r.kind).is_some_and(|k| k.mode != Mode::Enrich))
        .map(|r| json!({"id": r.id, "name": r.name, "kind": r.kind, "enabled": r.enabled, "delivered": r.delivered, "deadLetters": r.dead_letters, "health": hub.stats_for(&r.id).json()}))
        .collect();
    Ok(ok(json!({"routed": hub.routed.load(std::sync::atomic::Ordering::Relaxed), "destinations": items})))
}

async fn list(State(state): State<AppState>, RequireAdmin(_): RequireAdmin) -> ApiResult {
    let rows = state.store.list_destinations().await?;
    Ok(ok(rows.iter().map(|r| public(&state, r)).collect::<Vec<_>>()))
}

async fn one(State(state): State<AppState>, RequireAdmin(_): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    let row = state.store.get_destination(&id).await?.ok_or_else(|| ApiError::not_found("Not found"))?;
    Ok(ok(public(&state, &row)))
}

fn clip(text: &str, max: usize) -> String {
    text.chars().filter(|c| !c.is_control()).take(max).collect()
}

fn clean_config(spec: &Kind, input: &Value, previous: Option<&Value>, require: bool) -> Result<Value, ApiError> {
    let mut out = Map::new();
    for field in &spec.fields {
        let given = match &input[field.key] {
            Value::String(s) => Some(s.trim().to_string()),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(b.to_string()),
            _ => None,
        };
        let value = match given {
            Some(v) => v,
            None => previous.and_then(|p| p[field.key].as_str()).unwrap_or("").to_string(),
        };
        let value = if value.is_empty() && !field.default.is_empty() && field.input == "select" { field.default.to_string() } else { value };
        if value.is_empty() {
            if require && field.required {
                return Err(ApiError::bad(format!("{} is required", field.label)));
            }
            continue;
        }
        match field.input {
            "select" if !field.options.contains(&value.as_str()) => return Err(ApiError::bad(format!("{} must be one of {}", field.label, field.options.join(", ")))),
            "number" if value.parse::<u32>().is_err() => return Err(ApiError::bad(format!("{} must be a number", field.label))),
            _ => {}
        }
        if field.key == "authorityHost" {
            parse_target(&value)?;
        }
        if field.key == "to" {
            super::email::recipients(&value).map_err(ApiError::bad)?;
        }
        out.insert(field.key.to_string(), Value::String(clip(&value, 512)));
    }
    let routing_in = if input["routing"].is_object() { input["routing"].clone() } else { previous.map(|p| p["routing"].clone()).unwrap_or(Value::Null) };
    let mut routing = routing_in;
    if routing.is_null() {
        routing = json!({});
    }
    if let Some(sev) = input["minSeverity"].as_str().filter(|s| !s.is_empty()) {
        routing["minSeverity"] = json!(sev);
    }
    out.insert("routing".into(), Routing::from_json(&routing).to_json());
    Ok(Value::Object(out))
}

fn clean_streams(spec: &Kind, input: &Value) -> Option<Vec<String>> {
    let list = input.as_array()?;
    let mut out: Vec<String> = list.iter().filter_map(Value::as_str).filter_map(Stream::parse).filter(|s| *s != Stream::Notice).map(|s| s.as_str().to_string()).collect();
    out.sort();
    out.dedup();
    if spec.mode == Mode::Ticket {
        out.retain(|s| s == "alerts" || s == "host");
    }
    Some(out)
}

fn check_url(spec: &Kind, raw: &str, allow_private: bool) -> Result<String, ApiError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(String::new());
    }
    if raw.len() > 2048 {
        return Err(ApiError::bad("URL is too long"));
    }
    let parsed = parse_target(raw)?;
    if !allow_private {
        if let Some(ip) = parsed.host_str().and_then(|h| h.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().ok()) {
            if blocked_ip(ip) {
                return Err(ApiError::bad(format!("{ip} is a private or reserved address. Tick \"Allow private network\" to send to internal receivers.")).with_code("ssrf_blocked"));
            }
        }
    }
    if spec.kind == "slack" && parsed.scheme() != "https" && !allow_private {
        return Err(ApiError::bad("Slack webhooks use https"));
    }
    Ok(parsed.to_string())
}

fn check_host(spec: &Kind, config: &Value, allow_private: bool) -> Result<(), ApiError> {
    let needs_host = matches!(spec.kind, "syslog" | "email") || (spec.kind == "gelf" && config["transport"].as_str().is_some_and(|t| t != "http"));
    if !needs_host {
        return Ok(());
    }
    let host = config["host"].as_str().unwrap_or("").trim();
    if host.is_empty() {
        return Err(ApiError::bad("Host is required"));
    }
    if host.len() > 253 || !host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']')) {
        return Err(ApiError::bad("Host is not valid"));
    }
    if !allow_private {
        if let Ok(ip) = host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>() {
            if blocked_ip(ip) {
                return Err(ApiError::bad(format!("{ip} is a private or reserved address. Tick \"Allow private network\" for on-prem receivers.")).with_code("ssrf_blocked"));
            }
        }
    }
    Ok(())
}

async fn create(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, body: Option<Json<Value>>) -> Result<Response, ApiError> {
    let body = body.map(|Json(b)| b).unwrap_or(Value::Null);
    let kind_name = body["kind"].as_str().filter(|s| !s.is_empty()).unwrap_or("webhook").to_string();
    let spec = kinds::get(&kind_name).ok_or_else(|| ApiError::bad("Unknown integration"))?;
    let allow_private = body["allowPrivate"].as_bool().unwrap_or(false);
    let url = check_url(&spec, body["url"].as_str().unwrap_or(""), allow_private)?;
    let url = if url.is_empty() { spec.default_url.unwrap_or("").to_string() } else { url };
    if url.is_empty() && spec.url_required && !(spec.kind == "gelf" && body["config"]["transport"].as_str().is_some_and(|t| t != "http")) {
        return Err(ApiError::bad(format!("{} required", spec.url_label.unwrap_or("URL"))));
    }
    let mut config_in = if body["config"].is_object() { body["config"].clone() } else { json!({}) };
    if body["routing"].is_object() {
        config_in["routing"] = body["routing"].clone();
    }
    let config = clean_config(&spec, &config_in, None, true)?;
    check_host(&spec, &config, allow_private)?;
    let secret = body["secret"].as_str().map(str::trim).filter(|s| !s.is_empty()).map(|s| clip(s, 2048));
    if spec.secret_required && secret.is_none() {
        return Err(ApiError::bad(format!("{} required", spec.secret_label.unwrap_or("Secret"))));
    }
    let events = if spec.enrich {
        Vec::new()
    } else {
        clean_streams(&spec, &body["streams"]).or_else(|| clean_streams(&spec, &body["events"])).filter(|l| !l.is_empty()).unwrap_or_else(|| spec.default_streams.iter().map(|s| s.to_string()).collect())
    };
    let signing_key = spec.signed.then(|| format!("whsec_{}", crate::shield::random_hex(24)));
    let name = clip(body["name"].as_str().map(str::trim).filter(|s| !s.is_empty()).unwrap_or(spec.name), 128);
    let row = state
        .store
        .create_destination(&NewDestination { name, kind: kind_name.clone(), url: url.clone(), config, secret, signing_key: signing_key.clone(), events, allow_private, url_sealed: spec.url_secret })
        .await?;
    dispatch::refresh(&state, true).await;
    audit::record(&state, Actor::from(&user), "integration.create", Some(("integration", &row.id)), json!({"kind": kind_name, "url": if spec.url_secret { symbiote_store::mask_url(&url) } else { crate::redact::redact_str(&url) }, "allowPrivate": allow_private})).await;
    let mut data = public(&state, &row);
    if let Some(key) = signing_key {
        data["signingSecret"] = json!(key);
    }
    Ok((StatusCode::CREATED, ok(data)).into_response())
}

async fn update(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(id): Path<String>, Json(body): Json<Value>) -> ApiResult {
    let row = state.store.get_destination(&id).await?.ok_or_else(|| ApiError::not_found("Not found"))?;
    let spec = kinds::get(&row.kind).ok_or_else(|| ApiError::bad("Unknown integration"))?;
    let allow_private = body["allowPrivate"].as_bool().unwrap_or(row.allow_private);
    let url = match body["url"].as_str().map(str::trim).filter(|s| !s.is_empty() && !s.ends_with('…')) {
        Some(raw) => Some(check_url(&spec, raw, allow_private)?),
        None => {
            if allow_private != row.allow_private && !allow_private {
                check_url(&spec, &row.url, false)?;
            }
            None
        }
    };
    let config_in = if body["config"].is_object() || body["routing"].is_object() || body["minSeverity"].is_string() {
        let mut merged = if body["config"].is_object() { body["config"].clone() } else { json!({}) };
        if body["routing"].is_object() {
            merged["routing"] = body["routing"].clone();
        }
        if let Some(sev) = body["minSeverity"].as_str() {
            merged["minSeverity"] = json!(sev);
        }
        Some(clean_config(&spec, &merged, Some(&row.config), true)?)
    } else {
        None
    };
    check_host(&spec, config_in.as_ref().unwrap_or(&row.config), allow_private)?;
    let secret = match &body["secret"] {
        Value::String(s) if !s.trim().is_empty() => Some(Some(clip(s.trim(), 2048))),
        Value::Null if body.get("secret").is_some() && !spec.secret_required => Some(None),
        _ => None,
    };
    let patch = DestinationPatch {
        name: body["name"].as_str().map(str::trim).filter(|s| !s.is_empty()).map(|s| clip(s, 128)),
        url,
        url_sealed: Some(spec.url_secret),
        config: config_in,
        secret,
        events: clean_streams(&spec, &body["streams"]),
        enabled: body["enabled"].as_bool(),
        allow_private: Some(allow_private),
    };
    let saved = state.store.update_destination(&id, &patch).await?;
    dispatch::refresh(&state, true).await;
    let changed: Vec<&str> = ["name", "url", "config", "routing", "secret", "streams", "enabled", "allowPrivate"].into_iter().filter(|k| body.get(*k).is_some()).collect();
    audit::record(&state, Actor::from(&user), "integration.update", Some(("integration", &id)), json!({"changed": changed, "enabled": saved.enabled})).await;
    Ok(ok(public(&state, &saved)))
}

async fn remove(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    if !state.store.remove_destination(&id).await? {
        return Err(ApiError::not_found("Not found"));
    }
    dispatch::refresh(&state, true).await;
    audit::record(&state, Actor::from(&user), "integration.delete", Some(("integration", &id)), json!({})).await;
    Ok(done())
}

#[derive(Deserialize, Default)]
struct TestBody {
    severity: Option<String>,
}

pub fn test_record(severity: &str) -> schema::Record {
    let now = chrono::Utc::now();
    let alert = json!({
        "id": format!("test-{}", now.timestamp_millis()),
        "title": "Symbiote test alert",
        "description": "Sent from the Integrations page to check this destination.",
        "severity": schema::norm_severity(severity),
        "status": "new",
        "service": "symbiote",
        "ipAddress": "203.0.113.10",
        "rule": "symbiote_test",
        "category": "test",
        "mitreTactics": ["Discovery"],
        "mitreTechniques": ["T1595"],
        "riskScore": 10,
        "path": "/symbiote/test",
        "detectedAt": now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        "rawActivity": {"method": "GET", "status": 200, "blocked": false, "userAgent": "symbiote-test"},
    });
    let mut record = schema::from_alert("created", &alert).unwrap_or_else(|| schema::Record::new(Stream::Alerts, "created", "test", "low", "Symbiote test alert"));
    record.action = "test".into();
    record
}

pub async fn run_test(state: &AppState, id: &str, severity: &str) -> Result<Value, ApiError> {
    let row = state.store.get_destination(id).await?.ok_or_else(|| ApiError::not_found("Not found"))?;
    let dest = Dest::from_row(row).ok_or_else(|| ApiError::bad("Unknown integration"))?;
    if dest.spec.enrich {
        return Err(ApiError::bad("Enrichment keys are checked from an IP lookup"));
    }
    let mut record = test_record(severity);
    if let Some(base) = state.store.setting("notify.base_url").await.ok().flatten().filter(|s| !s.is_empty()) {
        record.link = Some(format!("{}/#alerts", base.trim_end_matches('/')));
    }
    let out = dispatch::send_direct(state, &dest, Payload::Records(std::slice::from_ref(&record), 0)).await;
    let mut resolved = None;
    if out.ok && dest.spec.resolves && dest.spec.mode == Mode::Page {
        let mut close = record.clone();
        close.action = "resolved".into();
        let second = dispatch::send_direct(state, &dest, Payload::Records(std::slice::from_ref(&close), 0)).await;
        resolved = Some(second.ok);
    }
    Ok(json!({"ok": out.ok, "status": out.status, "error": out.error, "resolved": resolved, "event": record.event_name()}))
}

async fn test(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(id): Path<String>, body: Option<Json<TestBody>>) -> ApiResult {
    let severity = body.and_then(|Json(b)| b.severity).unwrap_or_else(|| "low".into());
    let result = run_test(&state, &id, &severity).await?;
    let good = result["ok"].as_bool().unwrap_or(false);
    audit::record(&state, Actor::from(&user), "integration.test", Some(("integration", &id)), json!({"ok": good})).await;
    if !good {
        return Err(ApiError::new(StatusCode::BAD_GATEWAY, result["error"].as_str().unwrap_or("delivery failed").to_string()).with("status", result["status"].clone()));
    }
    Ok(ok(result))
}

async fn reset(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    state.store.get_destination(&id).await?.ok_or_else(|| ApiError::not_found("Not found"))?;
    dispatch::hub(&state).reset_breaker(&id);
    audit::record(&state, Actor::from(&user), "integration.reset", Some(("integration", &id)), json!({})).await;
    Ok(ok(dispatch::hub(&state).stats_for(&id).json()))
}

#[derive(Deserialize)]
struct Limit {
    limit: Option<i64>,
}

async fn deliveries(State(state): State<AppState>, RequireAdmin(_): RequireAdmin, Path(id): Path<String>, Query(q): Query<Limit>) -> ApiResult {
    Ok(ok(state.store.list_deliveries(&id, q.limit.unwrap_or(50)).await?))
}

async fn signing_secret(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    let row = state.store.get_destination(&id).await?.ok_or_else(|| ApiError::not_found("Not found"))?;
    let key = row.signing_key.ok_or_else(|| ApiError::not_found("This integration is not signed"))?;
    audit::record(&state, Actor::from(&user), "integration.reveal_signing_secret", Some(("integration", &id)), json!({})).await;
    Ok(ok(json!({"signingSecret": key, "header": "X-Symbiote-Signature", "scheme": "sha256=HMAC_SHA256(secret, timestamp + \".\" + body)"})))
}
