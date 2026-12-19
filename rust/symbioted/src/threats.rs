use std::collections::HashMap;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use symbiote_behavior::explain::{self, Context};
use symbiote_behavior::{Activity, Level, Place, Profile, Signal};
use symbiote_store::{BehaviorEventRow, SocAlert, SocAlertQuery};

use crate::ai_engine::{complete, AiRequest};
use crate::api::{ok, ok_with, ApiError, ApiResult};
use crate::auth::{CurrentUser, WriterFor};
use crate::behavior::{client_dna, geo_for, hub, observe};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/dna", get(dna))
        .route("/api/threats/feed", get(feed))
        .route("/api/threats/risk", get(risk))
        .route("/api/threats/events", get(events))
        .route("/api/threats/events/{id}", patch(update_event))
        .route("/api/threats/profiles", get(profiles))
        .route("/api/threats/profile", get(profile))
        .route("/api/threats/stats", get(stats))
        .route("/api/threats/plugins", get(plugins))
        .route("/api/threats/analyze", post(analyze))
        .route("/api/threats/explain", post(explain_route))
        .route("/api/threats/suspicious", post(mark_suspicious).delete(clear_suspicious))
        .route("/api/behavior/track", post(track))
        .route("/api/behavior/history/{user_id}", get(history))
        .route("/api/behavior/stats/{user_id}", get(user_stats))
}

fn clip(value: Option<&str>, max: usize) -> Option<String> {
    value.map(str::trim).filter(|v| !v.is_empty()).map(|v| v.chars().take(max).collect())
}

fn request_ip(state: &AppState, parts: &Parts) -> String {
    crate::auth::client_ip(state, parts).unwrap_or_default()
}

async fn caller_key(state: &AppState, user: Option<&CurrentUser>, parts: &Parts) -> String {
    let hub = hub(state).await;
    let ip = request_ip(state, parts);
    let dna = client_dna(state, &parts.headers, &ip, parts.uri.path()).id;
    let book = hub.book();
    if let Some(user) = user {
        let key = format!("symbiote::{}", user.id());
        if book.get(&key).is_some() || book.get(&dna).is_none() {
            return key;
        }
    }
    dna
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct KeyQuery {
    key: Option<String>,
    user_id: Option<String>,
    account_id: Option<String>,
    limit: Option<i64>,
    source: Option<String>,
    q: Option<String>,
}

impl KeyQuery {
    fn explicit(&self) -> Option<String> {
        if let Some(key) = clip(self.key.as_deref(), 200) {
            return Some(key);
        }
        clip(self.user_id.as_deref(), 128).map(|user| format!("{}::{user}", clip(self.account_id.as_deref(), 128).unwrap_or_else(|| "default".into())))
    }
}

async fn dna(State(state): State<AppState>, parts: Parts) -> Json<Value> {
    let ip = request_ip(&state, &parts);
    let dna = client_dna(&state, &parts.headers, &ip, parts.uri.path());
    let hub = hub(&state).await;
    let analysis = hub.book().get(&dna.id).map(|p| json!({ "riskScore": p.risk_score, "threatLevel": p.threat_level, "requestCount": p.request_count }));
    Json(json!({
        "success": true,
        "dna": dna.id,
        "dnaObj": { "id": dna.id, "deviceId": dna.device_id, "features": dna.features },
        "analysis": analysis,
    }))
}

async fn risk(State(state): State<AppState>, user: CurrentUser, parts: Parts, Query(q): Query<KeyQuery>) -> ApiResult {
    let key = match q.explicit() {
        Some(key) => key,
        None => caller_key(&state, Some(&user), &parts).await,
    };
    let hub = hub(&state).await;
    let book = hub.book();
    Ok(ok(match book.get(&key) {
        Some(p) => json!({ "key": key, "riskScore": p.risk_score, "threatLevel": p.threat_level, "requestCount": p.request_count, "profileExists": true, "flaggedSuspicious": p.flagged_suspicious }),
        None => json!({ "key": key, "riskScore": 0, "threatLevel": "low", "requestCount": 0, "profileExists": false }),
    }))
}

fn humanize(rule: &str) -> String {
    let base = rule.strip_prefix("behavior.").unwrap_or(rule);
    let text = base.replace(['_', '.', '-'], " ");
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => String::new(),
    }
}

fn norm_severity(value: &str) -> &'static str {
    Level::parse(value).map(|l| if l == Level::Info { "low" } else { l.as_str() }).unwrap_or("medium")
}

fn alert_item(alert: &SocAlert, event: Option<&BehaviorEventRow>) -> Value {
    let severity = alert.soc_severity.as_deref().map(norm_severity).unwrap_or_else(|| norm_severity(&alert.severity));
    let level = Level::parse(severity).unwrap_or(Level::Medium);
    let status = alert.soc_status.clone().unwrap_or_else(|| if alert.status == "open" { "new".into() } else { alert.status.clone() });
    let details: Vec<Value> = event
        .and_then(|e| e.anomalies.as_array().cloned())
        .unwrap_or_else(|| vec![json!({ "type": alert.rule, "severity": severity, "description": alert.message })]);
    let types: Vec<Value> = details.iter().filter_map(|d| d.get("type").cloned()).collect();
    let title = alert.title.clone().unwrap_or_else(|| match alert.path.as_deref().filter(|p| !p.is_empty()) {
        Some(path) => format!("{} on {path}", humanize(&alert.rule)),
        None => humanize(&alert.rule),
    });
    json!({
        "id": alert.id,
        "title": title,
        "severity": severity,
        "status": status,
        "riskScore": event.map(|e| e.risk_score).or(alert.risk_score).unwrap_or_else(|| i64::from(level.floor_risk())),
        "ipAddress": alert.ip.clone().or_else(|| event.and_then(|e| e.ip.clone())),
        "userId": event.and_then(|e| e.user_id.clone()),
        "anomalyTypes": types,
        "anomalies": details,
        "deviceInfo": event.map(|e| e.device.clone()),
        "profileKey": event.map(|e| e.profile_key.clone()),
        "source": alert.source.clone().unwrap_or_else(|| if alert.rule.starts_with("behavior.") { "behavior".into() } else { "symbiote_core".into() }),
        "service": alert.service,
        "rule": alert.rule,
        "path": alert.path,
        "message": alert.message,
        "detectedAt": alert.created_at,
        "updatedAt": alert.updated_at,
    })
}

fn event_item(event: &BehaviorEventRow) -> Value {
    let types: Vec<Value> = event.anomalies.as_array().map(|a| a.iter().filter_map(|d| d.get("type").cloned()).collect()).unwrap_or_default();
    json!({
        "id": event.alert_id.clone().unwrap_or_else(|| event.id.clone()),
        "eventId": event.id,
        "alertId": event.alert_id,
        "title": types.first().and_then(Value::as_str).map(humanize).unwrap_or_else(|| "Behavioral anomaly".into()),
        "severity": norm_severity(&event.severity),
        "riskScore": event.risk_score,
        "threatLevel": event.threat_level,
        "ipAddress": event.ip,
        "userId": event.user_id,
        "anomalyTypes": types,
        "anomalies": event.anomalies,
        "deviceInfo": event.device,
        "profileKey": event.profile_key,
        "source": event.source,
        "service": event.service,
        "method": event.method,
        "endpoint": event.endpoint,
        "status": event.status,
        "userAgent": event.user_agent,
        "detectedAt": event.created_at,
    })
}

async fn events(State(state): State<AppState>, _user: CurrentUser, Query(q): Query<KeyQuery>) -> ApiResult {
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let source = q.source.as_deref().unwrap_or("");
    if let (Some(key), false) = (q.explicit(), source == "alerts") {
        let rows = state.store.list_behavior_events(Some(&key), limit).await?;
        let data: Vec<Value> = if rows.is_empty() {
            let hub = hub(&state).await;
            let book = hub.book();
            book.get(&key).map(|p| p.threat_history.iter().rev().take(limit as usize).map(|t| json!(t)).collect()).unwrap_or_default()
        } else {
            rows.iter().map(event_item).collect()
        };
        return Ok(ok_with(json!({ "count": data.len(), "data": data })));
    }
    if source == "behavior" {
        let rows = state.store.list_behavior_events(None, limit).await?;
        let data: Vec<Value> = rows.iter().map(event_item).collect();
        let total = state.store.behavior_event_count().await?;
        return Ok(ok_with(json!({ "count": data.len(), "total": total, "data": data })));
    }
    let (alerts, total) = state
        .store
        .soc_alerts(&SocAlertQuery { q: clip(q.q.as_deref(), 200), limit, ..SocAlertQuery::default() })
        .await?;
    let ids: Vec<String> = alerts.iter().map(|a| a.id.clone()).collect();
    let linked = state.store.behavior_events_for_alerts(&ids).await?;
    let mut by_alert: HashMap<&str, &BehaviorEventRow> = HashMap::new();
    for row in &linked {
        if let Some(id) = row.alert_id.as_deref() {
            by_alert.entry(id).or_insert(row);
        }
    }
    let data: Vec<Value> = alerts.iter().map(|a| alert_item(a, by_alert.get(a.id.as_str()).copied())).collect();
    Ok(ok_with(json!({ "count": data.len(), "total": total, "data": data })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EventUpdate {
    status: Option<String>,
    false_positive: Option<bool>,
}

async fn update_event(State(state): State<AppState>, WriterFor(user): WriterFor, Path(id): Path<String>, Json(body): Json<EventUpdate>) -> ApiResult {
    let wanted = body.status.clone().unwrap_or_else(|| if body.false_positive == Some(true) { "false_positive".into() } else { "resolved".into() });
    let native = match wanted.as_str() {
        "open" | "new" => "open",
        "acknowledged" | "investigating" | "in_progress" => "acknowledged",
        _ => "resolved",
    };
    let alert = state.store.set_alert_status(&id, native).await?;
    crate::audit::record(&state, crate::audit::Actor::from(&user), "threat.event.update", Some(("alert", id.as_str())), json!({ "status": wanted })).await;
    Ok(ok(json!({ "id": alert.id, "status": alert.status, "rule": alert.rule })))
}

async fn profiles(State(state): State<AppState>, _user: CurrentUser, Query(q): Query<KeyQuery>) -> ApiResult {
    let limit = q.limit.unwrap_or(500).clamp(1, 5000) as usize;
    let needle = clip(q.q.as_deref(), 100).map(|s| s.to_lowercase());
    let hub = hub(&state).await;
    let book = hub.book();
    let mut list: Vec<&Profile> = book
        .profiles()
        .filter(|p| match &needle {
            Some(n) => p.key.to_lowercase().contains(n) || p.last_ip.as_deref().is_some_and(|ip| ip.contains(n.as_str())) || p.user_label.as_deref().is_some_and(|u| u.to_lowercase().contains(n)),
            None => true,
        })
        .collect();
    let total = list.len();
    list.sort_by(|a, b| b.risk_score.cmp(&a.risk_score).then(b.last_seen_ms.cmp(&a.last_seen_ms)));
    let data: Vec<Value> = list.into_iter().take(limit).map(Profile::summary).collect();
    Ok(ok_with(json!({ "count": data.len(), "total": total, "data": data })))
}

async fn profile(State(state): State<AppState>, user: CurrentUser, parts: Parts, Query(q): Query<KeyQuery>) -> ApiResult {
    let key = match q.explicit() {
        Some(key) => key,
        None => caller_key(&state, Some(&user), &parts).await,
    };
    let hub = hub(&state).await;
    let book = hub.book();
    book.get(&key).map(|p| ok(p.summary())).ok_or_else(|| ApiError::not_found("Profile not found"))
}

async fn stats(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let hub = hub(&state).await;
    let summary = hub.book().summary();
    Ok(ok(summary))
}

async fn plugins(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let hub = hub(&state).await;
    Ok(ok(hub.engine.plugins()))
}

async fn feed(State(state): State<AppState>, user: CurrentUser) -> Result<Response, ApiError> {
    let worker = state.clone();
    crate::sse::poll(&state, &user, Duration::from_secs(2), Duration::from_secs(3600), move |_| {
        let state = worker.clone();
        async move {
            let hub = hub(&state).await;
            let summary = hub.book().summary();
            vec![crate::sse::message(&summary)]
        }
    })
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct DeviceInput {
    fingerprint: Option<String>,
    device_id: Option<String>,
    device_type: Option<String>,
    behavior_signature: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PlaceInput {
    city: Option<String>,
    country: Option<String>,
    region: Option<String>,
    private: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct ActivityInput {
    account_id: Option<Value>,
    user_id: Option<Value>,
    activity_type: Option<String>,
    timestamp: Option<String>,
    ip_address: Option<String>,
    user_agent: Option<String>,
    device_info: Option<DeviceInput>,
    location: Option<PlaceInput>,
    endpoint: Option<String>,
    method: Option<String>,
    status: Option<u16>,
    response_time: Option<f64>,
    body: Option<Value>,
    query: Option<Value>,
}

fn id_text(value: &Option<Value>) -> Option<String> {
    match value {
        Some(Value::String(s)) => clip(Some(s), 128),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn as_text(value: &Option<Value>, max: usize) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.chars().take(max).collect(),
        Some(other) => other.to_string().chars().take(max).collect(),
    }
}

impl ActivityInput {
    fn into_activity(self, state: &AppState, source: &str, fallback_ip: Option<String>, fallback_ua: Option<String>) -> Result<Activity, ApiError> {
        let kind = clip(self.activity_type.as_deref(), 64).ok_or_else(|| ApiError::bad("Missing required field: activityType"))?;
        let at = self
            .timestamp
            .as_deref()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t.trim()).ok())
            .map(|t| t.with_timezone(&chrono::Utc))
            .filter(|t| (*t - chrono::Utc::now()).num_minutes().abs() < 24 * 60)
            .unwrap_or_else(chrono::Utc::now);
        let mut a = Activity::at(at);
        a.activity_type = kind;
        a.source = source.into();
        a.account_id = id_text(&self.account_id);
        a.user_id = id_text(&self.user_id);
        a.ip = clip(self.ip_address.as_deref(), 64).or(fallback_ip.filter(|ip| !ip.is_empty()));
        a.user_agent = clip(self.user_agent.as_deref(), 512).or(fallback_ua);
        if let Some(device) = self.device_info {
            a.device_type = clip(device.device_type.as_deref(), 64);
            a.device_id = clip(device.fingerprint.as_deref().or(device.device_id.as_deref()).or(device.behavior_signature.as_deref()), 96);
            a.dna = clip(device.fingerprint.as_deref().or(device.behavior_signature.as_deref()), 96);
        }
        a.location = match self.location {
            Some(p) if p.city.is_some() || p.country.is_some() => Some(Place {
                country: clip(p.country.as_deref(), 64),
                city: clip(p.city.as_deref(), 64),
                region: clip(p.region.as_deref(), 64),
                private: p.private.unwrap_or(false),
            }),
            _ => a.ip.as_deref().and_then(|ip| geo_for(state, ip)).map(|g| g.0),
        };
        a.endpoint = clip(self.endpoint.as_deref(), 2048);
        a.method = clip(self.method.as_deref(), 16);
        a.status = self.status;
        a.response_time = self.response_time.filter(|v| v.is_finite() && *v >= 0.0);
        a.body = as_text(&self.body, 65_536);
        a.query = as_text(&self.query, 4096);
        if a.query.is_empty() {
            a.query = a.endpoint.as_deref().and_then(|e| e.split_once('?')).map(|(_, q)| q.to_string()).unwrap_or_default();
        }
        Ok(a)
    }
}

async fn explanation(state: &AppState, user_id: Option<String>, anomalies: &[Signal], risk: u32, level: &str, endpoint: Option<&str>, ip: Option<&str>, profile: Option<&Profile>) -> Value {
    let ctx = Context { anomalies, risk_score: risk, threat_level: level, endpoint, ip, profile };
    if anomalies.is_empty() {
        return explain::fallback(&ctx);
    }
    let request = AiRequest {
        system: Some(explain::SYSTEM.into()),
        prompt: explain::prompt(&ctx),
        max_tokens: Some(1024),
        json: true,
        provider_id: None,
        user_id,
    };
    match tokio::time::timeout(Duration::from_secs(45), complete(state, request)).await {
        Ok(Ok(reply)) => explain::parse_reply(&reply.text, &reply.provider, &reply.model),
        _ => explain::fallback(&ctx),
    }
}

async fn analyze(State(state): State<AppState>, WriterFor(user): WriterFor, Json(input): Json<ActivityInput>) -> ApiResult {
    let activity = input.into_activity(&state, "api", None, None)?;
    let endpoint = activity.endpoint.clone();
    let ip = activity.ip.clone();
    let outcome = observe(&state, activity).await;
    let profile = hub(&state).await.book().get(&outcome.profile_key).cloned();
    let exp = explanation(&state, Some(user.id().to_string()), &outcome.anomalies, outcome.risk_score, outcome.threat_level.as_str(), endpoint.as_deref(), ip.as_deref(), profile.as_ref()).await;
    if !outcome.anomalies.is_empty() {
        if let Some(p) = hub(&state).await.book().get_mut(&outcome.profile_key) {
            p.last_explanation = Some(exp.clone());
            p.dirty = true;
        }
    }
    let mut data = json!(outcome);
    data["explanation"] = exp;
    Ok(ok(data))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ExplainBody {
    key: Option<String>,
    activity: Option<Value>,
    anomalies: Option<Vec<Value>>,
}

async fn explain_route(State(state): State<AppState>, WriterFor(user): WriterFor, parts: Parts, Json(body): Json<ExplainBody>) -> ApiResult {
    if body.key.is_none() && body.activity.is_none() {
        return Err(ApiError::bad("Provide key or activity"));
    }
    let key = match clip(body.key.as_deref(), 200) {
        Some(key) => key,
        None => request_ip(&state, &parts),
    };
    let profile = hub(&state).await.book().get(&key).cloned();
    let mut anomalies: Vec<Signal> = body
        .anomalies
        .unwrap_or_default()
        .into_iter()
        .take(32)
        .filter_map(|v| match v {
            Value::String(kind) => Some(Signal::new(&kind.chars().take(64).collect::<String>(), Level::Medium, kind.clone(), Value::Null, 0.5)),
            other => serde_json::from_value::<Signal>(other).ok(),
        })
        .collect();
    if anomalies.is_empty() {
        if let Some(p) = &profile {
            if let Some(last) = p.threat_history.back() {
                anomalies = last.anomalies.iter().map(|k| Signal::new(k, last.severity, k.replace('_', " "), Value::Null, 0.5)).collect();
            }
        }
    }
    let activity = body.activity.unwrap_or(Value::Null);
    let endpoint = activity.get("endpoint").and_then(Value::as_str).map(|s| s.chars().take(300).collect::<String>());
    let ip = activity.get("ipAddress").and_then(Value::as_str).map(str::to_string).or_else(|| profile.as_ref().and_then(|p| p.last_ip.clone()));
    let (risk, level) = profile.as_ref().map(|p| (p.risk_score, p.threat_level.as_str())).unwrap_or((0, "low"));
    let exp = explanation(&state, Some(user.id().to_string()), &anomalies, risk, level, endpoint.as_deref(), ip.as_deref(), profile.as_ref()).await;
    if let Some(p) = hub(&state).await.book().get_mut(&key) {
        p.last_explanation = Some(exp.clone());
        p.dirty = true;
    }
    Ok(ok(exp))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SuspiciousBody {
    key: Option<String>,
    ip: Option<String>,
    level: Option<String>,
}

async fn mark_suspicious(State(state): State<AppState>, WriterFor(user): WriterFor, parts: Parts, body: Option<Json<SuspiciousBody>>) -> ApiResult {
    let body = body.map(|b| b.0).unwrap_or_default();
    let key = match clip(body.key.as_deref(), 200).or_else(|| clip(body.ip.as_deref(), 64)) {
        Some(key) => key,
        None => caller_key(&state, Some(&user), &parts).await,
    };
    let level = body.level.as_deref().and_then(Level::parse).unwrap_or(Level::High);
    {
        let hub = hub(&state).await;
        let mut book = hub.book();
        book.get_or_create(&key, chrono::Utc::now().timestamp_millis()).mark_suspicious(level);
    }
    crate::audit::record(&state, crate::audit::Actor::from(&user), "threat.profile.suspicious", Some(("profile", key.as_str())), json!({ "level": level })).await;
    Ok(ok_with(json!({ "key": key, "level": level })))
}

async fn clear_suspicious(State(state): State<AppState>, WriterFor(user): WriterFor, parts: Parts, Query(q): Query<KeyQuery>) -> ApiResult {
    let key = match q.explicit() {
        Some(key) => key,
        None => caller_key(&state, Some(&user), &parts).await,
    };
    if let Some(p) = hub(&state).await.book().get_mut(&key) {
        p.clear_suspicious();
    }
    crate::audit::record(&state, crate::audit::Actor::from(&user), "threat.profile.cleared", Some(("profile", key.as_str())), json!({})).await;
    Ok(ok_with(json!({ "key": key })))
}

fn track_allowed(state: &AppState, headers: &HeaderMap) -> bool {
    let presented = headers.get("x-symbiote-key").or_else(|| headers.get("x-venom-key")).and_then(|v| v.to_str().ok());
    match (state.config.ingest_key.as_deref(), presented) {
        (Some(expected), Some(got)) => crate::auth::constant_eq(expected.as_bytes(), got.as_bytes()),
        (None, _) => !state.config.production,
        _ => false,
    }
}

async fn track(State(state): State<AppState>, parts: Parts, Json(input): Json<ActivityInput>) -> Result<Response, ApiError> {
    let signed_in = parts.extensions.get::<CurrentUser>().is_some()
        || crate::auth::resolve(&state, &parts.headers, None).await.ok().flatten().is_some();
    if !signed_in && !track_allowed(&state, &parts.headers) {
        return Err(ApiError::unauthorized());
    }
    let ua = parts.headers.get("user-agent").and_then(|v| v.to_str().ok()).map(|v| v.chars().take(512).collect());
    let activity = input.into_activity(&state, "track", Some(request_ip(&state, &parts)), ua)?;
    let echo = json!({
        "accountId": activity.account_id,
        "userId": activity.user_id,
        "activityType": activity.activity_type,
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "ipAddress": activity.ip,
        "userAgent": activity.user_agent,
        "endpoint": activity.endpoint,
        "status": activity.status,
        "responseTime": activity.response_time,
    });
    let outcome = observe(&state, activity).await;
    Ok((StatusCode::CREATED, Json(json!({ "success": true, "data": { "activity": echo, "analysis": outcome } }))).into_response())
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct AccountQuery {
    account_id: Option<String>,
}

async fn history(State(state): State<AppState>, _user: CurrentUser, Path(user_id): Path<String>, Query(q): Query<AccountQuery>) -> ApiResult {
    let key = format!("{}::{}", clip(q.account_id.as_deref(), 128).unwrap_or_else(|| "default".into()), user_id.chars().take(128).collect::<String>());
    let hub = hub(&state).await;
    let book = hub.book();
    Ok(ok(book.get(&key).map(Profile::summary)))
}

async fn user_stats(State(state): State<AppState>, _user: CurrentUser, Path(user_id): Path<String>, Query(q): Query<AccountQuery>) -> ApiResult {
    let key = format!("{}::{}", clip(q.account_id.as_deref(), 128).unwrap_or_else(|| "default".into()), user_id.chars().take(128).collect::<String>());
    let hub = hub(&state).await;
    let book = hub.book();
    Ok(ok(book.get(&key).map(|p| {
        let s = p.summary();
        json!({
            "requestCount": p.request_count,
            "riskScore": p.risk_score,
            "threatLevel": p.threat_level,
            "failedAttempts": p.failed_attempts,
            "stats": { "responseTime": s["stats"]["responseTime"], "interArrival": s["stats"]["interArrival"] },
        })
    })))
}

