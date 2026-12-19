use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::{self, StreamExt};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use symbiote_store::{LogFilter, LoggedRequest};
use tokio_stream::wrappers::BroadcastStream;

use crate::ai_engine::{self, AiRequest};
use crate::api::{ok, ok_with, ApiError, ApiResult};
use crate::audit::{self, Actor};
use crate::auth::{CurrentUser, WriterFor};
use crate::bus::topics;
use crate::sse;
use crate::state::AppState;

const LOGGER_CLEARED: &str = "logger.cleared_seq";
const ROUTES_CLEARED: &str = "routes.cleared_seq";
const ANALYZE_CODES: &[i64] = &[400, 401, 403, 404, 429, 500];

#[derive(Default)]
struct Analyzer {
    watermark: AtomicI64,
    started: AtomicBool,
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/logger/logs", get(logs).delete(clear_logs))
        .route("/api/logger/logs/stats", get(log_stats))
        .route("/api/logger/logs/live", get(live))
        .route("/api/logger/logs/analyze-batch", post(analyze_batch))
        .route("/api/logger/logs/{id}", get(log_one))
        .route("/api/logger/logs/{id}/analyze", post(analyze_one))
        .route("/api/routes/stats", get(route_stats))
        .route("/api/routes/logs", get(route_logs).delete(clear_route_logs))
        .route("/api/routes/logs/{id}", get(route_log_one))
        .route("/api/routes/routes", get(route_table))
}

async fn watermark(state: &AppState, key: &str) -> i64 {
    state.store.setting_or(key, 0i64).await.unwrap_or(0)
}

fn suspicious(event: &symbiote_store::EventRow) -> bool {
    let status = event.status.unwrap_or(0);
    if ANALYZE_CODES.contains(&status) || event.blocked || event.risk_score > 0 || event.failure {
        return true;
    }
    if (event.path.contains("admin") || event.path.contains("api")) && status >= 400 {
        return true;
    }
    let text = format!("{} {}", event.path, event.query.as_deref().unwrap_or("")).to_lowercase();
    ["union", "select", "script", "exec", "../"].iter().any(|needle| text.contains(needle))
}

fn ai_status(entry: &LoggedRequest, live_ai: bool) -> &'static str {
    match entry.ai_status.as_deref() {
        Some("complete") => "complete",
        Some("failed") => "failed",
        _ if live_ai && suspicious(&entry.event) => "queued",
        _ => "skipped",
    }
}

fn logger_json(state: &AppState, entry: &LoggedRequest, live_ai: bool) -> Value {
    let e = &entry.event;
    let ip = e.src_ip.clone().unwrap_or_default();
    let geo = ip.parse().ok().map(|addr| state.intel.lookup(addr));
    json!({
        "id": e.id,
        "seq": entry.seq,
        "timestamp": e.occurred_at,
        "method": e.method,
        "path": e.path,
        "query": safe_query(e.query.as_deref()),
        "ip": ip,
        "geo": geo.map(|g| json!({"lat": g.lat, "lon": g.lon, "city": g.city, "country": g.country, "region": Value::Null, "private": g.private})),
        "userAgent": e.user_agent,
        "statusCode": e.status,
        "responseTime": Value::Null,
        "requestBody": Value::Null,
        "service": e.service,
        "rule": e.rule,
        "riskScore": e.risk_score,
        "blocked": e.blocked,
        "mark": e.mark,
        "aiAnalysis": if entry.ai_status.is_some() { entry.analysis.clone() } else { None },
        "aiStatus": ai_status(entry, live_ai),
    })
}

fn threat_level(score: i64) -> &'static str {
    match score {
        s if s >= 90 => "critical",
        s if s >= 70 => "high",
        s if s >= 40 => "medium",
        s if s > 0 => "low",
        _ => "none",
    }
}

fn parse_query(query: Option<&str>) -> Value {
    let mut map = Map::new();
    if let Some(q) = query {
        for (key, value) in url::form_urlencoded::parse(q.as_bytes()).take(50) {
            map.insert(key.into_owned(), Value::String(crate::redact::redact_str(&value)));
        }
    }
    crate::redact::redact(&Value::Object(map))
}

fn safe_query(query: Option<&str>) -> Option<String> {
    let parsed = parse_query(query);
    let map = parsed.as_object()?;
    if map.is_empty() {
        return None;
    }
    let mut out = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in map {
        out.append_pair(key, value.as_str().unwrap_or_default());
    }
    Some(out.finish())
}

fn route_json(entry: &LoggedRequest) -> Value {
    let e = &entry.event;
    let full = match safe_query(e.query.as_deref()) {
        Some(q) => format!("{}?{}", e.path, q),
        None => e.path.clone(),
    };
    json!({
        "id": e.id,
        "timestamp": e.occurred_at,
        "method": e.method,
        "path": e.path,
        "fullUrl": full,
        "ip": e.src_ip.clone().unwrap_or_else(|| "unknown".into()),
        "userAgent": e.user_agent.clone().unwrap_or_else(|| "unknown".into()),
        "query": parse_query(e.query.as_deref()),
        "params": {},
        "body": Value::Null,
        "statusCode": e.status,
        "riskScore": e.risk_score,
        "threatLevel": threat_level(e.risk_score),
        "blocked": e.blocked,
        "anomalies": e.rule.iter().collect::<Vec<_>>(),
        "service": e.service,
        "mark": e.mark,
        "clientDNA": "unknown",
    })
}

async fn live_ai_enabled(state: &AppState) -> bool {
    ai_engine::settings(state).await["liveLogAnalysis"].as_bool().unwrap_or(false) && ai_engine::is_configured(state).await
}

#[derive(Deserialize, Default)]
struct LogsQuery {
    limit: Option<i64>,
    method: Option<String>,
    path: Option<String>,
    #[serde(rename = "statusCode")]
    status_code: Option<String>,
    #[serde(rename = "aiOnly")]
    ai_only: Option<String>,
    risk: Option<String>,
}

async fn logs(State(state): State<AppState>, WriterFor(_): WriterFor, Query(q): Query<LogsQuery>) -> ApiResult {
    let filter = LogFilter {
        after_seq: watermark(&state, LOGGER_CLEARED).await,
        method: q.method,
        path: q.path,
        status: q.status_code.and_then(|s| s.trim().parse().ok()),
        ai_only: q.ai_only.as_deref() == Some("true"),
        ai_risk: q.risk,
        limit: q.limit.unwrap_or(50).clamp(1, 500),
        ..Default::default()
    };
    let (rows, _) = state.store.request_log(&filter).await?;
    let live = live_ai_enabled(&state).await;
    let data: Vec<Value> = rows.iter().map(|r| logger_json(&state, r, live)).collect();
    Ok(ok_with(json!({"count": data.len(), "data": data})))
}

async fn log_one(State(state): State<AppState>, WriterFor(_): WriterFor, Path(id): Path<String>) -> ApiResult {
    let entry = state.store.request_log_entry(&id).await?.ok_or_else(|| ApiError::not_found("Log not found"))?;
    let live = live_ai_enabled(&state).await;
    Ok(ok(logger_json(&state, &entry, live)))
}

async fn log_stats(State(state): State<AppState>, WriterFor(_): WriterFor) -> ApiResult {
    let filter = LogFilter { after_seq: watermark(&state, LOGGER_CLEARED).await, limit: 1000, ..Default::default() };
    let (rows, _) = state.store.request_log(&filter).await?;
    let mut by_method = Map::new();
    let mut by_status = Map::new();
    let mut by_risk = Map::new();
    let mut with_ai = 0;
    for row in &rows {
        let bump = |map: &mut Map<String, Value>, key: String| {
            let n = map.get(&key).and_then(Value::as_i64).unwrap_or(0) + 1;
            map.insert(key, json!(n));
        };
        bump(&mut by_method, row.event.method.clone());
        bump(&mut by_status, format!("{}xx", row.event.status.unwrap_or(0) / 100));
        if row.ai_status.as_deref() == Some("complete") {
            with_ai += 1;
            if let Some(level) = row.analysis.as_ref().and_then(|a| a["riskLevel"].as_str()) {
                bump(&mut by_risk, level.to_string());
            }
        }
    }
    Ok(ok(json!({
        "total": rows.len(),
        "withAi": with_ai,
        "byMethod": by_method,
        "byStatusCode": by_status,
        "byAiRisk": by_risk,
        "averageResponseTime": 0,
    })))
}

async fn clear_logs(State(state): State<AppState>, WriterFor(user): WriterFor) -> ApiResult {
    let head = state.store.request_log_head().await?;
    state.store.set_setting_json(LOGGER_CLEARED, &head).await?;
    state.store.clear_log_analyses().await?;
    audit::record(&state, Actor::from(&user), "logger.clear", None, json!({"upTo": head})).await;
    Ok(ok_with(json!({"message": "Logs cleared"})))
}

async fn live(State(state): State<AppState>, WriterFor(user): WriterFor) -> Result<Response, ApiError> {
    let after = watermark(&state, LOGGER_CLEARED).await;
    let filter = LogFilter { after_seq: after, limit: 30, ..Default::default() };
    let (rows, _) = state.store.request_log(&filter).await?;
    let live_ai = live_ai_enabled(&state).await;
    let head = rows.first().map(|r| r.seq).unwrap_or(after).max(state.store.request_log_head().await.unwrap_or(0));
    let init = sse::message(&json!({"type": "init", "logs": rows.iter().map(|r| logger_json(&state, r, live_ai)).collect::<Vec<_>>()}));
    let poller = state.clone();
    let ticks = stream::unfold((head, poller), move |(cursor, state)| async move {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let rows = state.store.request_log_after(cursor, 100).await.unwrap_or_default();
        let next = rows.last().map(|r| r.seq).unwrap_or(cursor);
        let events: Vec<_> = rows.iter().map(|r| sse::message(&json!({"type": "log", "log": logger_json(&state, r, live_ai)}))).collect();
        Some((stream::iter(events), (next, state)))
    })
    .flatten();
    let ai = BroadcastStream::new(state.bus.subscribe()).filter_map(|item| async move {
        let event = item.ok()?;
        (event.topic == topics::LOG && event.data["type"] == "ai").then(|| sse::message(&event.data))
    });
    sse::from_stream(&state, &user, stream::iter(vec![init]).chain(stream::select(ticks, ai)))
}

fn log_prompt(e: &symbiote_store::EventRow) -> String {
    format!(
        "Analyze this HTTP request log entry for a SOC analyst.\n\nMETHOD: {}\nPATH: {}\nQUERY: {}\nSTATUS: {}\nIP: {}\nUSER AGENT: {}\nDETECTION RULE: {}\nRISK SCORE: {}\nBLOCKED: {}\n\nRespond in JSON:\n{{\n  \"summary\": \"2-3 sentence assessment\",\n  \"riskLevel\": \"none|low|medium|high|critical\",\n  \"threatTypes\": [\"type1\"],\n  \"mitreTechniques\": [\"Txxxx\"],\n  \"recommendedActions\": [\"action1\"],\n  \"falsePositiveLikelihood\": \"low|medium|high\"\n}}",
        e.method,
        e.path,
        safe_query(e.query.as_deref()).unwrap_or_else(|| "none".into()).chars().take(500).collect::<String>(),
        e.status.map(|s| s.to_string()).unwrap_or_else(|| "unknown".into()),
        e.src_ip.as_deref().unwrap_or("unknown"),
        e.user_agent.as_deref().unwrap_or("unknown").chars().take(300).collect::<String>(),
        e.rule.as_deref().unwrap_or("none"),
        e.risk_score,
        e.blocked,
    )
}

pub fn parse_analysis(text: &str) -> Value {
    let parsed = match (text.find('{'), text.rfind('}')) {
        (Some(start), Some(end)) if end > start => serde_json::from_str::<Value>(&text[start..=end]).ok().filter(Value::is_object),
        _ => None,
    };
    let mut value = parsed.unwrap_or_else(|| json!({"summary": text.trim(), "riskLevel": "medium", "recommendedActions": []}));
    if let Some(level) = value["riskLevel"].as_str().map(str::to_ascii_lowercase) {
        let level = if ["none", "low", "medium", "high", "critical"].contains(&level.as_str()) { level } else { "medium".into() };
        value["riskLevel"] = json!(level);
    } else {
        value["riskLevel"] = json!("medium");
    }
    value
}

async fn analyze_entry(state: &AppState, entry: &LoggedRequest, provider: Option<String>, user: Option<String>) -> Result<Value, ApiError> {
    let reply = ai_engine::complete(
        state,
        AiRequest { system: None, prompt: log_prompt(&entry.event), max_tokens: Some(1024), json: true, provider_id: provider, user_id: user },
    )
    .await?;
    let mut analysis = parse_analysis(&reply.text);
    analysis["aiPowered"] = json!(true);
    analysis["provider"] = json!(reply.provider);
    analysis["model"] = json!(reply.model);
    analysis["analyzedAt"] = json!(chrono::Utc::now().to_rfc3339());
    state.store.set_log_analysis(&entry.event.id, "complete", &analysis).await?;
    Ok(analysis)
}

#[derive(Deserialize, Default)]
struct AnalyzeQuery {
    stream: Option<String>,
}

fn provider_of(body: &Option<Json<Value>>) -> Option<String> {
    body.as_ref().and_then(|Json(b)| b["providerId"].as_str()).filter(|s| !s.is_empty()).map(str::to_string)
}

async fn analyze_one(State(state): State<AppState>, WriterFor(user): WriterFor, Path(id): Path<String>, Query(q): Query<AnalyzeQuery>, body: Option<Json<Value>>) -> Result<Response, ApiError> {
    let entry = state.store.request_log_entry(&id).await?.ok_or_else(|| ApiError::not_found("Log not found"))?;
    let provider = provider_of(&body);
    if q.stream.as_deref() == Some("true") {
        return Ok(stream_analysis(state, &entry, provider, user.id().to_string()));
    }
    let analysis = analyze_entry(&state, &entry, provider, Some(user.id().to_string())).await?;
    let log = logger_json(&state, &LoggedRequest { ai_status: Some("complete".into()), analysis: Some(analysis.clone()), ..entry }, true);
    state.bus.publish(topics::LOG, json!({"type": "ai", "logId": id, "analysis": analysis, "log": log}));
    Ok(ok(analysis).into_response())
}

fn stream_analysis(state: AppState, entry: &LoggedRequest, provider: Option<String>, user: String) -> Response {
    let e = &entry.event;
    let prompt = format!(
        "Analyze this HTTP log briefly for SOC triage:\n{} {}{} -> {} from {} (rule {}, risk {}, blocked {})\n\nGive: 1) Risk level 2) What happened 3) Recommended actions",
        e.method,
        e.path,
        safe_query(e.query.as_deref()).map(|q| format!("?{}", q.chars().take(300).collect::<String>())).unwrap_or_default(),
        e.status.map(|s| s.to_string()).unwrap_or_else(|| "?".into()),
        e.src_ip.as_deref().unwrap_or("unknown"),
        e.rule.as_deref().unwrap_or("none"),
        e.risk_score,
        e.blocked,
    );
    let request = AiRequest { system: None, prompt, max_tokens: Some(800), json: false, provider_id: provider, user_id: Some(user) };
    let frame = |value: Value| Ok::<_, std::convert::Infallible>(format!("data: {value}\n\n"));
    let chunks = ai_engine::stream(state, request).map(move |item| match item {
        Ok(chunk) => frame(json!({"type": "chunk", "chunk": chunk})),
        Err(err) => frame(json!({"type": "error", "error": err.message})),
    });
    let body = chunks.chain(stream::once(async move { frame(json!({"type": "done"})) }));
    let mut response = Body::from_stream(body).into_response();
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}

async fn analyze_batch(State(state): State<AppState>, WriterFor(user): WriterFor, body: Option<Json<Value>>) -> ApiResult {
    let provider = provider_of(&body);
    let limit = body.as_ref().and_then(|Json(b)| b["limit"].as_i64()).unwrap_or(10).clamp(1, 25);
    let filter = LogFilter { after_seq: watermark(&state, LOGGER_CLEARED).await, limit, ..Default::default() };
    let (rows, _) = state.store.request_log(&filter).await?;
    let mut results = Vec::new();
    for entry in rows.into_iter().filter(|r| r.ai_status.as_deref() != Some("complete")) {
        match analyze_entry(&state, &entry, provider.clone(), Some(user.id().to_string())).await {
            Ok(analysis) => {
                let log = logger_json(&state, &LoggedRequest { ai_status: Some("complete".into()), analysis: Some(analysis.clone()), ..entry.clone() }, true);
                state.bus.publish(topics::LOG, json!({"type": "ai", "logId": entry.event.id, "analysis": analysis, "log": log}));
                results.push(json!({"logId": entry.event.id, "analysis": analysis}));
            }
            Err(err) if results.is_empty() && err.status.as_u16() == 503 => return Err(err),
            Err(err) => results.push(json!({"logId": entry.event.id, "error": err.message})),
        }
    }
    audit::record(&state, Actor::from(&user), "logger.analyze_batch", None, json!({"count": results.len()})).await;
    Ok(ok(results))
}

pub fn spawn(state: &AppState) {
    crate::jobs::every(state, "log-ai", Duration::from_secs(10), Duration::from_secs(15), |state| async move {
        analyze_pending(&state).await;
        Ok(())
    });
}

async fn analyze_pending(state: &AppState) {
    let analyzer = state.ext.get::<Analyzer>();
    if !analyzer.started.swap(true, Ordering::Relaxed) {
        analyzer.watermark.store(state.store.request_log_head().await.unwrap_or(0), Ordering::Relaxed);
        return;
    }
    if !live_ai_enabled(state).await {
        analyzer.watermark.store(state.store.request_log_head().await.unwrap_or(0), Ordering::Relaxed);
        return;
    }
    let from = analyzer.watermark.load(Ordering::Relaxed);
    let rows = state.store.request_log_after(from, 200).await.unwrap_or_default();
    let mut mark = rows.last().map(|r| r.seq).unwrap_or(from);
    let mut done = 0;
    for entry in rows.iter().filter(|r| r.ai_status.is_none() && suspicious(&r.event)) {
        if done >= 3 {
            mark = entry.seq - 1;
            break;
        }
        match analyze_entry(state, entry, None, None).await {
            Ok(analysis) => {
                let log = logger_json(state, &LoggedRequest { ai_status: Some("complete".into()), analysis: Some(analysis.clone()), ..entry.clone() }, true);
                state.bus.publish(topics::LOG, json!({"type": "ai", "logId": entry.event.id, "analysis": analysis, "log": log}));
            }
            Err(err) if err.status.as_u16() == 503 || err.status.as_u16() == 429 => {
                mark = entry.seq - 1;
                break;
            }
            Err(err) => {
                let failed = json!({"summary": "AI unavailable", "riskLevel": "none", "error": err.message, "aiPowered": false});
                let _ = state.store.set_log_analysis(&entry.event.id, "failed", &failed).await;
            }
        }
        done += 1;
    }
    analyzer.watermark.store(mark.max(from), Ordering::Relaxed);
}

#[derive(Deserialize, Default)]
struct RouteQuery {
    method: Option<String>,
    path: Option<String>,
    ip: Option<String>,
    blocked: Option<String>,
    #[serde(rename = "minRiskScore")]
    min_risk: Option<i64>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn route_logs(State(state): State<AppState>, user: CurrentUser, Query(q): Query<RouteQuery>) -> ApiResult {
    let _ = user;
    let filter = LogFilter {
        after_seq: watermark(&state, ROUTES_CLEARED).await,
        method: q.method,
        path: q.path,
        ip: q.ip,
        blocked: match q.blocked.as_deref() {
            Some("true") => Some(true),
            Some("false") => Some(false),
            _ => None,
        },
        min_risk: q.min_risk,
        limit: q.limit.unwrap_or(100).clamp(1, 1000),
        offset: q.offset.unwrap_or(0).max(0),
        ..Default::default()
    };
    let (rows, total) = state.store.request_log(&filter).await?;
    Ok(ok_with(json!({"total": total, "logs": rows.iter().map(route_json).collect::<Vec<_>>()})))
}

async fn route_log_one(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<String>) -> ApiResult {
    let entry = state.store.request_log_entry(&id).await?.ok_or_else(|| ApiError::not_found("Log not found"))?;
    let mut log = route_json(&entry);
    log["detail"] = state.store.request_detail(&id).await?.unwrap_or(Value::Null);
    Ok(ok_with(json!({"log": log})))
}

async fn route_stats(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let totals = state.store.route_totals(watermark(&state, ROUTES_CLEARED).await).await?;
    let methods: Map<String, Value> = totals.methods.iter().map(|(m, n)| (m.clone(), json!(n))).collect();
    Ok(ok_with(json!({"stats": {
        "totalRequests": totals.total,
        "blockedRequests": totals.blocked,
        "highRiskRequests": totals.high_risk,
        "uniqueIPs": totals.unique_ips,
        "uniquePaths": totals.unique_paths,
        "methodCounts": methods,
        "registeredRoutes": totals.routes,
    }})))
}

async fn route_table(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let routes = state.store.route_counts(watermark(&state, ROUTES_CLEARED).await, 500).await?;
    let items: Vec<Value> = routes
        .iter()
        .map(|r| json!({"method": r.method, "path": r.path, "registeredAt": r.first_seen, "requestCount": r.requests, "lastRequest": r.last_seen}))
        .collect();
    Ok(ok_with(json!({"total": items.len(), "routes": items})))
}

async fn clear_route_logs(State(state): State<AppState>, WriterFor(user): WriterFor) -> ApiResult {
    let head = state.store.request_log_head().await?;
    state.store.set_setting_json(ROUTES_CLEARED, &head).await?;
    audit::record(&state, Actor::from(&user), "routes.clear", None, json!({"upTo": head})).await;
    Ok(ok_with(json!({"message": "Logs cleared"})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(path: &str, status: i64) -> symbiote_store::EventRow {
        symbiote_store::EventRow {
            id: "e".into(),
            service: "demo".into(),
            method: "GET".into(),
            path: path.into(),
            query: None,
            status: Some(status),
            src_ip: None,
            user_agent: None,
            body_hash: None,
            rule: None,
            risk_score: 0,
            blocked: false,
            failure: false,
            mark: "ok".into(),
            occurred_at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn picks_suspicious_requests_for_live_analysis() {
        assert!(!suspicious(&event("/home", 200)));
        assert!(suspicious(&event("/home", 404)));
        assert!(suspicious(&event("/api/orders", 409)));
        assert!(suspicious(&event("/files/../../etc/passwd", 200)));
    }

    #[test]
    fn parses_model_replies() {
        let a = parse_analysis("Sure:\n```json\n{\"summary\":\"probe\",\"riskLevel\":\"HIGH\"}\n```");
        assert_eq!(a["summary"], "probe");
        assert_eq!(a["riskLevel"], "high");
        let b = parse_analysis("no json here");
        assert_eq!(b["riskLevel"], "medium");
        assert_eq!(b["summary"], "no json here");
        assert_eq!(parse_analysis("{\"riskLevel\":\"weird\"}")["riskLevel"], "medium");
    }

    #[test]
    fn route_entries_redact_query_secrets() {
        let mut e = event("/login", 200);
        e.query = Some("user=bob&password=hunter2&next=/".into());
        let entry = LoggedRequest { seq: 1, event: e, ai_status: None, analysis: None };
        let json = route_json(&entry);
        assert_eq!(json["query"]["password"], crate::redact::MASK);
        assert_eq!(json["query"]["user"], "bob");
        assert_eq!(json["threatLevel"], "none");
        assert!(!json["fullUrl"].as_str().unwrap_or("hunter2").contains("hunter2"));
    }
}
