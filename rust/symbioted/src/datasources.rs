use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::stream::{self, StreamExt};
use serde_json::{json, Map, Value};
use symbiote_store::SourceJobRow;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::BroadcastStream;

use crate::api::{done, ok, ok_with, ApiError, ApiResult};
use crate::audit::{self, Actor};
use crate::auth::RequireAdmin;
use crate::bus::topics;
use crate::connparse::{self, join_secret, merge_config, public_config, split_secret, validate, SourceConfig};
use crate::redact::redact_str;
use crate::source_conn::{self, Conn, PollSpec};
use crate::source_detect::{normalize_row, Detector};
use crate::sse;
use crate::state::AppState;

const RESERVED_IDS: &[&str] = &["jobs", "events", "platform", "defaults", "test", "all"];
const MAX_JOBS: usize = 64;

struct Live {
    cfg: SourceConfig,
    status: String,
    error: Option<String>,
    connected_at: Option<String>,
    conn: Option<Conn>,
}

#[derive(Default, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct JobStats {
    processed: u64,
    threats: u64,
    errors: u64,
    last_poll: Option<String>,
    last_error: Option<String>,
}

struct JobCtx {
    job_id: String,
    source_id: String,
    table: String,
    poll_ms: u64,
    spec: Mutex<PollSpec>,
    mapping: Mutex<Map<String, Value>>,
    cursor: Mutex<Option<String>>,
    started: AtomicBool,
    paused: AtomicBool,
    stats: Mutex<JobStats>,
    detector: Mutex<Detector>,
}

struct Job {
    ctx: Arc<JobCtx>,
    task: JoinHandle<()>,
}

#[derive(Default)]
pub struct Registry {
    live: Mutex<HashMap<String, Live>>,
    jobs: Mutex<HashMap<String, Job>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn registry(state: &AppState) -> Arc<Registry> {
    state.ext.get::<Registry>()
}

impl Registry {
    fn conn(&self, id: &str) -> Option<Conn> {
        lock(&self.live).get(id).and_then(|l| l.conn.clone())
    }

    fn job_statuses(&self) -> Vec<Value> {
        let jobs = lock(&self.jobs);
        let mut out: Vec<Value> = jobs.values().map(|job| job_status(&job.ctx)).collect();
        out.sort_by(|a, b| a["jobId"].as_str().cmp(&b["jobId"].as_str()));
        out
    }

    fn stop_job(&self, job_id: &str) -> bool {
        match lock(&self.jobs).remove(job_id) {
            Some(job) => {
                job.task.abort();
                true
            }
            None => false,
        }
    }

    fn stop_all_for(&self, source_id: &str) -> Vec<String> {
        let mut jobs = lock(&self.jobs);
        let ids: Vec<String> = jobs.iter().filter(|(_, j)| j.ctx.source_id == source_id).map(|(k, _)| k.clone()).collect();
        for id in &ids {
            if let Some(job) = jobs.remove(id) {
                job.task.abort();
            }
        }
        ids
    }
}

fn job_status(ctx: &JobCtx) -> Value {
    let stats = lock(&ctx.stats).clone();
    json!({
        "jobId": ctx.job_id,
        "sourceId": ctx.source_id,
        "table": ctx.table,
        "paused": ctx.paused.load(Ordering::Relaxed),
        "pollMs": ctx.poll_ms,
        "processed": stats.processed,
        "threats": stats.threats,
        "errors": stats.errors,
        "lastPoll": stats.last_poll,
        "lastError": stats.last_error,
    })
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/sources", get(list).post(create))
        .route("/api/sources/defaults", get(defaults))
        .route("/api/sources/test", post(test_connection))
        .route("/api/sources/platform", get(platform).put(platform_put))
        .route("/api/sources/platform/test", post(platform_test))
        .route("/api/sources/jobs/all", get(all_jobs))
        .route("/api/sources/jobs/{job_id}", axum::routing::delete(delete_job))
        .route("/api/sources/jobs/{job_id}/{action}", post(job_action))
        .route("/api/sources/events/stream", get(events_stream))
        .route("/api/sources/{id}", get(get_one).patch(update).delete(remove))
        .route("/api/sources/{id}/jobs", get(source_jobs))
        .route("/api/sources/{id}/scan", post(scan))
        .route("/api/sources/{id}/monitor", post(monitor))
        .route("/api/sources/{id}/mapping", post(mapping))
}

fn view(id: &str, label: &str, cfg: &SourceConfig, live: Option<&Live>, scan: Option<&Value>) -> Value {
    let (status, error, connected_at) = match live {
        Some(l) => (l.status.clone(), l.error.clone(), l.connected_at.clone()),
        None => ("disconnected".to_string(), None, None),
    };
    json!({
        "id": id,
        "label": label,
        "type": cfg.kind,
        "status": status,
        "error": error,
        "connectedAt": connected_at,
        "scanResult": scan,
        "config": public_config(cfg),
    })
}

async fn source_view(state: &AppState, id: &str) -> Result<Value, ApiError> {
    let row = state.store.get_data_source(id).await?.ok_or_else(|| ApiError::not_found("Source not found"))?;
    let cfg = join_secret(&row.config, row.secret.as_deref()).ok_or_else(|| ApiError::internal("Stored source is unreadable"))?;
    let reg = registry(state);
    let live = lock(&reg.live);
    Ok(view(&row.id, &row.label, &cfg, live.get(id), row.scan.as_ref()))
}

async fn list(State(state): State<AppState>, RequireAdmin(_): RequireAdmin) -> ApiResult {
    let rows = state.store.list_data_sources().await?;
    let reg = registry(&state);
    let live = lock(&reg.live);
    let items: Vec<Value> = rows
        .iter()
        .filter_map(|row| join_secret(&row.config, row.secret.as_deref()).map(|cfg| view(&row.id, &row.label, &cfg, live.get(&row.id), row.scan.as_ref())))
        .collect();
    Ok(ok(items))
}

async fn get_one(State(state): State<AppState>, RequireAdmin(_): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    Ok(ok(source_view(&state, &id).await?))
}

async fn defaults(RequireAdmin(_): RequireAdmin) -> ApiResult {
    Ok(ok(connparse::defaults()))
}

fn body_object(body: Option<Json<Value>>) -> Value {
    match body {
        Some(Json(Value::Object(map))) => Value::Object(map),
        _ => Value::Object(Map::new()),
    }
}

async fn test_connection(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, body: Option<Json<Value>>) -> ApiResult {
    let cfg = merge_config(&body_object(body));
    validate(&cfg).map_err(ApiError::bad)?;
    let conn = source_conn::connect(&cfg).await.map_err(ApiError::bad)?;
    source_conn::close(conn).await;
    audit::record(&state, Actor::from(&user), "source.test", Some(("data_source", &cfg.id)), json!({"type": cfg.kind, "uri": connparse::display_uri(&cfg)})).await;
    Ok(ok_with(json!({"message": "Connection successful", "data": {"ok": true, "uri": connparse::display_uri(&cfg)}})))
}

async fn connect_and_store(state: &AppState, cfg: SourceConfig) -> Result<Value, ApiError> {
    validate(&cfg).map_err(ApiError::bad)?;
    if RESERVED_IDS.contains(&cfg.id.as_str()) {
        return Err(ApiError::bad("That id is reserved"));
    }
    let conn = source_conn::connect(&cfg).await.map_err(ApiError::bad)?;
    let label = cfg.label.clone().unwrap_or_else(|| cfg.id.clone());
    let (stored, secret) = split_secret(&cfg);
    if let Err(err) = state.store.upsert_data_source(&cfg.id, &label, &cfg.kind, &stored, secret.as_deref()).await {
        source_conn::close(conn).await;
        return Err(err.into());
    }
    let reg = registry(state);
    let previous = lock(&reg.live).insert(
        cfg.id.clone(),
        Live { cfg: cfg.clone(), status: "connected".into(), error: None, connected_at: Some(chrono::Utc::now().to_rfc3339()), conn: Some(conn) },
    );
    if let Some(old) = previous.and_then(|p| p.conn) {
        source_conn::close(old).await;
    }
    state.bus.publish(topics::SOURCE, json!({"kind": "connected", "sourceId": cfg.id}));
    source_view(state, &cfg.id).await
}

async fn create(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, body: Option<Json<Value>>) -> Result<Response, ApiError> {
    let cfg = merge_config(&body_object(body));
    if cfg.id.is_empty() {
        return Err(ApiError::bad("id and type are required"));
    }
    let data = connect_and_store(&state, cfg.clone()).await?;
    audit::record(&state, Actor::from(&user), "source.create", Some(("data_source", &cfg.id)), json!({"type": cfg.kind, "uri": connparse::display_uri(&cfg)})).await;
    Ok((StatusCode::CREATED, ok(data)).into_response())
}

async fn update(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(id): Path<String>, body: Option<Json<Value>>) -> ApiResult {
    let row = state.store.get_data_source(&id).await?.ok_or_else(|| ApiError::not_found("Source not found"))?;
    let existing = join_secret(&row.config, row.secret.as_deref()).ok_or_else(|| ApiError::internal("Stored source is unreadable"))?;
    let mut base = serde_json::to_value(&existing).unwrap_or(Value::Null);
    if let Value::Object(map) = &mut base {
        map.insert("password".into(), json!(existing.password));
        map.insert("connectionString".into(), json!(existing.connection_string));
        map.insert("label".into(), json!(row.label));
        if let Value::Object(patch) = body_object(body) {
            for (key, value) in patch {
                let empty = value.is_null() || value.as_str().is_some_and(str::is_empty);
                if key == "id" || ((key == "password" || key == "connectionString") && empty) {
                    continue;
                }
                if !value.is_null() {
                    map.insert(key, value);
                }
            }
        }
        map.insert("id".into(), json!(id));
    }
    let cfg = merge_config(&base);
    let data = connect_and_store(&state, cfg.clone()).await?;
    audit::record(&state, Actor::from(&user), "source.update", Some(("data_source", &id)), json!({"type": cfg.kind, "uri": connparse::display_uri(&cfg)})).await;
    Ok(ok(data))
}

async fn remove(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    let reg = registry(&state);
    let stopped = reg.stop_all_for(&id);
    let live = lock(&reg.live).remove(&id);
    if let Some(conn) = live.and_then(|l| l.conn) {
        source_conn::close(conn).await;
    }
    let removed = state.store.remove_data_source(&id).await?;
    if !removed && stopped.is_empty() {
        return Err(ApiError::not_found("Source not found"));
    }
    state.bus.publish(topics::SOURCE, json!({"kind": "removed", "sourceId": id}));
    audit::record(&state, Actor::from(&user), "source.delete", Some(("data_source", &id)), json!({"jobsStopped": stopped.len()})).await;
    Ok(done())
}

async fn live_conn(state: &AppState, id: &str) -> Result<Conn, ApiError> {
    let reg = registry(state);
    if let Some(conn) = reg.conn(id) {
        return Ok(conn);
    }
    let row = state.store.get_data_source(id).await?.ok_or_else(|| ApiError::not_found("Source not found"))?;
    let cfg = join_secret(&row.config, row.secret.as_deref()).ok_or_else(|| ApiError::internal("Stored source is unreadable"))?;
    reconnect(state, cfg).await.map_err(|e| ApiError::bad(format!("Source {id} is not connected: {e}")))
}

async fn reconnect(state: &AppState, cfg: SourceConfig) -> Result<Conn, String> {
    let result = source_conn::connect(&cfg).await;
    let reg = registry(state);
    let mut live = lock(&reg.live);
    match result {
        Ok(conn) => {
            live.insert(cfg.id.clone(), Live { cfg, status: "connected".into(), error: None, connected_at: Some(chrono::Utc::now().to_rfc3339()), conn: Some(conn.clone()) });
            Ok(conn)
        }
        Err(err) => {
            live.insert(cfg.id.clone(), Live { cfg, status: "error".into(), error: Some(err.clone()), connected_at: None, conn: None });
            Err(err)
        }
    }
}

async fn scan(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    let conn = live_conn(&state, &id).await?;
    let result = tokio::time::timeout(Duration::from_secs(60), source_conn::scan(&conn))
        .await
        .map_err(|_| ApiError::bad("Scan timed out"))?
        .map_err(ApiError::bad)?;
    state.store.set_data_source_scan(&id, &result).await?;
    audit::record(&state, Actor::from(&user), "source.scan", Some(("data_source", &id)), json!({"tables": result["summary"]["total"]})).await;
    Ok(ok(result))
}

fn find_table<'a>(scan: &'a Value, table: &str) -> Option<&'a Value> {
    scan["tables"].as_array()?.iter().find(|t| t["table"].as_str() == Some(table))
}

fn spec_for(kind: &str, scan: &Value, table: &str, mapping: &Map<String, Value>, batch: i64) -> PollSpec {
    let entry = find_table(scan, table);
    let columns: Vec<(String, String)> = entry
        .and_then(|t| t["columns"].as_array())
        .map(|cols| cols.iter().map(|c| (c["name"].as_str().unwrap_or("").to_string(), c["type"].as_str().unwrap_or("").to_string())).collect())
        .unwrap_or_default();
    let ts_column = mapping.get("timestamp").and_then(Value::as_str).map(str::to_string);
    let ts_type = match kind {
        "mongodb" => "any".to_string(),
        _ => ts_column.as_ref().and_then(|c| columns.iter().find(|(n, _)| n == c)).map(|(_, t)| t.clone()).unwrap_or_default(),
    };
    PollSpec { table: table.to_string(), ts_column, ts_type, columns: columns.into_iter().map(|(n, _)| n).collect(), batch }
}

fn default_poll_ms() -> u64 {
    std::env::var("MONITOR_POLL_MS").ok().and_then(|v| v.parse().ok()).unwrap_or(10_000)
}

async fn start_job(state: &AppState, source_id: &str, kind: &str, scan: &Value, table: &str, mapping: Map<String, Value>, poll_ms: u64, batch: i64, paused: bool, cursor: Option<String>) -> Result<String, ApiError> {
    let job_id = format!("{source_id}::{table}");
    let reg = registry(state);
    reg.stop_job(&job_id);
    if lock(&reg.jobs).len() >= MAX_JOBS {
        return Err(ApiError::bad(format!("At most {MAX_JOBS} monitoring jobs can run at once")));
    }
    let spec = spec_for(kind, scan, table, &mapping, batch);
    if spec.ts_column.is_none() {
        return Err(ApiError::bad(format!("{table} has no timestamp column; set one with POST /api/sources/{source_id}/mapping")));
    }
    if kind != "mongodb" && source_conn::cast_for(kind, &spec.ts_type).is_none() {
        return Err(ApiError::bad(format!("{table}: the timestamp column type '{}' cannot be followed", spec.ts_type)));
    }
    let ctx = Arc::new(JobCtx {
        job_id: job_id.clone(),
        source_id: source_id.to_string(),
        table: table.to_string(),
        poll_ms,
        spec: Mutex::new(spec),
        mapping: Mutex::new(mapping.clone()),
        started: AtomicBool::new(cursor.is_some()),
        cursor: Mutex::new(cursor.clone()),
        paused: AtomicBool::new(paused),
        stats: Mutex::new(JobStats::default()),
        detector: Mutex::new(Detector::default()),
    });
    state
        .store
        .upsert_source_job(&SourceJobRow {
            job_id: job_id.clone(),
            source_id: source_id.to_string(),
            table_name: table.to_string(),
            mapping: Value::Object(mapping),
            poll_ms: poll_ms as i64,
            batch_size: batch,
            paused,
            cursor,
            created_at: String::new(),
        })
        .await?;
    let worker = ctx.clone();
    let task = crate::jobs::every(state, "source-monitor", Duration::from_millis(poll_ms), Duration::from_millis(200), move |state| {
        let ctx = worker.clone();
        async move {
            poll_once(&state, &ctx).await;
            Ok(())
        }
    });
    lock(&reg.jobs).insert(job_id.clone(), Job { ctx, task });
    state.bus.publish(topics::SOURCE, json!({"kind": "job", "jobId": job_id, "state": "started"}));
    Ok(job_id)
}

fn record_error(ctx: &JobCtx, message: &str) {
    let mut stats = lock(&ctx.stats);
    stats.errors += 1;
    stats.last_error = Some(message.chars().take(300).collect());
    stats.last_poll = Some(chrono::Utc::now().to_rfc3339());
}

async fn poll_once(state: &AppState, ctx: &Arc<JobCtx>) {
    if ctx.paused.load(Ordering::Relaxed) {
        return;
    }
    let Some(conn) = registry(state).conn(&ctx.source_id) else {
        record_error(ctx, "source is not connected");
        state.bus.publish(topics::SOURCE, json!({"kind": "error", "jobId": ctx.job_id, "message": "source is not connected"}));
        return;
    };
    let spec = lock(&ctx.spec).clone();
    if !ctx.started.load(Ordering::Relaxed) {
        match source_conn::initial_cursor(&conn, &spec).await {
            Ok(cursor) => {
                *lock(&ctx.cursor) = cursor;
                ctx.started.store(true, Ordering::Relaxed);
            }
            Err(err) => {
                record_error(ctx, &err);
                state.bus.publish(topics::SOURCE, json!({"kind": "error", "jobId": ctx.job_id, "message": err}));
                return;
            }
        }
    }
    let cursor = lock(&ctx.cursor).clone();
    let polled = match tokio::time::timeout(Duration::from_secs(30), source_conn::poll(&conn, &spec, cursor.as_deref())).await {
        Ok(Ok(polled)) => polled,
        Ok(Err(err)) => {
            record_error(ctx, &err);
            state.bus.publish(topics::SOURCE, json!({"kind": "error", "jobId": ctx.job_id, "message": err}));
            return;
        }
        Err(_) => {
            record_error(ctx, "poll timed out");
            return;
        }
    };
    let mapping = lock(&ctx.mapping).clone();
    let mut processed = 0u64;
    let mut threats = 0u64;
    for row in &polled.rows {
        let activity = normalize_row(row, &mapping, &ctx.source_id, &ctx.table);
        let analysis = lock(&ctx.detector).analyze(&activity, Some(&state.intel));
        processed += 1;
        let is_threat = analysis["isThreat"].as_bool().unwrap_or(false);
        if is_threat {
            threats += 1;
            raise_alert(state, ctx, &activity, &analysis).await;
            state.bus.publish(topics::SOURCE, json!({"kind": "threat", "jobId": ctx.job_id, "activity": activity, "analysis": analysis}));
        } else {
            state.bus.publish(topics::SOURCE, json!({"kind": "activity", "jobId": ctx.job_id, "activity": activity, "analysis": analysis}));
        }
    }
    {
        let mut stats = lock(&ctx.stats);
        stats.processed += processed;
        stats.threats += threats;
        stats.last_poll = Some(chrono::Utc::now().to_rfc3339());
    }
    if polled.cursor != cursor {
        *lock(&ctx.cursor) = polled.cursor.clone();
        if let Err(err) = state.store.set_source_job_state(&ctx.job_id, ctx.paused.load(Ordering::Relaxed), polled.cursor.as_deref()).await {
            tracing::warn!("source job cursor not saved: {err}");
        }
    }
}

async fn raise_alert(state: &AppState, ctx: &JobCtx, activity: &Value, analysis: &Value) {
    let Some(top) = analysis["anomalies"].as_array().and_then(|list| {
        list.iter().filter(|a| a["severity"].as_str() != Some("low")).max_by_key(|a| match a["severity"].as_str() {
            Some("critical") => 3,
            Some("high") => 2,
            _ => 1,
        })
    }) else {
        return;
    };
    let kind = top["type"].as_str().unwrap_or("anomaly");
    let severity = top["severity"].as_str().unwrap_or("medium");
    let rule = format!("source.{kind}");
    let message = format!(
        "{} on {}/{}: {} (user {}, ip {})",
        kind.replace('_', " "),
        ctx.source_id,
        ctx.table,
        top["detail"].as_str().unwrap_or(""),
        activity["userId"].as_str().unwrap_or("unknown"),
        activity["ipAddress"].as_str().filter(|s| !s.is_empty()).unwrap_or("-"),
    );
    let service = format!("source:{}", ctx.source_id);
    if let Err(err) = state.store.open_alert(&service, Some(&ctx.table), &rule, severity, &redact_str(&message), None, None).await {
        tracing::warn!("source alert not stored: {err}");
    }
}

async fn monitor(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(id): Path<String>, body: Option<Json<Value>>) -> ApiResult {
    let body = body_object(body);
    let action = body["action"].as_str().unwrap_or("start");
    let reg = registry(&state);
    if action == "stop" {
        let stopped = reg.stop_all_for(&id);
        for job in &stopped {
            state.store.remove_source_job(job).await?;
        }
        audit::record(&state, Actor::from(&user), "source.monitor.stop", Some(("data_source", &id)), json!({"jobs": stopped})).await;
        return Ok(ok_with(json!({"message": "Monitoring stopped"})));
    }
    let row = state.store.get_data_source(&id).await?.ok_or_else(|| ApiError::not_found("Source not found"))?;
    live_conn(&state, &id).await?;
    let scan = row.scan.clone().unwrap_or(Value::Null);
    let scan_configs: Vec<Value> = scan["monitorConfig"].as_array().cloned().unwrap_or_default();
    let configs: Vec<Value> = match body["tables"].as_array().filter(|t| !t.is_empty()) {
        Some(tables) => tables
            .iter()
            .filter_map(|t| {
                let name = t.as_str().or_else(|| t["table"].as_str())?;
                let enabled = t["enabled"].as_bool() != Some(false);
                let from_scan = scan_configs.iter().find(|m| m["table"].as_str() == Some(name)).cloned();
                let mapping = from_scan
                    .as_ref()
                    .map(|m| m["mapping"].clone())
                    .or_else(|| find_table(&scan, name).map(|t| t["mapping"].clone()))
                    .filter(|m| m.is_object())
                    .or_else(|| Some(t["mapping"].clone()).filter(|m| m.is_object()))
                    .unwrap_or_else(|| json!({}));
                Some(json!({"table": name, "mapping": mapping, "enabled": enabled}))
            })
            .collect(),
        None => scan_configs,
    };
    if configs.is_empty() {
        return Err(ApiError::bad("No tables to monitor. Run a schema scan first and enable tables."));
    }
    let poll_ms = body["pollIntervalMs"].as_u64().unwrap_or_else(default_poll_ms).clamp(2_000, 3_600_000);
    let batch = body["batchSize"].as_i64().unwrap_or(100).clamp(1, 1000);
    let mut job_ids = Vec::new();
    let mut errors = Vec::new();
    for cfg in configs.iter().filter(|c| c["enabled"].as_bool() != Some(false)) {
        let table = cfg["table"].as_str().unwrap_or_default();
        if find_table(&scan, table).is_none() {
            errors.push(format!("{table}: unknown table, run a scan first"));
            continue;
        }
        let mapping = cfg["mapping"].as_object().cloned().unwrap_or_default();
        match start_job(&state, &id, &row.kind, &scan, table, mapping, poll_ms, batch, false, None).await {
            Ok(job) => job_ids.push(job),
            Err(err) => errors.push(err.message),
        }
    }
    if job_ids.is_empty() {
        return Err(ApiError::bad(errors.first().cloned().unwrap_or_else(|| "No tables to monitor".into())).with("errors", json!(errors)));
    }
    audit::record(&state, Actor::from(&user), "source.monitor.start", Some(("data_source", &id)), json!({"jobs": job_ids, "pollMs": poll_ms})).await;
    Ok(ok(json!({"jobIds": job_ids, "count": job_ids.len(), "errors": errors})))
}

async fn mapping(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(id): Path<String>, body: Option<Json<Value>>) -> ApiResult {
    let body = body_object(body);
    let (Some(table), Some(patch)) = (body["table"].as_str(), body["mapping"].as_object()) else {
        return Err(ApiError::bad("table and mapping are required"));
    };
    let patch: Map<String, Value> = patch.iter().filter(|(_, v)| v.is_string() || v.is_null()).map(|(k, v)| (k.clone(), v.clone())).collect();
    let job_id = format!("{id}::{table}");
    let reg = registry(&state);
    let running = lock(&reg.jobs).get(&job_id).map(|j| j.ctx.clone());
    let row = state.store.get_data_source(&id).await?.ok_or_else(|| ApiError::not_found("Source not found"))?;
    let mut scan = row.scan.clone().unwrap_or(Value::Null);
    let mut merged = scan["monitorConfig"]
        .as_array()
        .and_then(|list| list.iter().find(|m| m["table"].as_str() == Some(table)))
        .and_then(|m| m["mapping"].as_object().cloned())
        .or_else(|| find_table(&scan, table).and_then(|t| t["mapping"].as_object().cloned()))
        .unwrap_or_default();
    if let Some(ctx) = &running {
        merged = lock(&ctx.mapping).clone();
    }
    for (key, value) in patch {
        if value.is_null() {
            merged.remove(&key);
        } else {
            merged.insert(key, value);
        }
    }
    if let Some(list) = scan["monitorConfig"].as_array_mut() {
        if let Some(entry) = list.iter_mut().find(|m| m["table"].as_str() == Some(table)) {
            entry["mapping"] = Value::Object(merged.clone());
        }
    }
    if scan.is_object() {
        state.store.set_data_source_scan(&id, &scan).await?;
    }
    audit::record(&state, Actor::from(&user), "source.mapping", Some(("data_source", &id)), json!({"table": table, "mapping": merged})).await;
    if let Some(ctx) = running {
        *lock(&ctx.mapping) = merged.clone();
        let spec = spec_for(&row.kind, &scan, table, &merged, lock(&ctx.spec).batch);
        *lock(&ctx.spec) = spec;
        state.store.set_source_job_mapping(&job_id, &Value::Object(merged.clone())).await?;
        return Ok(ok_with(json!({"message": "Mapping updated on running job", "mapping": merged})));
    }
    Ok(ok_with(json!({"message": "Mapping stored", "mapping": merged})))
}

async fn source_jobs(State(state): State<AppState>, RequireAdmin(_): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    let jobs: Vec<Value> = registry(&state).job_statuses().into_iter().filter(|j| j["sourceId"].as_str() == Some(id.as_str())).collect();
    Ok(ok(jobs))
}

async fn all_jobs(State(state): State<AppState>, RequireAdmin(_): RequireAdmin) -> ApiResult {
    Ok(ok(registry(&state).job_statuses()))
}

async fn job_action(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path((job_id, action)): Path<(String, String)>) -> ApiResult {
    let pause = match action.as_str() {
        "pause" => true,
        "resume" => false,
        _ => return Err(ApiError::not_found("Unknown job action")),
    };
    let ctx = lock(&registry(&state).jobs).get(&job_id).map(|j| j.ctx.clone()).ok_or_else(|| ApiError::not_found("Job not found"))?;
    ctx.paused.store(pause, Ordering::Relaxed);
    state.store.set_source_job_state(&job_id, pause, None).await?;
    if !pause {
        let worker = ctx.clone();
        let poller = state.clone();
        crate::jobs::spawn(&state, "source-monitor-resume", async move { poll_once(&poller, &worker).await });
    }
    audit::record(&state, Actor::from(&user), if pause { "source.job.pause" } else { "source.job.resume" }, Some(("source_job", &job_id)), json!({})).await;
    Ok(done())
}

async fn delete_job(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(job_id): Path<String>) -> ApiResult {
    let stopped = registry(&state).stop_job(&job_id);
    let removed = state.store.remove_source_job(&job_id).await?;
    if !stopped && !removed {
        return Err(ApiError::not_found("Job not found"));
    }
    audit::record(&state, Actor::from(&user), "source.job.stop", Some(("source_job", &job_id)), json!({})).await;
    Ok(done())
}

async fn events_stream(State(state): State<AppState>, RequireAdmin(user): RequireAdmin) -> Result<Response, ApiError> {
    let live = BroadcastStream::new(state.bus.subscribe()).filter_map(|item| async move {
        let event = item.ok()?;
        if event.topic != topics::SOURCE {
            return None;
        }
        let kind = event.data["kind"].as_str()?;
        let name = match kind {
            "activity" | "threat" | "error" => kind,
            _ => return None,
        };
        let mut data = event.data.clone();
        if let Value::Object(map) = &mut data {
            map.remove("kind");
        }
        Some(sse::event(name, &data))
    });
    let reg = registry(&state);
    let beats = stream::unfold(reg, |reg| async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let event = sse::event("heartbeat", &json!({"jobs": reg.job_statuses(), "ts": chrono::Utc::now().timestamp_millis()}));
        Some((event, reg))
    });
    sse::from_stream(&state, &user, stream::select(live, beats))
}

fn platform_info(state: &AppState) -> Value {
    let dir = std::path::Path::new(&state.config.data_dir);
    let db = dir.join("symbiote.db");
    let size = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
    let wal = dir.join("symbiote.db-wal");
    let shown = db.canonicalize().unwrap_or(db.clone());
    json!({
        "dialect": "sqlite",
        "storage": shown.to_string_lossy(),
        "sizeBytes": size(&db),
        "walBytes": size(&wal),
        "readOnly": true,
        "connected": db.exists(),
        "message": "Symbiote keeps its own data in an embedded SQLite file. External databases are monitored under Data Sources.",
    })
}

async fn platform(State(state): State<AppState>, RequireAdmin(_): RequireAdmin) -> ApiResult {
    Ok(ok(platform_info(&state)))
}

async fn platform_put(RequireAdmin(_): RequireAdmin) -> ApiResult {
    Err(ApiError::bad("The platform database is the embedded SQLite file and cannot be switched. Use Data Sources to monitor external databases.").with_code("platform_read_only"))
}

async fn platform_test(RequireAdmin(_): RequireAdmin) -> ApiResult {
    Err(ApiError::bad("The platform database is the embedded SQLite file. Use Data Sources to test external connections.").with_code("platform_read_only"))
}

pub fn spawn(state: &AppState) {
    let worker = state.clone();
    crate::jobs::spawn(state, "source-restore", async move {
        if let Err(err) = restore(&worker).await {
            tracing::warn!("data sources not restored: {err}");
        }
    });
    crate::jobs::every(state, "source-reconnect", Duration::from_secs(60), Duration::from_secs(60), |state| async move {
        let broken: Vec<SourceConfig> = {
            let reg = registry(&state);
            let live = lock(&reg.live);
            live.values().filter(|l| l.conn.is_none()).map(|l| l.cfg.clone()).collect()
        };
        for cfg in broken {
            let id = cfg.id.clone();
            if reconnect(&state, cfg).await.is_ok() {
                tracing::info!("data source {id} reconnected");
            }
        }
        Ok(())
    });
}

async fn restore(state: &AppState) -> anyhow::Result<()> {
    let rows = state.store.list_data_sources().await?;
    let jobs = state.store.list_source_jobs().await?;
    for row in rows {
        let Some(cfg) = join_secret(&row.config, row.secret.as_deref()) else { continue };
        if let Err(err) = reconnect(state, cfg).await {
            tracing::warn!("data source {} unavailable: {}", row.id, redact_str(&err));
        }
        let scan = row.scan.clone().unwrap_or(Value::Null);
        for job in jobs.iter().filter(|j| j.source_id == row.id) {
            let mapping = job.mapping.as_object().cloned().unwrap_or_default();
            if let Err(err) = start_job(state, &row.id, &row.kind, &scan, &job.table_name, mapping, job.poll_ms.max(2000) as u64, job.batch_size, job.paused, job.cursor.clone()).await {
                tracing::warn!("source job {} not restored: {}", job.job_id, err.message);
            }
        }
    }
    Ok(())
}
