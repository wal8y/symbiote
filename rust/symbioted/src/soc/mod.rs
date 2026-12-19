mod center;
pub mod engine;
pub mod map;
mod misc;
pub mod prefs;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use symbiote_store::{IncidentRow, SocAlert, SocAlertQuery};

use crate::api::{ok, ok_items, ApiError, ApiResult};
use crate::audit::{record, Actor};
use crate::auth::{AuthVia, CurrentUser, WriterFor};
use crate::state::AppState;
use engine::StatusChange;

pub use engine::spawn;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/alerts/stats", get(alert_stats))
        .route("/api/alerts/{id}", get(alert_detail).patch(alert_patch))
        .route("/api/alerts/{id}/acknowledge", post(alert_ack))
        .route("/api/alerts/{id}/resolve", post(alert_resolve))
        .route("/api/suppressions", get(suppressions))
        .route("/api/suppressions/{id}", delete(drop_suppression))
        .route("/api/incidents", get(incidents).post(create_incident))
        .route("/api/incidents/stats", get(incident_stats))
        .route("/api/incidents/{id}", get(incident_detail).patch(patch_incident))
        .route("/api/incidents/{id}/alerts", post(incident_link))
        .merge(center::routes())
        .merge(misc::routes())
        .merge(prefs::routes())
}

fn opt<T: serde::Serialize>(value: &Option<T>) -> Value {
    value.as_ref().map(|v| json!(v)).unwrap_or(Value::Null)
}

pub fn alert_json(alert: &SocAlert) -> Value {
    let mapped = (alert.title.is_none()).then(|| engine::mapped_for(alert));
    let mut view = alert.clone();
    if let Some(m) = &mapped {
        view.title = Some(m.title.clone());
        view.description = Some(m.description.clone());
        view.category = Some(m.category.to_string());
        view.soc_severity = Some(m.severity.to_string());
        view.tactics = m.tactics.clone();
        view.techniques = m.techniques.clone();
        view.risk_score = Some(m.risk);
        view.ip = m.ip.clone();
        view.tags = m.tags.clone();
        view.details = map::details_for(alert, m);
    }
    let status = view.soc_status.clone().unwrap_or_else(|| map::initial_status(&alert.status).to_string());
    json!({
        "id": view.id,
        "title": view.title,
        "description": view.description,
        "severity": view.soc_severity.clone().unwrap_or_else(|| map::norm_severity(&alert.severity).to_string()),
        "status": status,
        "source": view.source.clone().unwrap_or_else(|| "external_monitor".into()),
        "service": view.service,
        "profileKey": format!("core:{}", view.id),
        "ipAddress": view.ip,
        "userId": Value::Null,
        "accountId": Value::Null,
        "anomalyTypes": [view.rule],
        "mitreTactics": view.tactics,
        "mitreTechniques": view.techniques,
        "riskScore": view.risk_score.unwrap_or(0),
        "rawActivity": view.details,
        "aiExplanation": Value::Null,
        "tags": view.tags,
        "assignedTo": opt(&view.assignee),
        "incidentId": opt(&view.incident_id),
        "detectedAt": view.created_at,
        "acknowledgedAt": opt(&view.acknowledged_at),
        "resolvedAt": opt(&view.resolved_at),
        "resolutionNotes": opt(&view.resolution_notes),
        "category": view.category,
        "rule": view.rule,
        "path": view.path,
        "message": view.message,
        "nativeStatus": view.status,
        "createdAt": view.created_at,
        "updatedAt": view.updated_at,
    })
}

pub fn incident_json(row: &IncidentRow, alerts: &[SocAlert]) -> Value {
    let mut out = json!({
        "id": row.id,
        "title": row.title,
        "summary": row.summary,
        "severity": row.severity,
        "status": row.status,
        "priority": row.priority,
        "assignedTo": row.assignee,
        "mitreTactics": row.tactics,
        "tags": row.tags,
        "timeline": row.timeline,
        "alertCount": row.alert_count,
        "closedAt": row.closed_at,
        "createdAt": row.created_at,
        "updatedAt": row.updated_at,
        "key": row.key,
        "kind": row.kind,
        "createdBy": row.created_by,
        "alerts": alerts.iter().map(alert_json).collect::<Vec<_>>(),
    });
    if row.tags.iter().any(|t| t == "symbiote-core") {
        let lead = alerts.iter().find(|a| a.details.get("arcade").is_some()).or_else(|| alerts.first());
        let arcade = row.context.get("arcade").cloned().or_else(|| lead.and_then(|a| a.details.get("arcade").cloned())).unwrap_or(Value::Null);
        out["core"] = json!({
            "key": row.key,
            "kind": row.kind,
            "ip": lead.and_then(|a| a.ip.clone()),
            "alertId": lead.map(|a| a.id.clone()),
            "coreAlertId": lead.map(|a| a.id.clone()),
            "rule": lead.map(|a| a.rule.clone()),
            "arcade": arcade,
        });
    }
    out
}

#[derive(Deserialize, Default)]
pub struct AlertListQuery {
    status: Option<String>,
    severity: Option<String>,
    q: Option<String>,
    ip: Option<String>,
    #[serde(rename = "incidentId")]
    incident_id: Option<String>,
    since: Option<String>,
    until: Option<String>,
    service: Option<String>,
    rule: Option<String>,
    limit: Option<String>,
    offset: Option<String>,
    view: Option<String>,
}

pub fn iso(value: &Option<String>) -> Option<String> {
    let text = value.as_deref()?.trim();
    if text.is_empty() {
        return None;
    }
    if let Ok(t) = chrono::DateTime::parse_from_rfc3339(text) {
        return Some(t.with_timezone(&chrono::Utc).to_rfc3339());
    }
    if let Ok(d) = chrono::NaiveDate::parse_from_str(text, "%Y-%m-%d") {
        return d.and_hms_opt(0, 0, 0).map(|t| t.and_utc().to_rfc3339());
    }
    Some(text.chars().take(40).collect())
}

fn number(value: &Option<String>, fallback: i64) -> i64 {
    value.as_deref().and_then(|v| v.trim().parse().ok()).unwrap_or(fallback)
}

pub async fn alerts_entry(state: AppState, headers: HeaderMap, query: AlertListQuery) -> Response {
    let user = match crate::auth::resolve(&state, &headers, None).await {
        Ok(Some(user)) => user,
        Ok(None) => return ApiError::unauthorized().into_response(),
        Err(err) => return err.into_response(),
    };
    if matches!(user.via, AuthVia::Bearer) && query.view.as_deref() != Some("soc") {
        return match symbiote_mcp::list_alerts(&state.store, &user.user).await {
            Ok(rows) => Json(json!(rows)).into_response(),
            Err(err) => ApiError::from(err).into_response(),
        };
    }
    match soc_list(&state, &query).await {
        Ok(body) => body.into_response(),
        Err(err) => err.into_response(),
    }
}

async fn soc_list(state: &AppState, query: &AlertListQuery) -> ApiResult {
    engine::sync(state).await;
    let filter = SocAlertQuery {
        status: query.status.clone(),
        severity: query.severity.clone(),
        q: query.q.clone().map(|q| q.chars().take(200).collect()),
        ip: query.ip.clone(),
        incident_id: query.incident_id.clone(),
        since: iso(&query.since),
        until: iso(&query.until),
        service: query.service.clone(),
        rule: query.rule.clone(),
        limit: number(&query.limit, 50).clamp(1, 500),
        offset: number(&query.offset, 0).max(0),
        ..SocAlertQuery::default()
    };
    let (rows, total) = state.store.soc_alerts(&filter).await?;
    Ok(ok_items(rows.iter().map(alert_json).collect(), total))
}

async fn alert_stats(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    engine::sync(&state).await;
    let counts = state.store.soc_alert_counts().await?;
    Ok(ok(json!({"total": counts.total, "byStatus": counts.by_status, "bySeverity": counts.by_severity})))
}

async fn alert_detail(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<String>) -> ApiResult {
    engine::sync(&state).await;
    let alert = state.store.soc_alert(&id).await.map_err(|_| ApiError::not_found("Alert not found"))?;
    let mut body = alert_json(&alert);
    if let Some(incident_id) = &alert.incident_id {
        if let Ok(row) = state.store.incident(incident_id).await {
            body["incident"] = json!({"id": row.id, "title": row.title, "status": row.status, "severity": row.severity});
        }
    }
    Ok(ok(body))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PatchAlert {
    status: Option<String>,
    resolution_notes: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    assigned_to: Option<Option<String>>,
}

fn nullable<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<Option<String>>, D::Error> {
    Ok(Some(Option::<String>::deserialize(de)?))
}

async fn change(state: &AppState, user: &CurrentUser, id: &str, change: StatusChange<'_>) -> ApiResult {
    match engine::set_status(state, Actor::from(user), id, change).await {
        Ok(alert) => Ok(ok(alert_json(&alert))),
        Err(symbiote_store::StoreError::NotFound) => Err(ApiError::not_found("Alert not found")),
        Err(err) => Err(err.into()),
    }
}

async fn alert_patch(State(state): State<AppState>, WriterFor(user): WriterFor, Path(id): Path<String>, Json(body): Json<PatchAlert>) -> ApiResult {
    let current = state.store.soc_alert(&id).await.map_err(|_| ApiError::not_found("Alert not found"))?;
    let status = match body.status.as_deref() {
        Some(s) if map::ALERT_STATUSES.contains(&s) => s.to_string(),
        Some(_) => return Err(ApiError::bad("status must be one of new, acknowledged, investigating, escalated, resolved, false_positive")),
        None => current.soc_status.clone().unwrap_or_else(|| map::initial_status(&current.status).to_string()),
    };
    change(&state, &user, &id, StatusChange { status: &status, notes: body.resolution_notes, assignee: body.assigned_to }).await
}

async fn alert_ack(State(state): State<AppState>, WriterFor(user): WriterFor, Path(id): Path<String>) -> ApiResult {
    change(&state, &user, &id, StatusChange { status: "acknowledged", notes: None, assignee: None }).await
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ResolveBody {
    notes: Option<String>,
    #[serde(default)]
    false_positive: bool,
}

async fn alert_resolve(State(state): State<AppState>, WriterFor(user): WriterFor, Path(id): Path<String>, body: Option<Json<ResolveBody>>) -> ApiResult {
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let status = if body.false_positive { "false_positive" } else { "resolved" };
    change(&state, &user, &id, StatusChange { status, notes: body.notes, assignee: None }).await
}

async fn suppressions(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let rows = state.store.active_suppressions().await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({"id": r.id, "service": r.service, "path": r.path, "rule": r.rule, "note": r.note, "alertId": r.alert_id,
                   "createdBy": r.created_by, "expiresAt": r.expires_at, "createdAt": r.created_at})
        })
        .collect();
    let total = items.len() as i64;
    Ok(ok_items(items, total))
}

async fn drop_suppression(State(state): State<AppState>, WriterFor(user): WriterFor, Path(id): Path<String>) -> ApiResult {
    if !state.store.delete_suppression(&id).await? {
        return Err(ApiError::not_found("Suppression not found"));
    }
    record(&state, Actor::from(&user), "suppression.deleted", Some(("suppression", &id)), json!({})).await;
    Ok(crate::api::done())
}

#[derive(Deserialize)]
struct IncidentQuery {
    status: Option<String>,
    limit: Option<String>,
    offset: Option<String>,
}

async fn incidents(State(state): State<AppState>, _user: CurrentUser, Query(q): Query<IncidentQuery>) -> ApiResult {
    engine::sync(&state).await;
    let (rows, total) = state.store.list_incidents(q.status.as_deref(), number(&q.limit, 50).clamp(1, 200), number(&q.offset, 0)).await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let alerts = state.store.soc_incident_alerts(&row.id, 50).await?;
        let mut body = incident_json(row, &alerts);
        body["alerts"] = json!(alerts
            .iter()
            .map(|a| {
                let j = alert_json(a);
                json!({"id": j["id"], "title": j["title"], "severity": j["severity"], "status": j["status"]})
            })
            .collect::<Vec<_>>());
        items.push(body);
    }
    Ok(ok_items(items, total))
}

async fn incident_stats(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let (total, by_status) = state.store.incident_counts().await?;
    Ok(ok(json!({"total": total, "byStatus": by_status})))
}

async fn incident_detail(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<String>) -> ApiResult {
    engine::sync(&state).await;
    let row = state.store.incident(&id).await.map_err(|_| ApiError::not_found("Incident not found"))?;
    let alerts = state.store.soc_incident_alerts(&row.id, 500).await?;
    Ok(ok(incident_json(&row, &alerts)))
}

fn clean_text(value: Option<String>, max: usize) -> Option<String> {
    value.map(|v| v.trim().chars().filter(|c| !c.is_control() || *c == '\n').take(max).collect::<String>()).filter(|v| !v.is_empty())
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct NewIncidentBody {
    title: Option<String>,
    summary: Option<String>,
    severity: Option<String>,
    priority: Option<i64>,
    #[serde(default)]
    alert_ids: Vec<String>,
    assigned_to: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
}

async fn create_incident(State(state): State<AppState>, WriterFor(user): WriterFor, Json(body): Json<NewIncidentBody>) -> Result<Response, ApiError> {
    let title = clean_text(body.title, 512).ok_or_else(|| ApiError::bad("title required"))?;
    let severity = body.severity.unwrap_or_else(|| "medium".into());
    if !map::INCIDENT_SEVERITIES.contains(&severity.as_str()) {
        return Err(ApiError::bad("severity must be low, medium, high or critical"));
    }
    if body.alert_ids.len() > 200 {
        return Err(ApiError::bad("too many alerts"));
    }
    let actor = user.email().to_string();
    let row = IncidentRow {
        title,
        summary: clean_text(body.summary, 8000),
        severity,
        status: "open".into(),
        priority: body.priority.unwrap_or(3).clamp(1, 5),
        assignee: clean_text(body.assigned_to, 128),
        tags: body.tags.into_iter().filter_map(|t| clean_text(Some(t), 64)).take(20).collect(),
        timeline: vec![json!({"type": "created", "message": "Incident opened", "actor": actor, "at": chrono::Utc::now().to_rfc3339()})],
        created_by: Some(actor.clone()),
        ..IncidentRow::default()
    };
    engine::sync(&state).await;
    let made = state.store.create_incident(&row).await?;
    let mut tactics = Vec::new();
    for alert_id in &body.alert_ids {
        if let Ok(alert) = state.store.soc_alert(alert_id).await {
            state.store.soc_link_alert(&alert.id, &made.id).await?;
            state.store.soc_touch_alert(&alert.id, None).await?;
            for t in &alert.tactics {
                if !tactics.contains(t) {
                    tactics.push(t.clone());
                }
            }
        }
    }
    let mut made = state.store.incident(&made.id).await?;
    if !tactics.is_empty() {
        made.tactics = tactics;
        made = state.store.save_incident(&made).await?;
    }
    record(&state, Actor::from(&user), "incident.created", Some(("incident", &made.id)), json!({"alertIds": body.alert_ids})).await;
    engine::wake(&state);
    engine::publish_incident(&state, "created", &made.id).await;
    let alerts = state.store.soc_incident_alerts(&made.id, 500).await?;
    Ok((StatusCode::CREATED, ok(incident_json(&made, &alerts))).into_response())
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PatchIncidentBody {
    status: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    assigned_to: Option<Option<String>>,
    summary: Option<String>,
    title: Option<String>,
    severity: Option<String>,
    priority: Option<i64>,
    note: Option<String>,
}

async fn patch_incident(State(state): State<AppState>, WriterFor(user): WriterFor, Path(id): Path<String>, Json(body): Json<PatchIncidentBody>) -> ApiResult {
    let mut row = state.store.incident(&id).await.map_err(|_| ApiError::not_found("Incident not found"))?;
    if let Some(status) = &body.status {
        if !map::INCIDENT_STATUSES.contains(&status.as_str()) {
            return Err(ApiError::bad("status must be open, investigating, contained, resolved or closed"));
        }
    }
    if let Some(severity) = &body.severity {
        if !map::INCIDENT_SEVERITIES.contains(&severity.as_str()) {
            return Err(ApiError::bad("severity must be low, medium, high or critical"));
        }
        row.severity = severity.clone();
    }
    if let Some(title) = clean_text(body.title, 512) {
        row.title = title;
    }
    if let Some(summary) = clean_text(body.summary, 8000) {
        row.summary = Some(summary);
    }
    if let Some(priority) = body.priority {
        row.priority = priority.clamp(1, 5);
    }
    if let Some(assignee) = body.assigned_to {
        row.assignee = clean_text(assignee, 128);
    }
    let actor = user.email().to_string();
    let stamp = chrono::Utc::now().to_rfc3339();
    if let Some(status) = &body.status {
        row.status = status.clone();
        if matches!(status.as_str(), "resolved" | "closed") {
            row.closed_at = Some(stamp.clone());
        } else {
            row.closed_at = None;
        }
    }
    row.timeline.push(json!({"type": "status_change", "message": format!("Status → {}", row.status), "actor": actor, "at": stamp}));
    if let Some(note) = clean_text(body.note, 2000) {
        row.timeline.push(json!({"type": "note", "message": note, "actor": actor, "at": stamp}));
    }
    let saved = state.store.save_incident(&row).await?;
    let action = format!("incident.{}", body.status.as_deref().unwrap_or("updated"));
    record(&state, Actor::from(&user), &action, Some(("incident", &id)), json!({})).await;
    if let Some(status) = body.status.as_deref().filter(|s| matches!(*s, "resolved" | "closed")) {
        engine::close_linked(&state, Actor::from(&user), &id, status).await?;
    }
    engine::publish_incident(&state, "updated", &id).await;
    let alerts = state.store.soc_incident_alerts(&saved.id, 500).await?;
    let saved = state.store.incident(&saved.id).await?;
    Ok(ok(incident_json(&saved, &alerts)))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct LinkBody {
    alert_id: String,
}

async fn incident_link(State(state): State<AppState>, WriterFor(user): WriterFor, Path(id): Path<String>, Json(body): Json<LinkBody>) -> ApiResult {
    let saved = match engine::link_alert(&state, user.email(), &id, &body.alert_id).await {
        Ok(saved) => saved,
        Err(symbiote_store::StoreError::NotFound) => return Err(ApiError::not_found("Incident or alert not found")),
        Err(err) => return Err(err.into()),
    };
    record(&state, Actor::from(&user), "incident.alert_linked", Some(("incident", &id)), json!({"alertId": body.alert_id})).await;
    engine::publish_incident(&state, "updated", &id).await;
    let alerts = state.store.soc_incident_alerts(&saved.id, 500).await?;
    Ok(ok(incident_json(&saved, &alerts)))
}
