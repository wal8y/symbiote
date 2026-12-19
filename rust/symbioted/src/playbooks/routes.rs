use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use symbiote_store::{PlaybookRow, RunFilter};

use super::engine;
use super::library;
use super::model::{self, Definition};
use super::{catalog, trigger::Event};
use crate::api::{ok, ok_items, ApiError, ApiResult};
use crate::audit::{record, Actor};
use crate::auth::{CurrentUser, Role};
use crate::state::AppState;

const MASK: &str = "••••";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/playbooks", get(list).post(create))
        .route("/api/playbooks/catalog", get(catalog_view))
        .route("/api/playbooks/templates", get(templates))
        .route("/api/playbooks/templates/{key}/clone", post(clone_template))
        .route("/api/playbooks/validate", post(validate))
        .route("/api/playbooks/dry-run", post(dry_run_draft))
        .route("/api/playbooks/runs", get(runs))
        .route("/api/playbooks/runs/{id}", get(run_detail))
        .route("/api/playbooks/runs/{id}/cancel", post(cancel_run))
        .route("/api/playbooks/approvals", get(approvals))
        .route("/api/playbooks/approvals/{id}", post(decide))
        .route("/api/playbooks/settings", get(settings).patch(patch_settings))
        .route("/api/playbooks/blocks", get(blocks))
        .route("/api/playbooks/notes/{kind}/{id}", get(notes))
        .route("/api/playbooks/{id}", get(detail).put(update).delete(remove))
        .route("/api/playbooks/{id}/enable", post(enable))
        .route("/api/playbooks/{id}/versions", get(versions))
        .route("/api/playbooks/{id}/versions/{version}", get(version))
        .route("/api/playbooks/{id}/versions/{version}/restore", post(restore))
        .route("/api/playbooks/{id}/run", post(run_now))
        .route("/api/playbooks/{id}/dry-run", post(dry_run_saved))
}

async fn edit_role(state: &AppState) -> Role {
    let text: String = state.store.setting_or("playbooks.edit_role", "admin".to_string()).await.unwrap_or_else(|_| "admin".into());
    if text == "analyst" {
        Role::Analyst
    } else {
        Role::Admin
    }
}

async fn require_editor(state: &AppState, user: &CurrentUser) -> Result<(), ApiError> {
    user.require(edit_role(state).await)
}

fn mask_value(mut def: Value) -> Value {
    fn walk(steps: &mut Value) {
        if let Some(list) = steps.as_array_mut() {
            for step in list {
                if let Some(token) = step.pointer_mut("/params/authToken") {
                    if token.as_str().is_some_and(|t| !t.is_empty()) {
                        *token = json!(MASK);
                    }
                }
                if let Some(then) = step.get_mut("then") {
                    walk(then);
                }
                if let Some(other) = step.get_mut("else") {
                    walk(other);
                }
            }
        }
    }
    if let Some(steps) = def.get_mut("steps") {
        walk(steps);
    }
    def
}

fn find_token(steps: &[model::Step], id: &str) -> Option<String> {
    for step in steps {
        if step.id == id {
            if let Some(t) = step.params.get("authToken").and_then(Value::as_str) {
                return Some(t.to_string());
            }
        }
        if let Some(found) = find_token(&step.then, id).or_else(|| find_token(&step.otherwise, id)) {
            return Some(found);
        }
    }
    None
}

fn seal_secrets(state: &AppState, def: &mut Definition, previous: Option<&Definition>) -> Result<(), ApiError> {
    let mut failure = None;
    model::walk_steps_mut(&mut def.steps, &mut |step| {
        let Some(token) = step.params.get("authToken").and_then(Value::as_str).map(str::to_string) else { return };
        if token.is_empty() {
            return;
        }
        let kept = previous.and_then(|p| find_token(&p.steps, &step.id)).unwrap_or_default();
        if token == MASK || token.starts_with("sealed:") {
            let value = if token == MASK || token == kept { kept } else { String::new() };
            step.params.insert("authToken".into(), json!(value));
            return;
        }
        match state.store.seal_secret(&token) {
            Ok(sealed) => {
                step.params.insert("authToken".into(), json!(format!("sealed:{sealed}")));
            }
            Err(err) => failure = Some(err),
        }
    });
    match failure {
        Some(err) => Err(err.into()),
        None => Ok(()),
    }
}

fn definition_from(body: &Value) -> Result<Definition, ApiError> {
    let raw = body.get("definition").unwrap_or(body);
    model::parse(raw).map_err(ApiError::bad)
}

async fn playbook_json(state: &AppState, row: &PlaybookRow, full: bool) -> Value {
    let def = model::parse(&row.definition).unwrap_or_default();
    let since = (chrono::Utc::now() - chrono::Duration::hours(24)).to_rfc3339();
    let stats: serde_json::Map<String, Value> = state.store.playbook_run_stats(&row.id, &since).await.unwrap_or_default().into_iter().map(|(k, v)| (k, json!(v))).collect();
    let mut steps = 0;
    fn count(steps: &[model::Step], n: &mut usize) {
        for s in steps {
            *n += 1;
            count(&s.then, n);
            count(&s.otherwise, n);
        }
    }
    count(&def.steps, &mut steps);
    let report = model::validate(&def);
    let mut out = json!({
        "id": row.id, "name": row.name, "description": row.description, "owner": row.owner, "enabled": row.enabled,
        "version": row.version, "triggerKind": row.trigger_kind, "trigger": def.trigger, "stepCount": steps,
        "templateKey": row.template_key, "createdAt": row.created_at, "updatedAt": row.updated_at, "lastRunAt": row.last_run_at,
        "runs24h": stats, "skipped": engine::engine(state).skipped(&row.id), "valid": report.ok(),
    });
    if full {
        out["definition"] = mask_value(row.definition.clone());
        out["validation"] = json!(report);
    }
    out
}

async fn list(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let rows = state.store.list_playbooks().await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        items.push(playbook_json(&state, row, false).await);
    }
    let pending = state.store.pending_approval_count().await?;
    Ok(Json(json!({"success": true, "items": items, "total": items.len(), "pendingApprovals": pending})))
}

async fn catalog_view(State(state): State<AppState>, user: CurrentUser) -> ApiResult {
    let mut data = catalog::catalog();
    data["templates"] = library::list();
    data["destinations"] = json!(crate::notify::list_destinations(&state).await.unwrap_or_default());
    let role = edit_role(&state).await;
    data["permissions"] = json!({"editRole": role.as_str(), "canEdit": user.role >= role, "canRun": user.role >= Role::Analyst});
    Ok(ok(data))
}

async fn templates(_user: CurrentUser) -> ApiResult {
    Ok(ok(library::list()))
}

async fn store_new(state: &AppState, user: &CurrentUser, mut def: Definition, template_key: Option<&str>, enabled: bool) -> Result<Response, ApiError> {
    def.name = def.name.trim().chars().take(120).collect();
    if def.name.is_empty() {
        return Err(ApiError::bad("give the playbook a name"));
    }
    seal_secrets(state, &mut def, None)?;
    let report = model::validate(&def);
    if enabled && !report.ok() {
        return Err(ApiError::bad(format!("Fix these before turning it on: {}", report.summary())).with("validation", json!(report)));
    }
    let value = model::to_value(&def);
    let mut row = state.store.create_playbook(&def.name, &def.description, user.email(), &def.trigger.kind, &value, template_key).await?;
    if enabled {
        row = state.store.set_playbook_enabled(&row.id, true).await?;
    }
    record(state, Actor::from(user), "playbook.created", Some(("playbook", &row.id)), json!({"name": row.name, "template": template_key, "enabled": enabled})).await;
    engine::invalidate(state).await;
    Ok((StatusCode::CREATED, ok(playbook_json(state, &row, true).await)).into_response())
}

async fn create(State(state): State<AppState>, user: CurrentUser, Json(body): Json<Value>) -> Result<Response, ApiError> {
    require_editor(&state, &user).await?;
    let def = definition_from(&body)?;
    let enabled = body["enabled"].as_bool().unwrap_or(false);
    store_new(&state, &user, def, body["templateKey"].as_str().filter(|k| library::get(k).is_some()), enabled).await
}

#[derive(Deserialize, Default)]
struct CloneBody {
    destination: Option<String>,
    name: Option<String>,
}

async fn clone_template(State(state): State<AppState>, user: CurrentUser, Path(key): Path<String>, body: Option<Json<CloneBody>>) -> Result<Response, ApiError> {
    require_editor(&state, &user).await?;
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let value = library::definition(&key, body.destination.as_deref()).ok_or_else(|| ApiError::not_found("Template not found"))?;
    let mut def = model::parse(&value).map_err(ApiError::internal)?;
    if let Some(name) = body.name.filter(|n| !n.trim().is_empty()) {
        def.name = name;
    }
    store_new(&state, &user, def, Some(&key), false).await
}

async fn validate(State(_state): State<AppState>, _user: CurrentUser, Json(body): Json<Value>) -> ApiResult {
    let def = definition_from(&body)?;
    let report = model::validate(&def);
    Ok(ok(json!({"ok": report.ok(), "errors": report.errors, "warnings": report.warnings, "variables": report.variables})))
}

async fn detail(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<String>) -> ApiResult {
    let row = state.store.playbook(&id).await.map_err(|_| ApiError::not_found("Playbook not found"))?;
    Ok(ok(playbook_json(&state, &row, true).await))
}

async fn update(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, Json(body): Json<Value>) -> ApiResult {
    require_editor(&state, &user).await?;
    let current = state.store.playbook(&id).await.map_err(|_| ApiError::not_found("Playbook not found"))?;
    let previous = model::parse(&current.definition).ok();
    let mut def = definition_from(&body)?;
    def.name = def.name.trim().chars().take(120).collect();
    if def.name.is_empty() {
        return Err(ApiError::bad("give the playbook a name"));
    }
    seal_secrets(&state, &mut def, previous.as_ref())?;
    let report = model::validate(&def);
    if current.enabled && !report.ok() {
        return Err(ApiError::bad(format!("This playbook is on, so it must be valid: {}", report.summary())).with("validation", json!(report)));
    }
    let value = model::to_value(&def);
    if previous.as_ref().map(model::to_value) == Some(value.clone()) {
        return Ok(ok(playbook_json(&state, &current, true).await));
    }
    let note = body["note"].as_str().map(|n| n.trim()).filter(|n| !n.is_empty());
    let row = state.store.save_playbook_version(&id, &def.name, &def.description, &def.trigger.kind, &value, user.email(), note).await?;
    record(&state, Actor::from(&user), "playbook.updated", Some(("playbook", &id)), json!({"version": row.version})).await;
    engine::invalidate(&state).await;
    Ok(ok(playbook_json(&state, &row, true).await))
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> ApiResult {
    require_editor(&state, &user).await?;
    if !state.store.delete_playbook(&id).await? {
        return Err(ApiError::not_found("Playbook not found"));
    }
    record(&state, Actor::from(&user), "playbook.deleted", Some(("playbook", &id)), json!({})).await;
    engine::invalidate(&state).await;
    Ok(crate::api::done())
}

#[derive(Deserialize)]
struct EnableBody {
    enabled: bool,
}

async fn enable(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, Json(body): Json<EnableBody>) -> ApiResult {
    require_editor(&state, &user).await?;
    let row = state.store.playbook(&id).await.map_err(|_| ApiError::not_found("Playbook not found"))?;
    if body.enabled {
        let def = model::parse(&row.definition).map_err(ApiError::bad)?;
        let report = model::validate(&def);
        if !report.ok() {
            return Err(ApiError::bad(format!("Fix these before turning it on: {}", report.summary())).with("validation", json!(report)));
        }
    }
    let row = state.store.set_playbook_enabled(&id, body.enabled).await?;
    record(&state, Actor::from(&user), if body.enabled { "playbook.enabled" } else { "playbook.disabled" }, Some(("playbook", &id)), json!({"version": row.version})).await;
    engine::invalidate(&state).await;
    Ok(ok(playbook_json(&state, &row, false).await))
}

async fn versions(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<String>) -> ApiResult {
    state.store.playbook(&id).await.map_err(|_| ApiError::not_found("Playbook not found"))?;
    let rows = state.store.playbook_versions(&id).await?;
    let items: Vec<Value> = rows.into_iter().map(|v| json!({"version": v.version, "author": v.author, "note": v.note, "createdAt": v.created_at, "definition": mask_value(v.definition)})).collect();
    let total = items.len() as i64;
    Ok(ok_items(items, total))
}

async fn version(State(state): State<AppState>, _user: CurrentUser, Path((id, version)): Path<(String, i64)>) -> ApiResult {
    let v = state.store.playbook_version(&id, version).await.map_err(|_| ApiError::not_found("Version not found"))?;
    Ok(ok(json!({"version": v.version, "author": v.author, "note": v.note, "createdAt": v.created_at, "definition": mask_value(v.definition)})))
}

async fn restore(State(state): State<AppState>, user: CurrentUser, Path((id, version)): Path<(String, i64)>) -> ApiResult {
    require_editor(&state, &user).await?;
    let current = state.store.playbook(&id).await.map_err(|_| ApiError::not_found("Playbook not found"))?;
    let v = state.store.playbook_version(&id, version).await.map_err(|_| ApiError::not_found("Version not found"))?;
    let def = model::parse(&v.definition).map_err(ApiError::bad)?;
    if current.enabled && !model::validate(&def).ok() {
        return Err(ApiError::bad("That version is not valid any more; turn the playbook off first"));
    }
    let row = state.store.save_playbook_version(&id, &def.name, &def.description, &def.trigger.kind, &v.definition, user.email(), Some(&format!("Restored version {version}"))).await?;
    record(&state, Actor::from(&user), "playbook.restored", Some(("playbook", &id)), json!({"from": version, "version": row.version})).await;
    engine::invalidate(&state).await;
    Ok(ok(playbook_json(&state, &row, true).await))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct RunBody {
    alert_id: Option<String>,
    incident_id: Option<String>,
    #[serde(default)]
    input: Value,
    definition: Option<Value>,
    playbook_id: Option<String>,
}

async fn run_now(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, body: Option<Json<RunBody>>) -> Result<Response, ApiError> {
    user.require(Role::Analyst)?;
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let row = state.store.playbook(&id).await.map_err(|_| ApiError::not_found("Playbook not found"))?;
    let def = model::parse(&row.definition).map_err(ApiError::bad)?;
    let report = model::validate(&def);
    if !report.ok() {
        return Err(ApiError::bad(format!("The playbook has errors: {}", report.summary())));
    }
    let event = engine::subject_event(&state, body.alert_id.as_deref(), body.incident_id.as_deref(), &def.trigger.kind).await?;
    let needs = def.steps.iter().any(|s| catalog::action(&s.action).is_some_and(|a| a.needs_subject));
    if needs && event.alert.is_none() && event.incident.is_none() {
        return Err(ApiError::bad("Pick an alert or incident for this playbook to work on"));
    }
    let input = if body.input.is_object() { crate::redact::clip_json(&body.input, 16 * 1024) } else { Value::Null };
    let run = engine::run_manual(&state, &row, &def, event, user.email(), input).await?;
    record(&state, Actor::from(&user), "playbook.run", Some(("playbook", &id)), json!({"runId": run.id, "alertId": body.alert_id, "incidentId": body.incident_id})).await;
    Ok((StatusCode::ACCEPTED, ok(engine::run_summary(&run))).into_response())
}

async fn dry(state: &AppState, user: &CurrentUser, row: PlaybookRow, def: Definition, body: &RunBody, persist: bool) -> ApiResult {
    let report = model::validate(&def);
    if !report.ok() {
        return Ok(ok(json!({"ok": false, "validation": report, "run": Value::Null})));
    }
    let event = match (&body.alert_id, &body.incident_id) {
        (None, None) if def.trigger.kind == "schedule" || def.trigger.kind == "manual" => Event { kind: "schedule".into(), action: "dry_run".into(), ..Event::default() },
        (None, None) => return Err(ApiError::bad("Pick a past alert or incident to test with")),
        _ => engine::subject_event(state, body.alert_id.as_deref(), body.incident_id.as_deref(), &def.trigger.kind).await?,
    };
    let matched = trigger::matches_for_dry(&def, &event);
    let run = engine::dry_run(state, &row, &def, event, user.email(), persist).await;
    let mut out = serde_json::to_value(&run).unwrap_or(Value::Null);
    if let Some(map) = out.as_object_mut() {
        map.remove("context");
    }
    Ok(ok(json!({"ok": true, "validation": report, "triggerMatches": matched, "run": out})))
}

mod trigger {
    use super::super::model::Definition;
    use super::super::trigger::{self, Event};

    pub fn matches_for_dry(def: &Definition, event: &Event) -> bool {
        match event.kind.as_str() {
            "alert" | "incident" => {
                let mut probe = event.clone();
                probe.action = def.trigger.events.first().cloned().unwrap_or_else(|| "created".into());
                trigger::matches(def, &probe)
            }
            _ => matches!(def.trigger.kind.as_str(), "schedule" | "manual"),
        }
    }
}

async fn dry_run_saved(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, body: Option<Json<RunBody>>) -> ApiResult {
    user.require(Role::Analyst)?;
    let body = body.map(|Json(b)| b).unwrap_or_default();
    let row = state.store.playbook(&id).await.map_err(|_| ApiError::not_found("Playbook not found"))?;
    let def = model::parse(&row.definition).map_err(ApiError::bad)?;
    dry(&state, &user, row, def, &body, true).await
}

async fn dry_run_draft(State(state): State<AppState>, user: CurrentUser, Json(body): Json<RunBody>) -> ApiResult {
    user.require(Role::Analyst)?;
    let raw = body.definition.clone().ok_or_else(|| ApiError::bad("definition required"))?;
    let def = model::parse(&raw).map_err(ApiError::bad)?;
    let row = match body.playbook_id.as_deref().filter(|s| !s.is_empty()) {
        Some(id) => {
            let mut row = state.store.playbook(id).await.map_err(|_| ApiError::not_found("Playbook not found"))?;
            row.name = def.name.clone();
            row
        }
        None => PlaybookRow { id: String::new(), name: def.name.clone(), ..PlaybookRow::default() },
    };
    dry(&state, &user, row, def, &body, false).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunsQuery {
    playbook_id: Option<String>,
    status: Option<String>,
    subject_id: Option<String>,
    dry: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn runs(State(state): State<AppState>, _user: CurrentUser, Query(q): Query<RunsQuery>) -> ApiResult {
    let filter = RunFilter {
        playbook_id: q.playbook_id.filter(|s| !s.is_empty()),
        status: q.status.filter(|s| !s.is_empty()),
        subject_id: q.subject_id.filter(|s| !s.is_empty()),
        include_dry: q.dry.as_deref() == Some("true"),
        limit: q.limit.unwrap_or(50).clamp(1, 200),
        offset: q.offset.unwrap_or(0).max(0),
    };
    let (rows, total) = state.store.playbook_runs(&filter).await?;
    Ok(ok_items(rows.iter().map(engine::run_summary).collect(), total))
}

async fn run_detail(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<String>) -> ApiResult {
    let run = state.store.playbook_run(&id).await.map_err(|_| ApiError::not_found("Run not found"))?;
    let mut out = serde_json::to_value(&run).unwrap_or(Value::Null);
    let approvals: Vec<Value> = state.store.playbook_approvals(None, 500).await.unwrap_or_default().into_iter().filter(|a| a.run_id == id).map(|a| json!(a)).collect();
    out["approvals"] = json!(approvals);
    Ok(ok(out))
}

async fn cancel_run(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> ApiResult {
    user.require(Role::Analyst)?;
    let run = engine::cancel(&state, &id).await?;
    record(&state, Actor::from(&user), "playbook.run_cancelled", Some(("playbook_run", &id)), json!({"playbookId": run.playbook_id})).await;
    Ok(ok(engine::run_summary(&run)))
}

#[derive(Deserialize)]
struct ApprovalQuery {
    status: Option<String>,
    limit: Option<i64>,
}

async fn approvals(State(state): State<AppState>, _user: CurrentUser, Query(q): Query<ApprovalQuery>) -> ApiResult {
    let status = q.status.filter(|s| !s.is_empty() && s != "all");
    let rows = state.store.playbook_approvals(status.as_deref(), q.limit.unwrap_or(100)).await?;
    let pending = state.store.pending_approval_count().await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in rows {
        let mut item = json!(row);
        if let Ok(run) = state.store.playbook_run(&row.run_id).await {
            item["subjectType"] = json!(run.subject_type);
            item["subjectId"] = json!(run.subject_id);
            item["alert"] = json!({"title": run.context["alert"]["title"], "severity": run.context["alert"]["severity"], "ip": run.context["alert"]["ip"]});
            item["incident"] = json!({"title": run.context["incident"]["title"], "severity": run.context["incident"]["severity"]});
        }
        items.push(item);
    }
    Ok(Json(json!({"success": true, "items": items, "pending": pending})))
}

#[derive(Deserialize)]
struct DecideBody {
    decision: String,
    comment: Option<String>,
}

async fn decide(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, Json(body): Json<DecideBody>) -> ApiResult {
    user.require(Role::Analyst)?;
    let approved = match body.decision.as_str() {
        "approve" | "approved" => true,
        "reject" | "rejected" => false,
        _ => return Err(ApiError::bad("decision must be approve or reject")),
    };
    let comment = body.comment.map(|c| c.trim().chars().take(2000).collect::<String>()).filter(|c| !c.is_empty());
    let run = engine::decide(&state, &id, approved, user.email(), comment.as_deref(), false).await?;
    record(&state, Actor::from(&user), if approved { "playbook.approved" } else { "playbook.rejected" }, Some(("playbook_approval", &id)), json!({"runId": run.id, "comment": comment})).await;
    Ok(ok(engine::run_summary(&run)))
}

async fn settings(State(state): State<AppState>, user: CurrentUser) -> ApiResult {
    let role = edit_role(&state).await;
    let days: i64 = state.store.setting_or("playbooks.retention_days", 30i64).await.unwrap_or(30);
    Ok(ok(json!({"editRole": role.as_str(), "retentionDays": days, "canEdit": user.role >= role})))
}

async fn patch_settings(State(state): State<AppState>, user: CurrentUser, Json(body): Json<Value>) -> ApiResult {
    user.require(Role::Admin)?;
    if let Some(role) = body["editRole"].as_str() {
        if !matches!(role, "admin" | "analyst") {
            return Err(ApiError::bad("editRole must be admin or analyst"));
        }
        state.store.set_setting_json("playbooks.edit_role", &role).await?;
    }
    if let Some(days) = body["retentionDays"].as_i64() {
        state.store.set_setting_json("playbooks.retention_days", &days.clamp(1, 3650)).await?;
    }
    record(&state, Actor::from(&user), "playbook.settings", None, body.clone()).await;
    settings(State(state), user).await
}

async fn blocks(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let rows = state.store.playbook_blocks().await?;
    let items: Vec<Value> = rows.into_iter().map(|(ip, pid, exp, at)| json!({"ip": ip, "playbookId": pid, "expiresAt": exp, "createdAt": at})).collect();
    let total = items.len() as i64;
    Ok(ok_items(items, total))
}

async fn notes(State(state): State<AppState>, _user: CurrentUser, Path((kind, id)): Path<(String, String)>) -> ApiResult {
    if !matches!(kind.as_str(), "alert" | "incident") {
        return Err(ApiError::bad("kind must be alert or incident"));
    }
    let rows = state.store.subject_notes(&kind, &id, 100).await?;
    let total = rows.len() as i64;
    Ok(ok_items(rows, total))
}
