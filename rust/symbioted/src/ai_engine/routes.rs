use std::time::Instant;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{json, Value};
use symbiote_ai::{kind_of, limits, Kind};
use symbiote_store::AiProviderRow;

use super::{agent, configs, usage, AiRequest, StreamEvent};
use crate::api::{done, ok, ApiError, ApiResult};
use crate::audit::{self, Actor};
use crate::auth::CurrentUser;
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/ai/status", get(status))
        .route("/api/ai/providers", get(providers))
        .route("/api/ai/configs", get(list).post(create))
        .route("/api/ai/configs/{id}", put(update).delete(remove))
        .route("/api/ai/configs/{id}/test", post(test))
        .route("/api/ai/settings", get(get_settings).patch(patch_settings))
        .route("/api/ai/usage", get(usage_overview))
        .route("/api/ai/usage/{id}", get(usage_one))
        .route("/api/ai/limits/users", put(set_user_limits))
        .route("/api/ai/agents", get(agents))
        .route("/api/ai/complete", post(complete))
        .route("/api/ai/stream", post(stream))
}

fn admin(user: &CurrentUser) -> Result<(), ApiError> {
    if user.is_admin() {
        Ok(())
    } else {
        Err(ApiError::forbidden("Only an admin can change AI providers and limits"))
    }
}

async fn views(state: &AppState) -> Result<Vec<Value>, ApiError> {
    Ok(state.store.list_ai_providers().await?.iter().map(configs::public_view).collect())
}

async fn status(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    super::ready(&state).await;
    let rows = state.store.list_ai_providers().await?;
    let providers: Vec<Value> = rows.iter().map(configs::public_view).collect();
    let configured = providers.iter().any(|p| p["enabled"] != false && p["hasApiKey"] == true);
    let default = rows
        .iter()
        .find(|r| r.is_default && r.enabled)
        .or_else(|| rows.iter().filter(|r| r.enabled).min_by_key(|r| r.priority));
    Ok(ok(json!({
        "configured": configured,
        "defaultProvider": default.map(|d| json!({"id": d.id, "name": d.name, "provider": d.provider, "model": d.model})),
        "providers": providers,
        "settings": super::settings(&state).await,
        "available": symbiote_ai::catalog(),
    })))
}

async fn providers(_user: CurrentUser) -> ApiResult {
    Ok(ok(symbiote_ai::catalog()))
}

async fn list(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    super::ready(&state).await;
    Ok(ok(views(&state).await?))
}

async fn create(State(state): State<AppState>, user: CurrentUser, Json(body): Json<Value>) -> Result<Response, ApiError> {
    admin(&user)?;
    let saved = configs::save(&state, None, &body).await?;
    audit::record(&state, Actor::from(&user), "ai.config.create", Some(("ai_provider", &saved.id)), json!({"provider": saved.provider, "name": saved.name})).await;
    Ok((StatusCode::CREATED, ok(configs::public_view(&saved))).into_response())
}

async fn update(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, Json(body): Json<Value>) -> ApiResult {
    admin(&user)?;
    let saved = configs::save(&state, Some(&id), &body).await?;
    audit::record(&state, Actor::from(&user), "ai.config.update", Some(("ai_provider", &saved.id)), json!({"provider": saved.provider, "name": saved.name})).await;
    Ok(ok(configs::public_view(&saved)))
}

async fn remove(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>) -> ApiResult {
    admin(&user)?;
    let row = state.store.get_ai_provider(&id).await?.ok_or_else(|| ApiError::not_found("AI provider not found"))?;
    if kind_of(&row.provider) == Kind::Agent {
        configs::retire_identity(&state, &row).await;
        let dir = super::agent_base(&state).join("agents").join(agent::clean_id(&row.id));
        let _ = tokio::fs::remove_dir_all(dir).await;
    }
    state.store.delete_ai_provider(&id).await?;
    super::engine(&state).recent.forget(&id);
    audit::record(&state, Actor::from(&user), "ai.config.delete", Some(("ai_provider", &id)), json!({"provider": row.provider, "name": row.name})).await;
    Ok(done())
}

async fn test_connection(state: &AppState, row: &AiProviderRow) -> Value {
    let started = Instant::now();
    let ms = || started.elapsed().as_millis() as u64;
    match kind_of(&row.provider) {
        Kind::Agent => {
            let opts = agent::agent_options(&row.provider, &row.options);
            let env = agent::agent_env(&opts, &row.api_key, std::env::vars());
            match agent::version(&opts.binary, &env).await {
                Ok(sample) => json!({"ok": true, "latencyMs": ms(), "sample": sample, "provider": row.provider, "model": super::model_of(row), "probe": "version"}),
                Err(err) => json!({"ok": false, "latencyMs": ms(), "error": err, "provider": row.provider}),
            }
        }
        Kind::Sampling => {
            let live: Vec<_> = crate::bridge::hub().list().into_iter().filter(|b| b.connected).collect();
            if live.is_empty() {
                json!({"ok": false, "latencyMs": ms(), "error": "No MCP client with sampling is connected. Start one with SYMBIOTE_MCP_TOKEN set.", "provider": row.provider})
            } else {
                let names: Vec<String> = live.iter().map(|b| b.client.clone()).collect();
                json!({"ok": true, "latencyMs": ms(), "sample": format!("{} connected: {}", live.len(), names.join(", ")), "provider": row.provider, "model": row.model, "probe": "bridges"})
            }
        }
        Kind::Api => {
            let call = super::Call {
                system: "You are a test assistant.".into(),
                user: "Reply with exactly: OK".into(),
                json: false,
                max_tokens: 16,
                temperature: 0.0,
                budget: None,
            };
            match super::call_complete(state, row, &call).await {
                Ok(got) => json!({"ok": true, "latencyMs": ms(), "sample": got.text.chars().take(80).collect::<String>(), "provider": row.provider, "model": super::model_of(row)}),
                Err(err) => json!({"ok": false, "latencyMs": ms(), "error": err, "provider": row.provider}),
            }
        }
    }
}

async fn test(State(state): State<AppState>, user: CurrentUser, Path(id): Path<String>, body: Option<Json<Value>>) -> ApiResult {
    admin(&user)?;
    let body = body.map(|Json(v)| v).unwrap_or_else(|| json!({}));
    let stored = if id == "new" { None } else { state.store.get_ai_provider(&id).await? };
    let row = configs::merge_for_test(stored.as_ref(), &body)?;
    if stored.is_none() && kind_of(&row.provider) == Kind::Agent && row.agent_token.is_none() && id != "new" {
        return Err(ApiError::not_found("AI provider not found"));
    }
    Ok(ok(test_connection(&state, &row).await))
}

async fn get_settings(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    Ok(ok(super::settings(&state).await))
}

async fn patch_settings(State(state): State<AppState>, user: CurrentUser, Json(body): Json<Value>) -> ApiResult {
    admin(&user)?;
    let mut current = super::settings(&state).await;
    for key in ["liveLogAnalysis", "fallbackChain"] {
        if let Some(b) = body.get(key).and_then(Value::as_bool) {
            current[key] = json!(b);
        }
    }
    if let Some(ms) = body.get("analyzeSlowMs").and_then(limits::positive_int) {
        current["analyzeSlowMs"] = json!(ms.min(600_000));
    }
    state.store.set_setting_json(super::SETTINGS_KEY, &current).await?;
    audit::record(&state, Actor::from(&user), "ai.settings.update", None, current.clone()).await;
    Ok(ok(current))
}

async fn usage_entry(state: &AppState, row: &AiProviderRow, days: i64) -> Result<Value, ApiError> {
    let (snap, last) = usage::snapshot(&state.store, &row.id).await?;
    let lim = configs::limits_of(row);
    let recent = super::engine(state).recent.count(&row.id);
    let verdict = limits::evaluate(&lim, &super::model_of(row), &snap, None, recent);
    Ok(json!({
        "configId": row.id,
        "name": row.name,
        "provider": row.provider,
        "model": row.model,
        "limits": lim,
        "today": usage::bucket_json(&snap.today),
        "month": usage::bucket_json(&snap.month),
        "last": last,
        "recent": recent,
        "blocked": if verdict.ok { Value::Null } else { json!(verdict.reason) },
        "history": usage::history(&state.store, &row.id, days).await?,
    }))
}

async fn usage_overview(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    super::ready(&state).await;
    let mut out = Vec::new();
    for row in state.store.list_ai_providers().await? {
        out.push(usage_entry(&state, &row, 14).await?);
    }
    Ok(ok(json!({"configs": out, "settings": super::user_limits(&state).await})))
}

#[derive(Deserialize)]
struct DaysQuery {
    days: Option<i64>,
}

async fn usage_one(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<String>, Query(q): Query<DaysQuery>) -> ApiResult {
    let row = state.store.get_ai_provider(&id).await?.ok_or_else(|| ApiError::not_found("AI provider not found"))?;
    Ok(ok(usage_entry(&state, &row, q.days.unwrap_or(14).clamp(1, 60)).await?))
}

async fn set_user_limits(State(state): State<AppState>, user: CurrentUser, Json(body): Json<Value>) -> ApiResult {
    admin(&user)?;
    let mut current = super::user_limits(&state).await;
    if let Some(v) = body.get("userDailyTokens") {
        current.user_daily_tokens = limits::positive_int(v);
    }
    if let Some(v) = body.get("userDailyRequests") {
        current.user_daily_requests = limits::positive_int(v);
    }
    state.store.set_setting_json(super::USER_LIMITS_KEY, &current).await?;
    audit::record(&state, Actor::from(&user), "ai.limits.users", None, json!(current)).await;
    Ok(ok(current))
}

async fn agents(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let rows = state.store.list_ai_providers().await?;
    let clis: Vec<Value> = rows
        .iter()
        .filter(|r| kind_of(&r.provider) == Kind::Agent)
        .map(|r| {
            let meta = symbiote_ai::find_provider(&r.provider);
            let agent = &r.options["agent"];
            let account = r.options["accountLabel"]
                .as_str()
                .filter(|s| !s.is_empty())
                .or_else(|| agent["configDir"].as_str().filter(|s| !s.is_empty()))
                .unwrap_or("default account");
            json!({
                "id": r.id,
                "name": r.name,
                "provider": r.provider,
                "model": r.model,
                "enabled": r.enabled,
                "binary": agent["binary"].as_str().filter(|s| !s.is_empty()).or(meta.and_then(|m| m.default_binary)),
                "account": account,
                "identity": agent.get("identity").cloned().unwrap_or(Value::Null),
                "identityError": agent.get("identityError").cloned().unwrap_or(Value::Null),
                "hasToken": r.agent_token.is_some(),
                "capabilities": agent.get("capabilities").cloned().unwrap_or(json!([])),
                "untested": meta.is_some_and(|m| m.untested),
            })
        })
        .collect();
    let hub = crate::bridge::hub();
    Ok(ok(json!({"clis": clis, "bridges": hub.list(), "queued": hub.queued(), "bridgeError": Value::Null})))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct CompleteBody {
    #[serde(default)]
    prompt: String,
    system: Option<String>,
    provider_id: Option<String>,
    #[serde(default)]
    json_mode: bool,
    max_tokens: Option<u32>,
}

fn request_of(body: CompleteBody, user: &CurrentUser) -> AiRequest {
    AiRequest {
        system: body.system,
        prompt: body.prompt,
        max_tokens: body.max_tokens.map(|n| n.clamp(1, 200_000)),
        json: body.json_mode,
        provider_id: body.provider_id,
        user_id: Some(user.id().chars().take(128).collect()),
    }
}

async fn complete(State(state): State<AppState>, user: CurrentUser, Json(body): Json<CompleteBody>) -> ApiResult {
    let req = request_of(body, &user);
    let out = super::run_complete(&state, &req).await?;
    let r = &out.reply;
    let mut usage_json = json!({"input": r.input_tokens, "output": r.output_tokens, "estimated": r.estimated});
    if out.cost > 0.0 {
        usage_json["costUsd"] = json!(out.cost);
    }
    Ok(ok(json!({
        "text": r.text,
        "provider": r.provider,
        "model": r.model,
        "usage": usage_json,
        "configId": r.config_id,
        "configName": out.config_name,
        "skipped": out.skipped,
    })))
}

fn error_json(err: &ApiError) -> Value {
    let mut body = json!({"error": err.message});
    if let Some(code) = err.code {
        body["code"] = json!(code);
    }
    if let Some(extra) = &err.extra {
        for (k, v) in extra {
            body[k.as_str()] = v.clone();
        }
    }
    body
}

async fn stream(State(state): State<AppState>, user: CurrentUser, Json(body): Json<CompleteBody>) -> Result<Response, ApiError> {
    if body.prompt.trim().is_empty() {
        return Err(ApiError::bad("prompt required"));
    }
    let req = request_of(body, &user);
    let events = super::events(state, req).map(|event| {
        let data = match event {
            StreamEvent::Chunk { text, provider, model, config_name } => json!({"chunk": text, "provider": provider, "model": model, "configName": config_name}),
            StreamEvent::Done(summary) => {
                let mut v = summary;
                v["done"] = json!(true);
                v
            }
            StreamEvent::Fail(err) => error_json(&err),
        };
        Ok::<_, std::convert::Infallible>(format!("data: {data}\n\n"))
    });
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-accel-buffering", "no")
        .body(Body::from_stream(events))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response()))
}
