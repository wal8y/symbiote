use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use symbiote_ai::list_providers;
use symbiote_core::{inspect, valid_service_name, valid_upstream, InspectInput, RateDecision};
use symbiote_mcp::{
    apply_proposal, attach_service, create_admin, grant_capability, list_findings,
    list_services, reject_proposal, set_ai, setup_status, start_scan,
    ActionError,
};
use symbiote_mcp as dbx;
use symbiote_store::{
    can_write, preset, require, AuthzError, Capability, IpPolicy, NewEvent, StoreError, User, UserOut,
};

use crate::state::AppState;

pub fn console_router(state: AppState) -> Router {
    let limit = state.config.body_limit_bytes;
    let native: Router = api_router().layer(DefaultBodyLimit::max(limit)).with_state(state.clone());
    Router::new()
        .merge(api_router())
        .merge(crate::core_alias::routes(native))
        .merge(crate::web::routes())
        .fallback(crate::web::fallback)
        .layer(middleware::from_fn_with_state(state.clone(), crate::auth::csrf_guard))
        .layer(middleware::from_fn_with_state(state.clone(), crate::guard::api_rate_limit))
        .layer(DefaultBodyLimit::max(limit))
        .layer(middleware::from_fn_with_state(state.clone(), crate::behavior::console_observe))
        .layer(middleware::from_fn_with_state(state.clone(), crate::web::secure))
        .with_state(state)
}

pub(crate) fn api_router() -> Router<AppState> {
    Router::new()
        .route("/api/setup-status", get(setup_status_route))
        .route("/api/providers", get(providers))
        .route("/api/setup", post(setup))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/me", get(me))
        .route("/api/events", get(events))
        .route("/api/services", get(services).post(create_service))
        .route("/api/services/{name}/auto-apply", post(auto_apply))
        .route("/api/alerts", get(alerts))
        .route("/api/alerts/{id}/status", post(alert_status))
        .route("/api/scans", post(scans))
        .route("/api/findings", get(findings))
        .route("/api/patches/{id}/apply", post(apply_patch_route))
        .route("/api/patches/{id}/reject", post(reject_patch_route))
        .route("/api/investigations", get(investigations).post(investigate))
        .route("/api/users", get(users).post(create_user))
        .route("/api/users/{email}/capabilities", post(update_caps))
        .route("/api/mcp-tokens", post(mint_token))
        .route("/api/ai", post(update_ai))
        .route("/api/intel/status", get(intel_status))
        .route("/api/intel/refresh", post(intel_refresh))
        .route("/api/intel/lookup/{ip}", get(intel_lookup))
        .route("/api/geo/events", get(geo_events))
        .route("/api/ip-policy", get(get_ip_policy).post(set_ip_policy))
        .route("/api/databases", get(databases).post(attach_db))
        .route("/api/databases/{name}", delete(remove_db))
        .route("/api/databases/{name}/scan", post(scan_db))
        .route("/api/databases/{name}/protection", post(protect_db))
        .route("/api/db-findings", get(db_findings))
        .route("/api/db-findings/{id}/{action}", post(db_finding_action))
        .route("/api/db-threats", get(db_threats))
        .route("/api/requests", get(hunt_requests))
        .route("/api/requests/{id}", get(inspect_request))
        .route("/api/ip-deny", post(ip_deny))
        .route("/api/v1/events", post(ingest))
        .merge(crate::features::routes())
}

async fn setup_status_route(State(state): State<AppState>) -> Result<Json<Value>, AppError> {
    Ok(Json(serde_json::to_value(setup_status(&state.store).await?).unwrap_or(json!({}))))
}

async fn providers() -> Json<Value> {
    Json(json!(list_providers()))
}

#[derive(Deserialize)]
struct SetupBody {
    email: String,
    name: String,
    password: String,
    provider: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    api_key: String,
    #[serde(default)]
    upstream: String,
    #[serde(default)]
    service_name: String,
    #[serde(default)]
    repo_path: String,
}

async fn setup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<SetupBody>,
) -> Result<Response, AppError> {
    limit(&state.login_limiter, "setup")?;
    if !body.provider.trim().is_empty() {
        symbiote_ai::resolve(&body.provider, &body.model, &body.base_url, &body.api_key)
            .map_err(|err| AppError::bad(err.to_string()))?;
    }
    let attaching = !body.upstream.trim().is_empty() || !body.service_name.trim().is_empty();
    if attaching && (!valid_service_name(&body.service_name) || !valid_upstream(&body.upstream)) {
        return Err(AppError::bad("service name and an http upstream are both required"));
    }
    if !body.repo_path.trim().is_empty() && !std::path::Path::new(body.repo_path.trim()).is_dir() {
        return Err(AppError::bad("repo path is not a directory"));
    }
    let created = create_admin(&state.store, &body.email, &body.name, &body.password).await?;
    if !body.provider.trim().is_empty() {
        set_ai(
            &state.store,
            &user_from_out(&created.user),
            &body.provider,
            &body.model,
            &body.base_url,
            Some(&body.api_key),
        )
        .await?;
    }
    if attaching {
        attach_service(
            &state.store,
            &user_from_out(&created.user),
            &body.service_name,
            &body.upstream,
            {
                let path = body.repo_path.trim();
                if path.is_empty() { None } else { Some(path) }
            },
        )
        .await?;
    } else if !body.repo_path.trim().is_empty() {
        let path = std::path::Path::new(body.repo_path.trim());
        if path.is_dir() {
            let canon = path.canonicalize().map_err(|err| AppError::bad(err.to_string()))?;
            state.store.ensure_watch(&canon.to_string_lossy()).await?;
        } else {
            return Err(AppError::bad("repo path is not a directory"));
        }
    }
    authed(&state, &headers, &created.user.id, json!({"user": created.user})).await
}

fn user_from_out(user: &UserOut) -> User {
    User {
        id: user.id.clone(),
        email: user.email.clone(),
        name: user.name.clone(),
        capabilities: user.capabilities.clone(),
        active: user.active,
    }
}

#[derive(Deserialize)]
struct LoginBody {
    email: String,
    password: String,
}

async fn login(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<LoginBody>) -> Result<Response, AppError> {
    limit(&state.login_limiter, &format!("login:{}", body.email.trim().to_lowercase()))?;
    let user = state
        .store
        .verify_login(&body.email, &body.password)
        .await
        .map_err(AppError::Store)?;
    authed(&state, &headers, &user.id, json!({"user": UserOut::from(&user)})).await
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = crate::auth::read_cookie(&headers, crate::auth::SESSION_COOKIE) {
        let _ = state.store.revoke_session(token).await;
    }
    let mut response = Json(json!({"ok": true})).into_response();
    crate::auth::clear_session_cookies(&state, &headers, &mut response);
    response
}

async fn me(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(Json(json!({"user": UserOut::from(&user)})))
}

async fn events(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ReadMonitor)?;
    Ok(Json(json!(state.store.list_events(100).await?)))
}

async fn services(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(Json(serde_json::to_value(list_services(&state.store, &user).await?).unwrap_or(json!([]))))
}

#[derive(Deserialize)]
struct ServiceBody {
    name: String,
    upstream: String,
    #[serde(default)]
    repo: String,
}

async fn create_service(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ServiceBody>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    let row = attach_service(
        &state.store,
        &user,
        &body.name,
        &body.upstream,
        Some(body.repo.as_str()).filter(|repo| !repo.trim().is_empty()),
    )
    .await?;
    Ok(Json(serde_json::to_value(row).unwrap_or(json!({}))))
}

#[derive(Deserialize)]
struct AutoBody {
    enabled: bool,
}

async fn auto_apply(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<AutoBody>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ApprovePatch)?;
    let row = state.store.set_auto_apply(&name, body.enabled).await?;
    Ok(Json(json!({
        "name": row.name,
        "auto_apply": row.auto_apply,
    })))
}

async fn alerts(State(state): State<AppState>, headers: HeaderMap, Query(query): Query<crate::soc::AlertListQuery>) -> Response {
    crate::soc::alerts_entry(state, headers, query).await
}

#[derive(Deserialize)]
struct StatusBody {
    status: String,
}

async fn alert_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<StatusBody>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    if !can_write(&user) {
        return Err(AppError::Action(ActionError::Forbidden));
    }
    let row = state.store.set_alert_status(&id, &body.status).await?;
    Ok(Json(json!(row)))
}

#[derive(Deserialize)]
struct ScanBody {
    #[serde(default)]
    service: String,
    #[serde(default)]
    alert_id: String,
}

async fn scans(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<ScanBody>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    let report = start_scan(
        &state.store,
        &state.http,
        &user,
        Some(body.service.as_str()).filter(|value| !value.is_empty()),
        Some(body.alert_id.as_str()).filter(|value| !value.is_empty()),
    )
    .await?;
    Ok(Json(serde_json::to_value(report).unwrap_or(json!({}))))
}

async fn findings(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(Json(serde_json::to_value(list_findings(&state.store, &user).await?).unwrap_or(json!({}))))
}

async fn apply_patch_route(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(Json(json!(apply_proposal(&state.store, &user, &id).await?)))
}

async fn reject_patch_route(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(Json(json!(reject_proposal(&state.store, &user, &id).await?)))
}

async fn investigations(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ReadMonitor)?;
    Ok(Json(json!(state.store.list_investigations(50).await?)))
}

#[derive(Deserialize)]
struct InvestigateBody {
    event_id: String,
}

async fn investigate(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<InvestigateBody>,
) -> Result<Json<Value>, crate::api::ApiError> {
    let user = caller(&state, &headers).await?;
    let row = crate::ai_engine::investigate(&state, &user, &body.event_id).await?;
    Ok(Json(serde_json::to_value(row).unwrap_or(json!({}))))
}

async fn users(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ManageUsers)?;
    let list: Vec<UserOut> = state.store.list_users().await?.iter().map(UserOut::from).collect();
    Ok(Json(json!(list)))
}

#[derive(Deserialize)]
struct CreateUserBody {
    email: String,
    name: String,
    password: String,
    #[serde(default)]
    preset: String,
}

async fn create_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<CreateUserBody>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ManageUsers)?;
    let caps = preset(if body.preset.is_empty() { "viewer" } else { &body.preset })
        .ok_or_else(|| AppError::bad("preset must be admin, analyst, operator, or viewer"))?;
    let created = state
        .store
        .create_user(&body.email, &body.name, &body.password, &caps)
        .await?;
    Ok(Json(json!(UserOut::from(&created))))
}

#[derive(Deserialize)]
struct CapsBody {
    #[serde(default)]
    preset: String,
    #[serde(default)]
    capabilities: Option<Vec<Capability>>,
}

async fn update_caps(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(email): Path<String>,
    Json(body): Json<CapsBody>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    let updated = grant_capability(
        &state.store,
        &user,
        &email,
        Some(body.preset.as_str()).filter(|value| !value.is_empty()),
        body.capabilities,
    )
    .await?;
    Ok(Json(json!(updated)))
}

#[derive(Deserialize)]
struct TokenBody {
    email: String,
}

async fn mint_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<TokenBody>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ManageUsers)?;
    let target = state.store.get_user_by_email(&body.email).await?;
    require(&target, Capability::UseMcp).map_err(|_| {
        AppError::bad("grant use_mcp before minting a token")
    })?;
    let token = state.store.create_mcp_token(&target.id).await?;
    Ok(Json(json!({"token": token, "email": target.email})))
}

#[derive(Deserialize)]
struct AiBody {
    provider: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    base_url: String,
    #[serde(default)]
    api_key: String,
}

async fn update_ai(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<AiBody>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    let saved = set_ai(
        &state.store,
        &user,
        &body.provider,
        &body.model,
        &body.base_url,
        Some(body.api_key.as_str()).filter(|key| !key.is_empty()),
    )
    .await?;
    Ok(Json(saved))
}

async fn ingest(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, AppError> {
    if !ingest_allowed(&state, &headers) {
        return Err(AppError::Action(ActionError::Unauthorized));
    }
    let fallback = state.store.proxied_service().await.ok().flatten().map(|s| s.name).unwrap_or_else(|| "default".into());
    let ev = symbiote_behavior::event::normalize(&body, &fallback).map_err(AppError::bad)?;
    let outcome = inspect(&InspectInput {
        path: &ev.path,
        query: &ev.query,
        body: "",
        user_agent: &ev.user_agent,
        ai_prefixes: &state.config.ai_route_prefixes,
        block_threshold: state.config.block_threshold,
    });
    let failure = ev.status.is_some_and(|status| status >= 500);
    let blocked = outcome.blocked || ev.blocked;
    let event = state
        .store
        .record_event(
            NewEvent {
                service: ev.service.clone(),
                method: ev.method.clone(),
                path: ev.path.clone(),
                query: if ev.query.is_empty() { None } else { Some(ev.query.clone()) },
                status: ev.status,
                src_ip: if ev.src_ip.is_empty() { None } else { Some(ev.src_ip.clone()) },
                user_agent: Some(ev.user_agent.clone()),
                body_hash: ev.body_hash.clone(),
                rule: outcome.rule,
                risk_score: outcome.analysis.risk_score as i64,
                blocked,
                failure,
                mark: if blocked {
                    "block".into()
                } else if failure {
                    "failure".into()
                } else {
                    "ok".into()
                },
                occurred_at: ev.occurred_at.clone(),
            },
            state.config.alert_threshold as i64,
        )
        .await?;
    let worker = state.clone();
    tokio::spawn(async move { crate::behavior::observe_ingest(&worker, &ev).await });
    let flagged = outcome.analysis.flagged;
    Ok(Json(json!({
        "success": true,
        "id": event.id,
        "mark": event.mark,
        "data": {"id": event.id, "service": event.service, "flagged": flagged, "mark": event.mark},
    })))
}

async fn intel_status(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ReadMonitor)?;
    Ok(Json(json!(state.intel.status())))
}

async fn intel_refresh(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::AttachService)?;
    let intel = state.intel.clone();
    tokio::spawn(async move {
        intel.refresh(true).await;
    });
    Ok(Json(json!({"started": true})))
}

async fn intel_lookup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(ip): Path<String>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ReadMonitor)?;
    let info = state.intel.lookup_str(&ip).ok_or_else(|| AppError::bad("not an IP address"))?;
    let mut out = json!(info);
    out["iocs"] = json!(crate::detections::ioc_matches_ip(&state, &ip));
    Ok(Json(out))
}

#[derive(Deserialize)]
struct GeoQuery {
    limit: Option<i64>,
}

async fn geo_events(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<GeoQuery>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ReadMonitor)?;
    let events = state.store.list_events(q.limit.unwrap_or(300).clamp(1, 2000)).await?;
    let rows: Vec<Value> = events
        .into_iter()
        .map(|event| {
            let geo = event.src_ip.as_deref().and_then(|ip| state.intel.lookup_str(ip));
            let mut row = json!(event);
            row["geo"] = json!(geo);
            row
        })
        .collect();
    Ok(Json(json!(rows)))
}

#[derive(Deserialize)]
struct PolicyQuery {
    service: Option<String>,
}

async fn get_ip_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PolicyQuery>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ReadMonitor)?;
    Ok(Json(json!(state.store.ip_policy(q.service.as_deref().unwrap_or("*")).await?)))
}

async fn set_ip_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<IpPolicy>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::AttachService)?;
    if body.allow.iter().chain(body.deny.iter()).any(|c| symbiote_intel::ranges::parse_cidr(c).is_none()) {
        return Err(AppError::bad("allow and deny entries must be IPs or CIDRs"));
    }
    if body.service != "*" && !body.service.is_empty() && !valid_service_name(&body.service) {
        return Err(AppError::bad("unknown service name"));
    }
    Ok(Json(json!(state.store.set_ip_policy(&body).await?)))
}

pub(crate) fn to_json<T: serde::Serialize>(value: T) -> Json<Value> {
    Json(serde_json::to_value(value).unwrap_or(json!({})))
}

async fn databases(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(to_json(dbx::list_databases(&state.store, &user).await?))
}

#[derive(Deserialize)]
struct AttachDbBody {
    name: String,
    connection_string: String,
    #[serde(default)]
    terminate_threats: bool,
}

async fn attach_db(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<AttachDbBody>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(to_json(dbx::attach_database(&state.store, &user, &body.name, &body.connection_string, body.terminate_threats).await?))
}

async fn remove_db(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    dbx::remove_database(&state.store, &user, &name).await?;
    Ok(Json(json!({"removed": name})))
}

async fn scan_db(State(state): State<AppState>, headers: HeaderMap, Path(name): Path<String>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(to_json(dbx::scan_database(&state.store, &user, &name).await?))
}

#[derive(Deserialize)]
struct ProtectBody {
    terminate_threats: bool,
}

async fn protect_db(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<ProtectBody>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(to_json(dbx::set_db_protection(&state.store, &user, &name, body.terminate_threats).await?))
}

#[derive(Deserialize)]
struct DbQuery {
    database: Option<String>,
    #[serde(default)]
    all: Option<String>,
}

async fn db_findings(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<DbQuery>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    let all = matches!(q.all.as_deref(), Some("1" | "true"));
    Ok(to_json(dbx::list_db_findings(&state.store, &user, q.database.as_deref().filter(|s| !s.is_empty()), all).await?))
}

async fn db_finding_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, action)): Path<(String, String)>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    let row = match action.as_str() {
        "apply" => dbx::apply_db_fix(&state.store, &user, &id).await?,
        "rollback" => dbx::rollback_db_fix(&state.store, &user, &id).await?,
        "dismiss" => dbx::dismiss_db_finding(&state.store, &user, &id).await?,
        _ => return Err(AppError::bad("action must be apply, rollback or dismiss")),
    };
    Ok(to_json(row))
}

async fn db_threats(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<DbQuery>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(to_json(dbx::list_db_threats(&state.store, &user, q.database.as_deref().filter(|s| !s.is_empty())).await?))
}

#[derive(Deserialize, Default)]
struct HuntQuery {
    flagged: Option<String>,
    rule: Option<String>,
    ip: Option<String>,
    method: Option<String>,
    q: Option<String>,
    service: Option<String>,
    before: Option<String>,
    limit: Option<i64>,
}

async fn hunt_requests(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<HuntQuery>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    let filter = symbiote_store::HuntFilter {
        flagged: matches!(q.flagged.as_deref(), Some("1" | "true" | "yes")),
        rule: q.rule,
        ip: q.ip,
        method: q.method,
        text: q.q,
        service: q.service,
        before: q.before,
        limit: q.limit.unwrap_or(100),
    };
    Ok(to_json(dbx::hunt_requests(&state.store, &user, &filter).await?))
}

async fn inspect_request(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(to_json(dbx::inspect_request(&state.store, &user, &id).await?))
}

#[derive(Deserialize)]
struct DenyBody {
    ip: String,
    #[serde(default = "yes")]
    denied: bool,
}

fn yes() -> bool {
    true
}

async fn ip_deny(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<DenyBody>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(to_json(dbx::set_ip_denied(&state.store, &user, &body.ip, body.denied).await?))
}

pub(crate) async fn caller(state: &AppState, headers: &HeaderMap) -> Result<User, AppError> {
    match crate::auth::resolve(state, headers, None).await {
        Ok(Some(current)) => Ok(current.user),
        Ok(None) => Err(AppError::Action(ActionError::Unauthorized)),
        Err(_) => Err(AppError::Action(ActionError::Unauthorized)),
    }
}

fn ingest_allowed(state: &AppState, headers: &HeaderMap) -> bool {
    let presented = headers
        .get("x-symbiote-key")
        .or_else(|| headers.get("x-venom-key"))
        .and_then(|value| value.to_str().ok());
    match (state.config.ingest_key.as_deref(), presented) {
        (Some(expected), Some(got)) => crate::auth::constant_eq(expected.as_bytes(), got.as_bytes()),
        (None, _) if !state.config.production => true,
        _ => false,
    }
}

fn limit(limiter: &symbiote_core::RateLimiter, key: &str) -> Result<(), AppError> {
    match limiter.check(key) {
        RateDecision::Allow => Ok(()),
        RateDecision::Deny { retry_after_secs } => Err(AppError::Rate { retry: retry_after_secs }),
    }
}

async fn authed(state: &AppState, headers: &HeaderMap, user_id: &str, body: Value) -> Result<Response, AppError> {
    let user = state.store.get_user(user_id).await?;
    let mut response = Json(body).into_response();
    crate::auth::start_session(state, headers, &user, None, &mut response)
        .await
        .map_err(|err| AppError::bad(err.message))?;
    Ok(response)
}

pub(crate) enum AppError {
    Action(ActionError),
    Store(StoreError),
    Rate { retry: u64 },
}

impl AppError {
    pub(crate) fn bad(message: impl Into<String>) -> Self {
        Self::Action(ActionError::BadRequest(message.into()))
    }
}

impl From<ActionError> for AppError {
    fn from(err: ActionError) -> Self {
        Self::Action(err)
    }
}

impl From<AuthzError> for AppError {
    fn from(err: AuthzError) -> Self {
        match err {
            AuthzError::Forbidden | AuthzError::Disabled => Self::Action(ActionError::Forbidden),
        }
    }
}

impl From<StoreError> for AppError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, message, retry) = match self {
            AppError::Action(ActionError::Unauthorized) => (StatusCode::UNAUTHORIZED, "unauthorized".into(), None),
            AppError::Action(ActionError::Forbidden) => (StatusCode::FORBIDDEN, "insufficient permissions".into(), None),
            AppError::Action(ActionError::Conflict(message)) => (StatusCode::CONFLICT, message, None),
            AppError::Action(ActionError::BadRequest(message)) => (StatusCode::BAD_REQUEST, message, None),
            AppError::Action(ActionError::NotFound(message)) => (StatusCode::NOT_FOUND, message, None),
            AppError::Action(ActionError::Failed(message)) => (StatusCode::BAD_GATEWAY, message, None),
            AppError::Store(StoreError::InvalidCredentials) => (StatusCode::UNAUTHORIZED, "invalid credentials".into(), None),
            AppError::Store(StoreError::NotFound) => (StatusCode::NOT_FOUND, "not found".into(), None),
            AppError::Store(StoreError::AlreadySetup) => (StatusCode::CONFLICT, "setup already completed".into(), None),
            AppError::Store(StoreError::Bad(message)) => (StatusCode::BAD_REQUEST, message, None),
            AppError::Store(StoreError::Db(_) | StoreError::Io(_)) => (StatusCode::INTERNAL_SERVER_ERROR, "storage error".into(), None),
            AppError::Rate { retry } => (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded".into(), Some(retry)),
        };
        let mut response = (status, Json(json!({"error": message}))).into_response();
        if let Some(retry) = retry {
            if let Ok(value) = HeaderValue::from_str(&retry.to_string()) {
                response.headers_mut().insert("retry-after", value);
            }
        }
        response
    }
}
