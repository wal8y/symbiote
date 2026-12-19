use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use symbiote_store::{AccountPatch, Capability, NewApiToken, StoreError, ALL_CAPS};

use crate::api::{ok_with, ApiError, ApiResult};
use crate::audit::{record, Actor};
use crate::auth::{CurrentUser, RequireAdmin, Role};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/access/overview", get(overview))
        .route("/api/access/capabilities", get(capabilities))
        .route("/api/access/roles", get(list_roles).post(create_role))
        .route("/api/access/roles/{id}", put(update_role).delete(delete_role))
        .route("/api/access/users/{id}/role", put(assign_role))
        .route("/api/access/users/{id}/sso", delete(unlink_sso))
        .route("/api/access/tokens", get(list_tokens).post(create_token))
        .route("/api/access/tokens/{id}", delete(revoke_token))
}

fn cap_info(cap: Capability) -> (&'static str, &'static str) {
    match cap {
        Capability::ManageUsers => ("Manage users", "Create users, change roles, configure single sign-on and security policy"),
        Capability::ManageAi => ("Manage AI", "Configure AI providers, agents and limits"),
        Capability::AttachService => ("Attach services", "Attach backends and databases, change proxy and defense settings"),
        Capability::ReadMonitor => ("Read monitoring", "View dashboards, alerts, incidents, logs and reports"),
        Capability::Scan => ("Scan", "Run scans and handle alerts and incidents"),
        Capability::Investigate => ("Investigate", "Run AI investigations and threat hunts"),
        Capability::ApprovePatch => ("Approve patches", "Approve and apply proposed fixes"),
        Capability::UseMcp => ("Use MCP", "Use the MCP server and API tokens"),
    }
}

fn catalog() -> Vec<Value> {
    ALL_CAPS
        .iter()
        .map(|cap| {
            let (label, description) = cap_info(*cap);
            json!({"id": cap, "label": label, "description": description})
        })
        .collect()
}

fn presets() -> Vec<Value> {
    [Role::Admin, Role::Analyst, Role::Viewer].iter().map(|role| json!({"id": role.as_str(), "name": role.as_str(), "builtIn": true, "capabilities": role.capabilities()})).collect()
}

async fn capabilities(_: CurrentUser) -> ApiResult {
    Ok(ok_with(json!({"capabilities": catalog(), "presets": presets()})))
}

async fn overview(State(state): State<AppState>, RequireAdmin(_): RequireAdmin) -> ApiResult {
    let accounts = state.store.list_accounts().await?;
    let extras = state.store.user_extras().await?;
    let roles = state.store.list_custom_roles().await?;
    let identities = state.store.sso_identities(None).await?;
    let mfa = state.store.mfa_enabled_users().await?;
    let tokens = state.store.list_api_tokens(None).await?;
    let policy = crate::sso::policy(&state).await;
    let users: Vec<Value> = accounts
        .iter()
        .map(|row| {
            let mut value = crate::auth::public_user(row);
            let extra = extras.iter().find(|e| e.user_id == row.id);
            let custom = extra
                .and_then(|e| e.custom_role.as_ref())
                .and_then(|id| roles.iter().find(|r| &r.id == id))
                .filter(|role| {
                    let mut a = role.capabilities.clone();
                    let mut b = row.capabilities.clone();
                    a.sort_by_key(|c| format!("{c:?}"));
                    b.sort_by_key(|c| format!("{c:?}"));
                    a == b
                });
            value["customRole"] = custom.map(|r| json!({"id": r.id, "name": r.name})).unwrap_or(Value::Null);
            value["authSource"] = json!(extra.map(|e| e.auth_source.as_str()).unwrap_or("local"));
            value["sso"] = json!(identities.iter().filter(|i| i.user_id == row.id).collect::<Vec<_>>());
            value["mfaEnabled"] = json!(mfa.contains(&row.id));
            value["activeTokens"] = json!(tokens.iter().filter(|t| t.user_id == row.id && t.status == "active").count());
            value["breakGlass"] = json!(policy.break_glass_emails.iter().any(|e| e.eq_ignore_ascii_case(&row.email)));
            value
        })
        .collect();
    Ok(ok_with(json!({
        "users": users,
        "roles": roles,
        "presets": presets(),
        "capabilities": catalog(),
        "policy": policy,
    })))
}

async fn list_roles(State(state): State<AppState>, _: CurrentUser) -> ApiResult {
    Ok(ok_with(json!({"roles": state.store.list_custom_roles().await?, "presets": presets()})))
}

#[derive(Deserialize)]
struct RoleBody {
    name: String,
    #[serde(default)]
    description: String,
    capabilities: Vec<Capability>,
}

fn store_err(err: StoreError) -> ApiError {
    match err {
        StoreError::NotFound => ApiError::not_found("Not found"),
        StoreError::Bad(message) => ApiError::bad(message),
        other => other.into(),
    }
}

async fn create_role(State(state): State<AppState>, RequireAdmin(admin): RequireAdmin, Json(body): Json<RoleBody>) -> Result<(StatusCode, Json<Value>), ApiError> {
    let (role, _) = state.store.save_custom_role(None, &body.name, &body.description, &body.capabilities).await.map_err(store_err)?;
    record(&state, Actor::from(&admin), "role.create", Some(("role", &role.id)), json!({"name": role.name, "capabilities": role.capabilities})).await;
    Ok((StatusCode::CREATED, ok_with(json!({"role": role}))))
}

async fn update_role(State(state): State<AppState>, RequireAdmin(admin): RequireAdmin, Path(id): Path<String>, Json(body): Json<RoleBody>) -> ApiResult {
    let (role, members) = state.store.save_custom_role(Some(&id), &body.name, &body.description, &body.capabilities).await.map_err(store_err)?;
    record(&state, Actor::from(&admin), "role.update", Some(("role", &role.id)), json!({"name": role.name, "capabilities": role.capabilities, "membersUpdated": members})).await;
    Ok(ok_with(json!({"role": role, "membersUpdated": members})))
}

async fn delete_role(State(state): State<AppState>, RequireAdmin(admin): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    let role = state.store.custom_role(&id).await.map_err(store_err)?;
    let detached = state.store.delete_custom_role(&role.id).await.map_err(store_err)?;
    record(&state, Actor::from(&admin), "role.delete", Some(("role", &role.id)), json!({"name": role.name, "membersDetached": detached})).await;
    Ok(ok_with(json!({"membersDetached": detached})))
}

#[derive(Deserialize)]
struct AssignBody {
    role: String,
}

async fn assign_role(State(state): State<AppState>, RequireAdmin(admin): RequireAdmin, Path(id): Path<String>, Json(body): Json<AssignBody>) -> ApiResult {
    let (caps, custom, label) = if let Some(role_id) = body.role.strip_prefix("custom:") {
        let role = state.store.custom_role(role_id).await.map_err(|_| ApiError::bad("Unknown role"))?;
        (role.capabilities, Some(role.id), role.name)
    } else {
        let role = Role::parse(&body.role).ok_or_else(|| ApiError::bad("Unknown role"))?;
        (role.capabilities(), None, role.as_str().to_string())
    };
    let (row, _) = state.store.update_account(&id, AccountPatch { capabilities: Some(caps), ..Default::default() }).await.map_err(store_err)?;
    state.store.set_user_custom_role(&id, custom.as_deref()).await?;
    record(&state, Actor::from(&admin), "user.role", Some(("user", &id)), json!({"email": row.email, "role": label})).await;
    Ok(ok_with(json!({"user": crate::auth::public_user(&row), "customRole": custom})))
}

async fn unlink_sso(State(state): State<AppState>, RequireAdmin(admin): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    let removed = state.store.unlink_sso_identities(&id).await?;
    record(&state, Actor::from(&admin), "user.sso_unlink", Some(("user", &id)), json!({"removed": removed})).await;
    Ok(ok_with(json!({"removed": removed})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenQuery {
    user_id: Option<String>,
    all: Option<bool>,
}

async fn list_tokens(State(state): State<AppState>, current: CurrentUser, Query(query): Query<TokenQuery>) -> ApiResult {
    let scope = match (&query.user_id, query.all.unwrap_or(false)) {
        (_, true) => {
            current.require(Role::Admin)?;
            None
        }
        (Some(user), _) if user != current.id() => {
            current.require(Role::Admin)?;
            Some(user.clone())
        }
        _ => Some(current.id().to_string()),
    };
    let tokens = state.store.list_api_tokens(scope.as_deref()).await?;
    Ok(ok_with(json!({"tokens": tokens})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TokenBody {
    user_id: Option<String>,
    #[serde(default)]
    name: String,
    scopes: Option<Vec<Capability>>,
    expires_in_days: Option<i64>,
}

async fn create_token(State(state): State<AppState>, current: CurrentUser, Json(body): Json<TokenBody>) -> Result<(StatusCode, Json<Value>), ApiError> {
    if current.session_id().is_none() {
        return Err(ApiError::forbidden("Create tokens from a signed-in browser session"));
    }
    let target = body.user_id.clone().unwrap_or_else(|| current.id().to_string());
    if target != current.id() {
        current.require(Role::Admin)?;
    }
    let expires_at = match body.expires_in_days {
        Some(days) if (1..=3650).contains(&days) => Some(chrono::Utc::now() + chrono::Duration::days(days)),
        Some(0) | None => None,
        Some(_) => return Err(ApiError::bad("Expiry must be between 1 and 3650 days, or 0 for none")),
    };
    let spec = NewApiToken { name: body.name, scopes: body.scopes.filter(|s| !s.is_empty()), expires_at, created_by: Some(current.email().to_string()) };
    let (token, row) = state.store.issue_api_token(&target, &spec).await.map_err(store_err)?;
    record(
        &state,
        Actor::from(&current),
        "token.create",
        Some(("token", &row.id)),
        json!({"user": row.user_email, "name": row.name, "scopes": row.scopes, "expiresAt": row.expires_at}),
    )
    .await;
    Ok((StatusCode::CREATED, ok_with(json!({"token": token, "info": row}))))
}

async fn revoke_token(State(state): State<AppState>, current: CurrentUser, Path(id): Path<String>) -> ApiResult {
    let row = state.store.api_token(&id).await.map_err(|_| ApiError::not_found("Token not found"))?;
    if row.user_id != current.id() {
        current.require(Role::Admin)?;
    }
    let row = state.store.revoke_api_token(&id).await?;
    record(&state, Actor::from(&current), "token.revoke", Some(("token", &id)), json!({"user": row.user_email, "name": row.name})).await;
    Ok(ok_with(json!({"token": row})))
}
