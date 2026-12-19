use std::net::SocketAddr;
use std::time::Duration;

use axum::extract::{ConnectInfo, FromRequestParts, Path, Request, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use symbiote_core::{RateDecision, RateLimiter};
use symbiote_store::{can_write, AccountPatch, AccountRow, Capability, Store, User};

use crate::api::{done, ok_with, ApiError, ApiResult};
use crate::state::AppState;

pub const SESSION_COOKIE: &str = "auth_token";
pub const CSRF_COOKIE: &str = "symbiote_csrf";
pub const CSRF_HEADER: &str = "x-csrf-token";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Viewer,
    Analyst,
    Admin,
}

impl Role {
    pub fn of(user: &User) -> Role {
        if user.capabilities.contains(&Capability::ManageUsers) {
            Role::Admin
        } else if can_write(user) {
            Role::Analyst
        } else {
            Role::Viewer
        }
    }

    pub fn parse(text: &str) -> Option<Role> {
        match text.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(Role::Admin),
            "analyst" | "operator" => Some(Role::Analyst),
            "viewer" => Some(Role::Viewer),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Analyst => "analyst",
            Role::Viewer => "viewer",
        }
    }

    pub fn capabilities(self) -> Vec<Capability> {
        symbiote_store::preset(self.as_str()).unwrap_or_else(|| vec![Capability::ReadMonitor])
    }
}

#[derive(Debug, Clone)]
pub enum AuthVia {
    Session { id: String, csrf: String },
    Bearer,
}

#[derive(Debug, Clone)]
pub struct CurrentUser {
    pub user: User,
    pub role: Role,
    pub via: AuthVia,
    pub ip: Option<String>,
}

impl CurrentUser {
    pub fn id(&self) -> &str {
        &self.user.id
    }

    pub fn email(&self) -> &str {
        &self.user.email
    }

    pub fn is_admin(&self) -> bool {
        self.role == Role::Admin
    }

    pub fn require(&self, role: Role) -> Result<(), ApiError> {
        if self.role >= role {
            Ok(())
        } else if role == Role::Admin {
            Err(ApiError::forbidden("Admin access required"))
        } else {
            Err(ApiError::forbidden("Insufficient permissions"))
        }
    }

    pub fn require_cap(&self, cap: Capability) -> Result<(), ApiError> {
        symbiote_store::require(&self.user, cap).map_err(ApiError::from)
    }

    pub fn require_write(&self, method: &Method) -> Result<(), ApiError> {
        if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
            Ok(())
        } else {
            self.require(Role::Analyst)
        }
    }

    pub fn session_id(&self) -> Option<&str> {
        match &self.via {
            AuthVia::Session { id, .. } => Some(id),
            AuthVia::Bearer => None,
        }
    }
}

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        if let Some(found) = parts.extensions.get::<CurrentUser>() {
            return Ok(found.clone());
        }
        let ip = client_ip(state, parts);
        let found = resolve(state, &parts.headers, ip).await?.ok_or_else(ApiError::unauthorized)?;
        parts.extensions.insert(found.clone());
        Ok(found)
    }
}

pub struct RequireAnalyst(pub CurrentUser);

impl FromRequestParts<AppState> for RequireAnalyst {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let user = CurrentUser::from_request_parts(parts, state).await?;
        user.require(Role::Analyst)?;
        Ok(Self(user))
    }
}

pub struct RequireAdmin(pub CurrentUser);

impl FromRequestParts<AppState> for RequireAdmin {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let user = CurrentUser::from_request_parts(parts, state).await?;
        user.require(Role::Admin)?;
        Ok(Self(user))
    }
}

pub struct WriterFor(pub CurrentUser);

impl FromRequestParts<AppState> for WriterFor {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let user = CurrentUser::from_request_parts(parts, state).await?;
        user.require_write(&parts.method)?;
        Ok(Self(user))
    }
}

pub async fn resolve(state: &AppState, headers: &HeaderMap, ip: Option<String>) -> Result<Option<CurrentUser>, ApiError> {
    if let Some(token) = read_cookie(headers, SESSION_COOKIE) {
        if let Some(session) = state.store.session(token).await? {
            let role = Role::of(&session.user);
            return Ok(Some(CurrentUser {
                user: session.user,
                role,
                via: AuthVia::Session { id: session.id, csrf: session.csrf },
                ip,
            }));
        }
    }
    let Some(token) = bearer(headers) else { return Ok(None) };
    let user = match state.subject(token) {
        Some(id) => match state.store.get_user(&id).await {
            Ok(user) => user,
            Err(_) => return Ok(None),
        },
        None => match state.store.user_for_token(token).await {
            Ok(user) => user,
            Err(_) => return Ok(None),
        },
    };
    if !user.active {
        return Ok(None);
    }
    let role = Role::of(&user);
    Ok(Some(CurrentUser { user, role, via: AuthVia::Bearer, ip }))
}

pub fn client_ip(state: &AppState, parts: &Parts) -> Option<String> {
    client_ip_from(state, &parts.headers, parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|info| info.0))
}

pub fn client_ip_from(state: &AppState, headers: &HeaderMap, peer: Option<SocketAddr>) -> Option<String> {
    if state.config.trust_proxy {
        let forwarded = headers
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(',').next())
            .map(str::trim)
            .filter(|value| value.parse::<std::net::IpAddr>().is_ok());
        if let Some(ip) = forwarded {
            return Some(ip.to_string());
        }
    }
    peer.map(|addr| addr.ip().to_string())
}

pub fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get_all(header::COOKIE).iter().filter_map(|value| value.to_str().ok()).find_map(|value| {
        value.split(';').map(str::trim).find_map(|part| {
            let (key, val) = part.split_once('=')?;
            (key == name && !val.is_empty()).then_some(val)
        })
    })
}

pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
        .filter(|token| !token.is_empty())
}

pub fn constant_eq(left: &[u8], right: &[u8]) -> bool {
    let mut diff = left.len() ^ right.len();
    for index in 0..left.len().max(right.len()) {
        let a = left.get(index).copied().unwrap_or(0);
        let b = right.get(index).copied().unwrap_or(0);
        diff |= usize::from(a ^ b);
    }
    diff == 0
}

pub fn is_https(state: &AppState, headers: &HeaderMap) -> bool {
    if state.config.production {
        return true;
    }
    state.config.trust_proxy
        && headers
            .get("x-forwarded-proto")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.split(',').next().map(str::trim) == Some("https"))
}

fn session_ttl_secs() -> i64 {
    std::env::var("SESSION_TTL_HOURS")
        .ok()
        .and_then(|value| value.trim().parse::<i64>().ok())
        .filter(|hours| (1..=24 * 90).contains(hours))
        .unwrap_or(24 * 7)
        * 3600
}

fn cookie(name: &str, value: &str, max_age: i64, http_only: bool, secure: bool) -> Option<HeaderValue> {
    let mut text = format!("{name}={value}; Path=/; SameSite=Lax; Max-Age={max_age}");
    if http_only {
        text.push_str("; HttpOnly");
    }
    if secure {
        text.push_str("; Secure");
    }
    HeaderValue::from_str(&text).ok()
}

pub async fn start_session(state: &AppState, headers: &HeaderMap, user: &User, ip: Option<&str>, response: &mut Response) -> Result<(), ApiError> {
    let ttl = session_ttl_secs();
    let agent = headers.get(header::USER_AGENT).and_then(|value| value.to_str().ok());
    let session = state.store.create_session(&user.id, ttl, ip, agent).await?;
    let secure = is_https(state, headers);
    let jar = response.headers_mut();
    for value in [
        cookie(SESSION_COOKIE, &session.token, ttl, true, secure),
        cookie(CSRF_COOKIE, &session.csrf, ttl, false, secure),
    ]
    .into_iter()
    .flatten()
    {
        jar.append(header::SET_COOKIE, value);
    }
    Ok(())
}

pub fn clear_session_cookies(state: &AppState, headers: &HeaderMap, response: &mut Response) {
    let secure = is_https(state, headers);
    for value in [cookie(SESSION_COOKIE, "", 0, true, secure), cookie(CSRF_COOKIE, "", 0, false, secure)].into_iter().flatten() {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn authority(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    Some(&rest[..end])
}

fn allowed_origin(state: &AppState, headers: &HeaderMap, origin: &str) -> bool {
    let Some(origin_host) = authority(origin) else { return false };
    let host = headers.get(header::HOST).and_then(|value| value.to_str().ok());
    let forwarded = if state.config.trust_proxy {
        headers.get("x-forwarded-host").and_then(|value| value.to_str().ok()).and_then(|value| value.split(',').next()).map(str::trim)
    } else {
        None
    };
    if host.is_some_and(|host| host.eq_ignore_ascii_case(origin_host)) || forwarded.is_some_and(|host| host.eq_ignore_ascii_case(origin_host)) {
        return true;
    }
    std::env::var("ALLOWED_ORIGINS")
        .ok()
        .is_some_and(|list| list.split(',').map(str::trim).any(|allowed| !allowed.is_empty() && allowed != "*" && allowed.trim_end_matches('/').eq_ignore_ascii_case(origin.trim_end_matches('/'))))
}

const TOKEN_EXEMPT: &[&str] = &["/api/auth/login", "/api/auth/setup", "/api/login", "/api/setup"];

pub async fn csrf_guard(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if matches!(*request.method(), Method::GET | Method::HEAD | Method::OPTIONS) {
        return next.run(request).await;
    }
    let headers = request.headers();
    let has_cookie = read_cookie(headers, SESSION_COOKIE).is_some();
    if !has_cookie && bearer(headers).is_some() {
        return next.run(request).await;
    }
    let origin = headers.get(header::ORIGIN).and_then(|value| value.to_str().ok());
    let referer = headers.get(header::REFERER).and_then(|value| value.to_str().ok());
    let origin_ok = match (origin, referer) {
        (Some(origin), _) => allowed_origin(&state, headers, origin),
        (None, Some(referer)) => allowed_origin(&state, headers, referer),
        (None, None) => true,
    };
    if !origin_ok {
        return reject_csrf();
    }
    if !has_cookie || TOKEN_EXEMPT.contains(&request.uri().path()) {
        return next.run(request).await;
    }
    let (mut parts, body) = request.into_parts();
    let ip = client_ip(&state, &parts);
    let current = match resolve(&state, &parts.headers, ip).await {
        Ok(current) => current,
        Err(err) => return err.into_response(),
    };
    if let Some(current) = current {
        if let AuthVia::Session { csrf, .. } = &current.via {
            let presented = parts.headers.get(CSRF_HEADER).and_then(|value| value.to_str().ok()).unwrap_or("");
            if !constant_eq(presented.as_bytes(), csrf.as_bytes()) {
                return reject_csrf();
            }
        }
        parts.extensions.insert(current);
    }
    next.run(Request::from_parts(parts, body)).await
}

fn reject_csrf() -> Response {
    ApiError::forbidden("CSRF check failed. Reload the page and try again.").with_code("csrf").into_response()
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/auth/setup-status", get(setup_status))
        .route("/api/auth/setup", post(setup))
        .route("/api/auth/login", post(login))
        .route("/api/auth/logout", post(logout))
        .route("/api/auth/me", get(me))
        .route("/api/auth/password", post(change_password))
        .route("/api/auth/users", get(list_users).post(create_user))
        .route("/api/auth/users/{id}", patch(update_user).delete(delete_user))
}

pub fn public_user(row: &AccountRow) -> Value {
    let user = User {
        id: row.id.clone(),
        email: row.email.clone(),
        name: row.name.clone(),
        capabilities: row.capabilities.clone(),
        active: row.active,
    };
    json!({
        "id": row.id,
        "email": row.email,
        "name": row.name,
        "role": Role::of(&user).as_str(),
        "active": row.active,
        "capabilities": row.capabilities,
        "lastLoginAt": row.last_login_at,
        "createdAt": row.created_at,
        "updatedAt": row.updated_at.clone().unwrap_or_else(|| row.created_at.clone()),
    })
}

async fn public_user_by_id(store: &Store, id: &str) -> Result<Value, ApiError> {
    Ok(public_user(&store.account(id).await?))
}

pub async fn needs_setup(state: &AppState) -> Result<bool, ApiError> {
    Ok(state.store.user_count().await? == 0)
}

async fn setup_status(State(state): State<AppState>) -> ApiResult {
    Ok(ok_with(json!({"needsSetup": needs_setup(&state).await?})))
}

struct LoginLimits {
    ip: RateLimiter,
}

impl Default for LoginLimits {
    fn default() -> Self {
        let max = std::env::var("AUTH_RATE_LIMIT_MAX").ok().and_then(|value| value.trim().parse().ok()).unwrap_or(30);
        Self { ip: RateLimiter::new(max, Duration::from_secs(15 * 60)) }
    }
}

fn throttle(state: &AppState, ip: Option<&str>, email: Option<&str>) -> Result<(), ApiError> {
    let limits = state.ext.get::<LoginLimits>();
    let mut checks = vec![(&limits.ip, format!("ip:{}", ip.unwrap_or("local")))];
    if let Some(email) = email {
        checks.push((&state.login_limiter, format!("login:{}", email.trim().to_lowercase())));
    }
    for (limiter, key) in checks {
        if let RateDecision::Deny { retry_after_secs } = limiter.check(&key) {
            let mut err = ApiError::too_many(retry_after_secs);
            err.message = "Too many authentication attempts. Try again later.".into();
            return Err(err);
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct SetupBody {
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    name: String,
}

async fn setup(State(state): State<AppState>, parts: Parts, Json(body): Json<SetupBody>) -> Result<Response, ApiError> {
    let ip = client_ip(&state, &parts);
    throttle(&state, ip.as_deref(), None)?;
    if !needs_setup(&state).await? {
        return Err(ApiError::bad("Setup already completed"));
    }
    let name = if body.name.trim().is_empty() { "Administrator" } else { body.name.trim() };
    let user = state.store.bootstrap(&body.email, name, &body.password).await?;
    crate::audit::record(&state, crate::audit::Actor::user(&user, ip.clone()), "user.setup", Some(("user", &user.id)), json!({"role": "admin"})).await;
    let mut response = ok_with(json!({"user": public_user_by_id(&state.store, &user.id).await?})).into_response();
    start_session(&state, &parts.headers, &user, ip.as_deref(), &mut response).await?;
    Ok(response)
}

#[derive(Deserialize)]
struct LoginBody {
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    password: String,
    #[serde(default)]
    otp: Option<String>,
    #[serde(default, rename = "recoveryCode")]
    recovery_code: Option<String>,
}

async fn login(State(state): State<AppState>, parts: Parts, Json(body): Json<LoginBody>) -> Result<Response, ApiError> {
    let ip = client_ip(&state, &parts);
    let email = body.email.or(body.username).unwrap_or_default();
    throttle(&state, ip.as_deref(), Some(&email))?;
    if needs_setup(&state).await? {
        return Err(ApiError::bad("Setup required").with("needsSetup", json!(true)));
    }
    if email.trim().is_empty() || body.password.is_empty() {
        return Err(ApiError::bad("Email and password are required"));
    }
    crate::sso::password_login_allowed(&state, &email).await?;
    let user = match state.store.verify_login(&email, &body.password).await {
        Ok(user) => user,
        Err(_) => {
            crate::audit::record(&state, crate::audit::Actor::named(email.trim().to_lowercase(), ip.clone()), "user.login_failed", None, json!({})).await;
            return Err(ApiError::new(StatusCode::UNAUTHORIZED, "Invalid email or password"));
        }
    };
    let mfa = crate::mfa::login_gate(&state, &user, body.otp.as_deref(), body.recovery_code.as_deref(), ip.clone()).await?;
    crate::audit::record(&state, crate::audit::Actor::user(&user, ip.clone()), "user.login", Some(("user", &user.id)), json!({"mfa": !mfa.is_null()})).await;
    let mut response = ok_with(json!({"user": public_user_by_id(&state.store, &user.id).await?, "mfa": mfa})).into_response();
    start_session(&state, &parts.headers, &user, ip.as_deref(), &mut response).await?;
    Ok(response)
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Result<Response, ApiError> {
    let mut redirect = None;
    if let Some(token) = read_cookie(&headers, SESSION_COOKIE) {
        if let Some(session) = state.store.session(token).await? {
            crate::audit::record(&state, crate::audit::Actor::user(&session.user, None), "user.logout", Some(("user", &session.user.id)), json!({})).await;
            redirect = crate::sso::logout_redirect(&state, &headers, &session.id).await;
        }
        state.store.revoke_session(token).await?;
    }
    let mut response = match redirect {
        Some(url) => ok_with(json!({"redirect": url})).into_response(),
        None => done().into_response(),
    };
    clear_session_cookies(&state, &headers, &mut response);
    Ok(response)
}

async fn me(State(state): State<AppState>, parts: Parts) -> ApiResult {
    let ip = client_ip(&state, &parts);
    let Some(current) = resolve(&state, &parts.headers, ip).await? else {
        return Ok(Json(json!({"authenticated": false})));
    };
    Ok(Json(json!({
        "authenticated": true,
        "user": current.user.email,
        "email": current.user.email,
        "name": current.user.name,
        "role": current.role.as_str(),
        "id": current.user.id,
        "capabilities": current.user.capabilities,
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PasswordBody {
    current_password: String,
    new_password: String,
}

async fn change_password(State(state): State<AppState>, current: CurrentUser, Json(body): Json<PasswordBody>) -> ApiResult {
    throttle(&state, current.ip.as_deref(), Some(current.email()))?;
    state
        .store
        .change_password(current.id(), &body.current_password, &body.new_password, current.session_id())
        .await
        .map_err(|err| match err {
            symbiote_store::StoreError::InvalidCredentials => ApiError::bad("Current password is wrong"),
            other => other.into(),
        })?;
    crate::audit::record(&state, crate::audit::Actor::from(&current), "user.password", Some(("user", current.id())), json!({})).await;
    Ok(done())
}

async fn list_users(State(state): State<AppState>, RequireAdmin(_): RequireAdmin) -> ApiResult {
    let users: Vec<Value> = state.store.list_accounts().await?.iter().map(public_user).collect();
    Ok(ok_with(json!({"users": users})))
}

#[derive(Deserialize)]
struct CreateUserBody {
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    role: String,
}

async fn create_user(State(state): State<AppState>, RequireAdmin(admin): RequireAdmin, Json(body): Json<CreateUserBody>) -> Result<(StatusCode, Json<Value>), ApiError> {
    let role = Role::parse(&body.role).unwrap_or(Role::Analyst);
    let name = if body.name.trim().is_empty() {
        body.email.split('@').next().unwrap_or("user").trim().to_string()
    } else {
        body.name.trim().to_string()
    };
    let user = state
        .store
        .create_user(&body.email, &name, &body.password, &role.capabilities())
        .await
        .map_err(|err| match err {
            symbiote_store::StoreError::Bad(message) if message == "email already exists" => ApiError::bad("Email already registered"),
            other => other.into(),
        })?;
    crate::audit::record(&state, crate::audit::Actor::from(&admin), "user.create", Some(("user", &user.id)), json!({"email": user.email, "role": role.as_str()})).await;
    Ok((StatusCode::CREATED, ok_with(json!({"user": public_user_by_id(&state.store, &user.id).await?}))))
}

#[derive(Deserialize)]
struct UpdateUserBody {
    name: Option<String>,
    role: Option<String>,
    active: Option<bool>,
    password: Option<String>,
}

async fn update_user(
    State(state): State<AppState>,
    RequireAdmin(admin): RequireAdmin,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<UpdateUserBody>,
) -> Result<Response, ApiError> {
    let role = body.role.as_deref().and_then(Role::parse);
    let password = body.password.filter(|value| !value.is_empty());
    let mut fields = Vec::new();
    if body.name.is_some() {
        fields.push("name");
    }
    if role.is_some() {
        fields.push("role");
    }
    if body.active.is_some() {
        fields.push("active");
    }
    if password.is_some() {
        fields.push("password");
    }
    let changed_own_password = password.is_some() && id == admin.user.id;
    let (row, outcome) = state
        .store
        .update_account(
            &id,
            AccountPatch {
                name: body.name,
                capabilities: role.map(Role::capabilities),
                active: body.active,
                password,
            },
        )
        .await?;
    crate::audit::record(&state, crate::audit::Actor::from(&admin), "user.update", Some(("user", &id)), json!({"fields": fields, "sessionsRevoked": outcome.revoked_sessions})).await;
    let mut response = ok_with(json!({"user": public_user(&row)})).into_response();
    if changed_own_password && row.active {
        let user = state.store.get_user(&id).await?;
        start_session(&state, &headers, &user, admin.ip.as_deref(), &mut response).await?;
    }
    Ok(response)
}

async fn delete_user(State(state): State<AppState>, RequireAdmin(admin): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    if id == admin.user.id {
        return Err(ApiError::bad("Cannot delete your own account"));
    }
    let removed = state.store.delete_account(&id).await.map_err(|err| match err {
        symbiote_store::StoreError::NotFound => ApiError::not_found("User not found"),
        other => other.into(),
    })?;
    crate::audit::record(&state, crate::audit::Actor::from(&admin), "user.delete", Some(("user", &id)), json!({"email": removed.email})).await;
    Ok(done())
}
