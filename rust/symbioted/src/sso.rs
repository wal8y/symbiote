pub mod oidc;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use jsonwebtoken::jwk::JwkSet;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use symbiote_store::{Capability, SsoProviderRow, SsoProviderSave, StoreError, User};

use crate::api::{ok_with, ApiError, ApiResult};
use crate::audit::{record, Actor};
use crate::auth::{client_ip, RequireAdmin, Role};
use crate::state::AppState;
use oidc::{Discovery, OidcError, RoleRule};

const STATE_COOKIE: &str = "symbiote_sso";
const POLICY_KEY: &str = "auth.policy";
const PENDING_TTL: Duration = Duration::from_secs(600);
const MAX_PENDING: usize = 2000;
const CACHE_TTL: Duration = Duration::from_secs(3600);
const FORCED_REFRESH_GAP: Duration = Duration::from_secs(30);
const MAX_BODY: usize = 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AuthPolicy {
    pub sso_only: bool,
    pub break_glass_emails: Vec<String>,
    pub mfa_required_roles: Vec<String>,
    pub public_url: Option<String>,
}

pub async fn policy(state: &AppState) -> AuthPolicy {
    state.store.setting_json::<AuthPolicy>(POLICY_KEY).await.ok().flatten().unwrap_or_default()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProviderConfig {
    pub scopes: String,
    pub groups_claim: String,
    pub role_rules: Vec<RoleRule>,
    pub default_role: String,
    pub allowed_domains: Vec<String>,
    pub jit_provisioning: bool,
    pub link_by_email: bool,
    pub require_verified_email: bool,
    pub sync_role_on_login: bool,
    pub use_userinfo: bool,
    pub token_auth: String,
    pub extra_hosts: Vec<String>,
    pub email_claim: String,
}

impl Default for ProviderConfig {
    fn default() -> Self {
        Self {
            scopes: "openid email profile".into(),
            groups_claim: "groups".into(),
            role_rules: Vec::new(),
            default_role: "viewer".into(),
            allowed_domains: Vec::new(),
            jit_provisioning: true,
            link_by_email: true,
            require_verified_email: true,
            sync_role_on_login: true,
            use_userinfo: false,
            token_auth: "basic".into(),
            extra_hosts: Vec::new(),
            email_claim: "email".into(),
        }
    }
}

pub fn presets() -> Value {
    json!([
        {"id": "google", "label": "Google", "issuer": "https://accounts.google.com", "hint": "Create an OAuth client (Web application) in Google Cloud Console. Google does not send groups; map roles by domain with the default role.",
         "config": {"scopes": "openid email profile", "groupsClaim": "groups", "extraHosts": ["oauth2.googleapis.com", "www.googleapis.com", "openidconnect.googleapis.com"], "requireVerifiedEmail": true}},
        {"id": "microsoft", "label": "Microsoft Entra ID", "issuer": "https://login.microsoftonline.com/{tenant-id}/v2.0", "hint": "App registration > Authentication > Web redirect URI. Add the groups claim (or app roles) under Token configuration.",
         "config": {"scopes": "openid email profile", "groupsClaim": "groups", "emailClaim": "email", "requireVerifiedEmail": false, "extraHosts": ["login.microsoftonline.com", "graph.microsoft.com"]}},
        {"id": "okta", "label": "Okta", "issuer": "https://{your-okta-domain}/oauth2/default", "hint": "Create an OIDC Web App integration. Add a groups claim to the ID token on the authorization server.",
         "config": {"scopes": "openid email profile groups", "groupsClaim": "groups", "requireVerifiedEmail": true}},
        {"id": "keycloak", "label": "Keycloak", "issuer": "https://{host}/realms/{realm}", "hint": "Create a confidential OpenID Connect client. Add a Group Membership mapper (claim groups, full path off) or use realm_access.roles.",
         "config": {"scopes": "openid email profile", "groupsClaim": "groups", "requireVerifiedEmail": true}},
        {"id": "authentik", "label": "Authentik", "issuer": "https://{host}/application/o/{app-slug}/", "hint": "Create an OAuth2/OpenID provider and application. Groups arrive in the groups claim of the profile scope.",
         "config": {"scopes": "openid email profile", "groupsClaim": "groups", "requireVerifiedEmail": true}},
        {"id": "generic", "label": "Generic OpenID Connect", "issuer": "https://idp.example.com", "hint": "Any OpenID Connect provider with a discovery document at /.well-known/openid-configuration.",
         "config": {"scopes": "openid email profile", "groupsClaim": "groups", "requireVerifiedEmail": true}}
    ])
}

fn preset_ids() -> [&'static str; 6] {
    ["google", "microsoft", "okta", "keycloak", "authentik", "generic"]
}

struct Pending {
    provider_id: String,
    verifier: String,
    nonce: String,
    redirect_uri: String,
    created: Instant,
}

#[derive(Default)]
struct PendingLogins {
    map: Mutex<HashMap<String, Pending>>,
}

impl PendingLogins {
    fn insert(&self, state: String, pending: Pending) -> Result<(), ApiError> {
        let mut map = self.map.lock().unwrap_or_else(|err| err.into_inner());
        map.retain(|_, p| p.created.elapsed() < PENDING_TTL);
        if map.len() >= MAX_PENDING {
            return Err(ApiError::too_many(60));
        }
        map.insert(state, pending);
        Ok(())
    }

    fn take(&self, state: &str) -> Option<Pending> {
        let mut map = self.map.lock().unwrap_or_else(|err| err.into_inner());
        map.remove(state).filter(|p| p.created.elapsed() < PENDING_TTL)
    }
}

#[derive(Default)]
struct OidcCache {
    discovery: Mutex<HashMap<String, (Discovery, Instant)>>,
    jwks: Mutex<HashMap<String, (JwkSet, Instant)>>,
}

struct OidcHttp(reqwest::Client);

impl Default for OidcHttp {
    fn default() -> Self {
        let client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("symbiote/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_default();
        Self(client)
    }
}

fn http(state: &AppState) -> reqwest::Client {
    state.ext.get::<OidcHttp>().0.clone()
}

async fn read_json(response: reqwest::Response) -> Result<(StatusCode, Value), String> {
    let status = StatusCode::from_u16(response.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    if response.content_length().is_some_and(|len| len as usize > MAX_BODY) {
        return Err("the identity provider response is too large".into());
    }
    let mut response = response;
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| format!("reading the identity provider response failed: {err}"))? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err("the identity provider response is too large".into());
        }
        body.extend_from_slice(&chunk);
    }
    let value = serde_json::from_slice(&body).map_err(|_| format!("the identity provider answered {status} without JSON"))?;
    Ok((status, value))
}

fn config_of(row: &SsoProviderRow) -> ProviderConfig {
    serde_json::from_value(row.config.clone()).unwrap_or_default()
}

fn issuer_of(row: &SsoProviderRow) -> String {
    row.issuer.trim().to_string()
}

pub async fn discover(state: &AppState, row: &SsoProviderRow, force: bool) -> Result<Discovery, String> {
    let issuer = issuer_of(row);
    let cache = state.ext.get::<OidcCache>();
    if !force {
        let map = cache.discovery.lock().unwrap_or_else(|err| err.into_inner());
        if let Some((found, at)) = map.get(&issuer) {
            if at.elapsed() < CACHE_TTL {
                return Ok(found.clone());
            }
        }
    }
    let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
    if oidc::host_of(&url).is_none() {
        return Err("the issuer is not a valid URL".into());
    }
    let response = http(state).get(&url).send().await.map_err(|err| format!("could not reach the issuer: {}", short_err(&err)))?;
    let (status, value) = read_json(response).await?;
    if !status.is_success() {
        return Err(format!("the discovery document answered {status}"));
    }
    let found: Discovery = serde_json::from_value(value).map_err(|err| format!("the discovery document is incomplete: {err}"))?;
    if found.issuer != issuer {
        return Err(format!("the discovery document names issuer {} instead of {}", found.issuer, issuer));
    }
    let extra = config_of(row).extra_hosts;
    for endpoint in [Some(&found.authorization_endpoint), Some(&found.token_endpoint), Some(&found.jwks_uri), found.userinfo_endpoint.as_ref(), found.end_session_endpoint.as_ref()].into_iter().flatten() {
        if !oidc::endpoint_allowed(&issuer, endpoint, &extra) {
            return Err(format!("endpoint {endpoint} is not on the issuer host; add its host to extra hosts if it is legitimate"));
        }
    }
    let mut map = cache.discovery.lock().unwrap_or_else(|err| err.into_inner());
    if map.len() > 64 {
        map.clear();
    }
    map.insert(issuer, (found.clone(), Instant::now()));
    Ok(found)
}

fn short_err(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        "timed out".into()
    } else if err.is_connect() {
        "connection failed".into()
    } else {
        "request failed".into()
    }
}

async fn jwks(state: &AppState, uri: &str, force: bool) -> Result<JwkSet, String> {
    let cache = state.ext.get::<OidcCache>();
    {
        let map = cache.jwks.lock().unwrap_or_else(|err| err.into_inner());
        if let Some((found, at)) = map.get(uri) {
            let fresh = at.elapsed() < CACHE_TTL;
            if (fresh && !force) || (force && at.elapsed() < FORCED_REFRESH_GAP) {
                return Ok(found.clone());
            }
        }
    }
    let response = http(state).get(uri).send().await.map_err(|err| format!("could not fetch the signing keys: {}", short_err(&err)))?;
    let (status, value) = read_json(response).await?;
    if !status.is_success() {
        return Err(format!("the key set answered {status}"));
    }
    let keys = value.get("keys").and_then(Value::as_array).cloned().unwrap_or_default();
    let parsed: Vec<_> = keys.into_iter().take(100).filter_map(|key| serde_json::from_value(key).ok()).collect();
    let set = JwkSet { keys: parsed };
    let mut map = cache.jwks.lock().unwrap_or_else(|err| err.into_inner());
    if map.len() > 64 {
        map.clear();
    }
    map.insert(uri.to_string(), (set.clone(), Instant::now()));
    Ok(set)
}

fn base_url(state: &AppState, headers: &HeaderMap, policy: &AuthPolicy) -> String {
    if let Some(url) = policy.public_url.as_deref().map(str::trim).filter(|u| u.starts_with("http://") || u.starts_with("https://")) {
        return url.trim_end_matches('/').to_string();
    }
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok()).filter(|h| h.chars().all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))).unwrap_or("127.0.0.1");
    let scheme = if crate::auth::is_https(state, headers) { "https" } else { "http" };
    format!("{scheme}://{host}")
}

fn callback_url(base: &str) -> String {
    format!("{base}/api/auth/sso/callback")
}

fn login_error(message: &str) -> Response {
    let mut url = url::Url::parse("http://x/login.html").unwrap_or_else(|_| unreachable!("static url"));
    url.query_pairs_mut().append_pair("sso_error", message);
    let target = format!("/login.html?{}", url.query().unwrap_or(""));
    let mut response = Redirect::to(&target).into_response();
    clear_state_cookie(&mut response);
    response
}

fn clear_state_cookie(response: &mut Response) {
    if let Ok(value) = HeaderValue::from_str(&format!("{STATE_COOKIE}=; Path=/api/auth/sso; Max-Age=0; HttpOnly; SameSite=Lax")) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

pub async fn password_login_allowed(state: &AppState, email: &str) -> Result<(), ApiError> {
    let policy = policy(state).await;
    if !policy.sso_only {
        return Ok(());
    }
    let email = email.trim().to_ascii_lowercase();
    if policy.break_glass_emails.iter().any(|allowed| allowed.trim().eq_ignore_ascii_case(&email)) {
        return Ok(());
    }
    Err(ApiError::forbidden("Password sign-in is disabled. Use single sign-on.").with_code("sso_only"))
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/auth/sso/providers", get(public_providers))
        .route("/api/auth/sso/{id}/start", get(start))
        .route("/api/auth/sso/callback", get(callback))
        .route("/api/sso/presets", get(list_presets))
        .route("/api/sso/providers", get(admin_list).post(admin_create))
        .route("/api/sso/providers/{id}", put(admin_update).delete(admin_delete))
        .route("/api/sso/providers/{id}/test", post(admin_test))
        .route("/api/auth/policy", get(get_policy).put(put_policy))
}

async fn public_providers(State(state): State<AppState>) -> ApiResult {
    let providers: Vec<Value> = state
        .store
        .list_sso_providers()
        .await?
        .into_iter()
        .filter(|row| row.enabled)
        .map(|row| json!({"id": row.id, "name": row.name, "preset": row.preset}))
        .collect();
    let policy = policy(&state).await;
    Ok(ok_with(json!({"providers": providers, "ssoOnly": policy.sso_only && !providers.is_empty()})))
}

#[derive(Deserialize)]
struct StartQuery {
    #[serde(default)]
    login_hint: Option<String>,
}

async fn start(State(state): State<AppState>, Path(id): Path<String>, Query(query): Query<StartQuery>, headers: HeaderMap) -> Response {
    let row = match state.store.sso_provider(&id).await {
        Ok(row) if row.enabled => row,
        _ => return login_error("That sign-in option is not available."),
    };
    let discovery = match discover(&state, &row, false).await {
        Ok(found) => found,
        Err(err) => {
            tracing::warn!("sso discovery for {} failed: {err}", row.name);
            return login_error("The identity provider could not be reached.");
        }
    };
    let config = config_of(&row);
    let policy = policy(&state).await;
    let redirect_uri = callback_url(&base_url(&state, &headers, &policy));
    let (verifier, challenge) = oidc::pkce_pair();
    let nonce = oidc::random_urlsafe(24);
    let login_state = oidc::random_urlsafe(24);
    let pending = Pending { provider_id: row.id.clone(), verifier, nonce: nonce.clone(), redirect_uri: redirect_uri.clone(), created: Instant::now() };
    if state.ext.get::<PendingLogins>().insert(login_state.clone(), pending).is_err() {
        return login_error("Too many sign-ins in progress. Try again in a minute.");
    }
    let Ok(mut url) = url::Url::parse(&discovery.authorization_endpoint) else {
        return login_error("The identity provider is misconfigured.");
    };
    let mut scopes: Vec<&str> = config.scopes.split_whitespace().collect();
    if !scopes.contains(&"openid") {
        scopes.insert(0, "openid");
    }
    {
        let mut pairs = url.query_pairs_mut();
        pairs
            .append_pair("response_type", "code")
            .append_pair("client_id", &row.client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("scope", &scopes.join(" "))
            .append_pair("state", &login_state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        if let Some(hint) = query.login_hint.as_deref().filter(|h| h.len() < 256) {
            pairs.append_pair("login_hint", hint);
        }
    }
    let mut response = Redirect::to(url.as_str()).into_response();
    let secure = crate::auth::is_https(&state, &headers);
    let cookie = format!("{STATE_COOKIE}={login_state}; Path=/api/auth/sso; Max-Age=600; HttpOnly; SameSite=Lax{}", if secure { "; Secure" } else { "" });
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

struct Failure {
    public: String,
    detail: String,
}

fn fail(public: &str, detail: impl Into<String>) -> Failure {
    Failure { public: public.into(), detail: detail.into() }
}

async fn callback(State(state): State<AppState>, parts: Parts, Query(query): Query<CallbackQuery>) -> Response {
    let ip = client_ip(&state, &parts);
    let headers = parts.headers.clone();
    let cookie_state = crate::auth::read_cookie(&headers, STATE_COOKIE).map(str::to_string);
    let Some(login_state) = query.state.clone().filter(|s| !s.is_empty() && s.len() <= 256) else {
        return login_error("The sign-in response was incomplete.");
    };
    let bound = cookie_state.as_deref().is_some_and(|cookie| crate::auth::constant_eq(cookie.as_bytes(), login_state.as_bytes()));
    let pending = if bound { state.ext.get::<PendingLogins>().take(&login_state) } else { None };
    let Some(pending) = pending else {
        record(&state, Actor::named("sso", ip.clone()), "user.sso_failed", None, json!({"reason": "unknown or expired state"})).await;
        return login_error("The sign-in session expired or did not start in this browser. Try again.");
    };
    let provider = state.store.sso_provider(&pending.provider_id).await.ok();
    let provider_name = provider.as_ref().map(|p| p.name.clone()).unwrap_or_default();
    if let Some(error) = query.error.as_deref() {
        let detail: String = format!("{error}: {}", query.error_description.as_deref().unwrap_or("")).chars().take(300).collect();
        record(&state, Actor::named("sso", ip.clone()), "user.sso_failed", Some(("sso_provider", &pending.provider_id)), json!({"provider": provider_name, "reason": detail})).await;
        return login_error("The identity provider did not approve the sign-in.");
    }
    let Some(provider) = provider.filter(|p| p.enabled) else {
        return login_error("That sign-in option is not available.");
    };
    match finish(&state, &provider, &pending, query.code.as_deref().unwrap_or(""), ip.clone()).await {
        Ok((user, id_token, created, role)) => {
            record(
                &state,
                Actor::user(&user, ip.clone()),
                "user.sso_login",
                Some(("user", &user.id)),
                json!({"provider": provider.name, "providerId": provider.id, "provisioned": created, "role": role}),
            )
            .await;
            let mut response = Redirect::to("/").into_response();
            clear_state_cookie(&mut response);
            if let Err(err) = crate::auth::start_session(&state, &headers, &user, ip.as_deref(), &mut response).await {
                tracing::warn!("sso session failed: {}", err.message);
                return login_error("Could not start a session.");
            }
            if let Some(session_id) = session_id_from(&response) {
                if let Err(err) = state.store.remember_sso_login(&session_id, &provider.id, &id_token).await {
                    tracing::warn!("sso logout hint not stored: {err}");
                }
            }
            response
        }
        Err(failure) => {
            record(
                &state,
                Actor::named("sso", ip),
                "user.sso_failed",
                Some(("sso_provider", &provider.id)),
                json!({"provider": provider.name, "reason": failure.detail}),
            )
            .await;
            login_error(&failure.public)
        }
    }
}

fn session_id_from(response: &Response) -> Option<String> {
    let prefix = format!("{}=", crate::auth::SESSION_COOKIE);
    response.headers().get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).find_map(|cookie| {
        let token = cookie.strip_prefix(&prefix)?.split(';').next()?;
        (!token.is_empty()).then(|| hex::encode(Sha256::digest(token.as_bytes())))
    })
}

async fn exchange(state: &AppState, provider: &SsoProviderRow, discovery: &Discovery, pending: &Pending, code: &str) -> Result<Value, Failure> {
    let config = config_of(provider);
    let secret = state.store.sso_client_secret(&provider.id).await.map_err(|err| fail("The identity provider is misconfigured.", format!("client secret unreadable: {err}")))?;
    let mut form = vec![
        ("grant_type", "authorization_code".to_string()),
        ("code", code.to_string()),
        ("redirect_uri", pending.redirect_uri.clone()),
        ("code_verifier", pending.verifier.clone()),
    ];
    let mut request = http(state).post(&discovery.token_endpoint).header(header::ACCEPT, "application/json");
    match (&secret, config.token_auth.as_str()) {
        (Some(secret), "post") => {
            form.push(("client_id", provider.client_id.clone()));
            form.push(("client_secret", secret.clone()));
        }
        (Some(secret), _) => {
            let encode = |text: &str| url::form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>();
            request = request.basic_auth(encode(&provider.client_id), Some(encode(secret)));
        }
        (None, _) => form.push(("client_id", provider.client_id.clone())),
    }
    let response = request.form(&form).send().await.map_err(|err| fail("The identity provider could not be reached.", format!("token endpoint: {}", short_err(&err))))?;
    let (status, body) = read_json(response).await.map_err(|err| fail("The identity provider sent an invalid response.", err))?;
    if !status.is_success() {
        let reason: String = format!("token endpoint answered {status}: {}", body["error"].as_str().unwrap_or("")).chars().take(200).collect();
        return Err(fail("The identity provider rejected the sign-in code.", reason));
    }
    Ok(body)
}

async fn finish(state: &AppState, provider: &SsoProviderRow, pending: &Pending, code: &str, _ip: Option<String>) -> Result<(User, String, bool, String), Failure> {
    if code.is_empty() || code.len() > 4096 {
        return Err(fail("The sign-in response was incomplete.", "missing code"));
    }
    let config = config_of(provider);
    let discovery = discover(state, provider, false).await.map_err(|err| fail("The identity provider could not be reached.", err))?;
    let tokens = exchange(state, provider, &discovery, pending, code).await?;
    let id_token = tokens["id_token"].as_str().ok_or_else(|| fail("The identity provider did not return an ID token.", "no id_token"))?.to_string();
    let issuer = issuer_of(provider);
    let expect = oidc::Expect {
        issuer: &issuer,
        client_id: &provider.client_id,
        nonce: &pending.nonce,
        now: chrono::Utc::now().timestamp(),
        skew_secs: 120,
        max_age_secs: 3600,
    };
    let keys = jwks(state, &discovery.jwks_uri, false).await.map_err(|err| fail("The identity provider keys could not be loaded.", err))?;
    let mut claims = match oidc::validate_id_token(&id_token, &keys, &expect) {
        Err(OidcError::UnknownKey) => {
            let keys = jwks(state, &discovery.jwks_uri, true).await.map_err(|err| fail("The identity provider keys could not be loaded.", err))?;
            oidc::validate_id_token(&id_token, &keys, &expect)
        }
        other => other,
    }
    .map_err(|err| fail("The identity token could not be verified.", err.to_string()))?;
    if config.use_userinfo {
        if let (Some(endpoint), Some(access)) = (discovery.userinfo_endpoint.as_deref(), tokens["access_token"].as_str()) {
            if let Ok(response) = http(state).get(endpoint).bearer_auth(access).send().await {
                if let Ok((status, info)) = read_json(response).await {
                    if status.is_success() && info["sub"] == claims["sub"] {
                        if let (Some(target), Some(extra)) = (claims.as_object_mut(), info.as_object()) {
                            for (key, value) in extra {
                                if !matches!(key.as_str(), "iss" | "aud" | "sub" | "exp" | "iat" | "nbf" | "nonce" | "azp") {
                                    target.entry(key.clone()).or_insert(value.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let subject = claims["sub"].as_str().unwrap_or("").to_string();
    let email_claim = if config.email_claim.trim().is_empty() { "email" } else { config.email_claim.trim() };
    let email = oidc::claim_path(&claims, email_claim)
        .and_then(Value::as_str)
        .or_else(|| claims["email"].as_str())
        .or_else(|| claims["preferred_username"].as_str().filter(|u| u.contains('@')))
        .map(|e| e.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let verified = oidc::email_verified(&claims);
    let role_target = oidc::map_role(&claims, &config.groups_claim, &config.role_rules, &config.default_role);
    let linked = state.store.sso_identity_user(&provider.id, &subject).await.map_err(|err| fail("Sign-in failed.", err.to_string()))?;
    if !email.is_empty() && !oidc::email_domain_allowed(&email, &config.allowed_domains) {
        return Err(fail("Your email domain is not allowed to sign in here.", format!("domain not allowed: {email}")));
    }
    if linked.is_none() {
        if email.is_empty() {
            return Err(fail("The identity provider did not share an email address.", "no email claim"));
        }
        if config.require_verified_email && verified != Some(true) {
            return Err(fail("Your email address is not verified at the identity provider.", format!("email not verified: {email}")));
        }
        if verified == Some(false) {
            return Err(fail("Your email address is not verified at the identity provider.", format!("email_verified false: {email}")));
        }
    }
    let (caps, custom) = role_caps(state, &role_target).await;
    let (user, created) = match linked {
        Some(user_id) => (state.store.get_user(&user_id).await.map_err(|err| fail("Sign-in failed.", err.to_string()))?, false),
        None => match state.store.get_user_by_email(&email).await {
            Ok(user) if config.link_by_email => (user, false),
            Ok(_) => return Err(fail("An account with this email already exists and is not linked to this provider.", format!("existing account not linked: {email}"))),
            Err(StoreError::NotFound) if config.jit_provisioning => {
                let name = claims["name"].as_str().or_else(|| claims["given_name"].as_str()).map(str::to_string).unwrap_or_else(|| email.split('@').next().unwrap_or("user").to_string());
                let name: String = name.chars().filter(|c| !c.is_control()).take(80).collect();
                let name = if name.trim().is_empty() { "SSO user".to_string() } else { name };
                let user = state.store.create_sso_user(&email, &name, &caps, custom.as_deref()).await.map_err(|err| fail("Your account could not be created.", err.to_string()))?;
                (user, true)
            }
            Err(StoreError::NotFound) => return Err(fail("You do not have an account here. Ask an administrator to invite you.", format!("no account and provisioning off: {email}"))),
            Err(err) => return Err(fail("Sign-in failed.", err.to_string())),
        },
    };
    if !user.active {
        return Err(fail("Your account is disabled.", format!("disabled account: {}", user.email)));
    }
    let mut user = user;
    if !created && config.sync_role_on_login && state.store.user_auth_source(&user.id).await.map(|s| s == "sso").unwrap_or(false) && user.capabilities != caps {
        match state.store.update_account(&user.id, symbiote_store::AccountPatch { capabilities: Some(caps.clone()), ..Default::default() }).await {
            Ok(_) => {
                let _ = state.store.set_user_custom_role(&user.id, custom.as_deref()).await;
                user.capabilities = caps.clone();
            }
            Err(err) => tracing::warn!("sso role sync for {} skipped: {err}", user.email),
        }
    }
    state
        .store
        .link_sso_identity(&provider.id, &subject, &user.id, Some(&email).filter(|e| !e.is_empty()).map(String::as_str))
        .await
        .map_err(|err| fail("Sign-in failed.", err.to_string()))?;
    let role = Role::of(&user).as_str().to_string();
    Ok((user, id_token, created, if role_target.starts_with("custom:") { role_target } else { role }))
}

async fn role_caps(state: &AppState, target: &str) -> (Vec<Capability>, Option<String>) {
    if let Some(id) = target.strip_prefix("custom:") {
        if let Ok(role) = state.store.custom_role(id).await {
            return (role.capabilities, Some(role.id));
        }
    }
    (Role::parse(target).unwrap_or(Role::Viewer).capabilities(), None)
}

pub async fn logout_redirect(state: &AppState, headers: &HeaderMap, session_id: &str) -> Option<String> {
    let (provider_id, id_token) = state.store.take_sso_login(session_id).await.ok().flatten()?;
    let provider = state.store.sso_provider(&provider_id).await.ok()?;
    let discovery = discover(state, &provider, false).await.ok()?;
    let endpoint = discovery.end_session_endpoint?;
    let mut url = url::Url::parse(&endpoint).ok()?;
    let base = base_url(state, headers, &policy(state).await);
    url.query_pairs_mut()
        .append_pair("id_token_hint", &id_token)
        .append_pair("client_id", &provider.client_id)
        .append_pair("post_logout_redirect_uri", &format!("{base}/login.html"));
    Some(url.to_string())
}

async fn list_presets(RequireAdmin(_): RequireAdmin) -> ApiResult {
    Ok(ok_with(json!({"presets": presets()})))
}

fn public_row(row: &SsoProviderRow) -> Value {
    let mut value = serde_json::to_value(row).unwrap_or(json!({}));
    value["config"] = serde_json::to_value(config_of(row)).unwrap_or(json!({}));
    value
}

async fn admin_list(State(state): State<AppState>, RequireAdmin(_): RequireAdmin, headers: HeaderMap) -> ApiResult {
    let rows = state.store.list_sso_providers().await?;
    let identities = state.store.sso_identities(None).await?;
    let providers: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut value = public_row(row);
            value["linkedUsers"] = json!(identities.iter().filter(|i| i.provider_id == row.id).count());
            value
        })
        .collect();
    let policy = policy(&state).await;
    Ok(ok_with(json!({"providers": providers, "redirectUri": callback_url(&base_url(&state, &headers, &policy)), "policy": policy})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProviderBody {
    name: String,
    #[serde(default)]
    preset: Option<String>,
    issuer: String,
    client_id: String,
    #[serde(default)]
    client_secret: Option<String>,
    #[serde(default)]
    config: Option<Value>,
    #[serde(default)]
    enabled: Option<bool>,
}

async fn validate_body(state: &AppState, body: ProviderBody) -> Result<SsoProviderSave, ApiError> {
    let issuer = body.issuer.trim().to_string();
    let parsed = url::Url::parse(&issuer).map_err(|_| ApiError::bad("Issuer must be a URL"))?;
    if !matches!(parsed.scheme(), "https" | "http") || parsed.host_str().is_none() || parsed.query().is_some() || parsed.fragment().is_some() || issuer.contains('{') {
        return Err(ApiError::bad("Issuer must be an http(s) URL without placeholders, query or fragment"));
    }
    if parsed.scheme() == "http" && state.config.production {
        let host = parsed.host_str().unwrap_or("");
        if !matches!(host, "localhost" | "127.0.0.1" | "::1") {
            return Err(ApiError::bad("Use an https issuer in production"));
        }
    }
    let client_id = body.client_id.trim().to_string();
    if client_id.is_empty() || client_id.len() > 512 {
        return Err(ApiError::bad("Client ID is required"));
    }
    let preset = body.preset.unwrap_or_else(|| "generic".into());
    if !preset_ids().contains(&preset.as_str()) {
        return Err(ApiError::bad("Unknown preset"));
    }
    let mut config: ProviderConfig = match body.config {
        Some(value) => serde_json::from_value(value).map_err(|err| ApiError::bad(format!("Invalid provider settings: {err}")))?,
        None => ProviderConfig::default(),
    };
    if Role::parse(&config.default_role).is_none() && !config.default_role.starts_with("custom:") {
        config.default_role = "viewer".into();
    }
    config.role_rules.truncate(100);
    config.allowed_domains.truncate(100);
    config.extra_hosts.truncate(20);
    if !matches!(config.token_auth.as_str(), "basic" | "post") {
        config.token_auth = "basic".into();
    }
    for rule in &config.role_rules {
        if Role::parse(&rule.role).is_none() && !rule.role.starts_with("custom:") {
            return Err(ApiError::bad(format!("Unknown role {} in a mapping rule", rule.role)));
        }
        if let Some(id) = rule.role.strip_prefix("custom:") {
            state.store.custom_role(id).await.map_err(|_| ApiError::bad(format!("Custom role {id} does not exist")))?;
        }
    }
    let secret = body.client_secret.map(|s| s.trim().to_string()).filter(|s| s != "********");
    if secret.as_ref().is_some_and(|s| s.len() > 2048) {
        return Err(ApiError::bad("Client secret is too long"));
    }
    Ok(SsoProviderSave {
        name: body.name,
        preset,
        issuer,
        client_id,
        client_secret: secret,
        config: serde_json::to_value(config).unwrap_or(json!({})),
        enabled: body.enabled.unwrap_or(true),
    })
}

async fn admin_create(State(state): State<AppState>, RequireAdmin(admin): RequireAdmin, Json(body): Json<ProviderBody>) -> Result<(StatusCode, Json<Value>), ApiError> {
    let save = validate_body(&state, body).await?;
    let row = state.store.save_sso_provider(None, &save).await?;
    record(&state, Actor::from(&admin), "sso.provider_create", Some(("sso_provider", &row.id)), json!({"name": row.name, "issuer": row.issuer})).await;
    Ok((StatusCode::CREATED, ok_with(json!({"provider": public_row(&row)}))))
}

async fn admin_update(State(state): State<AppState>, RequireAdmin(admin): RequireAdmin, Path(id): Path<String>, Json(body): Json<ProviderBody>) -> ApiResult {
    let save = validate_body(&state, body).await?;
    let row = state.store.save_sso_provider(Some(&id), &save).await.map_err(|err| match err {
        StoreError::NotFound => ApiError::not_found("Provider not found"),
        other => other.into(),
    })?;
    state.ext.get::<OidcCache>().discovery.lock().unwrap_or_else(|err| err.into_inner()).remove(&row.issuer);
    record(&state, Actor::from(&admin), "sso.provider_update", Some(("sso_provider", &row.id)), json!({"name": row.name, "enabled": row.enabled, "secretChanged": save.client_secret.is_some()})).await;
    Ok(ok_with(json!({"provider": public_row(&row)})))
}

async fn admin_delete(State(state): State<AppState>, RequireAdmin(admin): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    let row = state.store.sso_provider(&id).await.map_err(|_| ApiError::not_found("Provider not found"))?;
    state.store.delete_sso_provider(&id).await?;
    record(&state, Actor::from(&admin), "sso.provider_delete", Some(("sso_provider", &id)), json!({"name": row.name})).await;
    Ok(crate::api::done())
}

async fn admin_test(State(state): State<AppState>, RequireAdmin(_): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    let row = state.store.sso_provider(&id).await.map_err(|_| ApiError::not_found("Provider not found"))?;
    let discovery = discover(&state, &row, true).await.map_err(|err| ApiError::bad(err).with_code("sso_discovery"))?;
    let keys = jwks(&state, &discovery.jwks_uri, true).await.map_err(|err| ApiError::bad(err).with_code("sso_jwks"))?;
    let algs: Vec<&String> = discovery.id_token_signing_alg_values_supported.iter().collect();
    let usable = algs.is_empty() || algs.iter().any(|a| matches!(a.as_str(), "RS256" | "ES256" | "PS256"));
    Ok(ok_with(json!({
        "issuer": discovery.issuer,
        "authorization": discovery.authorization_endpoint,
        "token": discovery.token_endpoint,
        "userinfo": discovery.userinfo_endpoint,
        "endSession": discovery.end_session_endpoint,
        "keys": keys.keys.len(),
        "algorithms": algs,
        "supportedAlgorithm": usable,
        "pkce": discovery.code_challenge_methods_supported.iter().any(|m| m == "S256") || discovery.code_challenge_methods_supported.is_empty(),
    })))
}

async fn get_policy(State(state): State<AppState>, RequireAdmin(_): RequireAdmin) -> ApiResult {
    Ok(ok_with(json!({"policy": policy(&state).await})))
}

async fn put_policy(State(state): State<AppState>, RequireAdmin(admin): RequireAdmin, Json(mut body): Json<AuthPolicy>) -> ApiResult {
    body.break_glass_emails = body.break_glass_emails.iter().map(|e| e.trim().to_ascii_lowercase()).filter(|e| e.contains('@')).take(20).collect();
    body.mfa_required_roles.retain(|role| Role::parse(role).is_some() || role.starts_with("custom:"));
    body.mfa_required_roles.truncate(20);
    body.public_url = body.public_url.map(|u| u.trim().trim_end_matches('/').to_string()).filter(|u| !u.is_empty());
    if let Some(url) = &body.public_url {
        let ok = url::Url::parse(url).is_ok_and(|p| matches!(p.scheme(), "http" | "https") && p.host_str().is_some());
        if !ok {
            return Err(ApiError::bad("Public URL must be an http(s) URL"));
        }
    }
    if body.sso_only {
        let enabled = state.store.list_sso_providers().await?.iter().any(|p| p.enabled);
        if !enabled {
            return Err(ApiError::bad("Add and enable an SSO provider before turning on SSO-only mode"));
        }
        let mut has_admin = false;
        for email in &body.break_glass_emails {
            if state.store.active_admin_by_email(email).await?.is_some() {
                has_admin = true;
            }
        }
        if !has_admin {
            return Err(ApiError::bad("SSO-only mode needs at least one break-glass email that belongs to an active local admin"));
        }
    }
    state.store.set_setting_json(POLICY_KEY, &body).await?;
    record(&state, Actor::from(&admin), "auth.policy_update", None, json!({"ssoOnly": body.sso_only, "breakGlass": body.break_glass_emails.len(), "mfaRequiredRoles": body.mfa_required_roles})).await;
    Ok(ok_with(json!({"policy": body})))
}
