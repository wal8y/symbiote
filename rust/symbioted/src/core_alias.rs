use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Json, Router};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};
use tower::ServiceExt;

use crate::api::{ok, ApiError};
use crate::auth::{CurrentUser, Role};
use crate::state::AppState;

struct Rule {
    method: Method,
    pattern: Regex,
    admin: bool,
    timeout: Duration,
}

const RULES: &[(&str, &str, bool, u64)] = &[
    ("GET", r"^intel/status$", false, 10),
    ("GET", r"^intel/lookup/[0-9a-fA-F:.]{2,45}$", false, 10),
    ("GET", r"^geo/events$", false, 10),
    ("GET", r"^ip-policy$", false, 10),
    ("POST", r"^ip-policy$", true, 10),
    ("POST", r"^intel/refresh$", true, 10),
    ("GET", r"^databases$", false, 10),
    ("POST", r"^databases$", true, 120),
    ("DELETE", r"^databases/[\w.-]{1,64}$", true, 10),
    ("POST", r"^databases/[\w.-]{1,64}/scan$", false, 120),
    ("POST", r"^databases/[\w.-]{1,64}/protection$", true, 10),
    ("GET", r"^db-findings$", false, 10),
    ("POST", r"^db-findings/[0-9a-f-]{36}/(apply|rollback|dismiss)$", true, 1800),
    ("GET", r"^db-threats$", false, 10),
    ("GET", r"^requests$", false, 10),
    ("GET", r"^requests/[0-9a-f-]{36}$", false, 10),
    ("POST", r"^ip-deny$", true, 10),
    ("GET", r"^shield$", false, 10),
    ("GET", r"^honeypot$", false, 10),
    ("POST", r"^honeypot$", true, 10),
    ("GET", r"^arcade/sessions$", false, 10),
    ("GET", r"^scan-findings$", false, 10),
    ("POST", r"^scan-findings/[0-9a-f-]{36}$", false, 10),
    ("POST", r"^self-scan/(gitleaks|nuclei)$", true, 15),
    ("GET", r"^host/(snapshot|history|processes|ports|detections|nodes)$", false, 10),
    ("POST", r"^host/nodes$", true, 10),
    ("DELETE", r"^host/nodes/[0-9a-f]{16}$", true, 10),
    ("POST", r"^host/block$", true, 10),
    ("GET", r"^agent-bridge$", false, 10),
    ("GET", r"^overview$", false, 15),
];

fn rules() -> &'static [Rule] {
    static RULESET: OnceLock<Vec<Rule>> = OnceLock::new();
    RULESET.get_or_init(|| {
        RULES
            .iter()
            .filter_map(|(method, pattern, admin, secs)| {
                Some(Rule {
                    method: method.parse().ok()?,
                    pattern: Regex::new(pattern).ok()?,
                    admin: *admin,
                    timeout: Duration::from_secs(*secs),
                })
            })
            .collect()
    })
}

pub fn routes(native: Router) -> Router<AppState> {
    let for_stream = native.clone();
    Router::new()
        .route("/api/core/health", get(health))
        .route(
            "/api/core/host/stream",
            get(move |State(state): State<AppState>, user: CurrentUser, Query(q): Query<StreamQuery>, request: Request| {
                let native = for_stream.clone();
                async move { host_stream(state, user, q, request, native).await }
            }),
        )
        .route(
            "/api/core/{*path}",
            any(move |user: CurrentUser, Path(path): Path<String>, request: Request| {
                let native = native.clone();
                async move { forward(native, user, path, request).await }
            }),
        )
}

async fn health(user: CurrentUser) -> Result<Json<Value>, ApiError> {
    user.require(Role::Analyst)?;
    Ok(ok(json!({"url": "embedded", "configured": true, "reachable": true, "authorized": true})))
}

async fn forward(native: Router, user: CurrentUser, path: String, request: Request) -> Response {
    if let Err(err) = user.require(Role::Analyst) {
        return err.into_response();
    }
    let method = request.method().clone();
    let Some(rule) = rules().iter().find(|rule| rule.method == method && rule.pattern.is_match(&path)) else {
        return ApiError::not_found("Not a core endpoint").into_response();
    };
    if rule.admin && !user.is_admin() {
        return ApiError::forbidden("Only an admin can make this change").into_response();
    }
    let target = match request.uri().query() {
        Some(query) => format!("/api/{path}?{query}"),
        None => format!("/api/{path}"),
    };
    let uri = match target.parse::<Uri>() {
        Ok(uri) => uri,
        Err(_) => return ApiError::bad("Bad path").into_response(),
    };
    let (parts, body) = request.into_parts();
    let mut inner = Request::new(body);
    *inner.method_mut() = parts.method;
    *inner.uri_mut() = uri;
    *inner.headers_mut() = parts.headers;
    if let Some(peer) = parts.extensions.get::<ConnectInfo<SocketAddr>>() {
        inner.extensions_mut().insert(*peer);
    }
    inner.extensions_mut().insert(user);
    match tokio::time::timeout(rule.timeout, native.oneshot(inner)).await {
        Ok(Ok(response)) => wrap(response).await,
        Ok(Err(never)) => match never {},
        Err(_) => ApiError::new(StatusCode::GATEWAY_TIMEOUT, "The core did not answer in time").with_code("timeout").into_response(),
    }
}

async fn read_json(response: Response) -> (StatusCode, Value) {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 32 * 1024 * 1024).await.unwrap_or_default();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|_| json!({"error": String::from_utf8_lossy(&bytes[..bytes.len().min(300)])}))
    };
    (status, value)
}

async fn wrap(response: Response) -> Response {
    let (status, data) = read_json(response).await;
    if status.as_u16() >= 400 {
        let message = data.get("error").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| format!("core HTTP {}", status.as_u16()));
        return ApiError::new(status, message).into_response();
    }
    (status, ok(data)).into_response()
}

#[derive(Deserialize)]
struct StreamQuery {
    node: Option<String>,
}

async fn host_stream(state: AppState, user: CurrentUser, q: StreamQuery, request: Request, native: Router) -> Response {
    if let Err(err) = user.require(Role::Analyst) {
        return err.into_response();
    }
    let node = q.node.filter(|node| node.len() == 16 && node.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    let snapshot_uri = match &node {
        Some(node) => format!("/api/host/snapshot?processes=all&node={node}"),
        None => "/api/host/snapshot?processes=all".to_string(),
    };
    let detections_uri = match &node {
        Some(node) => format!("/api/host/detections?node={node}"),
        None => "/api/host/detections".to_string(),
    };
    let headers = request.headers().clone();
    let caller = user.clone();
    let result = crate::sse::poll(&state, &user, Duration::from_secs(1), Duration::from_secs(600), move |tick| {
        let native = native.clone();
        let headers = headers.clone();
        let caller = caller.clone();
        let snapshot_uri = snapshot_uri.clone();
        let detections_uri = detections_uri.clone();
        async move {
            let mut events = Vec::new();
            let call = |uri: String| {
                let native = native.clone();
                let headers = headers.clone();
                let caller = caller.clone();
                async move {
                    let mut request = Request::new(Body::empty());
                    *request.uri_mut() = uri.parse().unwrap_or_default();
                    *request.headers_mut() = headers;
                    request.extensions_mut().insert(caller);
                    match tokio::time::timeout(Duration::from_secs(5), native.oneshot(request)).await {
                        Ok(Ok(response)) => Some(read_json(response).await),
                        _ => None,
                    }
                }
            };
            match call(snapshot_uri).await {
                Some((status, data)) if status.is_success() => events.push(crate::sse::event("snapshot", &data)),
                Some((status, data)) => {
                    let error = data.get("error").and_then(Value::as_str).map(str::to_string).unwrap_or_else(|| format!("core HTTP {}", status.as_u16()));
                    events.push(crate::sse::event("fail", &json!({"error": error})));
                }
                None => events.push(crate::sse::event("fail", &json!({"error": "host snapshot timed out"}))),
            }
            if tick % 5 == 0 {
                if let Some((status, data)) = call(detections_uri).await {
                    if status.is_success() {
                        events.push(crate::sse::event("detections", &data));
                    }
                }
            }
            events
        }
    });
    result.unwrap_or_else(IntoResponse::into_response)
}
