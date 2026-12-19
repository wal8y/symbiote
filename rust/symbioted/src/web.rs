use std::borrow::Cow;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::time::UNIX_EPOCH;

use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::json;

use crate::state::AppState;

mod embedded {
    include!(concat!(env!("OUT_DIR"), "/web_assets.rs"));
}

struct Asset {
    bytes: &'static [u8],
    etag: String,
}

fn embedded_assets() -> &'static HashMap<&'static str, Asset> {
    static ASSETS: OnceLock<HashMap<&'static str, Asset>> = OnceLock::new();
    ASSETS.get_or_init(|| {
        embedded::FILES
            .iter()
            .map(|(name, bytes)| {
                let digest = sha_hex(bytes);
                (*name, Asset { bytes, etag: format!("\"{}\"", &digest[..24]) })
            })
            .collect()
    })
}

fn sha_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn web_dir() -> Option<&'static Path> {
    static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::var("SYMBIOTE_WEB_DIR").ok().filter(|value| !value.trim().is_empty())?;
        match Path::new(dir.trim()).canonicalize() {
            Ok(path) if path.is_dir() => {
                tracing::info!("serving the dashboard from {}", path.display());
                Some(path)
            }
            _ => {
                tracing::warn!("SYMBIOTE_WEB_DIR={dir} is not a directory, using the embedded dashboard");
                None
            }
        }
    })
    .as_deref()
}

pub fn embedded_count() -> usize {
    embedded::FILES.len()
}

fn clean_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim_start_matches('/');
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.contains(['\\', '\0']) {
        return None;
    }
    let path = Path::new(trimmed);
    if path.components().any(|part| !matches!(part, Component::Normal(_))) {
        return None;
    }
    if trimmed.split('/').any(|segment| segment.starts_with('.')) {
        return None;
    }
    Some(trimmed.to_string())
}

pub fn mime_for(path: &str) -> &'static str {
    let ext = path.rsplit_once('.').map(|(_, ext)| ext.to_ascii_lowercase()).unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "webp" => "image/webp",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "eot" => "application/vnd.ms-fontobject",
        "txt" => "text/plain; charset=utf-8",
        "wasm" => "application/wasm",
        "glb" => "model/gltf-binary",
        "gltf" => "model/gltf+json",
        _ => "application/octet-stream",
    }
}

fn cache_policy(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "no-cache"
    } else if path.starts_with("vendor/") || path.starts_with("assets/") {
        "public, max-age=86400"
    } else {
        "no-cache"
    }
}

struct Found {
    body: Cow<'static, [u8]>,
    etag: String,
}

async fn load(path: &str) -> Option<Found> {
    if let Some(root) = web_dir() {
        let full = root.join(path);
        let canon = tokio::fs::canonicalize(&full).await.ok()?;
        if !canon.starts_with(root) {
            return None;
        }
        let meta = tokio::fs::metadata(&canon).await.ok()?;
        if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
            return None;
        }
        let modified = meta.modified().ok().and_then(|time| time.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_millis()).unwrap_or(0);
        let body = tokio::fs::read(&canon).await.ok()?;
        return Some(Found { body: Cow::Owned(body), etag: format!("W/\"{:x}-{:x}\"", meta.len(), modified) });
    }
    let asset = embedded_assets().get(path)?;
    Some(Found { body: Cow::Borrowed(asset.bytes), etag: asset.etag.clone() })
}

async fn serve_file(path: &str, headers: &HeaderMap, cache: Option<&'static str>) -> Option<Response> {
    let found = load(path).await?;
    let cache = cache.unwrap_or_else(|| cache_policy(path));
    let matches = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.split(',').any(|tag| tag.trim() == found.etag || tag.trim() == "*"));
    let etag = HeaderValue::from_str(&found.etag).ok();
    if matches && cache != "no-store" {
        let mut response = StatusCode::NOT_MODIFIED.into_response();
        if let Some(etag) = etag {
            response.headers_mut().insert(header::ETAG, etag);
        }
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
        return Some(response);
    }
    let body = match found.body {
        Cow::Borrowed(bytes) => axum::body::Body::from(bytes),
        Cow::Owned(bytes) => axum::body::Body::from(bytes),
    };
    let mut response = (StatusCode::OK, body).into_response();
    let out = response.headers_mut();
    out.insert(header::CONTENT_TYPE, HeaderValue::from_static(mime_for(path)));
    out.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    if let Some(etag) = etag {
        out.insert(header::ETAG, etag);
    }
    Some(response)
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/", get(dashboard))
        .route("/index.html", get(dashboard))
        .route("/login.html", get(login_page))
        .route("/setup.html", get(setup_page))
        .route("/health", get(health))
        .route("/api/health", get(api_health))
        .merge(crate::accesskey::routes())
}

async fn signed_in(state: &AppState, headers: &HeaderMap) -> bool {
    matches!(crate::auth::resolve(state, headers, None).await, Ok(Some(_)))
}

async fn gate(state: &AppState, headers: &HeaderMap) -> Option<Response> {
    match crate::auth::needs_setup(state).await {
        Ok(true) => return Some(Redirect::to("/setup.html").into_response()),
        Ok(false) => {}
        Err(err) => return Some(err.into_response()),
    }
    if !signed_in(state, headers).await {
        return Some(Redirect::to("/login.html").into_response());
    }
    None
}

async fn dashboard(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(redirect) = gate(&state, &headers).await {
        return redirect;
    }
    serve_file("index.html", &headers, Some("no-store")).await.unwrap_or_else(missing)
}

async fn login_page(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if matches!(crate::auth::needs_setup(&state).await, Ok(true)) {
        return Redirect::to("/setup.html").into_response();
    }
    serve_file("login.html", &headers, Some("no-store")).await.unwrap_or_else(missing)
}

async fn setup_page(headers: HeaderMap) -> Response {
    serve_file("setup.html", &headers, Some("no-store")).await.unwrap_or_else(missing)
}

fn missing() -> Response {
    (StatusCode::NOT_FOUND, "Not found").into_response()
}

pub async fn fallback(State(state): State<AppState>, method: Method, uri: axum::http::Uri, headers: HeaderMap) -> Response {
    let path = uri.path();
    if path.starts_with("/api/") || path == "/api" {
        return (StatusCode::NOT_FOUND, Json(json!({"success": false, "error": "API route not found", "path": path}))).into_response();
    }
    if method != Method::GET && method != Method::HEAD {
        return missing();
    }
    if let Some(clean) = clean_path(path) {
        if let Some(response) = serve_file(&clean, &headers, None).await {
            return response;
        }
    }
    let last = path.rsplit('/').next().unwrap_or("");
    if last.contains('.') {
        return missing();
    }
    dashboard(State(state), headers).await
}

async fn health(State(state): State<AppState>) -> Response {
    let database = state.store.user_count().await.is_ok();
    let body = json!({
        "status": if database { "OK" } else { "DEGRADED" },
        "service": "Symbiote",
        "version": env!("CARGO_PKG_VERSION"),
        "timestamp": chrono::Utc::now().to_rfc3339(),
        "uptime": state.started.elapsed().as_secs_f64(),
        "mode": if state.config.production { "production" } else { "development" },
        "checks": {"database": if database { "up" } else { "down" }},
    });
    let status = if database { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    (status, Json(body)).into_response()
}

async fn api_health() -> Json<serde_json::Value> {
    Json(json!({"status": "ok", "service": "symbiote", "version": env!("CARGO_PKG_VERSION")}))
}

const CSP: &str = "default-src 'self'; base-uri 'self'; font-src 'self' data:; form-action 'self'; frame-ancestors 'self'; img-src 'self' data: blob: https:; object-src 'none'; script-src 'self' 'unsafe-inline'; script-src-attr 'none'; style-src 'self' 'unsafe-inline'; connect-src 'self'; worker-src 'self' blob:; manifest-src 'self'";

pub fn security_headers(production: bool) -> Vec<(&'static str, &'static str)> {
    let mut headers = vec![
        ("content-security-policy", CSP),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("origin-agent-cluster", "?1"),
        ("referrer-policy", "no-referrer"),
        ("x-content-type-options", "nosniff"),
        ("x-dns-prefetch-control", "off"),
        ("x-download-options", "noopen"),
        ("x-frame-options", "SAMEORIGIN"),
        ("x-permitted-cross-domain-policies", "none"),
        ("x-xss-protection", "0"),
        ("permissions-policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()"),
    ];
    if production {
        headers.push(("strict-transport-security", "max-age=15552000; includeSubDomains"));
    }
    headers
}

pub async fn secure(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    for (name, value) in security_headers(state.config.production) {
        let name = HeaderName::from_static(name);
        if !headers.contains_key(&name) {
            headers.insert(name, HeaderValue::from_static(value));
        }
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_cannot_escape_the_web_root() {
        assert_eq!(clean_path("/js/app.js").as_deref(), Some("js/app.js"));
        assert!(clean_path("/../etc/passwd").is_none());
        assert!(clean_path("/a/../../b").is_none());
        assert!(clean_path("/.env").is_none());
        assert!(clean_path("/a\\b").is_none());
        assert!(clean_path("/").is_none());
    }

    #[test]
    fn dashboard_is_embedded() {
        assert!(embedded_assets().contains_key("index.html"));
        assert!(embedded_assets().contains_key("login.html"));
        assert_eq!(mime_for("vendor/fontawesome/webfonts/fa-solid-900.woff2"), "font/woff2");
    }
}
