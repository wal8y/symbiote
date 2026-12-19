use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use symbiote_core::Config;
use symbioted::{console_router, AppState};
use tower::ServiceExt;

#[allow(dead_code)]
struct Reply {
    status: StatusCode,
    body: Value,
    cookies: Vec<String>,
    location: Option<String>,
    content_type: Option<String>,
}

#[derive(Default, Clone)]
struct Jar {
    session: Option<String>,
    csrf: Option<String>,
}

impl Jar {
    fn absorb(&mut self, cookies: &[String]) {
        for cookie in cookies {
            if let Some(value) = cookie.strip_prefix("auth_token=") {
                self.session = Some(value.to_string()).filter(|v| !v.is_empty());
            }
            if let Some(value) = cookie.strip_prefix("symbiote_csrf=") {
                self.csrf = Some(value.to_string()).filter(|v| !v.is_empty());
            }
        }
    }

    fn header(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(session) = &self.session {
            parts.push(format!("auth_token={session}"));
        }
        if let Some(csrf) = &self.csrf {
            parts.push(format!("symbiote_csrf={csrf}"));
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }
}

async fn call(app: &axum::Router, method: &str, uri: &str, jar: Option<&Jar>, extra: &[(&str, &str)], body: Option<Value>) -> Reply {
    let mut builder = Request::builder().method(method).uri(uri).header("host", "localhost:7801");
    if let Some(cookie) = jar.and_then(Jar::header) {
        builder = builder.header("cookie", cookie);
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let request = match body {
        Some(body) => builder.header("content-type", "application/json").body(Body::from(body.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cookies = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap_or(v).to_string())
        .collect();
    let location = response.headers().get("location").and_then(|v| v.to_str().ok()).map(str::to_string);
    let content_type = response.headers().get("content-type").and_then(|v| v.to_str().ok()).map(str::to_string);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Reply { status, body: serde_json::from_slice(&bytes).unwrap_or(Value::Null), cookies, location, content_type }
}

fn csrf(jar: &Jar) -> String {
    jar.csrf.clone().unwrap_or_default()
}


async fn boot() -> (axum::Router, AppState, Jar, Jar) {
    let root = std::env::temp_dir().join(format!("symbiote-ports-{}", symbiote_store::random_secret(6)));
    let mut config = Config::default();
    config.data_dir = root.join("data").display().to_string();
    config.ingest_key = Some("ingest-key-for-tests".into());
    let state = AppState::from_config(config).await.unwrap();
    let app = console_router(state.clone());
    let made = call(&app, "POST", "/api/auth/setup", None, &[], Some(json!({"email": "admin@example.com", "password": "password-123"}))).await;
    assert_eq!(made.status, StatusCode::OK, "{}", made.body);
    let mut admin = Jar::default();
    admin.absorb(&made.cookies);
    let viewer = call(&app, "POST", "/api/auth/users", Some(&admin), &[("x-csrf-token", &csrf(&admin))], Some(json!({"email": "v@b.co", "password": "viewer-123", "role": "viewer"}))).await;
    assert_eq!(viewer.status, StatusCode::CREATED, "{}", viewer.body);
    let login = call(&app, "POST", "/api/auth/login", None, &[], Some(json!({"email": "v@b.co", "password": "viewer-123"}))).await;
    let mut view = Jar::default();
    view.absorb(&login.cookies);
    (app, state, admin, view)
}

#[tokio::test]
async fn data_sources_are_admin_only_validated_and_platform_is_read_only() {
    let (app, _state, admin, viewer) = boot().await;
    let denied = call(&app, "GET", "/api/sources", Some(&viewer), &[], None).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    let list = call(&app, "GET", "/api/sources", Some(&admin), &[], None).await;
    assert_eq!(list.body, json!({"success": true, "data": []}));
    let defaults = call(&app, "GET", "/api/sources/defaults", Some(&admin), &[], None).await;
    assert_eq!(defaults.body["data"]["postgres"]["port"], 5432);
    let platform = call(&app, "GET", "/api/sources/platform", Some(&admin), &[], None).await;
    assert_eq!(platform.body["data"]["dialect"], "sqlite");
    assert_eq!(platform.body["data"]["readOnly"], true);
    assert!(platform.body["data"]["storage"].as_str().unwrap_or("").ends_with("symbiote.db"));
    let put = call(&app, "PUT", "/api/sources/platform", Some(&admin), &[("x-csrf-token", &csrf(&admin))], Some(json!({}))).await;
    assert_eq!(put.status, StatusCode::BAD_REQUEST);
    let bad = call(&app, "POST", "/api/sources", Some(&admin), &[("x-csrf-token", &csrf(&admin))], Some(json!({"id": "a::b", "type": "postgres", "host": "h", "database": "d"}))).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let redis = call(&app, "POST", "/api/sources/test", Some(&admin), &[("x-csrf-token", &csrf(&admin))], Some(json!({"id": "r", "type": "redis", "host": "h"}))).await;
    assert_eq!(redis.status, StatusCode::BAD_REQUEST);
    let refused = call(&app, "POST", "/api/sources/test", Some(&admin), &[("x-csrf-token", &csrf(&admin))], Some(json!({"id": "pg", "type": "postgres", "host": "127.0.0.1", "port": 1, "database": "d", "username": "u", "password": "topsecret-pw", "connectTimeoutMs": 1000}))).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(!refused.body.to_string().contains("topsecret-pw"));
    let jobs = call(&app, "GET", "/api/sources/jobs/all", Some(&admin), &[], None).await;
    assert_eq!(jobs.body, json!({"success": true, "data": []}));
    let missing = call(&app, "POST", "/api/sources/nope/scan", Some(&admin), &[("x-csrf-token", &csrf(&admin))], None).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    let gone = call(&app, "DELETE", "/api/sources/jobs/x%3A%3Ay", Some(&admin), &[("x-csrf-token", &csrf(&admin))], None).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn integrations_block_ssrf_store_secrets_and_ingest_alerts() {
    let (app, state, admin, viewer) = boot().await;
    let token = csrf(&admin);
    let h = [("x-csrf-token", token.as_str())];
    let denied = call(&app, "GET", "/api/integrations/catalog", Some(&viewer), &[], None).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    let catalog = call(&app, "GET", "/api/integrations/catalog", Some(&admin), &[], None).await;
    assert!(catalog.body["data"].as_array().is_some_and(|k| k.iter().any(|i| i["kind"] == "webhook" && i["signed"] == true)));
    let blocked = call(&app, "POST", "/api/integrations/webhooks", Some(&admin), &h, Some(json!({"kind": "webhook", "url": "http://169.254.169.254/latest"}))).await;
    assert_eq!(blocked.status, StatusCode::BAD_REQUEST);
    assert_eq!(blocked.body["code"], "ssrf_blocked");
    let scheme = call(&app, "POST", "/api/integrations/webhooks", Some(&admin), &h, Some(json!({"kind": "webhook", "url": "file:///etc/passwd"}))).await;
    assert_eq!(scheme.status, StatusCode::BAD_REQUEST);
    let needs_key = call(&app, "POST", "/api/integrations/webhooks", Some(&admin), &h, Some(json!({"kind": "splunk", "url": "https://splunk.example:8088"}))).await;
    assert_eq!(needs_key.status, StatusCode::BAD_REQUEST);
    let made = call(&app, "POST", "/api/integrations/webhooks", Some(&admin), &h, Some(json!({"kind": "webhook", "url": "http://localhost:9/hook", "secret": "bearer-xyz"}))).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    assert!(made.body["data"]["signingSecret"].as_str().unwrap_or("").starts_with("whsec_"));
    let id = made.body["data"]["id"].as_str().unwrap().to_string();
    let listed = call(&app, "GET", "/api/integrations/webhooks", Some(&admin), &[], None).await;
    assert!(!listed.body.to_string().contains("bearer-xyz"));
    assert!(!listed.body.to_string().contains("whsec_"));
    assert_eq!(listed.body["data"][0]["hasSecret"], true);
    let test = call(&app, "POST", &format!("/api/integrations/webhooks/{id}/test"), Some(&admin), &h, Some(json!({}))).await;
    assert_eq!(test.status, StatusCode::BAD_GATEWAY);
    assert!(test.body["error"].as_str().unwrap_or("").contains("blocked"), "{}", test.body);
    let log = call(&app, "GET", &format!("/api/integrations/webhooks/{id}/deliveries"), Some(&admin), &[], None).await;
    assert_eq!(log.body["data"][0]["ok"], false);
    let enrich = call(&app, "POST", "/api/integrations/enrich", Some(&admin), &h, Some(json!({"ip": "203.0.113.10"}))).await;
    assert_eq!(enrich.body["data"][0]["kind"], "intel");
    let bad_enrich = call(&app, "POST", "/api/integrations/enrich", Some(&admin), &h, Some(json!({"ip": "not an ip"}))).await;
    assert_eq!(bad_enrich.status, StatusCode::BAD_REQUEST);
    let anon = call(&app, "POST", "/api/integrations/ingest", None, &[], Some(json!({"title": "x"}))).await;
    assert_eq!(anon.status, StatusCode::UNAUTHORIZED);
    let keyed = call(&app, "POST", "/api/integrations/ingest", None, &[("x-symbiote-key", "ingest-key-for-tests")], Some(json!({"title": "EDR: mimikatz", "severity": "critical", "ip": "198.51.100.4", "service": "edr"}))).await;
    assert_eq!(keyed.status, StatusCode::CREATED, "{}", keyed.body);
    assert_eq!(keyed.body["data"]["severity"], "critical");
    let alerts = state.store.list_alerts(50).await.unwrap();
    assert!(alerts.iter().any(|a| a.rule == "external_alert" && a.service == "edr"));
    let removed = call(&app, "DELETE", &format!("/api/integrations/webhooks/{id}"), Some(&admin), &h, None).await;
    assert_eq!(removed.status, StatusCode::OK);
}

#[tokio::test]
async fn request_log_and_route_monitor_read_proxied_events() {
    let (app, state, admin, viewer) = boot().await;
    for (path, status) in [("/api/orders", 200), ("/admin", 403), ("/search", 200)] {
        let made = call(&app, "POST", "/api/v1/events", None, &[("x-symbiote-key", "ingest-key-for-tests")], Some(json!({
            "service": "demo", "method": "GET", "path": format!("{path}?q=1&token=abc123"), "status": status, "ip": "203.0.113.7", "userAgent": "curl"
        }))).await;
        assert!(made.status.is_success(), "{}", made.body);
    }
    let logs = call(&app, "GET", "/api/logger/logs?limit=10", Some(&viewer), &[], None).await;
    assert_eq!(logs.status, StatusCode::OK, "{}", logs.body);
    assert_eq!(logs.body["count"], 3);
    let first = &logs.body["data"][0];
    assert_eq!(first["path"], "/search");
    assert!(!logs.body.to_string().contains("abc123"));
    let id = first["id"].as_str().unwrap().to_string();
    let one = call(&app, "GET", &format!("/api/logger/logs/{id}"), Some(&viewer), &[], None).await;
    assert_eq!(one.body["data"]["id"], id.as_str());
    let filtered = call(&app, "GET", "/api/logger/logs?method=POST", Some(&admin), &[], None).await;
    assert_eq!(filtered.body["count"], 0);
    let stats = call(&app, "GET", "/api/logger/logs/stats", Some(&admin), &[], None).await;
    assert_eq!(stats.body["data"]["byMethod"]["GET"], 3);
    let no_ai = call(&app, "POST", &format!("/api/logger/logs/{id}/analyze"), Some(&admin), &[("x-csrf-token", &csrf(&admin))], Some(json!({}))).await;
    assert!(no_ai.status.is_client_error() || no_ai.status.is_server_error());
    assert_eq!(no_ai.body["success"], false);
    let route_stats = call(&app, "GET", "/api/routes/stats", Some(&viewer), &[], None).await;
    assert_eq!(route_stats.body["stats"]["totalRequests"], 3);
    assert_eq!(route_stats.body["stats"]["registeredRoutes"], 3);
    let routes = call(&app, "GET", "/api/routes/routes", Some(&viewer), &[], None).await;
    assert_eq!(routes.body["total"], 3);
    let route_logs = call(&app, "GET", "/api/routes/logs?ip=203.0.113.7&limit=2", Some(&viewer), &[], None).await;
    assert_eq!(route_logs.body["total"], 3);
    assert_eq!(route_logs.body["logs"].as_array().map(Vec::len), Some(2));
    assert_eq!(route_logs.body["logs"][0]["query"]["token"], "***REDACTED***");
    let viewer_clear = call(&app, "DELETE", "/api/logger/logs", Some(&viewer), &[("x-csrf-token", &csrf(&viewer))], None).await;
    assert_eq!(viewer_clear.status, StatusCode::FORBIDDEN);
    let cleared = call(&app, "DELETE", "/api/logger/logs", Some(&admin), &[("x-csrf-token", &csrf(&admin))], None).await;
    assert_eq!(cleared.status, StatusCode::OK);
    let after = call(&app, "GET", "/api/logger/logs", Some(&admin), &[], None).await;
    assert_eq!(after.body["count"], 0);
    assert_eq!(state.store.list_events(10).await.unwrap().len(), 3);
}
