use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use symbiote_core::Config;
use symbioted::{console_router, AppState};
use tower::ServiceExt;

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

#[tokio::test]
async fn dashboard_auth_roles_csrf_and_core_alias() {
    let root = std::env::temp_dir().join(format!("symbiote-web-{}", symbiote_store::random_secret(6)));
    let mut config = Config::default();
    config.data_dir = root.join("data").display().to_string();
    let state = AppState::from_config(config).await.unwrap();
    let app = console_router(state.clone());

    let first = call(&app, "GET", "/", None, &[], None).await;
    assert_eq!(first.status, StatusCode::SEE_OTHER);
    assert_eq!(first.location.as_deref(), Some("/setup.html"));
    let status = call(&app, "GET", "/api/auth/setup-status", None, &[], None).await;
    assert_eq!(status.body, json!({"success": true, "needsSetup": true}));

    let setup_page = call(&app, "GET", "/setup.html", None, &[], None).await;
    assert_eq!(setup_page.status, StatusCode::OK);
    let css = call(&app, "GET", "/styles.css", None, &[], None).await;
    assert_eq!(css.status, StatusCode::OK);
    assert_eq!(css.content_type.as_deref(), Some("text/css; charset=utf-8"));
    let missing = call(&app, "GET", "/nope.js", None, &[], None).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);
    let api_missing = call(&app, "GET", "/api/nothing-here", None, &[], None).await;
    assert_eq!(api_missing.status, StatusCode::NOT_FOUND);
    assert_eq!(api_missing.body["success"], false);

    let foreign = call(&app, "POST", "/api/auth/setup", None, &[("origin", "http://evil.example")], Some(json!({"email": "a@b.co", "password": "password-123"}))).await;
    assert_eq!(foreign.status, StatusCode::FORBIDDEN);

    let made = call(&app, "POST", "/api/auth/setup", None, &[("origin", "http://localhost:7801")], Some(json!({"email": "Admin@Example.com", "password": "password-123"}))).await;
    assert_eq!(made.status, StatusCode::OK, "{}", made.body);
    assert_eq!(made.body["user"]["role"], "admin");
    let mut admin = Jar::default();
    admin.absorb(&made.cookies);
    assert!(admin.session.is_some() && admin.csrf.is_some());

    let again = call(&app, "POST", "/api/auth/setup", None, &[], Some(json!({"email": "x@b.co", "password": "password-123"}))).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);

    let home = call(&app, "GET", "/", Some(&admin), &[], None).await;
    assert_eq!(home.status, StatusCode::OK);
    let anon_home = call(&app, "GET", "/", None, &[], None).await;
    assert_eq!(anon_home.location.as_deref(), Some("/login.html"));
    let spa = call(&app, "GET", "/some/page", None, &[], None).await;
    assert_eq!(spa.location.as_deref(), Some("/login.html"));

    let me = call(&app, "GET", "/api/auth/me", Some(&admin), &[], None).await;
    assert_eq!(me.body["authenticated"], true);
    assert_eq!(me.body["email"], "admin@example.com");

    let no_token = call(&app, "POST", "/api/auth/users", Some(&admin), &[], Some(json!({"email": "v@b.co", "password": "viewer-123", "role": "viewer"}))).await;
    assert_eq!(no_token.status, StatusCode::FORBIDDEN);
    assert_eq!(no_token.body["code"], "csrf");
    let cross = call(&app, "POST", "/api/auth/users", Some(&admin), &[("origin", "http://localhost:3000"), ("x-csrf-token", &csrf(&admin))], Some(json!({"email": "v@b.co", "password": "viewer-123", "role": "viewer"}))).await;
    assert_eq!(cross.status, StatusCode::FORBIDDEN);
    let viewer_made = call(&app, "POST", "/api/auth/users", Some(&admin), &[("origin", "http://localhost:7801"), ("x-csrf-token", &csrf(&admin))], Some(json!({"email": "v@b.co", "password": "viewer-123", "role": "viewer", "name": "Vee"}))).await;
    assert_eq!(viewer_made.status, StatusCode::CREATED, "{}", viewer_made.body);
    let viewer_id = viewer_made.body["user"]["id"].as_str().unwrap().to_string();
    assert_eq!(viewer_made.body["user"]["role"], "viewer");

    let users = call(&app, "GET", "/api/auth/users", Some(&admin), &[], None).await;
    assert_eq!(users.body["users"].as_array().map(Vec::len), Some(2));

    let login = call(&app, "POST", "/api/auth/login", None, &[], Some(json!({"email": "v@b.co", "password": "viewer-123"}))).await;
    assert_eq!(login.status, StatusCode::OK);
    let mut viewer = Jar::default();
    viewer.absorb(&login.cookies);
    let bad = call(&app, "POST", "/api/auth/login", None, &[], Some(json!({"email": "v@b.co", "password": "wrong-pass"}))).await;
    assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    assert_eq!(bad.body["success"], false);

    let viewer_users = call(&app, "GET", "/api/auth/users", Some(&viewer), &[], None).await;
    assert_eq!(viewer_users.status, StatusCode::FORBIDDEN);
    let viewer_core = call(&app, "GET", "/api/core/intel/status", Some(&viewer), &[], None).await;
    assert_eq!(viewer_core.status, StatusCode::FORBIDDEN);

    let core = call(&app, "GET", "/api/core/intel/status", Some(&admin), &[], None).await;
    assert_eq!(core.status, StatusCode::OK, "{}", core.body);
    assert_eq!(core.body["success"], true);
    assert!(core.body["data"].is_object());
    let policy = call(&app, "GET", "/api/core/ip-policy", Some(&admin), &[], None).await;
    assert_eq!(policy.body["success"], true);
    let unknown = call(&app, "GET", "/api/core/users", Some(&admin), &[], None).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    let health = call(&app, "GET", "/api/core/health", Some(&admin), &[], None).await;
    assert_eq!(health.body["data"]["reachable"], true);

    let promote = call(&app, "PATCH", &format!("/api/auth/users/{viewer_id}"), Some(&admin), &[("x-csrf-token", &csrf(&admin))], Some(json!({"role": "analyst"}))).await;
    assert_eq!(promote.body["user"]["role"], "analyst");
    let analyst_write = call(&app, "POST", "/api/core/ip-policy", Some(&viewer), &[("x-csrf-token", &csrf(&viewer))], Some(json!({"service": "*", "allow": []}))).await;
    assert_eq!(analyst_write.status, StatusCode::FORBIDDEN);
    assert_eq!(analyst_write.body["error"], "Only an admin can make this change");
    let analyst_read = call(&app, "GET", "/api/core/requests", Some(&viewer), &[], None).await;
    assert_eq!(analyst_read.status, StatusCode::OK, "{}", analyst_read.body);
    let one = call(&app, "GET", "/api/core/requests/00000000-0000-0000-0000-000000000000", Some(&viewer), &[], None).await;
    assert_eq!(one.status, StatusCode::NOT_FOUND, "{}", one.body);
    assert_eq!(one.body["success"], false);

    let reset = call(&app, "PATCH", &format!("/api/auth/users/{viewer_id}"), Some(&admin), &[("x-csrf-token", &csrf(&admin))], Some(json!({"password": "another-pass-1"}))).await;
    assert_eq!(reset.status, StatusCode::OK);
    let revoked = call(&app, "GET", "/api/auth/me", Some(&viewer), &[], None).await;
    assert_eq!(revoked.body["authenticated"], false);

    let self_delete = call(&app, "DELETE", &format!("/api/auth/users/{}", me.body["id"].as_str().unwrap()), Some(&admin), &[("x-csrf-token", &csrf(&admin))], None).await;
    assert_eq!(self_delete.status, StatusCode::BAD_REQUEST);
    let removed = call(&app, "DELETE", &format!("/api/auth/users/{viewer_id}"), Some(&admin), &[("x-csrf-token", &csrf(&admin))], None).await;
    assert_eq!(removed.status, StatusCode::OK);

    let audit = state.store.list_audit(&symbiote_store::AuditFilter { limit: 50, ..Default::default() }).await.unwrap();
    let actions: Vec<&str> = audit.0.iter().map(|row| row.action.as_str()).collect();
    for wanted in ["user.setup", "user.create", "user.login", "user.login_failed", "user.update", "user.delete"] {
        assert!(actions.contains(&wanted), "missing audit {wanted}: {actions:?}");
    }

    let out = call(&app, "POST", "/api/auth/logout", Some(&admin), &[("x-csrf-token", &csrf(&admin))], None).await;
    assert_eq!(out.status, StatusCode::OK);
    let after = call(&app, "GET", "/api/auth/me", Some(&admin), &[], None).await;
    assert_eq!(after.body["authenticated"], false);
    let after_core = call(&app, "GET", "/api/core/intel/status", Some(&admin), &[], None).await;
    assert_eq!(after_core.status, StatusCode::UNAUTHORIZED);

    let _ = std::fs::remove_dir_all(root);
}
