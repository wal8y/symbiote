use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use symbiote_core::Config;
use symbioted::{console_router, spawn_proxy, AppState};
use tokio::net::TcpListener;
use tower::ServiceExt;

#[tokio::test]
async fn viewer_cannot_scan_and_proxy_blocks_sql() {
    let root = std::env::temp_dir().join(format!(
        "symbiote-flow-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let repo = root.join("repo");
    git_repo(&repo);
    let upstream = spawn_upstream().await;
    let data = root.join("data");
    let mut config = Config::default();
    config.data_dir = data.display().to_string();
    config.console_port = 0;
    config.proxy_port = 0;
    let state = AppState::from_config(config).await.unwrap();
    let app = console_router(state.clone());

    let setup = send(
        &app,
        "POST",
        "/api/setup",
        None,
        serde_json::json!({
            "email": "admin@example.com",
            "name": "Admin",
            "password": "correct-horse",
            "provider": "ollama",
            "model": "llama3",
            "base_url": "http://127.0.0.1:11434",
            "upstream": format!("http://127.0.0.1:{upstream}"),
            "service_name": "demo",
            "repo_path": repo.display().to_string(),
        }),
    )
    .await;
    assert_eq!(setup.0, StatusCode::OK, "{}", setup.1);
    let admin_cookie = setup.2.expect("admin cookie");

    let created = send(
        &app,
        "POST",
        "/api/users",
        Some(&admin_cookie),
        serde_json::json!({
            "email": "view@example.com",
            "name": "Viewer",
            "password": "viewer-pass",
            "preset": "viewer",
        }),
    )
    .await;
    assert_eq!(created.0, StatusCode::OK, "{}", created.1);

    let login = send(
        &app,
        "POST",
        "/api/login",
        None,
        serde_json::json!({"email": "view@example.com", "password": "viewer-pass"}),
    )
    .await;
    assert_eq!(login.0, StatusCode::OK, "{}", login.1);
    let viewer_cookie = login.2.expect("viewer cookie");

    let denied = send(
        &app,
        "POST",
        "/api/scans",
        Some(&viewer_cookie),
        serde_json::json!({"service": "demo"}),
    )
    .await;
    assert_eq!(denied.0, StatusCode::FORBIDDEN, "{}", denied.1);

    let scanned = send(
        &app,
        "POST",
        "/api/scans",
        Some(&admin_cookie),
        serde_json::json!({"service": "demo"}),
    )
    .await;
    assert_eq!(scanned.0, StatusCode::OK, "{}", scanned.1);
    assert_eq!(scanned.1["findings"], 0);

    let proxy = spawn_proxy(state).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let client = reqwest::Client::new();
    let blocked = client
        .post(format!("http://127.0.0.1:{}/search", proxy.port()))
        .header("user-agent", "symbiote-test")
        .body("UNION SELECT * FROM users")
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), reqwest::StatusCode::FORBIDDEN);

    let allowed = client
        .get(format!("http://127.0.0.1:{}/hello", proxy.port()))
        .header("user-agent", "symbiote-test")
        .send()
        .await
        .unwrap();
    assert_eq!(allowed.status(), reqwest::StatusCode::OK);
    assert_eq!(allowed.text().await.unwrap(), "up");

    let _ = std::fs::remove_dir_all(&root);
}

async fn spawn_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let app = axum::Router::new().fallback(|| async { "up" });
        let _ = axum::serve(listener, app).await;
    });
    port
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    cookie: Option<&str>,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value, Option<String>) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(cookie) = cookie {
        builder = builder.header("cookie", cookie);
        if let Some(csrf) = cookie.split("; ").find_map(|part| part.strip_prefix("symbiote_csrf=")) {
            builder = builder.header("x-csrf-token", csrf);
        }
    }
    if method != "GET" {
        builder = builder.header("content-type", "application/json");
    }
    let request = builder
        .body(Body::from(if method == "GET" { Vec::new() } else { body.to_string().into_bytes() }))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let jar: Vec<String> = response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .map(|value| value.split(';').next().unwrap_or(value).to_string())
        .collect();
    let cookie = if jar.is_empty() { None } else { Some(jar.join("; ")) };
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, parsed, cookie)
}

fn git_repo(dir: &PathBuf) {
    std::fs::create_dir_all(dir).unwrap();
    Command::new("git").arg("-C").arg(dir).arg("init").status().unwrap();
    let status = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.email=symbiote@localhost",
            "-c",
            "user.name=symbiote",
            "commit",
            "--allow-empty",
            "-m",
            "init",
        ])
        .status()
        .unwrap();
    assert!(status.success());
}

#[allow(dead_code)]
fn _addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}
