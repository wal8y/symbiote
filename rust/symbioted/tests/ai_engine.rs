use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use symbiote_core::Config;
use symbiote_store::{preset, NewEvent};
use symbioted::{console_router, AppState};
use tower::ServiceExt;

fn sse(lines: Vec<Value>) -> Response {
    let mut body: String = lines.iter().map(|l| format!("data: {l}\n\n")).collect();
    body.push_str("data: [DONE]\n\n");
    ([("content-type", "text/event-stream")], body).into_response()
}

async fn openai(Json(body): Json<Value>) -> Response {
    if body["stream"] == true {
        return sse(vec![
            json!({"model": "stub-model", "choices": [{"delta": {"content": "Hel"}}]}),
            json!({"model": "stub-model", "choices": [{"delta": {"content": "lo"}}]}),
        ]);
    }
    Json(json!({"model": "stub-model", "choices": [{"message": {"content": "hi from stub"}}], "usage": {"prompt_tokens": 40, "completion_tokens": 20}})).into_response()
}

async fn anthropic(Json(body): Json<Value>) -> Response {
    if body["stream"] == true {
        let events = [
            json!({"type": "message_start", "message": {"model": "claude-stub", "usage": {"input_tokens": 9}}}),
            json!({"type": "content_block_delta", "delta": {"type": "text_delta", "text": "Hel"}}),
            json!({"type": "content_block_delta", "delta": {"type": "text_delta", "text": "lo"}}),
            json!({"type": "message_delta", "usage": {"output_tokens": 2}}),
            json!({"type": "message_stop"}),
        ];
        let text: String = events.iter().map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap())).collect();
        return ([("content-type", "text/event-stream")], text).into_response();
    }
    Json(json!({"model": "claude-stub", "content": [{"type": "text", "text": "claude stub"}], "usage": {"input_tokens": 9, "output_tokens": 2}})).into_response()
}

async fn ollama(Json(body): Json<Value>) -> Response {
    if body["stream"] == true {
        let text = format!("{}\n{}\n", json!({"message": {"content": "olla"}, "done": false}), json!({"message": {"content": "ma"}, "done": true, "prompt_eval_count": 5, "eval_count": 5}));
        return text.into_response();
    }
    Json(json!({"message": {"content": "ollama says hi"}, "prompt_eval_count": 5, "eval_count": 5})).into_response()
}

async fn broken() -> Response {
    (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": {"message": "stub is down"}}))).into_response()
}

async fn stub() -> String {
    let app = Router::new()
        .route("/v1/chat/completions", post(openai))
        .route("/v1/messages", post(anthropic))
        .route("/api/chat", post(ollama))
        .route("/broken/chat/completions", post(broken));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}")
}

struct Reply {
    status: StatusCode,
    body: Value,
    raw: String,
}

async fn call(app: &Router, method: &str, uri: &str, token: &str, body: Option<Value>) -> Reply {
    let builder = Request::builder().method(method).uri(uri).header("host", "localhost:7801").header("authorization", format!("Bearer {token}"));
    let request = match body {
        Some(body) => builder.header("content-type", "application/json").body(Body::from(body.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    Reply { status, body: serde_json::from_slice(&bytes).unwrap_or(Value::Null), raw }
}

fn events(raw: &str) -> Vec<Value> {
    raw.split("\n\n").filter_map(|chunk| chunk.strip_prefix("data: ")).filter_map(|d| serde_json::from_str(d).ok()).collect()
}

#[tokio::test]
async fn the_engine_falls_back_enforces_limits_and_streams() {
    let base = stub().await;
    let root = std::env::temp_dir().join(format!("symbiote-ai-{}", symbiote_store::random_secret(6)));
    let mut config = Config::default();
    config.data_dir = root.join("data").display().to_string();
    let state = AppState::from_config(config).await.unwrap();
    let app = console_router(state.clone());
    let admin = state.store.bootstrap("admin@example.com", "Admin", "password-123").await.unwrap();
    let analyst = state.store.create_user("ana@example.com", "Ana", "password-123", &preset("analyst").unwrap()).await.unwrap();
    let admin_t = state.sign(&admin.id).unwrap();
    let analyst_t = state.sign(&analyst.id).unwrap();

    let denied = call(&app, "POST", "/api/ai/configs", &analyst_t, Some(json!({"provider": "ollama"}))).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);

    let primary = call(&app, "POST", "/api/ai/configs", &admin_t, Some(json!({
        "name": "Primary", "provider": "custom", "apiKey": "sk-test-aaaaaaaa1234", "baseUrl": format!("{base}/v1"), "model": "stub-model", "isDefault": true,
        "options": {"limits": {"dailyTokens": 50, "requestsPerMinute": 5}}
    }))).await;
    assert_eq!(primary.status, StatusCode::CREATED, "{}", primary.raw);
    let backup = call(&app, "POST", "/api/ai/configs", &admin_t, Some(json!({
        "name": "Backup", "provider": "ollama", "baseUrl": base, "model": "llama3", "priority": 5, "options": {"limits": {"monthlyTokens": 60}}
    }))).await;
    assert_eq!(backup.status, StatusCode::CREATED);
    let list = call(&app, "GET", "/api/ai/configs", &analyst_t, None).await;
    assert!(!list.raw.contains("sk-test-aaaaaaaa"));
    assert!(list.raw.contains("1234"));

    let first = call(&app, "POST", "/api/ai/complete", &analyst_t, Some(json!({"prompt": "q"}))).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.raw);
    assert_eq!(first.body["data"]["configName"], "Primary");
    assert_eq!(first.body["data"]["usage"]["input"], 40);
    let second = call(&app, "POST", "/api/ai/complete", &analyst_t, Some(json!({"prompt": "q"}))).await;
    assert_eq!(second.body["data"]["configName"], "Backup", "{}", second.raw);
    assert_eq!(second.body["data"]["skipped"][0]["code"], "dailyTokens");
    let pid = primary.body["data"]["id"].as_str().unwrap().to_string();
    call(&app, "PUT", &format!("/api/ai/configs/{}", backup.body["data"]["id"].as_str().unwrap()), &admin_t, Some(json!({
        "name": "Backup", "provider": "ollama", "baseUrl": base, "model": "llama3", "priority": 5, "options": {"limits": {"monthlyTokens": 10}}
    }))).await;
    let third = call(&app, "POST", "/api/ai/complete", &analyst_t, Some(json!({"prompt": "q"}))).await;
    assert_eq!(third.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(third.body["code"], "ai_limits");
    assert_eq!(third.body["reasons"].as_array().unwrap().len(), 2);
    let msg = third.body["error"].as_str().unwrap();
    assert!(msg.contains("Primary: daily token budget") && msg.contains("Backup: monthly token budget"), "{msg}");

    let streamed = call(&app, "POST", "/api/ai/stream", &analyst_t, Some(json!({"prompt": "q"}))).await;
    let evs = events(&streamed.raw);
    assert_eq!(evs.last().unwrap()["code"], "ai_limits", "{}", streamed.raw);

    let usage = call(&app, "GET", "/api/ai/usage", &analyst_t, None).await;
    let mine = usage.body["data"]["configs"].as_array().unwrap().iter().find(|c| c["configId"] == pid.as_str()).unwrap().clone();
    assert_eq!(mine["today"]["input"].as_u64().unwrap() + mine["today"]["output"].as_u64().unwrap(), 60);
    assert_eq!(mine["today"]["requests"], 1);
    assert_eq!(mine["limits"]["dailyTokens"], 50);
    assert_eq!(mine["history"].as_array().unwrap().len(), 14);
    assert!(mine["blocked"].as_str().unwrap().contains("daily token budget"));

    call(&app, "DELETE", &format!("/api/ai/configs/{pid}"), &admin_t, None).await;
    call(&app, "DELETE", &format!("/api/ai/configs/{}", backup.body["data"]["id"].as_str().unwrap()), &admin_t, None).await;
    call(&app, "POST", "/api/ai/configs", &admin_t, Some(json!({"name": "Broken", "provider": "custom", "apiKey": "sk-x", "baseUrl": format!("{base}/broken"), "model": "m", "isDefault": true}))).await;
    call(&app, "POST", "/api/ai/configs", &admin_t, Some(json!({"name": "Works", "provider": "anthropic", "apiKey": "sk-ant-x", "baseUrl": base, "model": "claude-stub", "priority": 3}))).await;
    let streamed = call(&app, "POST", "/api/ai/stream", &analyst_t, Some(json!({"prompt": "q"}))).await;
    let evs = events(&streamed.raw);
    let text: String = evs.iter().filter_map(|e| e["chunk"].as_str()).collect();
    assert_eq!(text, "Hello", "{}", streamed.raw);
    let done = evs.last().unwrap();
    assert_eq!(done["done"], true);
    assert_eq!(done["configName"], "Works");
    assert_eq!(done["model"], "claude-stub");
    assert_eq!((done["usage"]["input"].as_u64(), done["usage"]["output"].as_u64()), (Some(9), Some(2)));

    let event = state
        .store
        .record_event(
            NewEvent {
                service: "demo".into(),
                method: "GET".into(),
                path: "/admin".into(),
                query: None,
                status: Some(403),
                src_ip: Some("203.0.113.9".into()),
                user_agent: None,
                body_hash: None,
                rule: Some("probe".into()),
                risk_score: 80,
                blocked: true,
                failure: false,
                mark: "suspicious".into(),
                occurred_at: None,
            },
            1000,
        )
        .await
        .unwrap();
    let inv = call(&app, "POST", "/api/investigations", &analyst_t, Some(json!({"event_id": event.id}))).await;
    assert_eq!(inv.status, StatusCode::OK, "{}", inv.raw);
    assert_eq!(inv.body["provider"], "anthropic");
    assert_eq!(inv.body["reply"], "claude stub");

    let limits = call(&app, "PUT", "/api/ai/limits/users", &admin_t, Some(json!({"userDailyRequests": 1}))).await;
    assert_eq!(limits.body["data"]["userDailyRequests"], 1);
    let once = call(&app, "POST", "/api/ai/complete", &admin_t, Some(json!({"prompt": "q"}))).await;
    assert_eq!(once.status, StatusCode::OK, "{}", once.raw);
    let twice = call(&app, "POST", "/api/ai/complete", &admin_t, Some(json!({"prompt": "q"}))).await;
    assert_eq!(twice.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(twice.body["scope"], "user");
    assert!(twice.body["error"].as_str().unwrap().contains("allowance"));

    let legacy = call(&app, "POST", "/api/ai", &admin_t, Some(json!({"provider": "ollama", "model": "llama3", "base_url": base}))).await;
    assert_eq!(legacy.status, StatusCode::OK, "{}", legacy.raw);
    let status = call(&app, "GET", "/api/ai/status", &analyst_t, None).await;
    assert_eq!(status.body["data"]["defaultProvider"]["provider"], "ollama");
    assert_eq!(status.body["data"]["configured"], true);
    let tested = call(&app, "POST", "/api/ai/configs/new/test", &admin_t, Some(json!({"provider": "ollama", "baseUrl": base, "model": "llama3"}))).await;
    assert_eq!(tested.body["data"]["ok"], true, "{}", tested.raw);
    assert_eq!(tested.body["data"]["sample"], "ollama says hi");

    let _ = std::fs::remove_dir_all(root);
}
