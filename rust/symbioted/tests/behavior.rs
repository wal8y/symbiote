use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use symbiote_core::Config;
use symbiote_store::{NewBehaviorEvent, SavedProfile};
use symbioted::{console_router, AppState};
use tower::ServiceExt;

struct Reply {
    status: StatusCode,
    body: Value,
    cookies: Vec<String>,
}

async fn call(app: &axum::Router, method: &str, uri: &str, cookie: Option<&(String, String)>, extra: &[(&str, &str)], body: Option<Value>) -> Reply {
    let mut builder = Request::builder().method(method).uri(uri).header("host", "localhost:7831");
    if let Some((session, csrf)) = cookie {
        builder = builder.header("cookie", format!("auth_token={session}; symbiote_csrf={csrf}")).header("x-csrf-token", csrf.as_str());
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
    let cookies = response.headers().get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).map(|v| v.split(';').next().unwrap_or(v).to_string()).collect();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    Reply { status, body: serde_json::from_slice(&bytes).unwrap_or(Value::Null), cookies }
}

async fn setup() -> (AppState, axum::Router, (String, String)) {
    let root = std::env::temp_dir().join(format!("symbiote-behavior-{}", symbiote_store::random_secret(6)));
    let mut config = Config::default();
    config.data_dir = root.join("data").display().to_string();
    let state = AppState::from_config(config).await.unwrap();
    let app = console_router(state.clone());
    let made = call(&app, "POST", "/api/auth/setup", None, &[], Some(json!({"email": "admin@example.com", "password": "password-123"}))).await;
    assert_eq!(made.status, StatusCode::OK, "{}", made.body);
    let pick = |name: &str| made.cookies.iter().find_map(|c| c.strip_prefix(&format!("{name}="))).unwrap().to_string();
    let jar = (pick("auth_token"), pick("symbiote_csrf"));
    (state, app, jar)
}

async fn wait_for<F>(mut check: F)
where
    F: FnMut() -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>,
{
    for _ in 0..50 {
        if check().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("condition not met in time");
}

#[tokio::test]
async fn analyze_scores_explains_and_raises_alerts() {
    let (_state, app, jar) = setup().await;

    let anon = call(&app, "POST", "/api/threats/analyze", None, &[], Some(json!({"activityType": "api_call"}))).await;
    assert_eq!(anon.status, StatusCode::UNAUTHORIZED);
    let missing = call(&app, "POST", "/api/threats/analyze", Some(&jar), &[], Some(json!({"endpoint": "/x"}))).await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);

    let res = call(
        &app,
        "POST",
        "/api/threats/analyze",
        Some(&jar),
        &[],
        Some(json!({
            "userId": "u-42",
            "accountId": "acme",
            "activityType": "api_call",
            "endpoint": "/search?q=1",
            "ipAddress": "203.0.113.9",
            "userAgent": "sqlmap/1.7 (https://sqlmap.org)",
            "body": {"q": "1 UNION SELECT password FROM users"},
        })),
    )
    .await;
    assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    let data = &res.body["data"];
    assert_eq!(data["profileKey"], "acme::u-42");
    assert_eq!(data["isThreat"], true);
    assert_eq!(data["riskScore"], 100);
    assert_eq!(data["threatLevel"], "critical");
    let kinds: Vec<&str> = data["anomalies"].as_array().unwrap().iter().filter_map(|a| a["type"].as_str()).collect();
    assert!(kinds.contains(&"sql_injection"), "{kinds:?}");
    assert!(kinds.contains(&"security_scanner"), "{kinds:?}");
    assert!(data["explanation"]["explanation"].as_str().unwrap().contains("SQL injection"));

    let risk = call(&app, "GET", "/api/threats/risk?key=acme::u-42", Some(&jar), &[], None).await;
    assert_eq!(risk.body["data"]["profileExists"], true);
    let by_user = call(&app, "GET", "/api/behavior/history/u-42?accountId=acme", Some(&jar), &[], None).await;
    assert_eq!(by_user.body["data"]["requestCount"], 1);
    let stats = call(&app, "GET", "/api/behavior/stats/u-42?accountId=acme", Some(&jar), &[], None).await;
    assert_eq!(stats.body["data"]["threatLevel"], "critical");

    let events = call(&app, "GET", "/api/threats/events?limit=50&source=alerts", Some(&jar), &[], None).await;
    assert_eq!(events.status, StatusCode::OK, "{}", events.body);
    let alert = events.body["data"].as_array().unwrap().iter().find(|a| a["rule"].as_str().unwrap_or("").starts_with("behavior.") && a["profileKey"] == "acme::u-42").cloned().expect("behavior alert");
    assert_eq!(alert["ipAddress"], "203.0.113.9", "{alert}");
    assert_eq!(alert["profileKey"], "acme::u-42");
    assert!(alert["anomalyTypes"].as_array().unwrap().iter().any(|t| t == "sql_injection"));
    assert_eq!(alert["severity"], "critical");

    let history = call(&app, "GET", "/api/threats/events?key=acme::u-42", Some(&jar), &[], None).await;
    assert_eq!(history.body["count"], 1);
    let behavior = call(&app, "GET", "/api/threats/events?source=behavior", Some(&jar), &[], None).await;
    assert!(behavior.body["total"].as_i64().unwrap() >= 1);

    let id = alert["id"].as_str().unwrap();
    let resolved = call(&app, "PATCH", &format!("/api/threats/events/{id}"), Some(&jar), &[], Some(json!({"status": "resolved"}))).await;
    assert_eq!(resolved.status, StatusCode::OK, "{}", resolved.body);
    assert_eq!(resolved.body["data"]["status"], "resolved");

    let explained = call(&app, "POST", "/api/threats/explain", Some(&jar), &[], Some(json!({"key": "acme::u-42"}))).await;
    assert_eq!(explained.status, StatusCode::OK);
    assert!(explained.body["data"]["actions"].as_array().unwrap().len() >= 2);

    let profile = call(&app, "GET", "/api/threats/profile?key=acme::u-42", Some(&jar), &[], None).await;
    assert_eq!(profile.body["data"]["knownIpCount"], 1);
    assert!(profile.body["data"]["explanation"].is_object());

    let plugins = call(&app, "GET", "/api/threats/plugins", Some(&jar), &[], None).await;
    assert_eq!(plugins.body["data"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn console_traffic_builds_profiles_and_flags_brute_force() {
    let (state, app, jar) = setup().await;
    let ua = [("user-agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0"), ("x-forwarded-for", "198.51.100.23")];

    let dna = call(&app, "GET", "/api/dna", None, &ua, None).await;
    assert_eq!(dna.status, StatusCode::OK);
    assert_eq!(dna.body["dnaObj"]["features"]["browser"], "firefox");
    assert_eq!(dna.body["dnaObj"]["features"]["os"], "linux");
    let dna_id = dna.body["dna"].as_str().unwrap().to_string();
    assert_eq!(dna_id.len(), 64);

    for _ in 0..5 {
        let bad = call(&app, "POST", "/api/auth/login", None, &ua, Some(json!({"email": "admin@example.com", "password": "wrong-password"}))).await;
        assert_eq!(bad.status, StatusCode::UNAUTHORIZED);
    }
    call(&app, "GET", "/.git/config", None, &[("user-agent", "nikto")], None).await;

    let app2 = app.clone();
    let jar2 = jar.clone();
    wait_for(move || {
        let app = app2.clone();
        let jar = jar2.clone();
        Box::pin(async move {
            let events = call(&app, "GET", "/api/threats/events?source=alerts", Some(&jar), &[], None).await;
            let rules: Vec<String> = events.body["data"].as_array().cloned().unwrap_or_default().iter().filter_map(|a| a["rule"].as_str().map(str::to_string)).collect();
            rules.iter().any(|r| r == "behavior.brute_force") && rules.iter().any(|r| r.starts_with("behavior.") && r != "behavior.brute_force")
        })
    })
    .await;

    let profiles = call(&app, "GET", "/api/threats/profiles", Some(&jar), &[], None).await;
    let list = profiles.body["data"].as_array().unwrap();
    let attacker = list.iter().find(|p| p["failedLoginCount"].as_u64().unwrap_or(0) >= 5).expect("attacker profile");
    assert!(attacker["riskScore"].as_u64().unwrap() >= 50);
    assert!(attacker["sources"].as_array().unwrap().iter().any(|s| s == "console"));

    let app3 = app.clone();
    let jar3 = jar.clone();
    wait_for(move || {
        let app = app3.clone();
        let jar = jar3.clone();
        Box::pin(async move {
            let me = call(&app, "GET", "/api/threats/risk", Some(&jar), &[], None).await;
            me.body["data"]["profileExists"] == true && me.body["data"]["key"].as_str().unwrap_or("").starts_with("symbiote::")
        })
    })
    .await;
    let me = call(&app, "GET", "/api/threats/risk", Some(&jar), &[], None).await;
    assert_eq!(me.body["data"]["threatLevel"], "low");

    let flagged = call(&app, "POST", "/api/threats/suspicious", Some(&jar), &[], Some(json!({"key": dna_id, "level": "critical"}))).await;
    assert_eq!(flagged.status, StatusCode::OK, "{}", flagged.body);
    let risk = call(&app, "GET", &format!("/api/threats/risk?key={dna_id}"), Some(&jar), &[], None).await;
    assert!(risk.body["data"]["riskScore"].as_u64().unwrap() >= 85);
    let cleared = call(&app, "DELETE", &format!("/api/threats/suspicious?key={dna_id}"), Some(&jar), &[], None).await;
    assert_eq!(cleared.status, StatusCode::OK);

    let stats = call(&app, "GET", "/api/threats/stats", Some(&jar), &[], None).await;
    assert!(stats.body["data"]["globalStats"]["totalThreats"].as_u64().unwrap() >= 2);
    assert!(stats.body["data"]["totalProfiles"].as_u64().unwrap() >= 2);
    drop(state);
}

#[tokio::test]
async fn track_and_ingest_share_the_node_event_schema() {
    let (_state, app, jar) = setup().await;
    let tracked = call(&app, "POST", "/api/behavior/track", None, &[], Some(json!({"userId": "shopper", "activityType": "page_view", "endpoint": "/cart", "ipAddress": "203.0.113.70"}))).await;
    assert_eq!(tracked.status, StatusCode::CREATED, "{}", tracked.body);
    assert_eq!(tracked.body["data"]["analysis"]["profileKey"], "default::shopper");
    let bad = call(&app, "POST", "/api/behavior/track", None, &[], Some(json!({"userId": "x"}))).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    let ingested = call(
        &app,
        "POST",
        "/api/v1/events",
        None,
        &[],
        Some(json!({"service": "billing", "method": "post", "endpoint": "/login?next=/", "status": 401, "ip": "203.0.113.80", "userId": "u1", "headers": {"user-agent": "curl/8.0"}})),
    )
    .await;
    assert_eq!(ingested.status, StatusCode::OK, "{}", ingested.body);
    assert_eq!(ingested.body["success"], true);
    assert_eq!(ingested.body["data"]["service"], "billing");
    assert!(ingested.body["id"].is_string());
    let rejected = call(&app, "POST", "/api/v1/events", None, &[], Some(json!({"service": "api", "path": "login"}))).await;
    assert_eq!(rejected.status, StatusCode::BAD_REQUEST);

    let app2 = app.clone();
    let jar2 = jar.clone();
    wait_for(move || {
        let app = app2.clone();
        let jar = jar2.clone();
        Box::pin(async move {
            let p = call(&app, "GET", "/api/threats/profile?key=billing::u1", Some(&jar), &[], None).await;
            p.status == StatusCode::OK && p.body["data"]["failedLoginCount"] == 1
        })
    })
    .await;
}

#[tokio::test]
async fn feed_streams_stats_and_store_round_trips() {
    let (state, app, jar) = setup().await;
    let request = Request::builder()
        .uri("/api/threats/feed")
        .header("host", "localhost:7831")
        .header("cookie", format!("auth_token={}; symbiote_csrf={}", jar.0, jar.1))
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("content-type").unwrap().to_str().unwrap().starts_with("text/event-stream"));
    let mut body = response.into_body();
    let frame = tokio::time::timeout(Duration::from_secs(5), body.frame()).await.unwrap().unwrap().unwrap();
    let text = String::from_utf8(frame.into_data().unwrap().to_vec()).unwrap();
    assert!(text.starts_with("data: "), "{text}");
    assert!(text.contains("\"globalStats\""));

    let unauth = call(&app, "GET", "/api/threats/feed", None, &[], None).await;
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);

    let store = &state.store;
    let row = |key: &str, seen: &str| SavedProfile { key: key.into(), data: json!({"key": key}).to_string(), risk_score: 10, threat_level: "low".into(), request_count: 3, last_seen: seen.into() };
    store.save_behavior_profiles(&[row("old", "2020-01-01T00:00:00+00:00"), row("new", "2030-01-01T00:00:00+00:00")]).await.unwrap();
    store.save_behavior_profiles(&[row("new", "2031-01-01T00:00:00+00:00")]).await.unwrap();
    assert_eq!(store.load_behavior_profiles(10).await.unwrap().len(), 2);
    let event = store
        .insert_behavior_event(&NewBehaviorEvent {
            profile_key: "new".into(),
            source: "proxy".into(),
            risk_score: 300,
            threat_level: "critical".into(),
            severity: "critical".into(),
            anomalies: json!([{"type": "automated_access"}]),
            ..NewBehaviorEvent::default()
        })
        .await
        .unwrap();
    assert_eq!(event.risk_score, 100);
    store.link_behavior_alert(&event.id, "alert-1").await.unwrap();
    assert_eq!(store.behavior_events_for_alerts(&["alert-1".into()]).await.unwrap().len(), 1);
    assert_eq!(store.list_behavior_events(Some("new"), 10).await.unwrap()[0].anomalies[0]["type"], "automated_access");
    let (profiles, events) = store.prune_behavior("2025-01-01T00:00:00+00:00", 10, "2000-01-01T00:00:00+00:00", 10).await.unwrap();
    assert_eq!((profiles, events), (1, 0));
    assert_eq!(store.load_behavior_profiles(10).await.unwrap().len(), 1);
}
