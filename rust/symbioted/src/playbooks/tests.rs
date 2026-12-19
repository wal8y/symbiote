use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use symbiote_core::Config;
use tower::ServiceExt;

use super::engine;
use super::trigger::Event;
use crate::state::AppState;

const HOST: &str = "localhost:7891";
const ORIGIN: &str = "http://localhost:7891";

#[derive(Clone, Default)]
struct Jar {
    session: String,
    csrf: String,
}

async fn call(app: &axum::Router, method: &str, uri: &str, jar: Option<&Jar>, body: Option<Value>) -> (StatusCode, Value, Vec<String>) {
    let mut builder = Request::builder().method(method).uri(uri).header("host", HOST).header("origin", ORIGIN).header("user-agent", "Mozilla/5.0 playbook-test");
    if let Some(jar) = jar {
        builder = builder.header("cookie", format!("auth_token={}; symbiote_csrf={}", jar.session, jar.csrf)).header("x-csrf-token", &jar.csrf);
    }
    let request = match body {
        Some(body) => builder.header("content-type", "application/json").body(Body::from(body.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let cookies: Vec<String> = response.headers().get_all("set-cookie").iter().filter_map(|v| v.to_str().ok()).map(|v| v.split(';').next().unwrap_or(v).to_string()).collect();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null), cookies)
}

fn jar_of(cookies: &[String]) -> Jar {
    let mut jar = Jar::default();
    for c in cookies {
        if let Some(v) = c.strip_prefix("auth_token=") {
            jar.session = v.into();
        }
        if let Some(v) = c.strip_prefix("symbiote_csrf=") {
            jar.csrf = v.into();
        }
    }
    jar
}

async fn setup() -> (AppState, axum::Router, Jar, Jar) {
    let root = std::env::temp_dir().join(format!("symbiote-playbooks-{}", symbiote_store::random_secret(6)));
    let config = Config { data_dir: root.join("data").display().to_string(), ..Config::default() };
    let state = AppState::from_config(config).await.unwrap();
    let app = crate::console_router(state.clone());
    let (status, body, cookies) = call(&app, "POST", "/api/auth/setup", None, Some(json!({"email": "admin@example.com", "password": "password-123"}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let admin = jar_of(&cookies);
    let (status, body, _) = call(&app, "POST", "/api/auth/users", Some(&admin), Some(json!({"email": "v@example.com", "password": "viewer-123", "role": "viewer"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (_, _, cookies) = call(&app, "POST", "/api/auth/login", None, Some(json!({"email": "v@example.com", "password": "viewer-123"}))).await;
    (state, app, admin, jar_of(&cookies))
}

async fn alert(state: &AppState, rule: &str, message: &str) -> Value {
    alert_at(state, "/login", rule, message).await
}

async fn alert_at(state: &AppState, path: &str, rule: &str, message: &str) -> Value {
    let row = state.store.open_alert("demo", Some(path), rule, "critical", message, None, None).await.unwrap();
    crate::soc::engine::sync(state).await;
    let alert = state.store.soc_alert(&row.id).await.unwrap();
    engine::alert_value(state, &crate::soc::alert_json(&alert))
}

async fn settle(state: &AppState, run_id: &str, wanted: &[&str]) -> symbiote_store::PlaybookRunRow {
    for _ in 0..200 {
        let run = state.store.playbook_run(run_id).await.unwrap();
        if wanted.contains(&run.status.as_str()) {
            return run;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("run {run_id} never reached {wanted:?}: {:?}", state.store.playbook_run(run_id).await.unwrap());
}

#[tokio::test]
async fn dry_run_has_no_side_effects_and_real_runs_are_idempotent() {
    let (state, app, admin, viewer) = setup().await;
    let target = alert(&state, "behavior.brute_force", "brute force from 203.0.113.50").await;
    assert_eq!(target["ip"], "203.0.113.50");
    let alert_id = target["id"].as_str().unwrap().to_string();

    let (status, _, _) = call(&app, "POST", "/api/playbooks/templates/brute-force-block/clone", Some(&viewer), Some(json!({"destination": "x"}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, made, _) = call(&app, "POST", "/api/playbooks/templates/brute-force-block/clone", Some(&admin), Some(json!({"destination": "missing-destination"}))).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let id = made["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(made["data"]["enabled"], false);

    let audit_before = state.store.list_audit(&symbiote_store::AuditFilter { limit: 500, ..Default::default() }).await.unwrap().1;
    let (status, dry, _) = call(&app, "POST", &format!("/api/playbooks/{id}/dry-run"), Some(&admin), Some(json!({"alertId": alert_id}))).await;
    assert_eq!(status, StatusCode::OK, "{dry}");
    assert_eq!(dry["data"]["triggerMatches"], true);
    let run = &dry["data"]["run"];
    assert_eq!(run["status"], "succeeded", "{run}");
    assert_eq!(run["dryRun"], true);
    let steps = run["steps"].as_array().unwrap();
    assert_eq!(steps.iter().map(|s| s["status"].as_str().unwrap()).collect::<Vec<_>>(), vec!["succeeded", "simulated", "simulated", "failed"]);
    assert!(steps[3]["error"].as_str().unwrap().contains("no longer exists"), "the dry run reports the missing destination");
    assert!(steps[1]["summary"].as_str().unwrap().contains("Would block 203.0.113.50 for 1440 min"));
    assert!(state.store.ip_policy("*").await.unwrap().deny.is_empty(), "dry run must not block");
    assert!(state.store.playbook_blocks().await.unwrap().is_empty());
    assert!(!state.store.soc_alert(&alert_id).await.unwrap().tags.contains(&"auto-blocked".to_string()));
    let audit_after = state.store.list_audit(&symbiote_store::AuditFilter { limit: 500, ..Default::default() }).await.unwrap();
    assert!(audit_after.0.iter().all(|a| !a.action.starts_with("playbook.block")), "dry run writes no action audit");
    assert_eq!(audit_after.1, audit_before);

    let (status, _, _) = call(&app, "POST", &format!("/api/playbooks/{id}/enable"), Some(&admin), Some(json!({"enabled": true}))).await;
    assert_eq!(status, StatusCode::OK);
    let event = Event { kind: "alert".into(), action: "created".into(), alert: Some(target.clone()), incident: None };
    let started = engine::dispatch(&state, &event).await;
    assert_eq!(started.len(), 1);
    let done = settle(&state, &started[0], &["succeeded", "failed"]).await;
    assert_eq!(done.status, "succeeded", "{:?}", done.steps);
    let steps = done.steps.as_array().unwrap();
    assert_eq!(steps[3]["status"], "failed", "notify to a missing destination fails but continues");
    assert!(state.store.ip_policy("*").await.unwrap().deny.contains(&"203.0.113.50".to_string()));
    let blocks = state.store.playbook_blocks().await.unwrap();
    assert_eq!(blocks.len(), 1);
    assert!(blocks[0].2.is_some(), "the block expires");
    assert!(state.store.soc_alert(&alert_id).await.unwrap().tags.contains(&"auto-blocked".to_string()));
    let audit = state.store.list_audit(&symbiote_store::AuditFilter { action: Some("playbook.block_ip".into()), limit: 10, ..Default::default() }).await.unwrap();
    assert_eq!(audit.1, 1);

    assert!(engine::dispatch(&state, &event).await.is_empty(), "one run per alert per version");
    let updated = Event { action: "updated".into(), ..event.clone() };
    assert!(engine::dispatch(&state, &updated).await.is_empty(), "only created events");

    let (status, saved, _) = call(&app, "GET", &format!("/api/playbooks/{id}"), Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
    let mut def = saved["data"]["definition"].clone();
    def["description"] = json!("second version");
    let (status, v2, _) = call(&app, "PUT", &format!("/api/playbooks/{id}"), Some(&admin), Some(json!({"definition": def, "note": "edit"}))).await;
    assert_eq!(status, StatusCode::OK, "{v2}");
    assert_eq!(v2["data"]["version"], 2);
    assert!(engine::dispatch(&state, &event).await.is_empty(), "the alert it already acted on is not picked up again by its own causation");
    let second = alert_at(&state, "/admin/login", "behavior.brute_force", "brute force from 203.0.113.51").await;
    let again = engine::dispatch(&state, &Event { kind: "alert".into(), action: "created".into(), alert: Some(second), incident: None }).await;
    assert_eq!(again.len(), 1, "the new version runs for new alerts");
    let run = settle(&state, &again[0], &["succeeded", "failed"]).await;
    assert_eq!(run.version, 2);
    let (_, versions, _) = call(&app, "GET", &format!("/api/playbooks/{id}/versions"), Some(&viewer), None).await;
    assert_eq!(versions["items"].as_array().unwrap().len(), 2);

    state.store.record_playbook_block("203.0.113.50", &id, &run.id, Some("2000-01-01T00:00:00Z")).await.unwrap();
    for ip in state.store.expired_playbook_blocks(&chrono::Utc::now().to_rfc3339()).await.unwrap() {
        state.store.set_ip_denied_entry(&ip, false).await.unwrap();
    }
    assert_eq!(state.store.ip_policy("*").await.unwrap().deny, vec!["203.0.113.51".to_string()], "only the expired block is lifted");
}

#[tokio::test]
async fn blocks_refuse_loopback_allowlisted_and_private_addresses() {
    let (state, app, admin, _) = setup().await;
    let mut policy = state.store.ip_policy("*").await.unwrap();
    policy.allow = vec!["198.51.100.0/24".into()];
    state.store.set_ip_policy(&policy).await.unwrap();
    let def = json!({"name": "blocker", "trigger": {"type": "manual"}, "steps": [
        {"id": "a", "action": "block_ip", "continueOnError": true, "params": {"ip": "127.0.0.1"}},
        {"id": "b", "action": "block_ip", "continueOnError": true, "params": {"ip": "198.51.100.9"}},
        {"id": "c", "action": "block_ip", "continueOnError": true, "params": {"ip": "10.1.2.3"}},
        {"id": "d", "action": "block_ip", "params": {"ip": "10.1.2.4", "allowPrivate": true, "durationMinutes": 5}}
    ]});
    let (status, made, _) = call(&app, "POST", "/api/playbooks", Some(&admin), Some(json!({"definition": def}))).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let id = made["data"]["id"].as_str().unwrap();
    let (status, started, _) = call(&app, "POST", &format!("/api/playbooks/{id}/run"), Some(&admin), Some(json!({}))).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{started}");
    let run = settle(&state, started["data"]["id"].as_str().unwrap(), &["succeeded", "failed"]).await;
    let steps = run.steps.as_array().unwrap();
    assert!(steps[0]["error"].as_str().unwrap().contains("loopback"));
    assert!(steps[1]["error"].as_str().unwrap().contains("allowlist"));
    assert!(steps[2]["error"].as_str().unwrap().contains("private"));
    assert_eq!(steps[3]["status"], "succeeded");
    assert_eq!(state.store.ip_policy("*").await.unwrap().deny, vec!["10.1.2.4".to_string()]);
}

#[tokio::test]
async fn approval_pauses_and_resumes_the_run() {
    let (state, app, admin, viewer) = setup().await;
    let target = alert(&state, "honeytoken", "bait credential used from 192.0.2.44").await;
    let alert_id = target["id"].as_str().unwrap().to_string();
    let def = json!({"name": "approve first", "trigger": {"type": "manual"}, "steps": [
        {"id": "ok", "action": "approval", "params": {"message": "Acknowledge {{alert.title}}?", "timeoutMinutes": 30}},
        {"id": "ack", "action": "set_alert_status", "params": {"status": "investigating", "notes": "approved by {{steps.ok.by}}"}}
    ]});
    let (_, made, _) = call(&app, "POST", "/api/playbooks", Some(&admin), Some(json!({"definition": def}))).await;
    let id = made["data"]["id"].as_str().unwrap().to_string();
    let (status, _, _) = call(&app, "POST", &format!("/api/playbooks/{id}/run"), Some(&viewer), Some(json!({"alertId": alert_id}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "viewers cannot run");

    let start = |body: Value| {
        let app = app.clone();
        let admin = admin.clone();
        let id = id.clone();
        async move {
            let (status, started, _) = call(&app, "POST", &format!("/api/playbooks/{id}/run"), Some(&admin), Some(body)).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{started}");
            started["data"]["id"].as_str().unwrap().to_string()
        }
    };
    let first = start(json!({"alertId": alert_id})).await;
    let paused = settle(&state, &first, &["waiting_approval"]).await;
    assert_eq!(paused.steps.as_array().unwrap().len(), 1);
    let (_, inbox, _) = call(&app, "GET", "/api/playbooks/approvals?status=pending", Some(&viewer), None).await;
    assert_eq!(inbox["pending"], 1);
    let approval = inbox["items"][0].clone();
    assert!(approval["message"].as_str().unwrap().starts_with("Acknowledge "));
    let approval_id = approval["id"].as_str().unwrap();
    let (status, _, _) = call(&app, "POST", &format!("/api/playbooks/approvals/{approval_id}"), Some(&viewer), Some(json!({"decision": "approve"}))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body, _) = call(&app, "POST", &format!("/api/playbooks/approvals/{approval_id}"), Some(&admin), Some(json!({"decision": "approve", "comment": "go"}))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, _) = call(&app, "POST", &format!("/api/playbooks/approvals/{approval_id}"), Some(&admin), Some(json!({"decision": "reject"}))).await;
    assert_eq!(status, StatusCode::CONFLICT, "decided once");
    let done = settle(&state, &first, &["succeeded", "failed"]).await;
    assert_eq!(done.status, "succeeded", "{:?}", done.steps);
    let alert = state.store.soc_alert(&alert_id).await.unwrap();
    assert_eq!(alert.soc_status.as_deref(), Some("investigating"));
    assert_eq!(done.steps[0]["status"], "approved");
    assert_eq!(done.steps[1]["input"]["notes"], "approved by admin@example.com");

    let second = start(json!({"alertId": alert_id})).await;
    settle(&state, &second, &["waiting_approval"]).await;
    let pending = state.store.playbook_approvals(Some("pending"), 10).await.unwrap();
    let (_, _, _) = call(&app, "POST", &format!("/api/playbooks/approvals/{}", pending[0].id), Some(&admin), Some(json!({"decision": "reject"}))).await;
    let rejected = settle(&state, &second, &["rejected"]).await;
    assert_eq!(rejected.steps.as_array().unwrap().len(), 1, "nothing after a rejection");

    let third = start(json!({"alertId": alert_id})).await;
    settle(&state, &third, &["waiting_approval"]).await;
    let pending = state.store.playbook_approvals(Some("pending"), 10).await.unwrap();
    engine::decide(&state, &pending[0].id, false, "timeout", None, true).await.unwrap();
    let expired = settle(&state, &third, &["rejected"]).await;
    assert!(expired.error.unwrap().contains("expired"));

    let fourth = start(json!({"alertId": alert_id})).await;
    settle(&state, &fourth, &["waiting_approval"]).await;
    let (_, cancelled, _) = call(&app, "POST", &format!("/api/playbooks/runs/{fourth}/cancel"), Some(&admin), Some(json!({}))).await;
    assert_eq!(cancelled["data"]["status"], "cancelled");
    assert_eq!(state.store.pending_approval_count().await.unwrap(), 0);
}

#[tokio::test]
async fn loop_protection_stops_a_playbook_retriggering_itself() {
    let (state, app, admin, _) = setup().await;
    let target = alert(&state, "behavior.security_scanner", "scanner from 203.0.113.77").await;
    let def = json!({"name": "tagger", "trigger": {"type": "alert", "events": ["created", "updated"]}, "settings": {"rerunOnUpdate": true},
        "steps": [{"id": "t", "action": "tag_alert", "params": {"tags": "seen"}}]});
    let (_, made, _) = call(&app, "POST", "/api/playbooks", Some(&admin), Some(json!({"definition": def, "enabled": true}))).await;
    let id = made["data"]["id"].as_str().unwrap().to_string();
    let first = engine::dispatch(&state, &Event { kind: "alert".into(), action: "updated".into(), alert: Some(target.clone()), incident: None }).await;
    assert_eq!(first.len(), 1);
    settle(&state, &first[0], &["succeeded"]).await;
    crate::soc::engine::sync(&state).await;
    let fresh = state.store.soc_alert(target["id"].as_str().unwrap()).await.unwrap();
    let echoed = engine::alert_value(&state, &crate::soc::alert_json(&fresh));
    assert_ne!(echoed["updatedAt"], target["updatedAt"]);
    let caused = engine::dispatch(&state, &Event { kind: "alert".into(), action: "updated".into(), alert: Some(echoed), incident: None }).await;
    assert!(caused.is_empty(), "its own change must not start it again");
    assert_eq!(engine::engine(&state).skipped(&id), 1);
    let other = alert(&state, "behavior.file_probe", "probe from 203.0.113.78").await;
    assert_ne!(other["id"], target["id"]);
    assert_eq!(engine::dispatch(&state, &Event { kind: "alert".into(), action: "created".into(), alert: Some(other), incident: None }).await.len(), 1);
}

#[tokio::test]
async fn validation_and_permissions_endpoints() {
    let (state, app, admin, viewer) = setup().await;
    let (status, report, _) = call(&app, "POST", "/api/playbooks/validate", Some(&viewer), Some(json!({"definition": {"name": "", "trigger": {"type": "alert"}, "steps": [{"id": "x", "action": "notify", "params": {"text": "{{alert.ip|nope}}"}}]}}))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["data"]["ok"], false);
    let errors = report["data"]["errors"].to_string();
    assert!(errors.contains("unknown filter") && errors.contains("name"), "{errors}");
    let (status, _, _) = call(&app, "POST", "/api/playbooks", Some(&admin), Some(json!({"definition": {"name": "bad", "trigger": {"type": "alert"}, "steps": []}, "enabled": true}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "invalid playbooks cannot be enabled");
    let (_, catalog, _) = call(&app, "GET", "/api/playbooks/catalog", Some(&viewer), None).await;
    assert_eq!(catalog["data"]["permissions"]["canEdit"], false);
    assert!(catalog["data"]["actions"].as_array().unwrap().len() >= 18);
    assert_eq!(catalog["data"]["templates"].as_array().unwrap().len(), 6);
    let (status, _, _) = call(&app, "PATCH", "/api/playbooks/settings", Some(&admin), Some(json!({"editRole": "analyst"}))).await;
    assert_eq!(status, StatusCode::OK);
    let secret_def = json!({"name": "hook", "trigger": {"type": "manual"}, "steps": [{"id": "w", "action": "webhook", "params": {"url": "https://example.com/x", "authToken": "s3cret-token"}}]});
    let (_, made, _) = call(&app, "POST", "/api/playbooks", Some(&admin), Some(json!({"definition": secret_def}))).await;
    assert_eq!(made["data"]["definition"]["steps"][0]["params"]["authToken"], "••••");
    let id = made["data"]["id"].as_str().unwrap();
    let stored = state.store.playbook(id).await.unwrap();
    let sealed = stored.definition["steps"][0]["params"]["authToken"].as_str().unwrap().to_string();
    assert!(sealed.starts_with("sealed:") && !sealed.contains("s3cret"));
    let (_, edited, _) = call(&app, "PUT", &format!("/api/playbooks/{id}"), Some(&admin), Some(json!({"definition": made["data"]["definition"].clone().as_object().map(|o| { let mut d = Value::Object(o.clone()); d["description"] = json!("x"); d }).unwrap()}))).await;
    assert_eq!(edited["data"]["version"], 2);
    let stored = state.store.playbook(id).await.unwrap();
    assert_eq!(stored.definition["steps"][0]["params"]["authToken"], sealed, "masked token keeps the stored secret");
}
