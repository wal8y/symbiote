use std::time::Duration;

use serde_json::{json, Value};
use symbiote_core::Config;
use symbiote_store::{can_write, require, Capability, RunFilter, Store, User};

use crate::actions::ActionError;

fn daemon_url(config: &Config) -> String {
    std::env::var("SYMBIOTE_CORE_URL")
        .ok()
        .map(|url| url.trim().trim_end_matches('/').to_string())
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| format!("http://127.0.0.1:{}", config.console_port))
}

pub async fn list_playbooks(store: &Store, caller: &User) -> Result<Value, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let rows = store.list_playbooks().await?;
    let pending = store.pending_approval_count().await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            let steps = r.definition["steps"].as_array().map(Vec::len).unwrap_or(0);
            json!({
                "id": r.id, "name": r.name, "description": r.description, "enabled": r.enabled, "version": r.version,
                "trigger": r.definition["trigger"], "steps": steps, "owner": r.owner, "last_run_at": r.last_run_at, "updated_at": r.updated_at,
            })
        })
        .collect();
    Ok(json!({"playbooks": items, "pending_approvals": pending}))
}

pub async fn list_playbook_runs(store: &Store, caller: &User, args: &Value) -> Result<Value, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let text = |key: &str| args.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let filter = RunFilter {
        playbook_id: text("playbook_id"),
        status: text("status"),
        subject_id: text("alert_id").or_else(|| text("incident_id")),
        include_dry: false,
        limit: args.get("limit").and_then(Value::as_i64).unwrap_or(20).clamp(1, 100),
        offset: 0,
    };
    let (rows, total) = store.playbook_runs(&filter).await?;
    let detail = args.get("include_steps").and_then(Value::as_bool).unwrap_or(false);
    let runs: Vec<Value> = rows
        .iter()
        .map(|r| {
            let mut out = json!({
                "id": r.id, "playbook_id": r.playbook_id, "playbook": r.playbook_name, "version": r.version, "status": r.status,
                "trigger": r.trigger_kind, "event": r.trigger_event, "subject_type": r.subject_type, "subject_id": r.subject_id,
                "started_by": r.started_by, "error": r.error, "created_at": r.created_at, "finished_at": r.finished_at, "duration_ms": r.duration_ms,
            });
            let steps = r.steps.as_array().cloned().unwrap_or_default();
            out["steps"] = if detail {
                Value::Array(steps.iter().map(|s| json!({"id": s["id"], "action": s["action"], "status": s["status"], "summary": s["summary"], "error": s["error"], "output": s["output"]})).collect())
            } else {
                Value::Array(steps.iter().map(|s| json!({"id": s["id"], "status": s["status"], "summary": s["summary"]})).collect())
            };
            out
        })
        .collect();
    Ok(json!({"runs": runs, "total": total}))
}

pub async fn run_playbook(config: &Config, caller: &User, token: &str, args: &Value) -> Result<Value, ActionError> {
    if !can_write(caller) {
        return Err(ActionError::Forbidden);
    }
    let id = args.get("id").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| ActionError::BadRequest("id is required".into()))?;
    if !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(ActionError::BadRequest("id is not a playbook id".into()));
    }
    let dry = args.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
    let mut body = json!({});
    for (from, to) in [("alert_id", "alertId"), ("incident_id", "incidentId")] {
        if let Some(v) = args.get(from).and_then(Value::as_str).filter(|s| !s.is_empty()) {
            body[to] = json!(v);
        }
    }
    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(90))
        .build()
        .map_err(|err| ActionError::Failed(err.to_string()))?;
    let path = if dry { "dry-run" } else { "run" };
    let response = http
        .post(format!("{}/api/playbooks/{id}/{path}", daemon_url(config)))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .map_err(|_| ActionError::Failed("the Symbiote daemon is not reachable; start it with `symbiote run`".into()))?;
    let status = response.status();
    let json: Value = response.json().await.unwrap_or(Value::Null);
    if status.is_success() {
        let mut data = json["data"].clone();
        if let Some(run) = data.get_mut("run").and_then(Value::as_object_mut) {
            run.remove("context");
        }
        return Ok(data);
    }
    let message = json["error"].as_str().unwrap_or("the daemon refused the run").to_string();
    Err(match status.as_u16() {
        400 => ActionError::BadRequest(message),
        401 => ActionError::Unauthorized,
        403 => ActionError::Forbidden,
        404 => ActionError::NotFound(message),
        409 => ActionError::Conflict(message),
        _ => ActionError::Failed(message),
    })
}
