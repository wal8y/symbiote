use std::time::Duration;

use serde_json::{json, Value};
use symbiote_core::Config;
use symbiote_store::{require, Capability, Store, User};

use crate::actions::ActionError;

fn daemon_url(config: &Config) -> String {
    std::env::var("SYMBIOTE_CORE_URL")
        .ok()
        .map(|url| url.trim().trim_end_matches('/').to_string())
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| format!("http://127.0.0.1:{}", config.console_port))
}

const ENRICH: [&str; 2] = ["virustotal", "abuseipdb"];

pub async fn list_destinations(store: &Store, caller: &User) -> Result<Value, ActionError> {
    require(caller, Capability::ManageUsers)?;
    let rows = store.list_destinations().await?;
    let items: Vec<Value> = rows
        .iter()
        .filter(|r| !ENRICH.contains(&r.kind.as_str()))
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "kind": r.kind,
                "enabled": r.enabled,
                "streams": r.events,
                "min_severity": r.config["routing"]["minSeverity"],
                "digest_seconds": r.config["routing"]["digestSeconds"],
                "last_status": r.last_status,
                "last_error": r.last_error,
                "last_delivery_at": r.last_delivery_at,
                "delivered": r.delivered,
                "dead_letters": r.dead_letters,
            })
        })
        .collect();
    Ok(json!({"count": items.len(), "destinations": items}))
}

pub async fn test_destination(store: &Store, caller: &User, config: &Config, token: &str, args: &Value) -> Result<Value, ActionError> {
    require(caller, Capability::ManageUsers)?;
    let id = args.get("id").and_then(Value::as_str).map(str::trim).unwrap_or("");
    let rows = store.list_destinations().await?;
    let row = rows
        .iter()
        .find(|r| r.id == id || (!id.is_empty() && r.name.eq_ignore_ascii_case(id)))
        .ok_or_else(|| ActionError::NotFound(format!("no destination {id}; call list_destinations for ids")))?;
    let severity = args.get("severity").and_then(Value::as_str).unwrap_or("low");
    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|err| ActionError::Failed(err.to_string()))?;
    let response = http
        .post(format!("{}/api/integrations/webhooks/{}/test", daemon_url(config), row.id))
        .bearer_auth(token)
        .json(&json!({"severity": severity}))
        .send()
        .await
        .map_err(|_| ActionError::Failed("the Symbiote daemon is not reachable; start it with `symbiote run`".into()))?;
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if status.is_success() {
        return Ok(json!({"destination": row.name, "kind": row.kind, "ok": true, "result": body["data"]}));
    }
    let message = body["error"].as_str().unwrap_or("test failed").to_string();
    match status.as_u16() {
        401 => Err(ActionError::Unauthorized),
        403 => Err(ActionError::Forbidden),
        502 => Ok(json!({"destination": row.name, "kind": row.kind, "ok": false, "error": message})),
        _ => Err(ActionError::Failed(message)),
    }
}
