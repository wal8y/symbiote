use std::time::Duration;

use serde_json::{json, Value};
use symbiote_core::Config;
use symbiote_store::{require, Capability, Store, User};

use crate::actions::ActionError;

const KINDS: [&str; 4] = ["executive", "soc_ops", "mitre", "compliance"];

fn daemon_url(config: &Config) -> String {
    std::env::var("SYMBIOTE_CORE_URL")
        .ok()
        .map(|url| url.trim().trim_end_matches('/').to_string())
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| format!("http://127.0.0.1:{}", config.console_port))
}

fn kind_arg(args: &Value) -> Result<Option<String>, ActionError> {
    match args.get("kind").and_then(Value::as_str).map(str::trim).filter(|k| !k.is_empty()) {
        Some(kind) => {
            let kind = kind.to_ascii_lowercase().replace('-', "_");
            if KINDS.contains(&kind.as_str()) {
                Ok(Some(kind))
            } else {
                Err(ActionError::BadRequest("kind must be executive, soc_ops, mitre or compliance".into()))
            }
        }
        None => Ok(None),
    }
}

fn brief(report: &Value) -> Value {
    json!({
        "id": report["id"],
        "kind": report["kind"],
        "title": report["title"],
        "period": report["summary"]["periodLabel"],
        "createdAt": report["createdAt"],
        "createdBy": report["createdBy"],
        "headline": report["summary"]["headline"],
        "kpis": report["summary"]["kpis"],
        "formats": report["files"].as_array().map(|files| files.iter().map(|f| f["format"].clone()).collect::<Vec<_>>()).unwrap_or_default(),
        "links": report["links"],
        "deliveries": report["deliveries"],
    })
}

pub async fn generate_report(config: &Config, token: &str, args: &Value) -> Result<Value, ActionError> {
    let kind = kind_arg(args)?.unwrap_or_else(|| "executive".into());
    let mut body = json!({"kind": kind});
    for key in ["days", "from", "to", "timezone", "formats", "destinations"] {
        if let Some(value) = args.get(key).filter(|v| !v.is_null()) {
            body[key] = value.clone();
        }
    }
    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(300))
        .build()
        .map_err(|err| ActionError::Failed(err.to_string()))?;
    let url = daemon_url(config);
    let response = http
        .post(format!("{url}/api/reports/generate"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .map_err(|_| ActionError::Failed(format!("the Symbiote daemon is not reachable at {url}; start it with `symbiote run` (reports are built by the daemon)")))?;
    let status = response.status();
    let payload: Value = response.json().await.unwrap_or(Value::Null);
    if status.is_success() {
        return Ok(brief(&payload["data"]));
    }
    let message = payload["error"].as_str().unwrap_or("the Symbiote daemon refused the report").to_string();
    Err(match status.as_u16() {
        401 => ActionError::Unauthorized,
        403 => ActionError::Forbidden,
        400 => ActionError::BadRequest(message),
        _ => ActionError::Failed(message),
    })
}

pub async fn list_reports(store: &Store, caller: &User, config: &Config, args: &Value) -> Result<Value, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let kind = kind_arg(args)?;
    let limit = args.get("limit").and_then(Value::as_i64).unwrap_or(20).clamp(1, 100);
    let (rows, total) = store.list_reports(kind.as_deref(), limit, 0).await?;
    let base = daemon_url(config);
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut value = serde_json::to_value(row).unwrap_or(json!({}));
            let mut links = serde_json::Map::new();
            links.insert("view".into(), json!(format!("{base}/api/reports/{}/html?inline=1", row.id)));
            for file in &row.files {
                links.insert(file.format.clone(), json!(format!("{base}/api/reports/{}/{}", row.id, file.format)));
            }
            value["links"] = Value::Object(links);
            brief(&value)
        })
        .collect();
    let schedules: Vec<Value> = store
        .list_report_schedules()
        .await?
        .iter()
        .map(|s| json!({"id": s.id, "name": s.name, "kind": s.kind, "frequency": s.frequency, "timezone": s.timezone, "enabled": s.enabled, "nextRunAt": s.next_run_at, "lastStatus": s.last_status}))
        .collect();
    Ok(json!({"total": total, "reports": items, "schedules": schedules}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_kind() {
        assert_eq!(kind_arg(&json!({"kind": "SOC-ops"})).unwrap().as_deref(), Some("soc_ops"));
        assert!(kind_arg(&json!({})).unwrap().is_none());
        assert!(kind_arg(&json!({"kind": "weekly"})).is_err());
    }
}
