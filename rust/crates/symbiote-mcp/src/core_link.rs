use std::time::Duration;

use serde_json::{json, Value};
use symbiote_core::Config;

use crate::actions::ActionError;

fn core_url(config: &Config) -> String {
    std::env::var("SYMBIOTE_CORE_URL")
        .ok()
        .map(|url| url.trim().trim_end_matches('/').to_string())
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| format!("http://127.0.0.1:{}", config.console_port))
}

pub async fn investigate(config: &Config, token: &str, event_id: &str) -> Option<Result<Value, ActionError>> {
    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(600))
        .build()
        .ok()?;
    let response = http
        .post(format!("{}/api/investigations", core_url(config)))
        .bearer_auth(token)
        .json(&json!({"event_id": event_id}))
        .send()
        .await
        .ok()?;
    let status = response.status();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    if status.is_success() {
        return Some(Ok(body));
    }
    if matches!(status.as_u16(), 401 | 404 | 405) {
        return None;
    }
    let message = body["error"].as_str().unwrap_or("the Symbiote daemon refused the investigation").to_string();
    Some(Err(match status.as_u16() {
        400 => ActionError::BadRequest(message),
        403 => ActionError::Forbidden,
        _ => ActionError::Failed(message),
    }))
}
