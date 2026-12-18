use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use symbiote_core::Config;
use tokio::sync::oneshot;

const POLL_SECS: u64 = 25;
const ANSWER_SECS: u64 = 290;

#[derive(Default)]
pub struct Peer {
    pending: Mutex<HashMap<String, oneshot::Sender<Value>>>,
    client: Mutex<Option<String>>,
    sampling: AtomicBool,
    started: AtomicBool,
    counter: AtomicU64,
    bridge: Mutex<Option<(String, String, String)>>,
}

pub fn is_response(message: &Value) -> bool {
    message.get("method").is_none()
        && message.get("id").is_some_and(|id| !id.is_null())
        && (message.get("result").is_some() || message.get("error").is_some())
}

fn id_key(id: &Value) -> String {
    match id {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

impl Peer {
    fn pending(&self) -> std::sync::MutexGuard<'_, HashMap<String, oneshot::Sender<Value>>> {
        self.pending.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn observe(&self, message: &Value) {
        if message.get("method").and_then(Value::as_str) != Some("initialize") {
            return;
        }
        let sampling = message.pointer("/params/capabilities/sampling").is_some_and(|value| !value.is_null());
        self.sampling.store(sampling, Ordering::SeqCst);
        let name = message
            .pointer("/params/clientInfo/name")
            .and_then(Value::as_str)
            .map(|name| name.chars().filter(|c| !c.is_control()).take(80).collect::<String>())
            .filter(|name| !name.trim().is_empty());
        *self.client.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = name;
    }

    pub fn supports_sampling(&self) -> bool {
        self.sampling.load(Ordering::SeqCst)
    }

    pub fn client_name(&self) -> String {
        self.client
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
            .unwrap_or_else(|| "MCP client".into())
    }

    pub fn route(&self, message: &Value) -> bool {
        if !is_response(message) {
            return false;
        }
        let key = id_key(&message["id"]);
        if let Some(tx) = self.pending().remove(&key) {
            let _ = tx.send(message.clone());
        }
        true
    }

    pub fn request(&self, method: &str, params: Value) -> (String, Value, oneshot::Receiver<Value>) {
        let id = format!("symbiote-{}", self.counter.fetch_add(1, Ordering::SeqCst) + 1);
        let (tx, rx) = oneshot::channel();
        self.pending().insert(id.clone(), tx);
        let message = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        (id, message, rx)
    }

    pub fn forget(&self, id: &str) {
        self.pending().remove(id);
    }

    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.pending().len()
    }
}

pub fn create_message_params(job: &Value) -> Value {
    let mut params = json!({
        "messages": [{"role": "user", "content": {"type": "text", "text": job["user"].as_str().unwrap_or("")}}],
        "maxTokens": job["max_tokens"].as_u64().unwrap_or(1024),
        "includeContext": "none",
    });
    if let Some(system) = job["system"].as_str().filter(|text| !text.is_empty()) {
        params["systemPrompt"] = json!(system);
    }
    if let Some(model) = job["model"].as_str().filter(|text| !text.is_empty()) {
        params["modelPreferences"] = json!({"hints": [{"name": model}]});
    }
    params
}

pub fn parse_sampling_result(response: &Value) -> Value {
    if let Some(error) = response.get("error") {
        let message = error.get("message").and_then(Value::as_str).unwrap_or("the client returned an error");
        return json!({"error": message});
    }
    let result = &response["result"];
    let content = &result["content"];
    let text = match content {
        Value::Array(parts) => parts
            .iter()
            .filter(|part| part["type"] == "text")
            .filter_map(|part| part["text"].as_str())
            .collect::<Vec<_>>()
            .join(""),
        other if other["type"] == "text" => other["text"].as_str().unwrap_or("").to_string(),
        _ => String::new(),
    };
    if text.is_empty() {
        return json!({"error": "the client answered without text"});
    }
    json!({
        "text": text,
        "model": result["model"].as_str().unwrap_or(""),
        "stop_reason": result["stopReason"].as_str().unwrap_or(""),
    })
}

fn write_line(message: &Value) {
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "{message}");
    let _ = stdout.flush();
}

fn core_url(config: &Config) -> String {
    std::env::var("SYMBIOTE_CORE_URL")
        .ok()
        .map(|url| url.trim().trim_end_matches('/').to_string())
        .filter(|url| !url.is_empty())
        .unwrap_or_else(|| format!("http://127.0.0.1:{}", config.console_port))
}

fn bridge_enabled() -> bool {
    !matches!(
        std::env::var("SYMBIOTE_SAMPLING_BRIDGE").unwrap_or_default().trim().to_lowercase().as_str(),
        "off" | "0" | "false" | "no"
    )
}

pub fn intercept(peer: &Arc<Peer>, config: &Config, token: Option<&str>, line: &str) -> bool {
    let Ok(message) = serde_json::from_str::<Value>(line) else {
        return false;
    };
    if peer.route(&message) {
        return true;
    }
    peer.observe(&message);
    let initialized = message.get("method").and_then(Value::as_str) == Some("notifications/initialized");
    if initialized && peer.supports_sampling() && bridge_enabled() {
        if let Some(token) = token.filter(|token| !token.is_empty()) {
            if !peer.started.swap(true, Ordering::SeqCst) {
                let nonce = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                let id = format!("mcp-{:x}-{:x}", std::process::id(), nonce);
                let base = core_url(config);
                *peer.bridge.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) =
                    Some((id.clone(), base.clone(), token.to_string()));
                tokio::spawn(bridge_loop(peer.clone(), base, token.to_string(), id));
            }
        }
    }
    false
}

async fn bridge_loop(peer: Arc<Peer>, base: String, token: String, id: String) {
    let Ok(http) = reqwest::Client::builder().timeout(Duration::from_secs(POLL_SECS + 15)).build() else {
        return;
    };
    let client = peer.client_name();
    let mut backoff = 2u64;
    loop {
        let reply = http
            .get(format!("{base}/api/agent-bridge/next"))
            .query(&[("bridge", id.as_str()), ("client", client.as_str())])
            .bearer_auth(&token)
            .send()
            .await;
        match reply {
            Ok(reply) if reply.status().as_u16() == 204 => backoff = 2,
            Ok(reply) if reply.status().is_success() => {
                backoff = 2;
                let Ok(job) = reply.json::<Value>().await else { continue };
                let outcome = sample(&peer, &job).await;
                let mut body = outcome;
                body["bridge"] = json!(id);
                let job_id = job["id"].as_str().unwrap_or("");
                let _ = http
                    .post(format!("{base}/api/agent-bridge/{job_id}/result"))
                    .bearer_auth(&token)
                    .json(&body)
                    .send()
                    .await;
            }
            Ok(reply) if matches!(reply.status().as_u16(), 401 | 403) => {
                eprintln!("symbiote: the sampling bridge was refused by {base} ({}); check SYMBIOTE_MCP_TOKEN", reply.status());
                return;
            }
            _ => {
                tokio::time::sleep(Duration::from_secs(backoff)).await;
                backoff = (backoff * 2).min(60);
            }
        }
    }
}

async fn sample(peer: &Peer, job: &Value) -> Value {
    let (id, message, rx) = peer.request("sampling/createMessage", create_message_params(job));
    write_line(&message);
    match tokio::time::timeout(Duration::from_secs(ANSWER_SECS), rx).await {
        Ok(Ok(response)) => parse_sampling_result(&response),
        _ => {
            peer.forget(&id);
            json!({"error": "the client did not answer the sampling request"})
        }
    }
}

pub async fn farewell(peer: &Peer) {
    let bridge = peer.bridge.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
    let Some((id, base, token)) = bridge else { return };
    if let Ok(http) = reqwest::Client::builder().timeout(Duration::from_secs(2)).build() {
        let _ = http
            .post(format!("{base}/api/agent-bridge/bye"))
            .bearer_auth(&token)
            .json(&json!({"bridge": id}))
            .send()
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_client_response_reaches_the_waiting_request() {
        let peer = Peer::default();
        let (id, message, rx) = peer.request("sampling/createMessage", json!({}));
        assert_eq!(message["method"], "sampling/createMessage");
        assert_eq!(peer.waiting(), 1);
        let response = json!({"jsonrpc": "2.0", "id": id, "result": {"role": "assistant", "content": {"type": "text", "text": "hello"}, "model": "m1"}});
        assert!(peer.route(&response));
        let got = rx.await.unwrap();
        assert_eq!(parse_sampling_result(&got)["text"], "hello");
        assert_eq!(peer.waiting(), 0);
    }

    #[test]
    fn requests_and_notifications_are_not_routed() {
        let peer = Peer::default();
        assert!(!peer.route(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})));
        assert!(!peer.route(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"})));
        assert!(peer.route(&json!({"jsonrpc": "2.0", "id": "unknown", "error": {"code": -1, "message": "x"}})));
        assert!(!is_response(&json!({"jsonrpc": "2.0", "id": null, "result": {}})));
    }

    #[test]
    fn numeric_ids_match_too() {
        let peer = Peer::default();
        let (tx, mut rx) = oneshot::channel();
        peer.pending().insert("7".into(), tx);
        assert!(peer.route(&json!({"jsonrpc": "2.0", "id": 7, "result": {}})));
        assert!(rx.try_recv().is_ok());
    }

    #[test]
    fn records_the_client_sampling_capability() {
        let peer = Peer::default();
        peer.observe(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"capabilities": {"sampling": {}}, "clientInfo": {"name": "Fake\u{7}Client"}}}));
        assert!(peer.supports_sampling());
        assert_eq!(peer.client_name(), "FakeClient");
        peer.observe(&json!({"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"capabilities": {}}}));
        assert!(!peer.supports_sampling());
        assert_eq!(peer.client_name(), "MCP client");
    }

    #[test]
    fn builds_and_parses_sampling_messages() {
        let params = create_message_params(&json!({"user": "q", "system": "s", "max_tokens": 99, "model": "claude"}));
        assert_eq!(params["systemPrompt"], "s");
        assert_eq!(params["maxTokens"], 99);
        assert_eq!(params["messages"][0]["content"]["text"], "q");
        assert_eq!(params["modelPreferences"]["hints"][0]["name"], "claude");
        let refused = parse_sampling_result(&json!({"id": 1, "error": {"code": -1, "message": "User rejected"}}));
        assert_eq!(refused["error"], "User rejected");
        let empty = parse_sampling_result(&json!({"id": 1, "result": {"content": {"type": "image"}}}));
        assert!(empty["error"].is_string());
    }
}
