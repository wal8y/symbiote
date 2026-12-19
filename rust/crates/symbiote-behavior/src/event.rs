use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Map, Value};

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalEvent {
    pub service: String,
    pub method: String,
    pub path: String,
    pub query: String,
    pub status: Option<i64>,
    pub src_ip: String,
    pub user_id: Option<String>,
    pub user_agent: String,
    pub body_hash: Option<String>,
    pub headers: Map<String, Value>,
    pub occurred_at: Option<String>,
    pub blocked: bool,
}

fn text(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn header<'a>(headers: Option<&'a Map<String, Value>>, name: &str) -> Option<&'a str> {
    let headers = headers?;
    headers.get(name).or_else(|| headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v)).and_then(Value::as_str)
}

pub fn normalize(input: &Value, default_service: &str) -> Result<NormalEvent, String> {
    let empty = Map::new();
    let obj = input.as_object().unwrap_or(&empty);
    let get = |name: &str| obj.get(name).filter(|v| !v.is_null());
    let service = clip(text(get("service")).as_deref().unwrap_or(default_service).trim(), 128);
    if service.is_empty() {
        return Err("service is required".into());
    }
    let method = clip(&text(get("method")).unwrap_or_else(|| "GET".into()).to_ascii_uppercase(), 16);
    if method.is_empty() || !method.chars().all(|c| c.is_ascii_uppercase()) {
        return Err("method must be an HTTP method".into());
    }
    let raw = text(get("path").or_else(|| get("endpoint"))).unwrap_or_else(|| "/".into());
    let raw = raw.trim();
    let (path, query) = raw.split_once('?').unwrap_or((raw, ""));
    let path = clip(path, 2048);
    let query = clip(query, 2048);
    if !path.starts_with('/') {
        return Err("path must start with /".into());
    }
    let status = match get("status") {
        None => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(value) => {
            let n = text(Some(value)).and_then(|s| s.parse::<f64>().ok()).filter(|n| n.fract() == 0.0 && (100.0..=599.0).contains(n));
            Some(n.ok_or("status must be an HTTP status code")? as i64)
        }
    };
    let src_ip = clip(&text(get("srcIp").or_else(|| get("ip")).or_else(|| get("ipAddress"))).unwrap_or_default(), 64);
    let user_id = text(get("userId")).filter(|s| !s.is_empty()).map(|s| clip(&s, 128));
    let headers_in = get("headers").and_then(Value::as_object);
    let user_agent = text(get("userAgent"))
        .or_else(|| header(headers_in, "user-agent").map(str::to_string))
        .unwrap_or_else(|| "symbiote-ingest".into());
    let user_agent = clip(&user_agent, 512);
    let body_hash = text(get("bodyHash")).filter(|s| !s.is_empty()).map(|s| clip(&s, 128));
    let occurred_at = match text(get("occurredAt")) {
        None => None,
        Some(raw) => Some(
            DateTime::parse_from_rfc3339(raw.trim())
                .map(|t| t.with_timezone(&Utc).to_rfc3339())
                .map_err(|_| "occurredAt is not a valid date".to_string())?,
        ),
    };
    let mut headers = Map::new();
    for name in ["user-agent", "content-type", "x-request-id"] {
        if let Some(value) = header(headers_in, name) {
            headers.insert(name.into(), Value::String(clip(value, 512)));
        }
    }
    let blocked = get("blocked").is_some_and(|v| v.as_bool().unwrap_or(false));
    Ok(NormalEvent { service, method, path, query, status, src_ip, user_id, user_agent, body_hash, headers, occurred_at, blocked })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keeps_the_stable_request_fields_and_drops_the_body() {
        let event = normalize(
            &json!({
                "service": "billing",
                "method": "post",
                "path": "/login?next=/",
                "status": 401,
                "srcIp": "203.0.113.8",
                "userId": "user-1",
                "bodyHash": "abc",
                "body": "secret",
                "headers": { "user-agent": "curl/8.0", "authorization": "secret" },
                "occurredAt": "2026-12-14T00:00:00.000Z",
            }),
            "default",
        )
        .unwrap();
        assert_eq!(event.service, "billing");
        assert_eq!(event.method, "POST");
        assert_eq!(event.path, "/login");
        assert_eq!(event.query, "next=/");
        assert_eq!(event.status, Some(401));
        assert_eq!(event.user_agent, "curl/8.0");
        assert!(event.headers.get("authorization").is_none());
        assert!(!serde_json::to_string(&event).unwrap().contains("secret"));
        assert_eq!(event.occurred_at.as_deref(), Some("2026-12-14T00:00:00+00:00"));
    }

    #[test]
    fn rejects_bad_paths_methods_statuses_and_dates() {
        assert!(normalize(&json!({"service": "api", "path": "login"}), "d").unwrap_err().contains("path must start with"));
        assert!(normalize(&json!({"path": "/", "method": "GE T"}), "d").is_err());
        assert!(normalize(&json!({"path": "/", "status": 42}), "d").is_err());
        assert!(normalize(&json!({"path": "/", "occurredAt": "yesterday"}), "d").is_err());
        let ok = normalize(&json!({"endpoint": "/x", "ipAddress": "198.51.100.2", "status": "204"}), "fallback").unwrap();
        assert_eq!(ok.service, "fallback");
        assert_eq!(ok.src_ip, "198.51.100.2");
        assert_eq!(ok.status, Some(204));
        assert_eq!(ok.user_agent, "symbiote-ingest");
    }
}
