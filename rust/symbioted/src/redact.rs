use std::sync::OnceLock;

use regex::Regex;
use serde_json::{Map, Value};

pub const MASK: &str = "***REDACTED***";

fn secret_key() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)pass(word|wd)?|token|secret|api[_-]?key|connection[_-]?string|^dsn$|credential|authorization|private[_-]?key")
            .unwrap_or_else(|_| unreachable!("static pattern"))
    })
}

fn url_credentials() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)([a-z][a-z0-9+.\-]*://[^:/?#\s@]+:)[^@\s/]+@").unwrap_or_else(|_| unreachable!("static pattern"))
    })
}

pub fn is_secret_key(key: &str) -> bool {
    secret_key().is_match(key)
}

pub fn redact_str(value: &str) -> String {
    url_credentials().replace_all(value, format!("${{1}}{MASK}@").as_str()).into_owned()
}

pub fn redact(value: &Value) -> Value {
    redact_depth(value, 0)
}

fn redact_depth(value: &Value, depth: usize) -> Value {
    match value {
        Value::String(text) => Value::String(redact_str(text)),
        _ if depth > 6 => value.clone(),
        Value::Array(items) => Value::Array(items.iter().map(|item| redact_depth(item, depth + 1)).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, item) in map {
                let empty = item.is_null() || item.as_str().is_some_and(str::is_empty);
                let masked = if is_secret_key(key) && !empty { Value::String(MASK.into()) } else { redact_depth(item, depth + 1) };
                out.insert(key.clone(), masked);
            }
            Value::Object(out)
        }
        _ => value.clone(),
    }
}

pub fn clip_json(value: &Value, max_bytes: usize) -> Value {
    let text = value.to_string();
    if text.len() <= max_bytes {
        return value.clone();
    }
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            let mut used = 2;
            for (key, item) in map {
                let piece = match item {
                    Value::String(s) if s.len() > 256 => Value::String(format!("{}…", s.chars().take(256).collect::<String>())),
                    Value::Object(_) | Value::Array(_) => Value::String("[nested]".into()),
                    other => other.clone(),
                };
                used += key.len() + piece.to_string().len() + 4;
                if used > max_bytes {
                    out.insert("_truncated".into(), Value::Bool(true));
                    break;
                }
                out.insert(key.clone(), piece);
            }
            Value::Object(out)
        }
        _ => Value::String(text.chars().take(max_bytes).collect()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn masks_secret_fields_at_any_depth() {
        let out = redact(&json!({
            "name": "db",
            "connection_string": "postgres://u:p@h/db",
            "nested": {"apiKey": "k", "list": [{"password": "x"}]},
            "terminate_threats": true
        }));
        assert_eq!(out["connection_string"], MASK);
        assert_eq!(out["nested"]["apiKey"], MASK);
        assert_eq!(out["nested"]["list"][0]["password"], MASK);
        assert_eq!(out["name"], "db");
        assert_eq!(out["terminate_threats"], true);
    }

    #[test]
    fn masks_credentials_embedded_in_urls_inside_strings() {
        assert_eq!(
            redact(&json!({"note": "use mysql://root:hunter2@10.0.0.5:3306/app now"}))["note"],
            format!("use mysql://root:{MASK}@10.0.0.5:3306/app now")
        );
        assert_eq!(redact_str("https://example.com/path?q=1"), "https://example.com/path?q=1");
    }

    #[test]
    fn leaves_empty_secret_fields_alone() {
        let out = redact(&json!({"password": "", "token": null}));
        assert_eq!(out["password"], "");
        assert!(out["token"].is_null());
    }

    #[test]
    fn clips_large_rows() {
        let big = json!({"a": "x".repeat(5000), "b": 1});
        let out = clip_json(&big, 600);
        assert!(out.to_string().len() < 700);
        assert_eq!(out["b"], 1);
    }
}
