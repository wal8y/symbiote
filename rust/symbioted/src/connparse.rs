use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

use crate::redact::redact_str;

pub const TYPES: &[&str] = &["postgres", "mysql", "mongodb"];

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SourceConfig {
    pub id: String,
    pub label: Option<String>,
    #[serde(rename = "type")]
    pub kind: String,
    pub connection_mode: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub username: Option<String>,
    #[serde(skip_serializing)]
    pub password: Option<String>,
    pub ssl: bool,
    pub schema: Option<String>,
    #[serde(skip_serializing)]
    pub connection_string: Option<String>,
    pub pool_max: u32,
    pub connect_timeout_ms: u64,
    pub reject_unauthorized: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceSecret {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_string: Option<String>,
}

pub fn default_port(kind: &str) -> u16 {
    match kind {
        "mysql" | "mariadb" => 3306,
        "mongodb" => 27017,
        "redis" => 6379,
        _ => 5432,
    }
}

fn text(body: &Value, key: &str) -> Option<String> {
    match body.get(key) {
        Some(Value::String(s)) => Some(s.trim().to_string()).filter(|s| !s.is_empty()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

fn raw_text(body: &Value, key: &str) -> Option<String> {
    body.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string)
}

fn number(body: &Value, key: &str) -> Option<u64> {
    match body.get(key) {
        Some(Value::Number(n)) => n.as_u64().or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64)),
        Some(Value::String(s)) => s.trim().parse().ok(),
        _ => None,
    }
}

fn flag(body: &Value, key: &str) -> Option<bool> {
    match body.get(key) {
        Some(Value::Bool(b)) => Some(*b),
        Some(Value::String(s)) => Some(s == "true"),
        _ => None,
    }
}

fn decode(part: &str) -> String {
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let bytes = part.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(hi * 16 + lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn encode(part: &str) -> String {
    url::form_urlencoded::byte_serialize(part.as_bytes()).collect::<String>().replace('+', "%20")
}

pub struct ParsedUri {
    pub kind: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub ssl: bool,
    pub schema: Option<String>,
}

pub fn parse_uri(uri: &str, fallback: &str) -> Option<ParsedUri> {
    let trimmed = uri.trim();
    if trimmed.starts_with("mongodb://") || trimmed.starts_with("mongodb+srv://") {
        let rest = trimmed.split_once("://").map(|(_, r)| r).unwrap_or_default();
        let rest = rest.rsplit_once('@').map(|(_, r)| r).unwrap_or(rest);
        let database = rest
            .split_once('/')
            .map(|(_, path)| path.split('?').next().unwrap_or_default())
            .filter(|db| !db.is_empty())
            .map(decode);
        return Some(ParsedUri {
            kind: "mongodb".into(),
            host: None,
            port: None,
            database,
            username: None,
            password: None,
            ssl: trimmed.contains("mongodb+srv"),
            schema: None,
        });
    }
    let normalized = match trimmed.strip_prefix("postgres:") {
        Some(rest) => format!("postgresql:{rest}"),
        None => trimmed.to_string(),
    };
    let parsed = Url::parse(&normalized).ok()?;
    let kind = match parsed.scheme() {
        "postgresql" | "postgres" => "postgres".to_string(),
        "mysql" | "mariadb" => "mysql".to_string(),
        "redis" | "rediss" => "redis".to_string(),
        _ if !fallback.is_empty() => fallback.to_string(),
        _ => "postgres".to_string(),
    };
    let database = parsed.path().trim_start_matches('/').split('?').next().filter(|s| !s.is_empty()).map(decode);
    let param = |name: &str| parsed.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned());
    Some(ParsedUri {
        port: parsed.port().or(Some(default_port(&kind))),
        host: parsed.host_str().map(|h| h.trim_start_matches('[').trim_end_matches(']').to_string()),
        database,
        username: Some(decode(parsed.username())).filter(|s| !s.is_empty()),
        password: parsed.password().map(decode).filter(|s| !s.is_empty()),
        ssl: param("sslmode").is_some_and(|m| m == "require" || m == "verify-full" || m == "verify-ca") || parsed.scheme().ends_with('s'),
        schema: param("schema").or_else(|| param("currentSchema")),
        kind,
    })
}

pub fn merge_config(body: &Value) -> SourceConfig {
    let mode = if text(body, "connectionMode").as_deref() == Some("uri") { "uri" } else { "fields" };
    let mut kind = text(body, "type").unwrap_or_else(|| "postgres".into()).to_ascii_lowercase();
    if kind == "mariadb" {
        kind = "mysql".into();
    }
    let mut cfg = SourceConfig {
        id: text(body, "id").unwrap_or_default(),
        label: text(body, "label"),
        kind,
        connection_mode: mode.into(),
        host: text(body, "host"),
        port: number(body, "port").and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0),
        database: text(body, "database"),
        username: text(body, "username"),
        password: raw_text(body, "password"),
        ssl: flag(body, "ssl").unwrap_or(false),
        schema: text(body, "schema"),
        connection_string: text(body, "connectionString").or_else(|| text(body, "uri")),
        pool_max: number(body, "poolMax").filter(|n| *n > 0).unwrap_or(5).min(20) as u32,
        connect_timeout_ms: number(body, "connectTimeoutMs").filter(|n| *n > 0).unwrap_or(5000).clamp(500, 60_000),
        reject_unauthorized: flag(body, "rejectUnauthorized") != Some(false),
    };
    if cfg.connection_mode == "uri" {
        if let Some(parsed) = cfg.connection_string.as_deref().and_then(|uri| parse_uri(uri, &cfg.kind)) {
            cfg.kind = parsed.kind;
            cfg.ssl = cfg.ssl || parsed.ssl;
            if cfg.kind != "mongodb" {
                cfg.host = parsed.host;
                cfg.port = parsed.port;
                cfg.database = parsed.database;
                cfg.username = parsed.username;
                cfg.password = parsed.password.or(cfg.password);
                cfg.schema = parsed.schema.or(cfg.schema);
            } else if cfg.database.is_none() {
                cfg.database = parsed.database;
            }
        }
    }
    if cfg.port.is_none() {
        cfg.port = Some(default_port(&cfg.kind));
    }
    if cfg.host.is_none() && cfg.kind != "mongodb" {
        cfg.host = Some("localhost".into());
    }
    cfg
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub fn valid_ident(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

pub fn validate(cfg: &SourceConfig) -> Result<(), String> {
    if cfg.id.is_empty() {
        return Err("Data source must have an id".into());
    }
    if !valid_id(&cfg.id) {
        return Err("id may only contain letters, digits, dot, dash and underscore (max 64)".into());
    }
    if cfg.kind == "redis" {
        return Err("Redis sources are not supported. Connect PostgreSQL, MySQL/MariaDB or MongoDB.".into());
    }
    if !TYPES.contains(&cfg.kind.as_str()) {
        return Err(format!("type must be one of: {}", TYPES.join(", ")));
    }
    if let Some(schema) = &cfg.schema {
        if !valid_ident(schema) {
            return Err("schema must be a plain identifier".into());
        }
    }
    if cfg.connection_mode == "uri" {
        if cfg.connection_string.is_none() {
            return Err("Connection URI is required in URI mode".into());
        }
        return Ok(());
    }
    if cfg.kind != "mongodb" && cfg.host.is_none() {
        return Err("Host is required".into());
    }
    if cfg.kind != "mongodb" && cfg.database.is_none() {
        return Err("Database name is required".into());
    }
    Ok(())
}

fn auth(cfg: &SourceConfig) -> String {
    match &cfg.username {
        Some(user) => format!("{}:{}@", encode(user), encode(cfg.password.as_deref().unwrap_or(""))),
        None => String::new(),
    }
}

fn host_port(cfg: &SourceConfig) -> String {
    let host = cfg.host.clone().unwrap_or_else(|| "localhost".into());
    let host = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host };
    format!("{host}:{}", cfg.port.unwrap_or_else(|| default_port(&cfg.kind)))
}

pub fn build_uri(cfg: &SourceConfig) -> String {
    if let Some(uri) = &cfg.connection_string {
        return uri.clone();
    }
    let db = cfg.database.as_deref().map(encode).unwrap_or_default();
    match cfg.kind.as_str() {
        "postgres" => format!("postgresql://{}{}/{}{}", auth(cfg), host_port(cfg), db, if cfg.ssl { "?sslmode=require" } else { "" }),
        "mysql" => format!("mysql://{}{}/{}", auth(cfg), host_port(cfg), db),
        "mongodb" => format!("mongodb://{}{}/{}", auth(cfg), host_port(cfg), db),
        _ => String::new(),
    }
}

pub fn display_uri(cfg: &SourceConfig) -> String {
    let uri = build_uri(cfg);
    let masked = redact_str(&uri);
    if masked != uri {
        return masked.replace(crate::redact::MASK, "***");
    }
    uri
}

pub fn public_config(cfg: &SourceConfig) -> Value {
    json!({
        "host": cfg.host,
        "port": cfg.port,
        "database": cfg.database,
        "username": cfg.username,
        "ssl": cfg.ssl,
        "schema": cfg.schema,
        "connectionMode": cfg.connection_mode,
        "connectionString": if cfg.connection_mode == "uri" { Some("***") } else { None },
        "poolMax": cfg.pool_max,
        "connectTimeoutMs": cfg.connect_timeout_ms,
        "rejectUnauthorized": cfg.reject_unauthorized,
        "_hasPassword": cfg.password.is_some(),
        "displayUri": display_uri(cfg),
    })
}

pub fn split_secret(cfg: &SourceConfig) -> (Value, Option<String>) {
    let stored = serde_json::to_value(cfg).unwrap_or(Value::Null);
    let secret = SourceSecret { password: cfg.password.clone(), connection_string: cfg.connection_string.clone() };
    let sealed = (secret.password.is_some() || secret.connection_string.is_some()).then(|| serde_json::to_string(&secret).unwrap_or_default());
    (stored, sealed)
}

pub fn join_secret(stored: &Value, secret: Option<&str>) -> Option<SourceConfig> {
    let mut cfg: SourceConfig = serde_json::from_value(stored.clone()).ok()?;
    if let Some(secret) = secret.and_then(|s| serde_json::from_str::<SourceSecret>(s).ok()) {
        cfg.password = secret.password;
        cfg.connection_string = secret.connection_string;
    }
    Some(cfg)
}

pub fn defaults() -> Value {
    json!({
        "postgres": {"host": "localhost", "port": 5432, "database": "app_db", "username": "postgres", "connectionMode": "fields"},
        "mysql": {"host": "localhost", "port": 3306, "database": "mysql", "connectionMode": "fields"},
        "mariadb": {"host": "localhost", "port": 3306, "database": "mysql", "connectionMode": "fields"},
        "mongodb": {"host": "localhost", "port": 27017, "database": "test", "connectionMode": "uri", "connectionString": "mongodb://localhost:27017/test"},
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_postgres_uri_with_credentials() {
        let cfg = merge_config(&json!({
            "id": "main", "connectionMode": "uri",
            "connectionString": "postgres://app:p%40ss@db.internal:6543/orders?sslmode=require&schema=audit"
        }));
        assert_eq!(cfg.kind, "postgres");
        assert_eq!(cfg.host.as_deref(), Some("db.internal"));
        assert_eq!(cfg.port, Some(6543));
        assert_eq!(cfg.database.as_deref(), Some("orders"));
        assert_eq!(cfg.username.as_deref(), Some("app"));
        assert_eq!(cfg.password.as_deref(), Some("p@ss"));
        assert!(cfg.ssl);
        assert_eq!(cfg.schema.as_deref(), Some("audit"));
        assert!(validate(&cfg).is_ok());
    }

    #[test]
    fn mariadb_becomes_mysql_and_defaults_fill_in() {
        let cfg = merge_config(&json!({"id": "m", "type": "mariadb", "database": "app", "port": "0"}));
        assert_eq!(cfg.kind, "mysql");
        assert_eq!(cfg.port, Some(3306));
        assert_eq!(cfg.host.as_deref(), Some("localhost"));
        assert_eq!(cfg.pool_max, 5);
        assert_eq!(cfg.connect_timeout_ms, 5000);
        assert!(cfg.reject_unauthorized);
    }

    #[test]
    fn mongo_uri_is_kept_whole() {
        let cfg = merge_config(&json!({"id": "mg", "type": "postgres", "connectionMode": "uri", "uri": "mongodb+srv://u:pw@cluster0.example.net/app"}));
        assert_eq!(cfg.kind, "mongodb");
        assert!(cfg.ssl);
        assert_eq!(cfg.connection_string.as_deref(), Some("mongodb+srv://u:pw@cluster0.example.net/app"));
        assert_eq!(cfg.database.as_deref(), Some("app"));
        let plain = merge_config(&json!({"id": "mg", "type": "mongodb", "connectionMode": "uri", "uri": "mongodb://h1:27017,h2:27017/?replicaSet=rs"}));
        assert_eq!(plain.database, None);
        assert!(validate(&cfg).is_ok());
    }

    #[test]
    fn display_uri_never_shows_the_password() {
        let cfg = merge_config(&json!({"id": "a", "host": "h", "database": "d", "username": "u", "password": "s3cret!"}));
        let shown = display_uri(&cfg);
        assert!(!shown.contains("s3cret"));
        assert!(shown.starts_with("postgresql://u:***@h:5432/d"));
        let public = public_config(&cfg).to_string();
        assert!(!public.contains("s3cret"));
        let (stored, secret) = split_secret(&cfg);
        assert!(!stored.to_string().contains("s3cret"));
        let back = join_secret(&stored, secret.as_deref()).unwrap_or_default();
        assert_eq!(back, cfg);
    }

    #[test]
    fn validation_rules() {
        assert!(validate(&merge_config(&json!({"type": "postgres", "host": "h", "database": "d"}))).is_err());
        assert!(validate(&merge_config(&json!({"id": "a::b", "host": "h", "database": "d"}))).is_err());
        assert!(validate(&merge_config(&json!({"id": "a", "type": "oracle", "host": "h", "database": "d"}))).is_err());
        assert!(validate(&merge_config(&json!({"id": "a", "type": "postgres", "host": "h"}))).is_err());
        assert!(validate(&merge_config(&json!({"id": "a", "type": "mongodb"}))).is_ok());
        assert!(validate(&merge_config(&json!({"id": "a", "connectionMode": "uri"}))).is_err());
        assert!(validate(&merge_config(&json!({"id": "a", "host": "h", "database": "d", "schema": "x;drop"}))).is_err());
    }
}
