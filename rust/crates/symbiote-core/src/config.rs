use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("could not read config: {0}")]
    Io(#[from] std::io::Error),
    #[error("could not parse config: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("{0}")]
    Message(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    pub name: String,
    pub upstream: String,
    pub repo: Option<String>,
    pub auto_apply_patches: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub console_port: u16,
    pub proxy_port: u16,
    pub host: String,
    pub console_host: String,
    pub proxy_host: String,
    pub data_dir: String,
    pub block_threshold: u32,
    pub alert_threshold: u32,
    pub rate_limit_per_window: u32,
    pub rate_limit_window_ms: u64,
    pub body_limit_bytes: usize,
    pub production: bool,
    pub trust_proxy: bool,
    pub ingest_key: Option<String>,
    pub jwt_secret: Option<String>,
    pub ai_route_prefixes: Vec<String>,
    pub services: Vec<ServiceConfig>,
    pub watch_repos: Vec<String>,
    pub event_retention_days: i64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            console_port: 3001,
            proxy_port: 8080,
            host: "0.0.0.0".into(),
            console_host: "127.0.0.1".into(),
            proxy_host: "0.0.0.0".into(),
            data_dir: "data".into(),
            block_threshold: 40,
            alert_threshold: 40,
            rate_limit_per_window: 120,
            rate_limit_window_ms: 60_000,
            body_limit_bytes: 1_048_576,
            production: false,
            trust_proxy: false,
            ingest_key: None,
            jwt_secret: None,
            ai_route_prefixes: vec!["/v1/chat".into(), "/api/ai".into()],
            services: Vec::new(),
            watch_repos: Vec::new(),
            event_retention_days: 14,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct FileConfig {
    pub console_port: Option<u16>,
    pub proxy_port: Option<u16>,
    pub host: Option<String>,
    pub console_host: Option<String>,
    pub proxy_host: Option<String>,
    pub data_dir: Option<String>,
    pub block_threshold: Option<u32>,
    pub alert_threshold: Option<u32>,
    pub rate_limit_per_window: Option<u32>,
    pub rate_limit_window_ms: Option<u64>,
    pub body_limit_bytes: Option<usize>,
    pub production: Option<bool>,
    pub trust_proxy: Option<bool>,
    pub ingest_key: Option<String>,
    pub jwt_secret: Option<String>,
    pub ai_route_prefixes: Option<Vec<String>>,
    pub services: Vec<FileService>,
    pub watch_repos: Vec<String>,
    pub event_retention_days: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileService {
    pub name: String,
    pub upstream: String,
    pub repo: Option<String>,
    #[serde(default)]
    pub auto_apply_patches: bool,
}

#[derive(Debug, Clone, Default)]
pub struct EnvOverlay {
    pub console_port: Option<u16>,
    pub proxy_port: Option<u16>,
    pub host: Option<String>,
    pub console_host: Option<String>,
    pub proxy_host: Option<String>,
    pub data_dir: Option<String>,
    pub block_threshold: Option<u32>,
    pub alert_threshold: Option<u32>,
    pub rate_limit_per_window: Option<u32>,
    pub production: Option<bool>,
    pub trust_proxy: Option<bool>,
    pub ingest_key: Option<String>,
    pub jwt_secret: Option<String>,
    pub upstream_url: Option<String>,
    pub service_name: Option<String>,
    pub watch_repo: Option<String>,
    pub event_retention_days: Option<i64>,
}

pub fn load_config() -> Result<Config, ConfigError> {
    let file = read_file_config()?;
    let env = overlay_from_env();
    let explicit_data = file.data_dir.is_some() || env.data_dir.is_some();
    let mut config = merge(file, env);
    if !explicit_data {
        config.data_dir = default_data_dir();
    }
    if config.console_port == config.proxy_port {
        return Err(ConfigError::Message(format!(
            "proxy port {} is the console port. Set PROXY_PORT to a different port.",
            config.proxy_port
        )));
    }
    if config.block_threshold > 100 || config.alert_threshold > 100 {
        return Err(ConfigError::Message(
            "thresholds must be between 0 and 100".into(),
        ));
    }
    Ok(config)
}

pub fn merge(file: FileConfig, env: EnvOverlay) -> Config {
    let mut config = Config::default();
    if let Some(value) = file.console_port {
        config.console_port = value;
    }
    if let Some(value) = file.proxy_port {
        config.proxy_port = value;
    }
    if let Some(value) = file.host {
        config.console_host = value.clone();
        config.proxy_host = value.clone();
        config.host = value;
    }
    if let Some(value) = nonempty(file.console_host) {
        config.console_host = value;
    }
    if let Some(value) = nonempty(file.proxy_host) {
        config.proxy_host = value;
    }
    if let Some(value) = file.data_dir {
        config.data_dir = value;
    }
    if let Some(value) = file.block_threshold {
        config.block_threshold = value;
    }
    if let Some(value) = file.alert_threshold {
        config.alert_threshold = value;
    }
    if let Some(value) = file.rate_limit_per_window {
        config.rate_limit_per_window = value;
    }
    if let Some(value) = file.rate_limit_window_ms {
        config.rate_limit_window_ms = value;
    }
    if let Some(value) = file.body_limit_bytes {
        config.body_limit_bytes = value;
    }
    if let Some(value) = file.production {
        config.production = value;
    }
    if let Some(value) = file.trust_proxy {
        config.trust_proxy = value;
    }
    if let Some(value) = nonempty(file.ingest_key) {
        config.ingest_key = Some(value);
    }
    if let Some(value) = nonempty(file.jwt_secret) {
        config.jwt_secret = Some(value);
    }
    if let Some(value) = file.ai_route_prefixes {
        config.ai_route_prefixes = value;
    }
    if let Some(value) = file.event_retention_days {
        config.event_retention_days = value;
    }
    config.services = file
        .services
        .into_iter()
        .map(|service| ServiceConfig {
            name: service.name,
            upstream: service.upstream,
            repo: nonempty(service.repo),
            auto_apply_patches: service.auto_apply_patches,
        })
        .collect();
    config.watch_repos = file.watch_repos;

    apply_env(&mut config, env);
    config
}

fn apply_env(config: &mut Config, env: EnvOverlay) {
    if let Some(value) = env.console_port {
        config.console_port = value;
    }
    if let Some(value) = env.proxy_port {
        config.proxy_port = value;
    }
    if let Some(value) = env.host {
        config.console_host = value.clone();
        config.proxy_host = value.clone();
        config.host = value;
    }
    if let Some(value) = nonempty(env.console_host) {
        config.console_host = value;
    }
    if let Some(value) = nonempty(env.proxy_host) {
        config.proxy_host = value;
    }
    if let Some(value) = env.data_dir {
        config.data_dir = value;
    }
    if let Some(value) = env.block_threshold {
        config.block_threshold = value;
    }
    if let Some(value) = env.alert_threshold {
        config.alert_threshold = value;
    }
    if let Some(value) = env.rate_limit_per_window {
        config.rate_limit_per_window = value;
    }
    if let Some(value) = env.production {
        config.production = value;
    }
    if let Some(value) = env.trust_proxy {
        config.trust_proxy = value;
    }
    if let Some(value) = nonempty(env.ingest_key) {
        config.ingest_key = Some(value);
    }
    if let Some(value) = nonempty(env.jwt_secret) {
        config.jwt_secret = Some(value);
    }
    if let Some(value) = env.event_retention_days {
        config.event_retention_days = value;
    }
    if let Some(upstream) = nonempty(env.upstream_url) {
        let name = nonempty(env.service_name).unwrap_or_else(|| "upstream".into());
        if let Some(existing) = config.services.iter_mut().find(|service| service.name == name) {
            existing.upstream = upstream;
        } else {
            config.services.push(ServiceConfig {
                name,
                upstream,
                repo: None,
                auto_apply_patches: false,
            });
        }
    }
    if let Some(repo) = nonempty(env.watch_repo) {
        if !config.watch_repos.iter().any(|item| item == &repo) {
            config.watch_repos.push(repo);
        }
    }
}

pub fn default_data_dir() -> String {
    if Path::new("data/symbiote.db").is_file() {
        return "data".into();
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from);
    let base = if cfg!(target_os = "windows") {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from).or(home)
    } else if cfg!(target_os = "macos") {
        home.map(|home| home.join("Library").join("Application Support"))
    } else {
        std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).filter(|path| path.is_absolute()).or_else(|| home.map(|home| home.join(".local").join("share")))
    };
    match base {
        Some(base) => base.join("symbiote").to_string_lossy().into_owned(),
        None => "data".into(),
    }
}

fn read_file_config() -> Result<FileConfig, ConfigError> {
    let Some(path) = config_path() else {
        return Ok(FileConfig::default());
    };
    let text = fs::read_to_string(&path)?;
    Ok(toml::from_str(&text)?)
}

fn config_path() -> Option<PathBuf> {
    if let Some(explicit) = env_nonempty("SYMBIOTE_CONFIG") {
        return Some(PathBuf::from(explicit));
    }
    for candidate in [Path::new("symbiote.toml"), Path::new("rust/symbiote.toml")] {
        if candidate.is_file() {
            return Some(candidate.to_path_buf());
        }
    }
    user_config_dir().map(|dir| dir.join("symbiote.toml")).filter(|path| path.is_file())
}

pub fn user_config_dir() -> Option<PathBuf> {
    if let Some(explicit) = env_nonempty("SYMBIOTE_CONFIG_DIR") {
        return Some(PathBuf::from(explicit));
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from);
    if cfg!(target_os = "windows") {
        return std::env::var_os("APPDATA").map(PathBuf::from).or(home).map(|base| base.join("Symbiote"));
    }
    if cfg!(target_os = "macos") {
        return home.map(|home| home.join("Library").join("Application Support").join("symbiote"));
    }
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| home.map(|home| home.join(".config")))
        .map(|base| base.join("symbiote"))
}

pub fn overlay_from_env() -> EnvOverlay {
    EnvOverlay {
        console_port: env_u16(&["SYMBIOTE_PORT", "PORT", "GHOST_PORT"]),
        proxy_port: env_u16(&["PROXY_PORT"]),
        host: env_nonempty("HOST"),
        console_host: env_nonempty("CONSOLE_HOST"),
        proxy_host: env_nonempty("PROXY_HOST"),
        data_dir: env_nonempty("DATA_DIR").or_else(|| env_nonempty("GHOST_DATA_DIR")),
        block_threshold: env_u32(&["BLOCK_RISK_THRESHOLD", "GHOST_BLOCK_THRESHOLD"]),
        alert_threshold: env_u32(&["SYMBIOTE_ALERT_THRESHOLD"]),
        rate_limit_per_window: env_u32(&["RATE_LIMIT", "GHOST_RATE_LIMIT"]),
        production: env_production(),
        trust_proxy: env_nonempty("TRUST_PROXY").map(|value| value == "true" || value == "1"),
        ingest_key: env_nonempty("SYMBIOTE_INGEST_KEY").or_else(|| env_nonempty("VENOM_INGEST_KEY")),
        jwt_secret: env_nonempty("JWT_SECRET"),
        upstream_url: env_nonempty("UPSTREAM_URL"),
        service_name: env_nonempty("SERVICE_NAME"),
        watch_repo: env_nonempty("SYMBIOTE_REPO"),
        event_retention_days: env_nonempty("EVENT_RETENTION_DAYS").and_then(|value| value.parse().ok()),
    }
}

fn env_production() -> Option<bool> {
    let value = env_nonempty("SYMBIOTE_ENV").or_else(|| env_nonempty("NODE_ENV"))?;
    Some(value.eq_ignore_ascii_case("production"))
}

fn env_u16(keys: &[&str]) -> Option<u16> {
    keys.iter().find_map(|key| env_nonempty(key)?.parse().ok())
}

fn env_u32(keys: &[&str]) -> Option<u32> {
    keys.iter().find_map(|key| env_nonempty(key)?.parse().ok())
}

fn env_nonempty(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|value| !value.trim().is_empty())
}

fn nonempty(value: Option<String>) -> Option<String> {
    value.filter(|item| !item.trim().is_empty())
}

pub fn valid_upstream(url: &str) -> bool {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"));
    match rest {
        Some(rest) if rest.len() > 2 && !rest.contains(' ') && !rest.starts_with('/') => true,
        _ => false,
    }
}

pub fn valid_service_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    name.len() <= 64
        && (first.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':' | '-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn environment_port_overrides_the_file() {
        let file = FileConfig {
            console_port: Some(3001),
            proxy_port: Some(8080),
            ..FileConfig::default()
        };
        let config = merge(
            file,
            EnvOverlay {
                console_port: Some(4100),
                upstream_url: Some("http://127.0.0.1:4000".into()),
                service_name: Some("billing-api".into()),
                ..EnvOverlay::default()
            },
        );
        assert_eq!(config.console_port, 4100);
        assert_eq!(config.proxy_port, 8080);
        assert_eq!(config.services.len(), 1);
        assert_eq!(config.services[0].name, "billing-api");
        assert_eq!(config.services[0].upstream, "http://127.0.0.1:4000");
        assert_eq!(config.block_threshold, 40);
    }

    #[test]
    fn upstream_must_be_http() {
        assert!(valid_upstream("http://127.0.0.1:4000"));
        assert!(!valid_upstream("file:///tmp/x"));
        assert!(!valid_upstream("http://"));
        assert!(valid_service_name("billing-api"));
        assert!(!valid_service_name(""));
        assert!(!valid_service_name("-bad"));
    }
}
