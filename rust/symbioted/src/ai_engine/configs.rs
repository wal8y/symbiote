use serde_json::{json, Map, Value};
use symbiote_ai::{find_provider, kind_of, limits, Kind};
use symbiote_store::{AiProviderRow, AiProviderSave, Capability, StoreError};

use crate::api::ApiError;
use crate::state::AppState;

pub const AGENT_CAPABILITIES: [&str; 5] = ["read_monitor", "investigate", "scan", "attach_service", "approve_patch"];
pub const DEFAULT_CAPABILITIES: [&str; 2] = ["read_monitor", "investigate"];

pub fn mask_key(key: &str) -> String {
    if key.is_empty() {
        return String::new();
    }
    let count = key.chars().count();
    if count < 8 {
        return "••••••••".into();
    }
    let tail: String = key.chars().skip(count - 4).collect();
    format!("{}{tail}", "•".repeat(12))
}

pub fn env_key(provider: &str) -> String {
    find_provider(provider)
        .and_then(|p| p.env_key)
        .and_then(|name| std::env::var(name).ok())
        .map(|v| v.trim().to_string())
        .unwrap_or_default()
}

pub fn needs_key(provider: &str) -> bool {
    find_provider(provider).is_none_or(|p| p.needs_key)
}

pub fn effective_key(row: &AiProviderRow) -> String {
    if row.api_key.is_empty() { env_key(&row.provider) } else { row.api_key.clone() }
}

pub fn usable(row: &AiProviderRow) -> bool {
    !needs_key(&row.provider) || !effective_key(row).is_empty()
}

pub fn public_view(row: &AiProviderRow) -> Value {
    let mut options = match &row.options {
        Value::Object(map) => map.clone(),
        _ => Map::new(),
    };
    if let Some(Value::Object(agent)) = options.get_mut("agent") {
        agent.remove("token");
        agent.insert("hasToken".into(), json!(row.agent_token.is_some()));
    }
    json!({
        "id": row.id,
        "name": row.name,
        "provider": row.provider,
        "apiKey": mask_key(&row.api_key),
        "baseUrl": row.base_url,
        "model": row.model,
        "enabled": row.enabled,
        "isDefault": row.is_default,
        "priority": row.priority,
        "options": options,
        "kind": kind_of(&row.provider).as_str(),
        "hasApiKey": !row.api_key.is_empty() || !needs_key(&row.provider) || !env_key(&row.provider).is_empty(),
        "createdAt": row.created_at,
        "updatedAt": row.updated_at,
    })
}

fn bad(message: impl Into<String>) -> ApiError {
    ApiError::bad(message)
}

fn clean_path(value: &Value, label: &str) -> Result<String, ApiError> {
    match value {
        Value::Null => Ok(String::new()),
        Value::String(s) if s.is_empty() => Ok(String::new()),
        Value::String(s) if s.len() <= 512 && !s.contains(['\0', '\r', '\n']) => Ok(s.trim().to_string()),
        _ => Err(bad(format!("{label} is not a valid path"))),
    }
}

pub fn clean_capabilities(list: Option<&Value>) -> Vec<String> {
    let asked: Vec<String> = match list {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        _ => DEFAULT_CAPABILITIES.iter().map(|s| s.to_string()).collect(),
    };
    let mut caps: Vec<String> = Vec::new();
    for cap in asked {
        if AGENT_CAPABILITIES.contains(&cap.as_str()) && !caps.contains(&cap) {
            caps.push(cap);
        }
    }
    if caps.is_empty() {
        caps.push("read_monitor".into());
    }
    caps
}

fn clean_agent(input: &Value, previous: Option<&Value>, provider: &str) -> Result<Option<Value>, ApiError> {
    let kind = kind_of(provider);
    if kind == Kind::Api {
        return Ok(None);
    }
    let src = if input.is_object() { input } else { &Value::Null };
    let mut out = Map::new();
    if kind == Kind::Agent {
        let binary = clean_path(&src["binary"], "Binary path")?;
        if binary.contains(['/', '\\']) && !std::path::Path::new(&binary).is_absolute() {
            return Err(bad("Binary path must be absolute or a plain command name"));
        }
        let binary = if binary.is_empty() {
            find_provider(provider).and_then(|p| p.default_binary).unwrap_or("").to_string()
        } else {
            binary
        };
        out.insert("binary".into(), json!(binary));
        let config_dir = clean_path(&src["configDir"], "Account folder")?;
        if !config_dir.is_empty() && !std::path::Path::new(&config_dir).is_absolute() {
            return Err(bad("Account folder must be an absolute path"));
        }
        out.insert("configDir".into(), json!(config_dir));
        let caps = match src.get("capabilities") {
            Some(v) if !v.is_null() => Some(v),
            _ => previous.and_then(|p| p.get("capabilities")),
        };
        out.insert("capabilities".into(), json!(clean_capabilities(caps)));
        out.insert("maxTurns".into(), json!(limits::positive_int(&src["maxTurns"]).unwrap_or(6).min(50)));
    }
    if kind == Kind::Sampling {
        let bridge = src["bridge"].as_str().unwrap_or("");
        let ok = (8..=64).contains(&bridge.len()) && bridge.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        out.insert("bridge".into(), json!(if ok { bridge } else { "" }));
    }
    let (fallback, cap) = if kind == Kind::Agent { (180, 1800) } else { (120, 300) };
    out.insert("timeoutSec".into(), json!(limits::positive_int(&src["timeoutSec"]).unwrap_or(fallback).min(cap)));
    if let Some(identity) = previous.and_then(|p| p.get("identity")).filter(|v| !v.is_null()) {
        out.insert("identity".into(), identity.clone());
    }
    Ok(Some(Value::Object(out)))
}

pub fn clean_options(input: &Value, previous: Option<&Value>, provider: &str) -> Result<Value, ApiError> {
    let src = if input.is_object() { input } else { &Value::Null };
    let mut out = match previous {
        Some(Value::Object(map)) => map.clone(),
        _ => Map::new(),
    };
    if let Some(t) = src.get("temperature").and_then(Value::as_f64) {
        out.insert("temperature".into(), json!(t.clamp(0.0, 2.0)));
    }
    if let Some(m) = src.get("maxTokens").and_then(limits::positive_int) {
        out.insert("maxTokens".into(), json!(m.min(200_000)));
    }
    if let Some(b) = src.get("liveLogAnalysis").and_then(Value::as_bool) {
        out.insert("liveLogAnalysis".into(), json!(b));
    }
    if let Some(ms) = src.get("analyzeSlowMs").and_then(limits::positive_int) {
        out.insert("analyzeSlowMs".into(), json!(ms.min(600_000)));
    }
    if let Some(Value::Array(codes)) = src.get("analyzeStatusCodes") {
        let codes: Vec<u64> = codes.iter().filter_map(Value::as_u64).filter(|c| (100..600).contains(c)).take(40).collect();
        out.insert("analyzeStatusCodes".into(), json!(codes));
    }
    if let Some(label) = src.get("accountLabel") {
        let text: String = label.as_str().unwrap_or("").chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(60).collect();
        out.insert("accountLabel".into(), json!(text));
    }
    let limits_src = src.get("limits").filter(|v| !v.is_null()).or_else(|| previous.and_then(|p| p.get("limits")));
    if let Some(raw) = limits_src {
        out.insert("limits".into(), serde_json::to_value(limits::normalize(raw)).unwrap_or(Value::Null));
    }
    let agent_src = src.get("agent").filter(|v| !v.is_null()).or_else(|| previous.and_then(|p| p.get("agent")));
    let previous_agent = previous.and_then(|p| p.get("agent"));
    match clean_agent(agent_src.unwrap_or(&Value::Null), previous_agent, provider)? {
        Some(agent) => {
            out.insert("agent".into(), agent);
        }
        None => {
            out.remove("agent");
        }
    }
    Ok(Value::Object(out))
}

pub fn limits_of(row: &AiProviderRow) -> limits::Limits {
    limits::normalize(row.options.get("limits").unwrap_or(&Value::Null))
}

fn text_field(body: &Value, key: &str, max: usize) -> Result<String, ApiError> {
    match body.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(Value::String(s)) if s.chars().count() <= max && !s.chars().any(char::is_control) => Ok(s.trim().to_string()),
        Some(Value::String(_)) => Err(bad(format!("{key} is too long or has control characters"))),
        Some(_) => Err(bad(format!("{key} must be text"))),
    }
}

#[derive(Debug)]
pub struct Draft {
    pub name: String,
    pub provider: String,
    pub api_key: Option<String>,
    pub base_url: String,
    pub model: String,
    pub options: Value,
}

pub fn draft(body: &Value, existing: Option<&AiProviderRow>) -> Result<Draft, ApiError> {
    let provider = body["provider"].as_str().unwrap_or("").to_string();
    let Some(meta) = find_provider(&provider) else {
        let shown: String = provider.chars().take(40).collect();
        return Err(bad(format!("Unknown provider \"{shown}\"")));
    };
    let name = text_field(body, "name", 128)?;
    let name = if name.is_empty() { meta.name.to_string() } else { name };
    let key = text_field(body, "apiKey", 4096)?;
    let api_key = (!key.is_empty() && !key.contains('•')).then_some(key);
    let base_url = text_field(body, "baseUrl", 512)?.trim_end_matches('/').to_string();
    if !base_url.is_empty() && !(base_url.starts_with("http://") || base_url.starts_with("https://")) {
        return Err(bad("Base URL must start with http:// or https://"));
    }
    let model = text_field(body, "model", 128)?;
    let previous = existing.filter(|row| row.provider == provider).map(|row| &row.options);
    let options = clean_options(&body["options"], previous, &provider)?;
    Ok(Draft { name, provider, api_key, base_url, model, options })
}

pub fn merge_for_test(stored: Option<&AiProviderRow>, body: &Value) -> Result<AiProviderRow, ApiError> {
    let mut row = stored.cloned().unwrap_or_else(|| AiProviderRow {
        id: String::new(),
        name: String::new(),
        provider: String::new(),
        api_key: String::new(),
        base_url: String::new(),
        model: String::new(),
        enabled: true,
        is_default: false,
        priority: 0,
        options: json!({}),
        agent_token: None,
        created_at: String::new(),
        updated_at: String::new(),
    });
    for (key, slot) in [("name", &mut row.name), ("baseUrl", &mut row.base_url), ("model", &mut row.model)] {
        let value = text_field(body, key, 512)?;
        if !value.is_empty() {
            *slot = value;
        }
    }
    let provider = text_field(body, "provider", 40)?;
    let changed = !provider.is_empty() && provider != row.provider;
    if !provider.is_empty() {
        row.provider = provider;
    }
    if find_provider(&row.provider).is_none() {
        return Err(bad(format!("Unknown provider \"{}\"", row.provider.chars().take(40).collect::<String>())));
    }
    let key = text_field(body, "apiKey", 4096)?;
    if !key.is_empty() && !key.contains('•') {
        row.api_key = key;
    }
    let previous = if changed { None } else { Some(&row.options) };
    row.options = clean_options(&body["options"], previous, &row.provider)?;
    if changed {
        row.agent_token = None;
    }
    Ok(row)
}

pub async fn save(state: &AppState, id: Option<&str>, body: &Value) -> Result<AiProviderRow, ApiError> {
    let existing = match id {
        Some(id) => Some(state.store.get_ai_provider(id).await?.ok_or_else(|| ApiError::not_found("AI provider not found"))?),
        None => None,
    };
    let d = draft(body, existing.as_ref())?;
    let priority = body["priority"]
        .as_i64()
        .or_else(|| body["priority"].as_str().and_then(|s| s.trim().parse().ok()))
        .unwrap_or_else(|| existing.as_ref().map(|r| r.priority).unwrap_or(0))
        .clamp(-1_000_000, 1_000_000);
    let provider_changed = existing.as_ref().is_some_and(|r| r.provider != d.provider);
    let saved = state
        .store
        .save_ai_provider(&AiProviderSave {
            id: existing.as_ref().map(|r| r.id.as_str()),
            name: &d.name,
            provider: &d.provider,
            api_key: if provider_changed && d.api_key.is_none() { Some("") } else { d.api_key.as_deref() },
            base_url: &d.base_url,
            model: &d.model,
            enabled: body["enabled"] != Value::Bool(false),
            is_default: body["isDefault"] == Value::Bool(true),
            priority,
            options: &d.options,
        })
        .await?;
    if provider_changed {
        state.store.set_ai_agent_token(&saved.id, None).await?;
        if let Some(old) = existing.as_ref().filter(|r| kind_of(&r.provider) == Kind::Agent) {
            retire_identity(state, old).await;
        }
    }
    attach_identity(state, saved).await
}

pub fn identity_name(row: &AiProviderRow) -> String {
    let base = if row.name.is_empty() { row.provider.as_str() } else { row.name.as_str() };
    let id: String = row.id.chars().filter(char::is_ascii_alphanumeric).collect();
    let tail: String = id.chars().skip(id.len().saturating_sub(8)).collect();
    format!("{base} {tail}").trim().to_string()
}

fn agent_email(row: &AiProviderRow) -> Option<String> {
    crate::bridge::agent_slug(&identity_name(row)).map(|slug| format!("agent-{slug}@{}", crate::bridge::AGENT_DOMAIN))
}

pub async fn provision(state: &AppState, row: &AiProviderRow, rotate: bool) -> Result<(String, Vec<Capability>, Option<String>), ApiError> {
    let email = agent_email(row).ok_or_else(|| bad("the agent name needs at least one letter or digit"))?;
    let asked: Vec<Capability> = clean_capabilities(row.options["agent"].get("capabilities"))
        .iter()
        .filter_map(|c| serde_json::from_value(json!(c)).ok())
        .collect();
    let caps = crate::bridge::agent_caps(&asked);
    let (agent, fresh) = match state.store.get_user_by_email(&email).await {
        Ok(_) => {
            state.store.set_active(&email, true).await?;
            (state.store.set_capabilities(&email, &caps).await?, false)
        }
        Err(StoreError::NotFound) => {
            let slug = email.trim_start_matches("agent-").split('@').next().unwrap_or("agent").to_string();
            let password = crate::shield::random_hex(32);
            (state.store.create_user(&email, &format!("Agent {slug}"), &password, &caps).await?, true)
        }
        Err(err) => return Err(err.into()),
    };
    let token = if fresh || rotate { Some(state.store.rotate_mcp_token(&agent.id).await?) } else { None };
    Ok((agent.email, agent.capabilities, token))
}

pub async fn attach_identity(state: &AppState, row: AiProviderRow) -> Result<AiProviderRow, ApiError> {
    if kind_of(&row.provider) != Kind::Agent || !row.enabled {
        return Ok(row);
    }
    let mut options = row.options.clone();
    let mut agent = options["agent"].as_object().cloned().unwrap_or_default();
    match provision(state, &row, row.agent_token.is_none()).await {
        Ok((email, caps, token)) => {
            agent.insert("identity".into(), json!({"email": email, "capabilities": caps, "at": chrono::Utc::now().to_rfc3339()}));
            agent.remove("identityError");
            if let Some(token) = token {
                state.store.set_ai_agent_token(&row.id, Some(&token)).await?;
            }
        }
        Err(err) => {
            agent.insert("identityError".into(), json!(err.message.chars().take(300).collect::<String>()));
        }
    }
    options["agent"] = Value::Object(agent);
    state.store.set_ai_provider_options(&row.id, &options).await?;
    state.store.get_ai_provider(&row.id).await?.ok_or_else(|| ApiError::not_found("AI provider not found"))
}

pub async fn ensure_token(state: &AppState, row: &AiProviderRow) -> Result<String, ApiError> {
    if let Some(token) = &row.agent_token {
        return Ok(token.clone());
    }
    let (email, caps, token) = provision(state, row, true).await?;
    let token = token.ok_or_else(|| ApiError::internal("could not create an MCP token for the agent"))?;
    state.store.set_ai_agent_token(&row.id, Some(&token)).await?;
    let mut options = row.options.clone();
    if let Some(agent) = options.get_mut("agent").and_then(Value::as_object_mut) {
        agent.insert("identity".into(), json!({"email": email, "capabilities": caps, "at": chrono::Utc::now().to_rfc3339()}));
        agent.remove("identityError");
    }
    state.store.set_ai_provider_options(&row.id, &options).await?;
    Ok(token)
}

pub async fn retire_identity(state: &AppState, row: &AiProviderRow) {
    if let Some(email) = agent_email(row) {
        let _ = state.store.set_active(&email, false).await;
    }
}

pub async fn seed_from_env(state: &AppState) -> Result<(), StoreError> {
    if state.store.count_ai_providers().await? > 0 {
        return Ok(());
    }
    let var = |name: &str| std::env::var(name).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
    let mappings: [(&str, Option<&str>, Option<String>, Option<String>); 6] = [
        ("openai", Some("OPENAI_API_KEY"), var("OPENAI_MODEL"), None),
        ("anthropic", Some("ANTHROPIC_API_KEY"), var("ANTHROPIC_MODEL"), None),
        ("gemini", Some("GEMINI_API_KEY"), var("GEMINI_MODEL"), None),
        ("grok", Some("GROK_API_KEY"), var("GROK_MODEL"), None),
        ("ollama", None, var("OLLAMA_MODEL"), var("OLLAMA_BASE_URL")),
        ("custom", Some("CUSTOM_AI_API_KEY"), var("CUSTOM_AI_MODEL"), var("CUSTOM_AI_BASE_URL")),
    ];
    let mut priority = 0;
    for (provider, env, model, base) in mappings {
        let key = env.and_then(var).unwrap_or_default();
        let enabled = match env {
            Some(_) => !key.is_empty(),
            None => var("OLLAMA_ENABLED").as_deref() == Some("true"),
        };
        if !enabled {
            continue;
        }
        let Some(meta) = find_provider(provider) else { continue };
        state
            .store
            .save_ai_provider(&AiProviderSave {
                id: None,
                name: &format!("{} (env)", meta.name),
                provider,
                api_key: Some(&key),
                base_url: base.as_deref().unwrap_or(""),
                model: model.as_deref().unwrap_or(meta.default_model),
                enabled: true,
                is_default: priority == 0,
                priority,
                options: &json!({}),
            })
            .await?;
        priority += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(provider: &str, options: Value, token: Option<&str>) -> AiProviderRow {
        AiProviderRow {
            id: "x".into(),
            name: "n".into(),
            provider: provider.into(),
            api_key: String::new(),
            base_url: String::new(),
            model: String::new(),
            enabled: true,
            is_default: false,
            priority: 0,
            options,
            agent_token: token.map(str::to_string),
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn agent_provider_secrets_never_reach_the_browser_view() {
        let view = public_view(&row("claude-code", json!({"agent": {"binary": "claude"}}), Some("secret-token")));
        assert!(view["options"]["agent"].get("token").is_none());
        assert_eq!(view["options"]["agent"]["hasToken"], true);
        assert_eq!(view["hasApiKey"], true);
        assert!(!view.to_string().contains("secret-token"));
        assert!(clean_options(&json!({"agent": {"binary": "rel/path/claude"}}), None, "claude-code").unwrap_err().message.contains("absolute"));
        assert!(clean_options(&json!({"agent": {"configDir": "relative"}}), None, "claude-code").unwrap_err().message.contains("absolute"));
        let opts = clean_options(&json!({"agent": {"capabilities": ["manage_users", "scan"]}}), Some(&json!({"agent": {"identity": {"email": "a"}}})), "claude-code").unwrap();
        assert_eq!(opts["agent"]["capabilities"], json!(["scan"]));
        assert_eq!(opts["agent"]["identity"]["email"], "a");
        assert!(draft(&json!({"name": "x", "provider": "rm -rf"}), None).unwrap_err().message.contains("Unknown provider"));
    }

    #[test]
    fn capabilities_are_cleaned_like_the_node_version() {
        assert_eq!(clean_capabilities(Some(&json!(["manage_users", "manage_ai"]))), vec!["read_monitor".to_string()]);
        assert_eq!(clean_capabilities(None), vec!["read_monitor".to_string(), "investigate".to_string()]);
    }

    #[test]
    fn keys_are_masked() {
        assert_eq!(mask_key(""), "");
        assert_eq!(mask_key("short"), "••••••••");
        assert_eq!(mask_key("sk-abcdefgh1234"), format!("{}1234", "•".repeat(12)));
        let view = public_view(&AiProviderRow { api_key: "sk-supersecret-9999".into(), ..row("openai", json!({}), None) });
        assert!(!view.to_string().contains("supersecret"));
    }

    #[test]
    fn limits_are_normalized_inside_options() {
        let opts = clean_options(&json!({"limits": {"dailyTokens": "50", "allowedModels": "a, b"}}), None, "openai").unwrap();
        assert_eq!(opts["limits"]["dailyTokens"], 50);
        assert_eq!(opts["limits"]["allowedModels"], json!(["a", "b"]));
        assert!(opts.get("agent").is_none());
    }
}
