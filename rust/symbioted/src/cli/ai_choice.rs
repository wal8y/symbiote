use serde_json::{json, Value};
use symbiote_store::User;

use crate::state::AppState;

use super::tui::Choice;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Api,
    Agent,
    McpOnly,
    Skip,
}

#[derive(Debug, Clone, Copy)]
pub struct SetupProvider {
    pub id: &'static str,
    pub label: &'static str,
    pub kind: Kind,
    pub engine_id: &'static str,
    pub binary: &'static str,
}

pub const PROVIDERS: &[SetupProvider] = &[
    SetupProvider { id: "openai", label: "OpenAI", kind: Kind::Api, engine_id: "openai", binary: "" },
    SetupProvider { id: "anthropic", label: "Anthropic", kind: Kind::Api, engine_id: "anthropic", binary: "" },
    SetupProvider { id: "gemini", label: "Google Gemini", kind: Kind::Api, engine_id: "gemini", binary: "" },
    SetupProvider { id: "deepseek", label: "DeepSeek", kind: Kind::Api, engine_id: "deepseek", binary: "" },
    SetupProvider { id: "xai", label: "xAI (Grok)", kind: Kind::Api, engine_id: "grok", binary: "" },
    SetupProvider { id: "ollama", label: "Ollama (local)", kind: Kind::Api, engine_id: "ollama", binary: "" },
    SetupProvider { id: "custom", label: "Custom OpenAI-compatible", kind: Kind::Api, engine_id: "custom", binary: "" },
    SetupProvider { id: "claude-code", label: "Claude Code (agent CLI)", kind: Kind::Agent, engine_id: "claude-code", binary: "claude" },
    SetupProvider { id: "codex", label: "Codex (agent CLI)", kind: Kind::Agent, engine_id: "codex", binary: "codex" },
    SetupProvider { id: "gemini-cli", label: "Gemini CLI (agent CLI)", kind: Kind::Agent, engine_id: "gemini-cli", binary: "gemini" },
    SetupProvider { id: "mcp", label: "MCP client only", kind: Kind::McpOnly, engine_id: "", binary: "" },
    SetupProvider { id: "skip", label: "Skip for now", kind: Kind::Skip, engine_id: "", binary: "" },
];

pub fn find(id: &str) -> Option<&'static SetupProvider> {
    let id = id.trim().to_ascii_lowercase();
    let id = match id.as_str() {
        "grok" => "xai",
        "claude" => "claude-code",
        "none" => "skip",
        other => other,
    };
    PROVIDERS.iter().find(|p| p.id == id)
}

pub fn defaults(p: &SetupProvider) -> (String, String, bool) {
    match symbiote_ai::find_provider(p.engine_id) {
        Some(meta) => (meta.default_model.to_string(), meta.default_base_url.to_string(), meta.needs_key),
        None => (String::new(), String::new(), false),
    }
}

pub fn choices() -> Vec<Choice> {
    PROVIDERS
        .iter()
        .map(|p| {
            let hint = match p.kind {
                Kind::Api => {
                    let (model, _, needs_key) = defaults(p);
                    match (model.is_empty(), needs_key) {
                        (true, _) => "bring your own model".to_string(),
                        (false, true) => format!("default model {model}, needs an API key"),
                        (false, false) => format!("default model {model}, no key"),
                    }
                }
                Kind::Agent => match super::paths::which(p.binary) {
                    Some(path) => format!("found {}", path.display()),
                    None => format!("`{}` not found on PATH", p.binary),
                },
                Kind::McpOnly => "an agent drives Symbiote over MCP; no key stored".into(),
                Kind::Skip => "rule-based detection still runs".into(),
            };
            Choice::new(p.id, p.label, hint)
        })
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct AiAnswer {
    pub provider: String,
    pub model: String,
    pub base_url: String,
    pub api_key: String,
    pub binary: Option<String>,
}

pub fn config_body(p: &SetupProvider, answer: &AiAnswer) -> Value {
    let mut body = json!({
        "provider": p.engine_id,
        "model": answer.model,
        "baseUrl": answer.base_url,
        "enabled": true,
        "isDefault": true,
    });
    if !answer.api_key.is_empty() {
        body["apiKey"] = json!(answer.api_key);
    }
    if p.kind == Kind::Agent {
        if body["model"].as_str().unwrap_or("").is_empty() {
            let model = symbiote_ai::find_provider(p.engine_id).map(|m| m.default_model).unwrap_or("");
            body["model"] = json!(model);
        }
        body["options"] = json!({ "agent": { "binary": answer.binary.clone().unwrap_or_else(|| p.binary.to_string()) } });
    }
    body
}

pub async fn apply(app: &AppState, admin: &User, answer: &AiAnswer) -> anyhow::Result<String> {
    let Some(p) = find(&answer.provider) else { anyhow::bail!("unknown AI provider {}", answer.provider) };
    match p.kind {
        Kind::Api | Kind::Agent => {
            symbiote_store::require(admin, symbiote_store::Capability::ManageAi).map_err(|e| anyhow::anyhow!("{e}"))?;
            let existing = app.store.list_ai_providers().await?.into_iter().find(|row| row.provider == p.engine_id).map(|row| row.id);
            let body = config_body(p, answer);
            let saved = crate::ai_engine::save_config(app, existing.as_deref(), &body).await.map_err(|e| anyhow::anyhow!("{}", e.message))?;
            let identity = saved.options.pointer("/agent/identity/email").and_then(Value::as_str).map(|e| format!(", agent identity {e}")).unwrap_or_default();
            if let Some(err) = saved.options.pointer("/agent/identityError").and_then(Value::as_str) {
                anyhow::bail!("{} saved but its agent identity failed: {err}", p.label);
            }
            Ok(format!("{} saved as the default provider ({}{identity})", p.label, if saved.model.is_empty() { "default model" } else { saved.model.as_str() }))
        }
        Kind::McpOnly => {
            app.store.set_setting_json("setup.ai_agent", &json!({ "provider": "mcp", "at": super::state::now() })).await?;
            Ok("MCP client only".into())
        }
        Kind::Skip => Ok("skipped".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_api_provider_maps_to_an_engine_provider() {
        for p in PROVIDERS.iter().filter(|p| p.kind == Kind::Api) {
            assert!(symbiote_ai::find_provider(p.engine_id).is_some(), "{}", p.id);
        }
        assert_eq!(find("grok").unwrap().id, "xai");
        assert_eq!(find("Claude").unwrap().kind, Kind::Agent);
        assert!(find("nope").is_none());
        assert_eq!(choices().len(), PROVIDERS.len());
    }

    #[test]
    fn config_bodies_match_the_engine_shape() {
        let api = config_body(find("anthropic").unwrap(), &AiAnswer { provider: "anthropic".into(), model: "m".into(), api_key: "sk-test-123".into(), ..AiAnswer::default() });
        assert_eq!(api["provider"], "anthropic");
        assert_eq!(api["apiKey"], "sk-test-123");
        assert_eq!(api["isDefault"], true);
        assert!(api.get("options").is_none());
        let agent = config_body(find("claude-code").unwrap(), &AiAnswer { provider: "claude-code".into(), binary: Some("/opt/claude".into()), ..AiAnswer::default() });
        assert_eq!(agent["provider"], "claude-code");
        assert_eq!(agent["options"]["agent"]["binary"], "/opt/claude");
        assert!(agent.get("apiKey").is_none());
        assert!(symbiote_ai::find_provider("claude-code").is_some());
    }
}
