mod adapters;
pub mod limits;

use serde::Serialize;
use serde_json::{json, Value};
use thiserror::Error;

pub use adapters::{complete_with, open_stream, Completion, Piece, PieceStream, Prompt, Usage};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Api,
    Agent,
    Sampling,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Api => "api",
            Kind::Agent => "agent",
            Kind::Sampling => "sampling",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Adapter {
    OpenAi,
    Anthropic,
    Gemini,
    Ollama,
    Agent,
    Sampling,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provider {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub default_model: &'static str,
    pub default_base_url: &'static str,
    pub needs_key: bool,
    pub kind: Kind,
    pub adapter: Adapter,
    pub env_key: Option<&'static str>,
    pub models: &'static [&'static str],
    pub account_env: Option<&'static str>,
    pub default_binary: Option<&'static str>,
    pub untested: bool,
    pub listed: bool,
}

const fn api(
    id: &'static str,
    name: &'static str,
    description: &'static str,
    default_model: &'static str,
    default_base_url: &'static str,
    adapter: Adapter,
    env_key: Option<&'static str>,
    models: &'static [&'static str],
) -> Provider {
    Provider {
        id,
        name,
        description,
        default_model,
        default_base_url,
        needs_key: env_key.is_some(),
        kind: Kind::Api,
        adapter,
        env_key,
        models,
        account_env: None,
        default_binary: None,
        untested: false,
        listed: true,
    }
}

const fn agent(
    id: &'static str,
    name: &'static str,
    description: &'static str,
    default_model: &'static str,
    account_env: &'static str,
    binary: &'static str,
    untested: bool,
    models: &'static [&'static str],
) -> Provider {
    Provider {
        id,
        name,
        description,
        default_model,
        default_base_url: "",
        needs_key: false,
        kind: Kind::Agent,
        adapter: Adapter::Agent,
        env_key: None,
        models,
        account_env: Some(account_env),
        default_binary: Some(binary),
        untested,
        listed: true,
    }
}

const PROVIDERS: &[Provider] = &[
    api("openai", "OpenAI", "GPT models", "gpt-4o-mini", "https://api.openai.com/v1", Adapter::OpenAi, Some("OPENAI_API_KEY"), &["gpt-4o", "gpt-4o-mini", "gpt-4-turbo", "gpt-3.5-turbo"]),
    api("anthropic", "Anthropic Claude", "Claude Opus, Sonnet and Haiku", "claude-sonnet-5-5", "https://api.anthropic.com", Adapter::Anthropic, Some("ANTHROPIC_API_KEY"), &["claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5"]),
    api("gemini", "Google Gemini", "Gemini Flash and Pro", "gemini-2.5-flash", "https://generativelanguage.googleapis.com", Adapter::Gemini, Some("GEMINI_API_KEY"), &["gemini-2.5-flash", "gemini-2.5-pro", "gemini-2.0-flash"]),
    api("grok", "xAI Grok", "Grok models", "grok-2-latest", "https://api.x.ai/v1", Adapter::OpenAi, Some("GROK_API_KEY"), &["grok-2-latest", "grok-beta"]),
    Provider {
        listed: false,
        ..api("deepseek", "DeepSeek", "DeepSeek chat, OpenAI-compatible", "deepseek-chat", "https://api.deepseek.com/v1", Adapter::OpenAi, Some("DEEPSEEK_API_KEY"), &["deepseek-chat", "deepseek-reasoner"])
    },
    Provider {
        needs_key: false,
        ..api("ollama", "Ollama (Local)", "Local models, no key", "llama3", "http://localhost:11434", Adapter::Ollama, None, &["llama3", "mistral", "codellama", "phi3"])
    },
    Provider {
        needs_key: true,
        ..api("custom", "Custom Endpoint", "Any OpenAI-compatible API (LM Studio, vLLM, etc.)", "", "http://localhost:8080/v1", Adapter::OpenAi, Some("CUSTOM_AI_API_KEY"), &[])
    },
    agent("claude-code", "Claude Code", "Signed-in Claude Code, headless", "sonnet", "CLAUDE_CONFIG_DIR", "claude", false, &["sonnet", "opus", "haiku"]),
    agent("codex", "Codex CLI", "codex exec, read-only sandbox", "", "CODEX_HOME", "codex", true, &["gpt-5-codex", "gpt-5"]),
    agent("gemini-cli", "Gemini CLI", "gemini, Symbiote tools only", "gemini-2.5-pro", "HOME", "gemini", true, &["gemini-2.5-pro", "gemini-2.5-flash"]),
    Provider {
        id: "mcp-sampling",
        name: "MCP client model",
        description: "Sampling from a connected client",
        default_model: "",
        default_base_url: "",
        needs_key: false,
        kind: Kind::Sampling,
        adapter: Adapter::Sampling,
        env_key: None,
        models: &[],
        account_env: None,
        default_binary: None,
        untested: false,
        listed: true,
    },
];

#[derive(Debug, Clone, Serialize)]
pub struct ProviderOut {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub default_model: &'static str,
    pub default_base_url: &'static str,
    pub needs_key: bool,
}

pub fn max_tokens() -> u32 {
    std::env::var("SYMBIOTE_AI_MAX_TOKENS")
        .ok()
        .and_then(|value| value.trim().parse::<u32>().ok())
        .map(|value| value.clamp(64, 8192))
        .unwrap_or(800)
}

pub fn list_providers() -> Vec<ProviderOut> {
    PROVIDERS
        .iter()
        .filter(|provider| provider.kind == Kind::Api)
        .map(|provider| ProviderOut {
            id: provider.id,
            name: provider.name,
            description: provider.description,
            default_model: provider.default_model,
            default_base_url: provider.default_base_url,
            needs_key: provider.needs_key,
        })
        .collect()
}

pub fn all_providers() -> &'static [Provider] {
    PROVIDERS
}

pub fn catalog() -> Vec<Value> {
    PROVIDERS
        .iter()
        .filter(|provider| provider.listed)
        .map(|provider| {
            json!({
                "id": provider.id,
                "name": provider.name,
                "description": provider.description,
                "defaultModel": provider.default_model,
                "defaultBaseUrl": (!provider.default_base_url.is_empty()).then_some(provider.default_base_url),
                "models": provider.models,
                "kind": provider.kind.as_str(),
                "keyOptional": !provider.needs_key,
                "accountEnv": provider.account_env,
                "defaultBinary": provider.default_binary,
                "untested": provider.untested,
            })
        })
        .collect()
}

pub fn find_provider(id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|provider| provider.id == id)
}

pub fn kind_of(id: &str) -> Kind {
    find_provider(id).map(|provider| provider.kind).unwrap_or(Kind::Api)
}

#[derive(Debug, Clone)]
pub struct Resolved {
    pub provider: String,
    pub model: String,
    pub base_url: String,
    pub api_key: String,
    pub needs_key: bool,
}

impl Resolved {
    pub fn adapter(&self) -> Adapter {
        find_provider(&self.provider).map(|provider| provider.adapter).unwrap_or(Adapter::OpenAi)
    }
}

pub fn resolve(provider: &str, model: &str, base_url: &str, api_key: &str) -> Result<Resolved, AiError> {
    let meta = find_provider(provider).ok_or_else(|| AiError::Message(format!("unknown provider {provider}")))?;
    if meta.kind != Kind::Api {
        return Err(AiError::Message(format!("{provider} is not an HTTP provider")));
    }
    let model = if model.trim().is_empty() {
        meta.default_model.to_string()
    } else {
        model.trim().to_string()
    };
    if model.is_empty() {
        return Err(AiError::Message("model is required".into()));
    }
    let base_url = if base_url.trim().is_empty() {
        meta.default_base_url.to_string()
    } else {
        base_url.trim().trim_end_matches('/').to_string()
    };
    if !(base_url.starts_with("http://") || base_url.starts_with("https://")) {
        return Err(AiError::Message("base URL must start with http:// or https://".into()));
    }
    if meta.needs_key && api_key.trim().is_empty() {
        return Err(AiError::Message(format!("API key required for {provider}")));
    }
    Ok(Resolved {
        provider: meta.id.into(),
        model,
        base_url,
        api_key: api_key.trim().to_string(),
        needs_key: meta.needs_key,
    })
}

#[derive(Debug, Error)]
pub enum AiError {
    #[error("{0}")]
    Message(String),
    #[error("provider request failed: {0}")]
    Http(#[from] reqwest::Error),
}

pub async fn complete(
    client: &reqwest::Client,
    resolved: &Resolved,
    system: &str,
    user: &str,
) -> Result<String, AiError> {
    let prompt = Prompt {
        system: system.to_string(),
        user: user.to_string(),
        json: false,
        max_tokens: max_tokens(),
        temperature: 0.2,
    };
    let done = complete_with(client, resolved, &prompt).await?;
    let trimmed = done.text.trim();
    if trimmed.is_empty() {
        return Err(AiError::Message("provider returned an empty reply".into()));
    }
    Ok(trimmed.to_string())
}

pub fn investigation_prompt(event: &Value) -> (&'static str, String) {
    (
        "You are Symbiote, a defensive security analyst. Explain the marked event, the likely impact, and what the operator should check next. Do not provide exploit steps, payloads, or attack procedures. The event is already redacted.",
        serde_json::to_string_pretty(event).unwrap_or_else(|_| "{}".into()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deepseek_resolves_without_a_custom_url() {
        let resolved = resolve("deepseek", "", "", "sk-test").unwrap();
        assert_eq!(resolved.model, "deepseek-chat");
        assert_eq!(resolved.base_url, "https://api.deepseek.com/v1");
    }

    #[test]
    fn ollama_does_not_require_a_key() {
        assert!(resolve("ollama", "", "", "").is_ok());
        assert!(resolve("openai", "gpt-4o-mini", "", "").is_err());
    }

    #[test]
    fn agents_are_not_http_providers() {
        assert!(resolve("claude-code", "", "", "").is_err());
        assert_eq!(kind_of("claude-code"), Kind::Agent);
        assert_eq!(kind_of("mcp-sampling"), Kind::Sampling);
    }

    #[test]
    fn the_catalog_hides_deepseek_and_lists_agents() {
        let list = catalog();
        assert!(list.iter().all(|item| item["id"] != "deepseek"));
        assert!(list.iter().any(|item| item["id"] == "claude-code" && item["kind"] == "agent"));
        assert!(list.iter().any(|item| item["id"] == "ollama" && item["keyOptional"] == true));
        assert!(list_providers().iter().all(|item| item.id != "claude-code"));
    }
}
