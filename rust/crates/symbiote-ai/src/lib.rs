use serde::Serialize;
use serde_json::{json, Value};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provider {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub default_model: &'static str,
    pub default_base_url: &'static str,
    pub needs_key: bool,
}

const PROVIDERS: &[Provider] = &[
    Provider {
        id: "openai",
        name: "OpenAI",
        description: "GPT-4o and later",
        default_model: "gpt-4o-mini",
        default_base_url: "https://api.openai.com/v1",
        needs_key: true,
    },
    Provider {
        id: "anthropic",
        name: "Anthropic",
        description: "Claude",
        default_model: "claude-3-5-sonnet-20241022",
        default_base_url: "https://api.anthropic.com",
        needs_key: true,
    },
    Provider {
        id: "deepseek",
        name: "DeepSeek",
        description: "DeepSeek chat, OpenAI-compatible",
        default_model: "deepseek-chat",
        default_base_url: "https://api.deepseek.com/v1",
        needs_key: true,
    },
    Provider {
        id: "gemini",
        name: "Google Gemini",
        description: "Gemini",
        default_model: "gemini-1.5-flash",
        default_base_url: "https://generativelanguage.googleapis.com",
        needs_key: true,
    },
    Provider {
        id: "grok",
        name: "xAI",
        description: "Grok, OpenAI-compatible",
        default_model: "grok-2-latest",
        default_base_url: "https://api.x.ai/v1",
        needs_key: true,
    },
    Provider {
        id: "ollama",
        name: "Ollama",
        description: "Local models",
        default_model: "llama3",
        default_base_url: "http://127.0.0.1:11434",
        needs_key: false,
    },
    Provider {
        id: "custom",
        name: "Custom",
        description: "Any OpenAI-compatible base URL",
        default_model: "",
        default_base_url: "http://127.0.0.1:8081/v1",
        needs_key: true,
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

pub fn find_provider(id: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|provider| provider.id == id)
}

#[derive(Debug, Clone)]
pub struct Resolved {
    pub provider: String,
    pub model: String,
    pub base_url: String,
    pub api_key: String,
    pub needs_key: bool,
}

pub fn resolve(provider: &str, model: &str, base_url: &str, api_key: &str) -> Result<Resolved, AiError> {
    let meta = find_provider(provider).ok_or_else(|| AiError::Message(format!("unknown provider {provider}")))?;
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
    #[error("provider request failed")]
    Http(#[from] reqwest::Error),
}

pub async fn complete(
    client: &reqwest::Client,
    resolved: &Resolved,
    system: &str,
    user: &str,
) -> Result<String, AiError> {
    let text = match resolved.provider.as_str() {
        "anthropic" => anthropic(client, resolved, system, user).await?,
        "gemini" => gemini(client, resolved, system, user).await?,
        "ollama" => ollama(client, resolved, system, user).await?,
        _ => openai_compatible(client, resolved, system, user).await?,
    };
    let trimmed = text.trim();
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

async fn openai_compatible(
    client: &reqwest::Client,
    resolved: &Resolved,
    system: &str,
    user: &str,
) -> Result<String, AiError> {
    let url = format!("{}/chat/completions", resolved.base_url.trim_end_matches('/'));
    let response = client
        .post(url)
        .bearer_auth(&resolved.api_key)
        .json(&json!({
            "model": resolved.model,
            "temperature": 0.2,
            "max_tokens": max_tokens(),
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user}
            ]
        }))
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        return Err(AiError::Message(provider_error(status.as_u16(), &body, &resolved.api_key)));
    }
    let parsed: Value = serde_json::from_str(&body).map_err(|err| AiError::Message(err.to_string()))?;
    Ok(parsed["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or("")
        .to_string())
}

async fn anthropic(
    client: &reqwest::Client,
    resolved: &Resolved,
    system: &str,
    user: &str,
) -> Result<String, AiError> {
    let url = format!("{}/v1/messages", resolved.base_url.trim_end_matches('/'));
    let response = client
        .post(url)
        .header("x-api-key", &resolved.api_key)
        .header("anthropic-version", "2023-06-01")
        .json(&json!({
            "model": resolved.model,
            "max_tokens": max_tokens(),
            "temperature": 0.2,
            "system": system,
            "messages": [{"role": "user", "content": user}]
        }))
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        return Err(AiError::Message(provider_error(status.as_u16(), &body, &resolved.api_key)));
    }
    let parsed: Value = serde_json::from_str(&body).map_err(|err| AiError::Message(err.to_string()))?;
    Ok(parsed["content"]
        .as_array()
        .and_then(|parts| parts.first())
        .and_then(|part| part["text"].as_str())
        .unwrap_or("")
        .to_string())
}

async fn gemini(
    client: &reqwest::Client,
    resolved: &Resolved,
    system: &str,
    user: &str,
) -> Result<String, AiError> {
    let url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
        resolved.model
    );
    let response = client
        .post(url)
        .header("x-goog-api-key", &resolved.api_key)
        .json(&json!({
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"maxOutputTokens": max_tokens(), "temperature": 0.2}
        }))
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        return Err(AiError::Message(provider_error(status.as_u16(), &body, &resolved.api_key)));
    }
    let parsed: Value = serde_json::from_str(&body).map_err(|err| AiError::Message(err.to_string()))?;
    Ok(parsed["candidates"][0]["content"]["parts"][0]["text"]
        .as_str()
        .unwrap_or("")
        .to_string())
}

async fn ollama(
    client: &reqwest::Client,
    resolved: &Resolved,
    system: &str,
    user: &str,
) -> Result<String, AiError> {
    let url = format!("{}/api/chat", resolved.base_url.trim_end_matches('/'));
    let response = client
        .post(url)
        .json(&json!({
            "model": resolved.model,
            "stream": false,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user}
            ]
        }))
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        return Err(AiError::Message(provider_error(status.as_u16(), &body, "")));
    }
    let parsed: Value = serde_json::from_str(&body).map_err(|err| AiError::Message(err.to_string()))?;
    Ok(parsed["message"]["content"].as_str().unwrap_or("").to_string())
}

fn provider_error(status: u16, body: &str, key: &str) -> String {
    let mut text = body.chars().take(300).collect::<String>();
    if !key.is_empty() {
        text = text.replace(key, "[redacted]");
    }
    format!("provider status {status}: {text}")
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
}
