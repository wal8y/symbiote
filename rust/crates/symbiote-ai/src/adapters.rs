use std::collections::VecDeque;
use std::time::Duration;

use futures_util::stream::{self, BoxStream, StreamExt};
use serde::Serialize;
use serde_json::{json, Value};

use crate::{Adapter, AiError, Resolved};

const MAX_LINE: usize = 1024 * 1024;
const MAX_STREAM: usize = 8 * 1024 * 1024;
const MAX_BODY: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Prompt {
    pub system: String,
    pub user: String,
    pub json: bool,
    pub max_tokens: u32,
    pub temperature: f32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    pub input: u64,
    pub output: u64,
}

#[derive(Debug, Clone, Default)]
pub struct Completion {
    pub text: String,
    pub model: Option<String>,
    pub usage: Option<Usage>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Piece {
    Text(String),
    Done { usage: Option<Usage>, model: Option<String> },
}

pub type PieceStream = BoxStream<'static, Result<Piece, AiError>>;

fn timeout() -> Duration {
    let ms = std::env::var("AI_TIMEOUT_MS")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(120_000);
    Duration::from_millis(ms.clamp(1_000, 1_800_000))
}

fn messages(prompt: &Prompt) -> Vec<Value> {
    let mut out = Vec::new();
    if !prompt.system.is_empty() {
        out.push(json!({"role": "system", "content": prompt.system}));
    }
    out.push(json!({"role": "user", "content": prompt.user}));
    out
}

fn safe_model(model: &str) -> Result<&str, AiError> {
    if !model.is_empty() && model.len() <= 128 && model.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':')) {
        Ok(model)
    } else {
        Err(AiError::Message("model name has characters that cannot go in a URL".into()))
    }
}

fn wants_stream_usage(provider: &str) -> bool {
    matches!(provider, "openai" | "deepseek" | "grok")
}

fn build(client: &reqwest::Client, resolved: &Resolved, prompt: &Prompt, stream: bool) -> Result<reqwest::RequestBuilder, AiError> {
    let base = resolved.base_url.trim_end_matches('/');
    let builder = match resolved.adapter() {
        Adapter::Anthropic => {
            let mut body = json!({
                "model": resolved.model,
                "max_tokens": prompt.max_tokens,
                "temperature": prompt.temperature,
                "system": if prompt.system.is_empty() { "You are a helpful security analyst." } else { prompt.system.as_str() },
                "messages": [{"role": "user", "content": prompt.user}],
            });
            if stream {
                body["stream"] = json!(true);
            }
            client
                .post(format!("{base}/v1/messages"))
                .header("x-api-key", &resolved.api_key)
                .header("anthropic-version", "2023-06-01")
                .json(&body)
        }
        Adapter::Gemini => {
            let model = safe_model(&resolved.model)?;
            let mut config = json!({"maxOutputTokens": prompt.max_tokens, "temperature": prompt.temperature});
            if prompt.json {
                config["responseMimeType"] = json!("application/json");
            }
            let mut body = json!({
                "contents": [{"role": "user", "parts": [{"text": prompt.user}]}],
                "generationConfig": config,
            });
            if !prompt.system.is_empty() {
                body["systemInstruction"] = json!({"parts": [{"text": prompt.system}]});
            }
            let url = if stream {
                format!("{base}/v1beta/models/{model}:streamGenerateContent?alt=sse")
            } else {
                format!("{base}/v1beta/models/{model}:generateContent")
            };
            client.post(url).header("x-goog-api-key", &resolved.api_key).json(&body)
        }
        Adapter::Ollama => {
            let mut body = json!({
                "model": resolved.model,
                "stream": stream,
                "options": {"temperature": prompt.temperature, "num_predict": prompt.max_tokens},
                "messages": messages(prompt),
            });
            if prompt.json {
                body["format"] = json!("json");
            }
            client.post(format!("{base}/api/chat")).json(&body)
        }
        Adapter::OpenAi => {
            let mut body = json!({
                "model": resolved.model,
                "messages": messages(prompt),
                "max_tokens": prompt.max_tokens,
                "temperature": prompt.temperature,
            });
            if prompt.json {
                body["response_format"] = json!({"type": "json_object"});
            }
            if stream {
                body["stream"] = json!(true);
                if wants_stream_usage(&resolved.provider) {
                    body["stream_options"] = json!({"include_usage": true});
                }
            }
            let request = client.post(format!("{base}/chat/completions")).json(&body);
            if resolved.api_key.is_empty() {
                request
            } else {
                request.bearer_auth(&resolved.api_key)
            }
        }
        Adapter::Agent | Adapter::Sampling => {
            return Err(AiError::Message(format!("{} is not an HTTP provider", resolved.provider)));
        }
    };
    Ok(builder)
}

fn provider_error(status: u16, body: &str, key: &str) -> String {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let message = parsed
        .as_ref()
        .and_then(|value| {
            value
                .pointer("/error/message")
                .or_else(|| value.get("error"))
                .or_else(|| value.get("message"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_else(|| body.chars().take(300).collect());
    let mut text: String = message.chars().take(300).collect();
    if !key.is_empty() {
        text = text.replace(key, "[redacted]");
    }
    format!("provider status {status}: {text}")
}

fn num(value: &Value) -> u64 {
    value.as_u64().or_else(|| value.as_f64().map(|n| n.max(0.0) as u64)).unwrap_or(0)
}

async fn read_body(mut response: reqwest::Response) -> Result<String, AiError> {
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if out.len() + chunk.len() > MAX_BODY {
            return Err(AiError::Message("provider reply is too large".into()));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

pub async fn complete_with(client: &reqwest::Client, resolved: &Resolved, prompt: &Prompt) -> Result<Completion, AiError> {
    let response = build(client, resolved, prompt, false)?.timeout(timeout()).send().await?;
    let status = response.status();
    let body = read_body(response).await?;
    if !status.is_success() {
        return Err(AiError::Message(provider_error(status.as_u16(), &body, &resolved.api_key)));
    }
    let data: Value = serde_json::from_str(&body).map_err(|_| AiError::Message("provider reply is not JSON".into()))?;
    Ok(parse_completion(resolved.adapter(), &data))
}

pub fn parse_completion(adapter: Adapter, data: &Value) -> Completion {
    let model = data.get("model").and_then(Value::as_str).map(str::to_string);
    match adapter {
        Adapter::Anthropic => {
            let text = data["content"]
                .as_array()
                .map(|parts| {
                    parts
                        .iter()
                        .filter(|part| part["type"] == "text")
                        .filter_map(|part| part["text"].as_str())
                        .collect::<String>()
                })
                .unwrap_or_default();
            let usage = data.get("usage").filter(|u| u.is_object()).map(|u| Usage {
                input: num(&u["input_tokens"]) + num(&u["cache_creation_input_tokens"]) + num(&u["cache_read_input_tokens"]),
                output: num(&u["output_tokens"]),
            });
            Completion { text, model, usage }
        }
        Adapter::Gemini => {
            let text = data["candidates"][0]["content"]["parts"]
                .as_array()
                .map(|parts| parts.iter().filter_map(|part| part["text"].as_str()).collect::<String>())
                .unwrap_or_default();
            let usage = data.get("usageMetadata").filter(|u| u.is_object()).map(|u| Usage {
                input: num(&u["promptTokenCount"]),
                output: num(&u["candidatesTokenCount"]),
            });
            Completion { text, model: data.get("modelVersion").and_then(Value::as_str).map(str::to_string), usage }
        }
        Adapter::Ollama => {
            let text = data["message"]["content"]
                .as_str()
                .or_else(|| data["response"].as_str())
                .unwrap_or("")
                .to_string();
            let usage = (data.get("prompt_eval_count").is_some() || data.get("eval_count").is_some()).then(|| Usage {
                input: num(&data["prompt_eval_count"]),
                output: num(&data["eval_count"]),
            });
            Completion { text, model, usage }
        }
        _ => {
            let text = data["choices"][0]["message"]["content"].as_str().unwrap_or("").to_string();
            let usage = data.get("usage").filter(|u| u.is_object()).map(|u| Usage {
                input: num(&u["prompt_tokens"]),
                output: num(&u["completion_tokens"]),
            });
            Completion { text, model, usage }
        }
    }
}

#[derive(Default)]
pub struct StreamParser {
    adapter: Option<Adapter>,
    input: Option<u64>,
    output: Option<u64>,
    model: Option<String>,
    finished: bool,
}

impl StreamParser {
    pub fn new(adapter: Adapter) -> Self {
        Self { adapter: Some(adapter), ..Self::default() }
    }

    pub fn line(&mut self, line: &str) -> Result<Vec<Piece>, AiError> {
        let line = line.trim();
        if line.is_empty() || self.finished {
            return Ok(Vec::new());
        }
        let adapter = self.adapter.unwrap_or(Adapter::OpenAi);
        let payload = if adapter == Adapter::Ollama {
            line
        } else {
            match line.strip_prefix("data:") {
                Some(rest) => rest.trim(),
                None => return Ok(Vec::new()),
            }
        };
        if payload == "[DONE]" {
            self.finished = true;
            return Ok(Vec::new());
        }
        let Ok(event) = serde_json::from_str::<Value>(payload) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut push = |text: Option<&str>| {
            if let Some(text) = text.filter(|text| !text.is_empty()) {
                out.push(Piece::Text(text.to_string()));
            }
        };
        match adapter {
            Adapter::Anthropic => match event["type"].as_str().unwrap_or("") {
                "message_start" => {
                    let u = &event["message"]["usage"];
                    self.input = Some(num(&u["input_tokens"]) + num(&u["cache_creation_input_tokens"]) + num(&u["cache_read_input_tokens"]));
                    if let Some(model) = event["message"]["model"].as_str() {
                        self.model = Some(model.to_string());
                    }
                }
                "content_block_delta" => {
                    if event["delta"]["type"] == "text_delta" {
                        push(event["delta"]["text"].as_str());
                    }
                }
                "message_delta" => {
                    if let Some(n) = event["usage"]["output_tokens"].as_u64() {
                        self.output = Some(n);
                    }
                }
                "error" => {
                    let message = event["error"]["message"].as_str().unwrap_or("stream error");
                    return Err(AiError::Message(format!("provider error: {}", message.chars().take(300).collect::<String>())));
                }
                _ => {}
            },
            Adapter::Gemini => {
                if let Some(parts) = event["candidates"][0]["content"]["parts"].as_array() {
                    for part in parts {
                        push(part["text"].as_str());
                    }
                }
                if let Some(meta) = event.get("usageMetadata").filter(|m| m.is_object()) {
                    self.input = Some(num(&meta["promptTokenCount"]));
                    self.output = Some(num(&meta["candidatesTokenCount"]));
                }
                if let Some(model) = event["modelVersion"].as_str() {
                    self.model = Some(model.to_string());
                }
            }
            Adapter::Ollama => {
                if let Some(error) = event["error"].as_str() {
                    return Err(AiError::Message(format!("provider error: {}", error.chars().take(300).collect::<String>())));
                }
                push(event["message"]["content"].as_str());
                if event["done"] == true {
                    if event.get("prompt_eval_count").is_some() || event.get("eval_count").is_some() {
                        self.input = Some(num(&event["prompt_eval_count"]));
                        self.output = Some(num(&event["eval_count"]));
                    }
                    self.finished = true;
                }
            }
            _ => {
                if let Some(message) = event["error"]["message"].as_str() {
                    return Err(AiError::Message(format!("provider error: {}", message.chars().take(300).collect::<String>())));
                }
                push(event["choices"][0]["delta"]["content"].as_str());
                if let Some(u) = event.get("usage").filter(|u| u.is_object()) {
                    self.input = Some(num(&u["prompt_tokens"]));
                    self.output = Some(num(&u["completion_tokens"]));
                }
                if let Some(model) = event["model"].as_str() {
                    self.model = Some(model.to_string());
                }
            }
        }
        Ok(out)
    }

    pub fn finish(&mut self) -> Piece {
        let usage = match (self.input, self.output) {
            (None, None) => None,
            (input, output) => Some(Usage { input: input.unwrap_or(0), output: output.unwrap_or(0) }),
        };
        Piece::Done { usage, model: self.model.take() }
    }
}

struct Reader {
    response: Option<reqwest::Response>,
    buffer: Vec<u8>,
    total: usize,
    parser: StreamParser,
    queue: VecDeque<Piece>,
    ended: bool,
}

impl Reader {
    async fn fill(&mut self) -> Result<bool, AiError> {
        let Some(response) = self.response.as_mut() else {
            return Ok(false);
        };
        match response.chunk().await? {
            Some(chunk) => {
                self.total += chunk.len();
                if self.total > MAX_STREAM {
                    return Err(AiError::Message("provider stream is too large".into()));
                }
                self.buffer.extend_from_slice(&chunk);
                while let Some(pos) = self.buffer.iter().position(|b| *b == b'\n') {
                    let line: Vec<u8> = self.buffer.drain(..=pos).collect();
                    let text = String::from_utf8_lossy(&line);
                    self.queue.extend(self.parser.line(&text)?);
                }
                if self.buffer.len() > MAX_LINE {
                    return Err(AiError::Message("provider sent an oversized line".into()));
                }
                Ok(true)
            }
            None => {
                self.response = None;
                if !self.buffer.is_empty() {
                    let rest = std::mem::take(&mut self.buffer);
                    let text = String::from_utf8_lossy(&rest).into_owned();
                    self.queue.extend(self.parser.line(&text)?);
                }
                Ok(false)
            }
        }
    }
}

pub async fn open_stream(client: &reqwest::Client, resolved: &Resolved, prompt: &Prompt) -> Result<PieceStream, AiError> {
    let response = build(client, resolved, prompt, true)?.send().await?;
    let status = response.status();
    if !status.is_success() {
        let body = read_body(response).await.unwrap_or_default();
        return Err(AiError::Message(provider_error(status.as_u16(), &body, &resolved.api_key)));
    }
    let reader = Reader {
        response: Some(response),
        buffer: Vec::new(),
        total: 0,
        parser: StreamParser::new(resolved.adapter()),
        queue: VecDeque::new(),
        ended: false,
    };
    Ok(stream::unfold(reader, |mut reader| async move {
        loop {
            if let Some(piece) = reader.queue.pop_front() {
                return Some((Ok(piece), reader));
            }
            if reader.ended {
                return None;
            }
            if reader.parser.finished && reader.response.is_some() {
                reader.response = None;
            }
            match reader.fill().await {
                Ok(true) => continue,
                Ok(false) => {
                    reader.ended = true;
                    let done = reader.parser.finish();
                    return Some((Ok(done), reader));
                }
                Err(err) => {
                    reader.ended = true;
                    reader.response = None;
                    return Some((Err(err), reader));
                }
            }
        }
    })
    .boxed())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openai_stream_text_and_usage() {
        let mut p = StreamParser::new(Adapter::OpenAi);
        assert_eq!(p.line("data: {\"model\":\"m1\",\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}").unwrap(), vec![Piece::Text("Hel".into())]);
        assert!(p.line("data: {\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}").unwrap().is_empty());
        assert!(p.line("data: [DONE]").unwrap().is_empty());
        assert_eq!(p.finish(), Piece::Done { usage: Some(Usage { input: 7, output: 3 }), model: Some("m1".into()) });
    }

    #[test]
    fn anthropic_stream_counts_tokens() {
        let mut p = StreamParser::new(Adapter::Anthropic);
        p.line(r#"data: {"type":"message_start","message":{"model":"claude-x","usage":{"input_tokens":11,"cache_read_input_tokens":4}}}"#).unwrap();
        assert_eq!(p.line(r#"data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"hi"}}"#).unwrap(), vec![Piece::Text("hi".into())]);
        p.line(r#"data: {"type":"message_delta","usage":{"output_tokens":5}}"#).unwrap();
        assert_eq!(p.finish(), Piece::Done { usage: Some(Usage { input: 15, output: 5 }), model: Some("claude-x".into()) });
        let mut bad = StreamParser::new(Adapter::Anthropic);
        assert!(bad.line(r#"data: {"type":"error","error":{"message":"overloaded"}}"#).is_err());
    }

    #[test]
    fn ollama_and_gemini_streams() {
        let mut p = StreamParser::new(Adapter::Ollama);
        assert_eq!(p.line(r#"{"message":{"content":"a"},"done":false}"#).unwrap(), vec![Piece::Text("a".into())]);
        p.line(r#"{"message":{"content":""},"done":true,"prompt_eval_count":3,"eval_count":2}"#).unwrap();
        assert_eq!(p.finish(), Piece::Done { usage: Some(Usage { input: 3, output: 2 }), model: None });
        let mut g = StreamParser::new(Adapter::Gemini);
        assert_eq!(g.line(r#"data: {"candidates":[{"content":{"parts":[{"text":"x"}]}}],"usageMetadata":{"promptTokenCount":4,"candidatesTokenCount":1}}"#).unwrap(), vec![Piece::Text("x".into())]);
        assert_eq!(g.finish(), Piece::Done { usage: Some(Usage { input: 4, output: 1 }), model: None });
    }

    #[test]
    fn completions_parse_usage() {
        let c = parse_completion(Adapter::OpenAi, &json!({"model":"gpt","choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":2,"completion_tokens":1}}));
        assert_eq!((c.text.as_str(), c.usage), ("ok", Some(Usage { input: 2, output: 1 })));
        let c = parse_completion(Adapter::Anthropic, &json!({"content":[{"type":"text","text":"yo"}]}));
        assert_eq!((c.text.as_str(), c.usage), ("yo", None));
    }

    #[test]
    fn errors_redact_the_key() {
        let text = provider_error(401, r#"{"error":{"message":"bad key sk-secret"}}"#, "sk-secret");
        assert_eq!(text, "provider status 401: bad key [redacted]");
    }
}
