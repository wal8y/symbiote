mod agent;
mod configs;
mod routes;
mod usage;

pub use configs::save as save_config;

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use axum::Router;
use futures_util::stream::{self, BoxStream, Stream, StreamExt};
use serde_json::{json, Value};
use symbiote_ai::limits::{self, estimate_tokens, UserLimits};
use symbiote_ai::{kind_of, Kind, Piece, Prompt};
use symbiote_store::AiProviderRow;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::api::ApiError;
use crate::state::AppState;

pub const SOC_SYSTEM: &str = "You are an expert SOC analyst AI embedded in Symbiote, an open-source security monitoring platform.\nBe concise, actionable, and security-focused. Use MITRE ATT&CK references when relevant.";
const MAX_PROMPT_CHARS: usize = 400_000;
const SETTINGS_KEY: &str = "ai.settings";
const USER_LIMITS_KEY: &str = "ai.user_limits";

#[derive(Debug, Clone, Default)]
pub struct AiRequest {
    pub system: Option<String>,
    pub prompt: String,
    pub max_tokens: Option<u32>,
    pub json: bool,
    pub provider_id: Option<String>,
    pub user_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct AiReply {
    pub text: String,
    pub provider: String,
    pub model: String,
    pub config_id: String,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub estimated: bool,
}

#[derive(Default)]
struct Engine {
    ready: tokio::sync::OnceCell<()>,
    recent: usage::Recent,
    client: OnceLock<reqwest::Client>,
}

fn engine(state: &AppState) -> Arc<Engine> {
    state.ext.get::<Engine>()
}

fn client(state: &AppState) -> reqwest::Client {
    engine(state)
        .client
        .get_or_init(|| {
            reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(Duration::from_secs(120))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_else(|_| reqwest::Client::new())
        })
        .clone()
}

async fn ready(state: &AppState) {
    let e = engine(state);
    e.ready
        .get_or_init(|| async {
            if let Err(err) = configs::seed_from_env(state).await {
                tracing::warn!("AI providers could not be seeded from the environment: {err}");
            }
            let _ = usage::prune(&state.store).await;
            crate::jobs::every(state, "ai-usage-prune", Duration::from_secs(6 * 3600), Duration::from_secs(6 * 3600), |state| async move {
                usage::prune(&state.store).await?;
                Ok(())
            });
        })
        .await;
}

pub async fn settings(state: &AppState) -> Value {
    let stored: Value = state.store.setting_json(SETTINGS_KEY).await.ok().flatten().unwrap_or(Value::Null);
    let live_default = std::env::var("AI_LIVE_LOGS").map(|v| v != "false").unwrap_or(true);
    json!({
        "liveLogAnalysis": stored["liveLogAnalysis"].as_bool().unwrap_or(live_default),
        "fallbackChain": stored["fallbackChain"].as_bool().unwrap_or(true),
        "analyzeSlowMs": stored["analyzeSlowMs"].as_u64().unwrap_or(2000),
    })
}

async fn user_limits(state: &AppState) -> UserLimits {
    state.store.setting_json(USER_LIMITS_KEY).await.ok().flatten().unwrap_or_default()
}

pub async fn is_configured(state: &AppState) -> bool {
    ready(state).await;
    state
        .store
        .list_ai_providers()
        .await
        .map(|rows| rows.iter().any(|row| row.enabled && configs::usable(row)))
        .unwrap_or(false)
}

#[derive(Debug, Clone)]
struct Skip {
    id: String,
    name: String,
    reason: String,
    code: &'static str,
}

impl Skip {
    fn json(&self) -> Value {
        json!({"id": self.id, "name": self.name, "reason": self.reason, "code": self.code})
    }
}

fn skips_json(skipped: &[Skip]) -> Value {
    Value::Array(skipped.iter().map(Skip::json).collect())
}

fn limit_error(message: String, reasons: Value, scope: &str) -> ApiError {
    ApiError::new(StatusCode::TOO_MANY_REQUESTS, message)
        .with_code("ai_limits")
        .with("reasons", reasons)
        .with("scope", json!(scope))
}

fn exhausted(skipped: &[Skip], errors: &[String]) -> ApiError {
    let mut parts: Vec<String> = skipped.iter().map(|s| format!("{}: {}", s.name, s.reason)).collect();
    parts.extend(errors.iter().cloned());
    if !skipped.is_empty() && errors.is_empty() {
        return limit_error(format!("Every AI provider is over its limits ({})", parts.join("; ")), skips_json(skipped), "provider");
    }
    if parts.is_empty() {
        return ApiError::unavailable("No AI provider configured").with_code("ai_unconfigured");
    }
    ApiError::new(StatusCode::BAD_GATEWAY, parts.join("; ")).with_code("ai_failed")
}

async fn check_user(state: &AppState, user_id: Option<&str>) -> Result<(), ApiError> {
    let Some(user) = user_id else { return Ok(()) };
    let settings = user_limits(state).await;
    if settings.user_daily_tokens.is_none() && settings.user_daily_requests.is_none() {
        return Ok(());
    }
    let (tokens, requests) = usage::user_today(&state.store, user).await?;
    limits::evaluate_user(&settings, tokens, requests)
        .map_err(|reason| limit_error(format!("AI limit reached: {reason}"), json!([{"scope": "user", "reason": reason}]), "user"))
}

async fn chain(state: &AppState, provider_id: Option<&str>) -> Result<Vec<AiProviderRow>, ApiError> {
    if let Some(id) = provider_id.filter(|id| !id.is_empty()) {
        if let Some(row) = state.store.get_ai_provider(id).await? {
            return Ok(vec![row]);
        }
    }
    let rows = state.store.list_ai_providers().await?;
    let mut usable: Vec<AiProviderRow> = rows.iter().filter(|r| r.enabled && configs::usable(r)).cloned().collect();
    usable.sort_by_key(|r| (!r.is_default, r.priority));
    if usable.is_empty() {
        usable = rows.into_iter().filter(|r| r.enabled).collect();
    }
    if settings(state).await["fallbackChain"] == false {
        usable.truncate(1);
    }
    Ok(usable)
}

struct Gate {
    max_tokens: u32,
    budget: Option<f64>,
}

async fn gate(state: &AppState, row: &AiProviderRow, wanted: u32) -> Result<Result<Gate, Skip>, ApiError> {
    let skip = |reason: String, code: &'static str| Skip { id: row.id.clone(), name: row.name.clone(), reason, code };
    if !row.enabled {
        return Ok(Err(skip("turned off".into(), "off")));
    }
    let lim = configs::limits_of(row);
    let (snap, _) = usage::snapshot(&state.store, &row.id).await?;
    let recent = engine(state).recent.count(&row.id);
    let verdict = limits::evaluate(&lim, &model_of(row), &snap, Some(u64::from(wanted)), recent);
    if !verdict.ok {
        return Ok(Err(skip(verdict.reason.unwrap_or_default(), verdict.code.unwrap_or("limit"))));
    }
    Ok(Ok(Gate {
        max_tokens: verdict.max_tokens.map(|n| n.min(u64::from(u32::MAX)) as u32).unwrap_or(wanted),
        budget: limits::remaining_cost(&lim, &snap),
    }))
}

fn model_of(row: &AiProviderRow) -> String {
    if row.model.is_empty() {
        symbiote_ai::find_provider(&row.provider).map(|p| p.default_model.to_string()).unwrap_or_default()
    } else {
        row.model.clone()
    }
}

fn wanted_tokens(row: &AiProviderRow, req: &AiRequest) -> u32 {
    req.max_tokens
        .filter(|n| *n > 0)
        .or_else(|| row.options["maxTokens"].as_u64().map(|n| n.min(200_000) as u32))
        .unwrap_or(2048)
}

fn temperature(row: &AiProviderRow) -> f32 {
    row.options["temperature"].as_f64().map(|t| t.clamp(0.0, 2.0) as f32).unwrap_or(0.3)
}

struct Call {
    system: String,
    user: String,
    json: bool,
    max_tokens: u32,
    temperature: f32,
    budget: Option<f64>,
}

#[derive(Debug, Default)]
struct Got {
    text: String,
    model: Option<String>,
    input: Option<u64>,
    output: Option<u64>,
    cost: Option<f64>,
}

enum Unified {
    Text(String),
    Done(Got),
}

fn http_resolved(row: &AiProviderRow) -> Result<symbiote_ai::Resolved, String> {
    symbiote_ai::resolve(&row.provider, &row.model, &row.base_url, &configs::effective_key(row)).map_err(|e| e.to_string())
}

fn prompt_of(call: &Call) -> Prompt {
    Prompt { system: call.system.clone(), user: call.user.clone(), json: call.json, max_tokens: call.max_tokens, temperature: call.temperature }
}

fn agent_base(state: &AppState) -> PathBuf {
    PathBuf::from(&state.config.data_dir).join("ai")
}

fn symbiote_binary() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find the symbiote binary: {e}"))?;
    let text = exe.to_string_lossy();
    match text.strip_suffix(" (deleted)") {
        Some(original) if std::path::Path::new(original).is_file() => Ok(PathBuf::from(original)),
        _ => Ok(exe),
    }
}

async fn agent_plan(state: &AppState, row: &AiProviderRow, call: &Call, stream: bool) -> Result<agent::Plan, String> {
    let opts = agent::agent_options(&row.provider, &row.options);
    let exe = symbiote_binary()?;
    let token = configs::ensure_token(state, row).await.map_err(|e| e.message)?;
    let core = format!("http://127.0.0.1:{}", state.config.console_port);
    let ws = agent::prepare_workspace(&agent_base(state), &row.id, &exe, &state.config.data_dir, &token, Some(&core))
        .map_err(|e| format!("could not prepare the agent workspace: {e}"))?;
    if opts.kind == "gemini-cli" {
        agent::write_gemini_settings(&ws.work, &ws.wrapper).map_err(|e| format!("could not write Gemini settings: {e}"))?;
    }
    let use_stream = stream && opts.kind == "claude-code";
    let model = model_of(row);
    let args = agent::build_args(
        &opts.kind,
        &agent::ArgSpec {
            model: &model,
            max_turns: opts.max_turns,
            system: &call.system,
            stream: use_stream,
            mcp_json: &ws.mcp_json.to_string_lossy(),
            wrapper: &ws.wrapper.to_string_lossy(),
            budget_usd: call.budget,
        },
    )?;
    Ok(agent::Plan {
        kind: opts.kind.clone(),
        bin: opts.binary.clone(),
        args,
        env: agent::agent_env(&opts, &row.api_key, std::env::vars()),
        cwd: Some(ws.work),
        input: agent::prompt_for(&opts.kind, &call.system, &call.user),
        timeout: opts.timeout,
        max_bytes: agent::MAX_OUTPUT,
    })
}

fn agent_got(out: agent::AgentOut) -> Got {
    Got {
        text: out.text,
        model: out.model,
        input: (!out.estimated).then_some(out.input),
        output: (!out.estimated).then_some(out.output),
        cost: out.cost,
    }
}

async fn sampling_complete(row: &AiProviderRow, call: &Call) -> Result<Got, String> {
    let hub = crate::bridge::hub();
    let bridge = row.options["agent"]["bridge"].as_str().filter(|b| !b.is_empty()).map(str::to_string);
    if hub.live(bridge.as_deref()) == 0 {
        return Err("No MCP client with sampling is connected to Symbiote right now".into());
    }
    let job = crate::bridge::Job {
        id: crate::shield::random_hex(12),
        system: call.system.clone(),
        user: call.user.clone(),
        max_tokens: call.max_tokens.clamp(16, 32_000),
        model: Some(row.model.clone()).filter(|m| !m.is_empty()),
        bridge,
    };
    let id = job.id.clone();
    let wait = Duration::from_secs(row.options["agent"]["timeoutSec"].as_u64().unwrap_or(120).clamp(5, 300));
    let rx = hub.submit(job);
    match tokio::time::timeout(wait, rx).await {
        Ok(Ok(value)) => {
            if let Some(message) = value["error"].as_str().filter(|m| !m.is_empty()) {
                return Err(format!("MCP client refused: {message}"));
            }
            let model = value["model"].as_str().filter(|m| !m.is_empty()).map(str::to_string);
            Ok(Got { text: value["text"].as_str().unwrap_or("").to_string(), model: model.or_else(|| Some("mcp-sampling".into())), ..Got::default() })
        }
        _ => {
            hub.cancel(&id);
            Err("the MCP client did not answer in time".into())
        }
    }
}

async fn call_complete(state: &AppState, row: &AiProviderRow, call: &Call) -> Result<Got, String> {
    match kind_of(&row.provider) {
        Kind::Api => {
            let resolved = http_resolved(row)?;
            let done = symbiote_ai::complete_with(&client(state), &resolved, &prompt_of(call)).await.map_err(|e| e.to_string())?;
            Ok(Got {
                text: done.text,
                model: done.model,
                input: done.usage.map(|u| u.input),
                output: done.usage.map(|u| u.output),
                cost: None,
            })
        }
        Kind::Agent => {
            let plan = agent_plan(state, row, call, false).await?;
            agent::run(&plan).await.map(agent_got)
        }
        Kind::Sampling => sampling_complete(row, call).await,
    }
}

async fn call_stream(state: &AppState, row: &AiProviderRow, call: &Call) -> Result<BoxStream<'static, Result<Unified, String>>, String> {
    match kind_of(&row.provider) {
        Kind::Api => {
            let resolved = http_resolved(row)?;
            let pieces = symbiote_ai::open_stream(&client(state), &resolved, &prompt_of(call)).await.map_err(|e| e.to_string())?;
            Ok(pieces
                .map(|piece| match piece {
                    Ok(Piece::Text(text)) => Ok(Unified::Text(text)),
                    Ok(Piece::Done { usage, model }) => Ok(Unified::Done(Got {
                        text: String::new(),
                        model,
                        input: usage.map(|u| u.input),
                        output: usage.map(|u| u.output),
                        cost: None,
                    })),
                    Err(err) => Err(err.to_string()),
                })
                .boxed())
        }
        Kind::Agent if row.provider == "claude-code" => {
            let plan = agent_plan(state, row, call, true).await?;
            Ok(agent::stream_claude(plan)
                .map(|piece| match piece {
                    Ok(agent::AgentPiece::Text(text)) => Ok(Unified::Text(text)),
                    Ok(agent::AgentPiece::Done(out)) => Ok(Unified::Done(Got { text: String::new(), ..agent_got(out) })),
                    Err(err) => Err(err),
                })
                .boxed())
        }
        _ => {
            let Got { text, model, input, output, cost } = call_complete(state, row, call).await?;
            let done = Got { text: String::new(), model, input, output, cost };
            Ok(stream::iter(vec![Ok(Unified::Text(text)), Ok(Unified::Done(done))]).boxed())
        }
    }
}

struct Account<'a> {
    user_id: Option<&'a str>,
    system: &'a str,
    user: &'a str,
}

struct Counted {
    input: u64,
    output: u64,
    estimated: bool,
    cost: f64,
    model: String,
}

async fn account(state: &AppState, row: &AiProviderRow, acc: &Account<'_>, got: Option<&Got>, text: &str, error: Option<&str>, started: Instant) -> Counted {
    let lim = configs::limits_of(row);
    let model = got.and_then(|g| g.model.clone()).unwrap_or_else(|| model_of(row));
    let reported = got.is_some_and(|g| g.input.is_some() || g.output.is_some());
    let (input, output) = match (got, error) {
        (_, Some(_)) => (0, 0),
        (Some(g), None) if reported => (g.input.unwrap_or(0), g.output.unwrap_or(0)),
        _ => (estimate_tokens(&format!("{}{}", acc.system, acc.user)), estimate_tokens(text)),
    };
    let estimated = error.is_none() && !reported;
    let cost = limits::cost_of(&lim, &model, input, output, got.and_then(|g| g.cost));
    let record = usage::Record {
        config_id: &row.id,
        user_id: acc.user_id,
        model: &model,
        provider: &row.provider,
        input,
        output,
        estimated: error.is_some() || estimated,
        cost,
        error,
        ms: started.elapsed().as_millis() as u64,
    };
    if let Err(err) = usage::record(&state.store, &record).await {
        tracing::warn!("AI usage not recorded: {err}");
    }
    Counted { input, output, estimated, cost, model }
}

fn validate(req: &AiRequest) -> Result<(), ApiError> {
    if req.prompt.trim().is_empty() {
        return Err(ApiError::bad("prompt required"));
    }
    if req.prompt.chars().count() + req.system.as_deref().map(|s| s.chars().count()).unwrap_or(0) > MAX_PROMPT_CHARS {
        return Err(ApiError::bad("prompt is too large"));
    }
    Ok(())
}

pub(crate) struct Outcome {
    pub reply: AiReply,
    pub config_name: String,
    pub cost: f64,
    pub skipped: Value,
}

pub(crate) async fn run_complete(state: &AppState, req: &AiRequest) -> Result<Outcome, ApiError> {
    validate(req)?;
    ready(state).await;
    check_user(state, req.user_id.as_deref()).await?;
    let system = req.system.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| SOC_SYSTEM.to_string());
    let mut errors = Vec::new();
    let mut skipped = Vec::new();
    for row in chain(state, req.provider_id.as_deref()).await? {
        let wanted = wanted_tokens(&row, req);
        let gate = match gate(state, &row, wanted).await? {
            Ok(g) => g,
            Err(skip) => {
                skipped.push(skip);
                continue;
            }
        };
        engine(state).recent.hit(&row.id);
        let started = Instant::now();
        let call = Call { system: system.clone(), user: req.prompt.clone(), json: req.json, max_tokens: gate.max_tokens, temperature: temperature(&row), budget: gate.budget };
        let acc = Account { user_id: req.user_id.as_deref(), system: &system, user: &req.prompt };
        match call_complete(state, &row, &call).await {
            Ok(got) => {
                let counted = account(state, &row, &acc, Some(&got), &got.text, None, started).await;
                return Ok(Outcome {
                    reply: AiReply {
                        text: got.text,
                        provider: row.provider.clone(),
                        model: counted.model,
                        config_id: row.id.clone(),
                        input_tokens: counted.input,
                        output_tokens: counted.output,
                        estimated: counted.estimated,
                    },
                    config_name: row.name.clone(),
                    cost: counted.cost,
                    skipped: skips_json(&skipped),
                });
            }
            Err(err) => {
                account(state, &row, &acc, None, "", Some(&err), started).await;
                errors.push(format!("{}: {err}", if row.name.is_empty() { &row.provider } else { &row.name }));
            }
        }
    }
    Err(exhausted(&skipped, &errors))
}

pub async fn complete(state: &AppState, req: AiRequest) -> Result<AiReply, ApiError> {
    run_complete(state, &req).await.map(|outcome| outcome.reply)
}

pub(crate) enum StreamEvent {
    Chunk { text: String, provider: String, model: String, config_name: String },
    Done(Value),
    Fail(ApiError),
}

async fn drive(state: AppState, req: AiRequest, tx: mpsc::Sender<StreamEvent>) {
    if let Err(err) = validate(&req) {
        let _ = tx.send(StreamEvent::Fail(err)).await;
        return;
    }
    ready(&state).await;
    if let Err(err) = check_user(&state, req.user_id.as_deref()).await {
        let _ = tx.send(StreamEvent::Fail(err)).await;
        return;
    }
    let system = req.system.clone().filter(|s| !s.trim().is_empty()).unwrap_or_else(|| SOC_SYSTEM.to_string());
    let rows = match chain(&state, req.provider_id.as_deref()).await {
        Ok(rows) => rows,
        Err(err) => {
            let _ = tx.send(StreamEvent::Fail(err)).await;
            return;
        }
    };
    let mut errors = Vec::new();
    let mut skipped = Vec::new();
    for row in rows {
        let wanted = wanted_tokens(&row, &req);
        let gate = match gate(&state, &row, wanted).await {
            Ok(Ok(g)) => g,
            Ok(Err(skip)) => {
                skipped.push(skip);
                continue;
            }
            Err(err) => {
                let _ = tx.send(StreamEvent::Fail(err)).await;
                return;
            }
        };
        engine(&state).recent.hit(&row.id);
        let started = Instant::now();
        let call = Call { system: system.clone(), user: req.prompt.clone(), json: req.json, max_tokens: gate.max_tokens, temperature: temperature(&row), budget: gate.budget };
        let acc = Account { user_id: req.user_id.as_deref(), system: &system, user: &req.prompt };
        let label = if row.name.is_empty() { row.provider.clone() } else { row.name.clone() };
        let mut pieces = match call_stream(&state, &row, &call).await {
            Ok(p) => p,
            Err(err) => {
                account(&state, &row, &acc, None, "", Some(&err), started).await;
                errors.push(format!("{label}: {err}"));
                continue;
            }
        };
        let mut text = String::new();
        let mut done: Option<Got> = None;
        let mut model = model_of(&row);
        let mut failure: Option<String> = None;
        while let Some(piece) = pieces.next().await {
            match piece {
                Ok(Unified::Text(chunk)) if !chunk.is_empty() => {
                    text.push_str(&chunk);
                    let event = StreamEvent::Chunk { text: chunk, provider: row.provider.clone(), model: model.clone(), config_name: row.name.clone() };
                    if tx.send(event).await.is_err() {
                        drop(pieces);
                        account(&state, &row, &acc, None, &text, Some("the client went away"), started).await;
                        return;
                    }
                }
                Ok(Unified::Text(_)) => {}
                Ok(Unified::Done(got)) => {
                    if let Some(m) = got.model.clone() {
                        model = m;
                    }
                    done = Some(got);
                }
                Err(err) => {
                    failure = Some(err);
                    break;
                }
            }
        }
        drop(pieces);
        if let Some(err) = failure {
            account(&state, &row, &acc, None, &text, Some(&err), started).await;
            if !text.is_empty() {
                let _ = tx.send(StreamEvent::Fail(ApiError::new(StatusCode::BAD_GATEWAY, format!("{label}: {err}")).with_code("ai_failed"))).await;
                return;
            }
            errors.push(format!("{label}: {err}"));
            continue;
        }
        let mut got = done.unwrap_or_default();
        if got.model.is_none() {
            got.model = Some(model.clone());
        }
        let counted = account(&state, &row, &acc, Some(&got), &text, None, started).await;
        let mut usage_json = json!({"input": counted.input, "output": counted.output, "estimated": counted.estimated});
        if counted.cost > 0.0 {
            usage_json["costUsd"] = json!(counted.cost);
        }
        let summary = json!({
            "provider": row.provider,
            "model": counted.model,
            "configId": row.id,
            "configName": row.name,
            "usage": usage_json,
            "skipped": skips_json(&skipped),
        });
        let _ = tx.send(StreamEvent::Done(summary)).await;
        return;
    }
    let _ = tx.send(StreamEvent::Fail(exhausted(&skipped, &errors))).await;
}

pub(crate) fn events(state: AppState, req: AiRequest) -> ReceiverStream<StreamEvent> {
    let (tx, rx) = mpsc::channel(64);
    tokio::spawn(drive(state, req, tx));
    ReceiverStream::new(rx)
}

pub fn stream(state: AppState, req: AiRequest) -> impl Stream<Item = Result<String, ApiError>> + Send + 'static {
    events(state, req).filter_map(|event| async move {
        match event {
            StreamEvent::Chunk { text, .. } => Some(Ok(text)),
            StreamEvent::Done(_) => None,
            StreamEvent::Fail(err) => Some(Err(err)),
        }
    })
}

pub fn routes() -> Router<AppState> {
    routes::routes()
}

pub async fn investigate(state: &AppState, user: &symbiote_store::User, event_id: &str) -> Result<symbiote_mcp::InvestigationOut, ApiError> {
    let (system, prompt) = symbiote_mcp::investigation_input(&state.store, user, event_id).await?;
    let reply = complete(
        state,
        AiRequest {
            system: Some(system.to_string()),
            prompt,
            max_tokens: Some(symbiote_ai::max_tokens()),
            json: false,
            provider_id: None,
            user_id: Some(user.id.clone()),
        },
    )
    .await?;
    let text = reply.text.trim();
    if text.is_empty() {
        return Err(ApiError::new(StatusCode::BAD_GATEWAY, "provider returned an empty reply"));
    }
    Ok(symbiote_mcp::save_investigation(&state.store, user, event_id, text, &reply.provider, &reply.model).await?)
}

pub async fn summary(state: &AppState) -> Value {
    ready(state).await;
    let rows = match state.store.list_ai_providers().await {
        Ok(rows) => rows,
        Err(err) => return json!({"configured": false, "error": err.to_string()}),
    };
    let enabled: Vec<&AiProviderRow> = rows.iter().filter(|r| r.enabled).collect();
    let default = enabled.iter().find(|r| r.is_default).or_else(|| enabled.iter().min_by_key(|r| r.priority)).copied();
    let mut total_today = 0;
    for row in &rows {
        if let Ok((snap, _)) = usage::snapshot(&state.store, &row.id).await {
            total_today += snap.today.tokens();
        }
    }
    let mine = default.or_else(|| rows.first());
    let usage_json = match mine {
        Some(row) => match usage::snapshot(&state.store, &row.id).await {
            Ok((snap, _)) => {
                let lim = configs::limits_of(row);
                let verdict = limits::evaluate(&lim, &model_of(row), &snap, None, engine(state).recent.count(&row.id));
                let history: Vec<Value> = usage::history(&state.store, &row.id, 14)
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|h| {
                        let tokens = h["input"].as_u64().unwrap_or(0) + h["output"].as_u64().unwrap_or(0);
                        json!({"day": h["day"], "tokens": tokens, "requests": h["requests"]})
                    })
                    .collect();
                json!({
                    "name": row.name,
                    "model": row.model,
                    "todayTokens": snap.today.tokens(),
                    "todayRequests": snap.today.requests,
                    "todayCost": snap.today.cost,
                    "monthTokens": snap.month.tokens(),
                    "dailyTokens": lim.daily_tokens,
                    "monthlyTokens": lim.monthly_tokens,
                    "requestsPerMinute": lim.requests_per_minute,
                    "blocked": verdict.reason,
                    "history": history,
                })
            }
            Err(_) => Value::Null,
        },
        None => Value::Null,
    };
    json!({
        "configured": rows.iter().any(|r| r.enabled && configs::usable(r)),
        "providers": enabled.len(),
        "provider": default.map(|d| json!({"id": d.id, "name": d.name, "provider": d.provider, "model": d.model})),
        "usage": usage_json,
        "totalTodayTokens": total_today,
    })
}
