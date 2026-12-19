use std::collections::{HashMap, VecDeque};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use symbiote_mcp::ActionError;
use symbiote_store::{require, Capability, StoreError};
use tokio::sync::{oneshot, Notify};

use crate::http::{caller, AppError};
use crate::state::AppState;

const POLL_SECS: u64 = 25;
const LIVE_SECS: u64 = 60;
const FORGET_SECS: u64 = 600;
const MAX_PROMPT: usize = 400_000;
const MAX_WAIT_MS: u64 = 300_000;
pub(crate) const AGENT_DOMAIN: &str = "agents.symbiote.local";

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/agent-bridge", get(list))
        .route("/api/agent-bridge/next", get(next))
        .route("/api/agent-bridge/jobs", post(submit))
        .route("/api/agent-bridge/bye", post(bye))
        .route("/api/agent-bridge/{id}/result", post(result))
        .route("/api/agent-identity", post(identity))
        .route("/api/agent-identity/{slug}", delete(retire))
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Job {
    pub id: String,
    pub system: String,
    pub user: String,
    pub max_tokens: u32,
    pub model: Option<String>,
    #[serde(skip)]
    pub bridge: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BridgeOut {
    pub id: String,
    pub client: String,
    pub user: String,
    pub since: String,
    pub last_seen: String,
    pub connected: bool,
    pub busy: bool,
    pub jobs: u64,
}

struct Bridge {
    client: String,
    user_id: String,
    user_email: String,
    since: DateTime<Utc>,
    seen: Instant,
    seen_at: DateTime<Utc>,
    busy: bool,
    jobs: u64,
}

struct Waiter {
    tx: oneshot::Sender<Value>,
    assigned: Option<(String, String)>,
}

#[derive(Default)]
struct Inner {
    bridges: HashMap<String, Bridge>,
    queue: VecDeque<Job>,
    waiting: HashMap<String, Waiter>,
}

#[derive(Default)]
pub struct Hub {
    inner: Mutex<Inner>,
    notify: Notify,
}

static HUB: LazyLock<Hub> = LazyLock::new(Hub::default);

pub(crate) fn hub() -> &'static Hub {
    &HUB
}

impl Hub {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn touch(&self, id: &str, client: &str, user_id: &str, user_email: &str) -> bool {
        let mut inner = self.lock();
        let now = Utc::now();
        if let Some(bridge) = inner.bridges.get_mut(id) {
            if bridge.user_id != user_id {
                return false;
            }
            bridge.seen = Instant::now();
            bridge.seen_at = now;
            if !client.is_empty() {
                bridge.client = client.to_string();
            }
            return true;
        }
        inner.bridges.insert(
            id.to_string(),
            Bridge {
                client: if client.is_empty() { "MCP client".into() } else { client.to_string() },
                user_id: user_id.to_string(),
                user_email: user_email.to_string(),
                since: now,
                seen: Instant::now(),
                seen_at: now,
                busy: false,
                jobs: 0,
            },
        );
        true
    }

    pub fn take(&self, bridge_id: &str, user_id: &str) -> Option<Job> {
        let mut inner = self.lock();
        let position = inner
            .queue
            .iter()
            .position(|job| job.bridge.as_deref().is_none_or(|wanted| wanted == bridge_id))?;
        let job = inner.queue.remove(position)?;
        if let Some(waiter) = inner.waiting.get_mut(&job.id) {
            waiter.assigned = Some((bridge_id.to_string(), user_id.to_string()));
        }
        if let Some(bridge) = inner.bridges.get_mut(bridge_id) {
            bridge.busy = true;
            bridge.jobs += 1;
        }
        Some(job)
    }

    pub fn submit(&self, job: Job) -> oneshot::Receiver<Value> {
        let (tx, rx) = oneshot::channel();
        {
            let mut inner = self.lock();
            inner.waiting.insert(job.id.clone(), Waiter { tx, assigned: None });
            inner.queue.push_back(job);
        }
        self.notify.notify_waiters();
        rx
    }

    pub fn cancel(&self, job_id: &str) {
        let mut inner = self.lock();
        inner.queue.retain(|job| job.id != job_id);
        if let Some(waiter) = inner.waiting.remove(job_id) {
            if let Some((bridge_id, _)) = waiter.assigned {
                if let Some(bridge) = inner.bridges.get_mut(&bridge_id) {
                    bridge.busy = false;
                }
            }
        }
    }

    pub fn finish(&self, job_id: &str, bridge_id: &str, user_id: &str, mut value: Value) -> Result<(), &'static str> {
        let mut inner = self.lock();
        let matches = inner
            .waiting
            .get(job_id)
            .and_then(|waiter| waiter.assigned.as_ref())
            .is_some_and(|(bridge, user)| bridge == bridge_id && user == user_id);
        if !matches {
            return Err("no such job for this bridge");
        }
        let waiter = inner.waiting.remove(job_id).ok_or("no such job for this bridge")?;
        if let Some(bridge) = inner.bridges.get_mut(bridge_id) {
            bridge.busy = false;
            value["client"] = json!(bridge.client);
            value["bridge"] = json!(bridge_id);
        }
        let _ = waiter.tx.send(value);
        Ok(())
    }

    pub fn live(&self, wanted: Option<&str>) -> usize {
        let inner = self.lock();
        inner
            .bridges
            .iter()
            .filter(|(id, bridge)| wanted.is_none_or(|w| w == id.as_str()) && bridge.seen.elapsed() < Duration::from_secs(LIVE_SECS))
            .count()
    }

    pub fn list(&self) -> Vec<BridgeOut> {
        let mut inner = self.lock();
        inner.bridges.retain(|_, bridge| bridge.seen.elapsed() < Duration::from_secs(FORGET_SECS));
        let mut out: Vec<BridgeOut> = inner
            .bridges
            .iter()
            .map(|(id, bridge)| BridgeOut {
                id: id.clone(),
                client: bridge.client.clone(),
                user: bridge.user_email.clone(),
                since: bridge.since.to_rfc3339(),
                last_seen: bridge.seen_at.to_rfc3339(),
                connected: bridge.seen.elapsed() < Duration::from_secs(LIVE_SECS),
                busy: bridge.busy,
                jobs: bridge.jobs,
            })
            .collect();
        out.sort_by(|a, b| b.since.cmp(&a.since));
        out
    }

    pub fn bye(&self, bridge_id: &str, user_id: &str) -> bool {
        let mut inner = self.lock();
        if inner.bridges.get(bridge_id).is_some_and(|bridge| bridge.user_id == user_id) {
            inner.bridges.remove(bridge_id);
            return true;
        }
        false
    }

    pub fn queued(&self) -> usize {
        self.lock().queue.len()
    }
}

fn valid_bridge_id(id: &str) -> bool {
    (8..=64).contains(&id.len()) && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

fn clean_label(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(80).collect::<String>().trim().to_string()
}

async fn list(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ReadMonitor)?;
    Ok(Json(json!({"bridges": HUB.list(), "queued": HUB.queued()})))
}

#[derive(Deserialize)]
struct NextQuery {
    bridge: String,
    #[serde(default)]
    client: String,
    wait: Option<u64>,
}

async fn next(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<NextQuery>) -> Result<Response, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::UseMcp)?;
    if !valid_bridge_id(&q.bridge) {
        return Err(AppError::bad("bridge must be 8 to 64 letters, digits or dashes"));
    }
    let client = clean_label(&q.client);
    if !HUB.touch(&q.bridge, &client, &user.id, &user.email) {
        return Err(AppError::Action(ActionError::Forbidden));
    }
    let deadline = Instant::now() + Duration::from_secs(q.wait.unwrap_or(POLL_SECS).min(POLL_SECS));
    loop {
        let notified = HUB.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Some(job) = HUB.take(&q.bridge, &user.id) {
            return Ok(Json(job).into_response());
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            HUB.touch(&q.bridge, &client, &user.id, &user.email);
            return Ok(StatusCode::NO_CONTENT.into_response());
        }
        let _ = tokio::time::timeout(left, notified).await;
    }
}

#[derive(Deserialize)]
struct JobBody {
    #[serde(default)]
    system: String,
    user: String,
    max_tokens: Option<u32>,
    model: Option<String>,
    bridge: Option<String>,
    timeout_ms: Option<u64>,
}

async fn submit(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<JobBody>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ManageAi)?;
    if body.user.trim().is_empty() {
        return Err(AppError::bad("user prompt is required"));
    }
    if body.user.len() + body.system.len() > MAX_PROMPT {
        return Err(AppError::bad("prompt is too large"));
    }
    let bridge = body.bridge.filter(|id| !id.is_empty());
    if HUB.live(bridge.as_deref()) == 0 {
        return Err(AppError::Action(ActionError::Conflict(
            "no MCP client with sampling is connected to Symbiote".into(),
        )));
    }
    let job = Job {
        id: crate::shield::random_hex(12),
        system: body.system,
        user: body.user,
        max_tokens: body.max_tokens.unwrap_or(1024).clamp(16, 32_000),
        model: body.model.filter(|m| !m.trim().is_empty()),
        bridge,
    };
    let id = job.id.clone();
    let rx = HUB.submit(job);
    let wait = Duration::from_millis(body.timeout_ms.unwrap_or(120_000).clamp(1_000, MAX_WAIT_MS));
    match tokio::time::timeout(wait, rx).await {
        Ok(Ok(value)) => {
            if let Some(message) = value.get("error").and_then(Value::as_str).filter(|m| !m.is_empty()) {
                return Err(AppError::Action(ActionError::Failed(format!("MCP client refused: {message}"))));
            }
            Ok(Json(value))
        }
        _ => {
            HUB.cancel(&id);
            Err(AppError::Action(ActionError::Failed("the MCP client did not answer in time".into())))
        }
    }
}

#[derive(Deserialize)]
struct ResultBody {
    bridge: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    model: String,
    #[serde(default)]
    stop_reason: String,
    #[serde(default)]
    error: String,
}

async fn result(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<ResultBody>,
) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::UseMcp)?;
    let value = json!({
        "text": body.text,
        "model": clean_label(&body.model),
        "stop_reason": clean_label(&body.stop_reason),
        "error": body.error.chars().take(500).collect::<String>(),
    });
    HUB.finish(&id, &body.bridge, &user.id, value)
        .map_err(|message| AppError::Action(ActionError::NotFound(message.into())))?;
    Ok(Json(json!({"ok": true})))
}

#[derive(Deserialize)]
struct ByeBody {
    bridge: String,
}

async fn bye(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<ByeBody>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(Json(json!({"removed": HUB.bye(&body.bridge, &user.id)})))
}

const AGENT_CAPS: [Capability; 5] = [
    Capability::ReadMonitor,
    Capability::Investigate,
    Capability::Scan,
    Capability::AttachService,
    Capability::ApprovePatch,
];

pub fn agent_slug(name: &str) -> Option<String> {
    let slug: String = name
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let slug = slug.split('-').filter(|part| !part.is_empty()).collect::<Vec<_>>().join("-");
    let slug: String = slug.chars().take(40).collect();
    (!slug.is_empty()).then_some(slug)
}

pub fn agent_caps(asked: &[Capability]) -> Vec<Capability> {
    let mut caps: Vec<Capability> = AGENT_CAPS.iter().copied().filter(|cap| asked.contains(cap)).collect();
    if caps.is_empty() {
        caps.push(Capability::ReadMonitor);
    }
    caps.push(Capability::UseMcp);
    caps
}

#[derive(Deserialize)]
struct IdentityBody {
    name: String,
    #[serde(default)]
    capabilities: Vec<Capability>,
    #[serde(default)]
    rotate: bool,
}

async fn identity(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<IdentityBody>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ManageUsers)?;
    let slug = agent_slug(&body.name).ok_or_else(|| AppError::bad("name needs at least one letter or digit"))?;
    let email = format!("agent-{slug}@{AGENT_DOMAIN}");
    let caps = agent_caps(&body.capabilities);
    let (agent, fresh) = match state.store.get_user_by_email(&email).await {
        Ok(_) => {
            let _ = state.store.set_active(&email, true).await?;
            (state.store.set_capabilities(&email, &caps).await?, false)
        }
        Err(StoreError::NotFound) => {
            let password = crate::shield::random_hex(32);
            (state.store.create_user(&email, &format!("Agent {slug}"), &password, &caps).await?, true)
        }
        Err(err) => return Err(err.into()),
    };
    let token = if fresh || body.rotate {
        Some(state.store.rotate_mcp_token(&agent.id).await?)
    } else {
        None
    };
    Ok(Json(json!({
        "email": agent.email,
        "capabilities": agent.capabilities,
        "token": token,
    })))
}

async fn retire(State(state): State<AppState>, headers: HeaderMap, Path(slug): Path<String>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ManageUsers)?;
    let slug = agent_slug(&slug).ok_or_else(|| AppError::bad("bad agent name"))?;
    let email = format!("agent-{slug}@{AGENT_DOMAIN}");
    match state.store.set_active(&email, false).await {
        Ok(_) | Err(StoreError::NotFound) => Ok(Json(json!({"email": email, "active": false}))),
        Err(err) => Err(err.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(id: &str, bridge: Option<&str>) -> Job {
        Job {
            id: id.into(),
            system: String::new(),
            user: "hi".into(),
            max_tokens: 64,
            model: None,
            bridge: bridge.map(str::to_string),
        }
    }

    #[tokio::test]
    async fn a_job_reaches_the_bridge_and_its_answer_returns() {
        let hub = Hub::default();
        assert!(hub.touch("bridge-0001", "Test client", "u1", "a@x.io"));
        assert_eq!(hub.live(None), 1);
        let rx = hub.submit(job("j1", None));
        let taken = hub.take("bridge-0001", "u1").unwrap();
        assert_eq!(taken.id, "j1");
        assert!(hub.list()[0].busy);
        assert!(hub.finish("j1", "bridge-0001", "intruder", json!({"text": "no"})).is_err());
        hub.finish("j1", "bridge-0001", "u1", json!({"text": "ok"})).unwrap();
        let value = rx.await.unwrap();
        assert_eq!(value["text"], "ok");
        assert_eq!(value["client"], "Test client");
        assert!(!hub.list()[0].busy);
        assert_eq!(hub.list()[0].jobs, 1);
    }

    #[test]
    fn targeted_jobs_wait_for_their_bridge() {
        let hub = Hub::default();
        hub.touch("bridge-aaaa", "A", "u1", "a@x.io");
        hub.touch("bridge-bbbb", "B", "u2", "b@x.io");
        let _rx = hub.submit(job("j2", Some("bridge-bbbb")));
        assert!(hub.take("bridge-aaaa", "u1").is_none());
        assert_eq!(hub.take("bridge-bbbb", "u2").unwrap().id, "j2");
        assert_eq!(hub.live(Some("bridge-bbbb")), 1);
        assert_eq!(hub.live(Some("bridge-cccc")), 0);
    }

    #[test]
    fn another_user_cannot_hijack_a_bridge_id() {
        let hub = Hub::default();
        assert!(hub.touch("bridge-aaaa", "A", "u1", "a@x.io"));
        assert!(!hub.touch("bridge-aaaa", "evil", "u2", "e@x.io"));
        assert!(!hub.bye("bridge-aaaa", "u2"));
        assert!(hub.bye("bridge-aaaa", "u1"));
        assert_eq!(hub.live(None), 0);
    }

    #[test]
    fn cancel_drops_a_queued_job() {
        let hub = Hub::default();
        let _rx = hub.submit(job("j3", None));
        assert_eq!(hub.queued(), 1);
        hub.cancel("j3");
        assert_eq!(hub.queued(), 0);
    }

    #[test]
    fn agents_never_get_admin_capabilities() {
        let caps = agent_caps(&[Capability::ManageUsers, Capability::ManageAi, Capability::Investigate]);
        assert!(!caps.contains(&Capability::ManageUsers));
        assert!(!caps.contains(&Capability::ManageAi));
        assert!(caps.contains(&Capability::Investigate));
        assert!(caps.contains(&Capability::UseMcp));
        assert_eq!(agent_caps(&[]), vec![Capability::ReadMonitor, Capability::UseMcp]);
        assert_eq!(agent_slug(" Claude Code #1 ").as_deref(), Some("claude-code-1"));
        assert_eq!(agent_slug("!!!"), None);
        assert!(valid_bridge_id("0123abcd-ef"));
        assert!(!valid_bridge_id("short"));
    }
}
