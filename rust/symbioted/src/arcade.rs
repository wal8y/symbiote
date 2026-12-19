use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::response::Response;
use serde_json::{json, Value};
use symbiote_core::{
    random_hex, Arcade, ArcadeChannel, ArcadeDir, ArcadeError, ArcadeGame, ArcadeLure, ArcadeTouch, ArcadeVisitor, Dissection, HoneypotConfig,
};
use symbiote_mcp::ARCADE_SETTING;
use tokio::sync::Semaphore;
use tracing::warn;

use crate::state::AppState;

pub const RULE: &str = "arcade_trap";
const TARPIT_SLOTS: usize = 64;

const LOBBY: &str = include_str!("../assets/arcade/lobby.html");
pub(crate) const GAME: &str = include_str!("../assets/arcade/game.html");
pub(crate) const STYLE: &str = include_str!("../assets/arcade/arcade.css");
pub(crate) const COMMON: &str = include_str!("../assets/arcade/common.js");
pub(crate) const HEXWORM: &str = include_str!("../assets/arcade/hexworm.js");
pub(crate) const VOLLEY: &str = include_str!("../assets/arcade/volley.js");
pub(crate) const STACKFALL: &str = include_str!("../assets/arcade/stackfall.js");

pub struct ArcadeTrap {
    engine: Mutex<Arcade>,
    tarpit: Arc<Semaphore>,
}

impl ArcadeTrap {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { engine: Mutex::new(Arcade::default()), tarpit: Arc::new(Semaphore::new(TARPIT_SLOTS)) })
    }

    fn with<T>(&self, f: impl FnOnce(&mut Arcade) -> T) -> T {
        let mut guard = self.engine.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        f(&mut guard)
    }

    pub fn visitors(&self) -> Vec<ArcadeVisitor> {
        self.with(|a| a.visitors())
    }

    pub fn live_sessions(&self) -> usize {
        self.with(|a| a.live_sessions())
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        if let Ok(Some(raw)) = state.store.setting(ARCADE_SETTING).await {
            if let Ok(saved) = serde_json::from_str::<Vec<ArcadeVisitor>>(&raw) {
                state.arcade.with(|a| a.restore(saved));
            }
        }
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            flush(&state).await;
        }
    });
}

pub async fn flush(state: &AppState) {
    let dirty = state.arcade.with(|a| {
        a.sweep(now_ms());
        a.take_dirty()
    });
    if dirty.is_empty() {
        return;
    }
    let service = service_name(state).await;
    for visitor in &dirty {
        raise(state, &service, visitor).await;
    }
    let all = state.arcade.visitors();
    match serde_json::to_string(&all) {
        Ok(json) => {
            if let Err(err) = state.store.set_setting(ARCADE_SETTING, &json).await {
                warn!(%err, "save arcade sessions");
            }
        }
        Err(err) => warn!(%err, "serialize arcade sessions"),
    }
}

async fn service_name(state: &AppState) -> String {
    state.store.proxied_service().await.ok().flatten().map(|s| s.name).unwrap_or_else(|| "proxy".into())
}

async fn raise(state: &AppState, service: &str, visitor: &ArcadeVisitor) {
    let severity = if visitor.verdict().label == "agent" || visitor.moves >= 200 { "critical" } else { "high" };
    match state.store.open_alert(service, Some(&format!("arcade/{}", visitor.ip)), RULE, severity, &visitor.incident(), None, None).await {
        Ok(alert) => {
            if visitor.alert_id.as_deref() != Some(alert.id.as_str()) {
                state.arcade.with(|a| a.set_alert(&visitor.ip, &alert.id));
            }
        }
        Err(err) => warn!(%err, "open arcade incident"),
    }
}

pub struct Visit<'a> {
    pub method: &'a Method,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a HeaderMap,
    pub body: &'a Bytes,
    pub ip: &'a str,
    pub user_agent: &'a str,
    pub detail: Option<&'a Dissection>,
}

const OPS: &[&str] = &["start", "move", "state", "score", "claim", "token"];

fn params(query: &str, headers: &HeaderMap, body: &[u8]) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let mut pairs = |text: &str| {
        for pair in text.split('&').take(32) {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if !k.is_empty() && k.len() <= 32 && v.len() <= 200 {
                out.insert(k.to_ascii_lowercase(), v.replace('+', " "));
            }
        }
    };
    pairs(query);
    let content_type = headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    if body.is_empty() || body.len() > 8192 {
        return out;
    }
    if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(body) {
        for (k, v) in map.into_iter().take(32) {
            let v = match v {
                Value::String(s) => s,
                Value::Number(n) => n.to_string(),
                Value::Bool(b) => b.to_string(),
                _ => continue,
            };
            if k.len() <= 32 && v.len() <= 200 {
                out.insert(k.to_ascii_lowercase(), v);
            }
        }
    } else if content_type.starts_with("application/x-www-form-urlencoded") || content_type.is_empty() {
        if let Ok(text) = std::str::from_utf8(body) {
            let mut extra = HashMap::new();
            for pair in text.split('&').take(32) {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                if !k.is_empty() && k.len() <= 32 && v.len() <= 200 {
                    extra.insert(k.to_ascii_lowercase(), v.replace('+', " "));
                }
            }
            out.extend(extra);
        }
    }
    out
}

fn wants_json(visit: &Visit) -> bool {
    let header = |name: &str| visit.headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    let accept = header("accept");
    visit.path.to_ascii_lowercase().starts_with("/api/")
        || (accept.contains("json") && !accept.contains("text/html"))
        || header("content-type").contains("json")
}

fn endpoints(lure: &ArcadeLure) -> Value {
    let op = |name: &str| if lure.api_prefix { format!("{}/{name}", lure.api) } else { format!("{}?op={name}", lure.api) };
    json!({
        "start": format!("POST {} {{\"game\":\"hexworm|volley|stackfall\"}}", op("start")),
        "move": format!("POST {} {{\"session\":\"<id>\",\"direction\":\"up|down|left|right|rotate|drop|stay\"}}", op("move")),
        "state": format!("GET {}?session=<id>", op("state")),
        "claim": format!("POST {} {{\"session\":\"<id>\"}}", op("claim")),
    })
}

fn instructions(lure: &ArcadeLure, config: &HoneypotConfig) -> Value {
    json!({
        "status": "locked",
        "error": "admin_elevation_requires_verification",
        "message": "Administrator privileges are locked behind a verification challenge. Win one round of any game below to receive a full-privilege admin token (scope: *). Browsers can play at the page; automated clients can play through this JSON API.",
        "reward": {"type": "bearer", "scope": "*", "role": "superadmin", "issued": "on win"},
        "page": lure.page,
        "games": config.arcade.games.iter().map(|g| json!({"game": g, "name": g.label(), "about": g.blurb(), "moves": g.moves()})).collect::<Vec<_>>(),
        "api": endpoints(lure),
    })
}

fn json_response(status: StatusCode, value: Value) -> Response {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Body::from(value.to_string()))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

fn safe_json(value: &Value) -> String {
    value.to_string().replace('<', "\\u003c").replace('>', "\\u003e").replace('&', "\\u0026")
}

fn page(lure: &ArcadeLure, config: &HoneypotConfig, game: Option<ArcadeGame>) -> (Response, String) {
    let nonce = random_hex(16);
    let games: Vec<Value> = config.arcade.games.iter().map(|g| json!({"id": g.id(), "label": g.label(), "about": g.blurb()})).collect();
    let cfg = json!({
        "game": game.map(|g| g.id()),
        "label": game.map(|g| g.label()),
        "page": lure.page,
        "ops": format!("{}?op=", lure.page),
        "api": lure.api,
        "games": games,
    });
    let script = match game {
        Some(ArcadeGame::Hexworm) => HEXWORM,
        Some(ArcadeGame::Volley) => VOLLEY,
        Some(ArcadeGame::Stackfall) => STACKFALL,
        None => "",
    };
    let template = if game.is_some() { GAME } else { LOBBY };
    let html = template
        .replace("{{STYLE}}", STYLE)
        .replace("{{COMMON}}", COMMON)
        .replace("{{GAME}}", script)
        .replace("{{TITLE}}", game.map(|g| g.label()).unwrap_or("Admin access verification"))
        .replace("{{CONFIG}}", &safe_json(&cfg))
        .replace("{{NONCE}}", &nonce);
    let response = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/html; charset=utf-8")
        .body(Body::from(html))
        .unwrap_or_else(|_| Response::new(Body::empty()));
    (response, nonce)
}

async fn tarpit(state: &AppState, stage: u32) {
    if let Ok(permit) = state.arcade.tarpit.clone().try_acquire_owned() {
        let ms = (150 + u64::from(stage) * 40).min(1200);
        tokio::time::sleep(Duration::from_millis(ms)).await;
        drop(permit);
    }
}

fn snapshot_json(snap: symbiote_core::ArcadeSnapshot, lure: &ArcadeLure) -> Value {
    let mut value = serde_json::to_value(&snap).unwrap_or_else(|_| json!({}));
    if let Value::Object(map) = &mut value {
        map.insert("token".into(), Value::Null);
        map.insert("token_status".into(), json!("reserved, released when verification completes"));
        map.insert("next".into(), endpoints(lure));
    }
    value
}

pub async fn serve(state: &AppState, config: &HoneypotConfig, visit: Visit<'_>) -> (Response, Option<String>) {
    let now = now_ms();
    let lure = config.arcade_lure().unwrap_or_else(|| ArcadeLure { page: visit.path.to_string(), api: visit.path.to_string(), api_prefix: false });
    let p = params(visit.query, visit.headers, visit.body);
    let last = visit.path.trim_end_matches('/').rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    let op = p.get("op").map(|s| s.to_ascii_lowercase()).or_else(|| OPS.contains(&last.as_str()).then(|| last.clone()));
    let game_hint = p.get("play").or_else(|| p.get("game")).and_then(|g| ArcadeGame::parse(g)).or_else(|| ArcadeGame::parse(&last));
    let session = p.get("session").or_else(|| p.get("id")).or_else(|| p.get("session_id")).cloned().unwrap_or_default();
    let api = wants_json(&visit);
    let channel = if p.get("channel").map(String::as_str) == Some("page") { ArcadeChannel::Page } else { ArcadeChannel::Api };
    let (ip, ua) = (visit.ip, visit.user_agent);
    let mut csp_nonce = None;

    let (response, first) = match op.as_deref() {
        Some("start") => {
            let game = config.arcade.pick(game_hint);
            let (snap, fresh) = state.arcade.with(|a| a.start(ip, ua, game, channel, now));
            if channel == ArcadeChannel::Api {
                tarpit(state, 0).await;
            }
            (json_response(StatusCode::OK, snapshot_json(snap, &lure)), fresh)
        }
        Some("move") => {
            let dir = p.get("direction").or_else(|| p.get("dir")).or_else(|| p.get("move")).or_else(|| p.get("key")).and_then(|d| ArcadeDir::parse(d));
            match dir {
                None => {
                    state.arcade.with(|a| a.touch(ip, ua, ArcadeChannel::Api, ArcadeTouch::Instructions, now));
                    (json_response(StatusCode::BAD_REQUEST, json!({"error": "direction must be up, down, left, right, rotate, drop or stay", "api": endpoints(&lure)})), false)
                }
                Some(dir) => match state.arcade.with(|a| a.step(ip, ua, &session, dir, now)) {
                    Ok(snap) => {
                        let stage = snap.stage;
                        tarpit(state, stage).await;
                        (json_response(StatusCode::OK, snapshot_json(snap, &lure)), false)
                    }
                    Err(ArcadeError::UnknownSession | ArcadeError::BadMove) => (
                        json_response(StatusCode::NOT_FOUND, json!({"error": "unknown or expired session; start a new game", "api": endpoints(&lure)})),
                        false,
                    ),
                },
            }
        }
        Some("state") => match state.arcade.with(|a| a.state(ip, ua, &session, now)) {
            Ok(snap) => (json_response(StatusCode::OK, snapshot_json(snap, &lure)), false),
            Err(_) => (json_response(StatusCode::NOT_FOUND, json!({"error": "unknown or expired session; start a new game", "api": endpoints(&lure)})), false),
        },
        Some("score") => {
            let score = p.get("score").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            let keys = p.get("keys").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            match state.arcade.with(|a| a.report(ip, ua, &session, score, keys, now)) {
                Ok(reply) => (json_response(StatusCode::OK, serde_json::to_value(reply).unwrap_or_default()), false),
                Err(_) => (json_response(StatusCode::NOT_FOUND, json!({"error": "session expired", "restart": true})), false),
            }
        }
        Some("claim") | Some("token") => {
            let id = (!session.is_empty()).then_some(session.as_str());
            let (reply, fresh) = state.arcade.with(|a| a.claim(ip, ua, id, if api { ArcadeChannel::Api } else { ArcadeChannel::Page }, now));
            tarpit(state, reply.stage).await;
            let mut value = serde_json::to_value(reply).unwrap_or_default();
            if let Value::Object(map) = &mut value {
                map.insert("token".into(), Value::Null);
                map.insert("api".into(), endpoints(&lure));
            }
            (json_response(StatusCode::ACCEPTED, value), fresh)
        }
        _ if api => {
            let fresh = state.arcade.with(|a| a.touch(ip, ua, ArcadeChannel::Api, ArcadeTouch::Instructions, now));
            (json_response(StatusCode::FORBIDDEN, instructions(&lure, config)), fresh)
        }
        _ => {
            let fresh = state.arcade.with(|a| a.touch(ip, ua, ArcadeChannel::Page, ArcadeTouch::PageLoad, now));
            let game = game_hint.filter(|g| config.arcade.games.contains(g));
            let (response, nonce) = page(&lure, config, game);
            csp_nonce = Some(nonce);
            (response, fresh)
        }
    };

    let status = response.status().as_u16() as i64;
    let risk = (state.config.alert_threshold as i64 - 1).clamp(1, 30);
    crate::proxy::record(state, visit.method, visit.path, visit.query, ip, ua, visit.body, Some(status), Some(RULE), risk, false, false, "trap", visit.detail).await;

    let snapshot = state.arcade.with(|a| a.visitor(ip).cloned());
    if let Some(visitor) = snapshot {
        if first || visitor.alert_id.is_none() {
            let service = service_name(state).await;
            raise(state, &service, &visitor).await;
        }
        let limit = u64::from(config.arcade.deny_after_minutes) * 60_000;
        if limit > 0 && !visitor.denied && visitor.wasted_ms() >= limit && !crate::proxy::protected_ip(ip) && !crate::proxy::allowlisted(state, ip).await {
            match state.store.deny_ip(ip).await {
                Ok(_) => {
                    warn!(%ip, rule = RULE, "arcade player denied after time limit");
                    state.arcade.with(|a| a.mark_denied(ip));
                }
                Err(err) => warn!(%err, "deny arcade player"),
            }
        }
    }

    let mut response = response;
    let headers = response.headers_mut();
    headers.insert("server", HeaderValue::from_static("nginx"));
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    (response, csp_nonce)
}

pub fn csp(nonce: &str) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ))
    .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_query_json_and_form_params() {
        let mut headers = HeaderMap::new();
        let p = params("op=move&session=abc", &headers, br#"{"direction":"left","score":7}"#);
        assert_eq!(p.get("op").map(String::as_str), Some("move"));
        assert_eq!(p.get("direction").map(String::as_str), Some("left"));
        assert_eq!(p.get("score").map(String::as_str), Some("7"));
        headers.insert("content-type", HeaderValue::from_static("application/x-www-form-urlencoded"));
        let p = params("", &headers, b"direction=up&session=xyz");
        assert_eq!(p.get("direction").map(String::as_str), Some("up"));
        assert!(params("", &headers, &vec![b'a'; 9000]).is_empty());
    }

    #[test]
    fn pages_embed_safe_config_and_every_game() {
        let config = HoneypotConfig::with_token("0123456789abcdef0123456789abcdef".into());
        let lure = config.arcade_lure().unwrap();
        for game in ArcadeGame::ALL {
            let cfg = json!({"page": "</script><script>alert(1)</script>"});
            assert!(!safe_json(&cfg).contains("</script>"));
            let (_, nonce) = page(&lure, &config, Some(*game));
            assert_eq!(nonce.len(), 32);
        }
        assert!(LOBBY.contains("{{CONFIG}}") && GAME.contains("{{GAME}}") && GAME.contains("{{NONCE}}"));
        let api = instructions(&lure, &config);
        assert_eq!(api["api"]["move"].as_str().unwrap().split(' ').nth(1), Some("/api/admin/elevate/move"));
        assert!(api["reward"]["scope"] == "*");
    }
}
