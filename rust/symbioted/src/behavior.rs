use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use serde_json::{json, Value};
use symbiote_behavior::dna::{self, ClientHeaders, GeoHint};
use symbiote_behavior::{is_signature, Activity, Book, Engine, Level, Outcome, Place, Profile, Settings, Signal};
use symbiote_store::{NewBehaviorEvent, SavedProfile};
use tokio::sync::{OnceCell, Semaphore};
use tracing::warn;

use crate::bus::topics;
use crate::state::AppState;

const EVENT_WINDOW_MS: i64 = 30_000;
const ALERT_WINDOW_MS: i64 = 10 * 60 * 1000;
const GATE_CAP: usize = 20_000;
const IN_FLIGHT: usize = 256;
const FLUSH_BATCH: usize = 200;

fn env_num(name: &str) -> Option<i64> {
    std::env::var(name).ok().and_then(|v| v.trim().parse::<i64>().ok())
}

static BLOCK: LazyLock<Option<u32>> = LazyLock::new(|| {
    let on = std::env::var("SYMBIOTE_BEHAVIOR_BLOCK").map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")).unwrap_or(false);
    on.then(|| env_num("BLOCK_RISK_THRESHOLD").filter(|v| (1..=100).contains(v)).unwrap_or(70) as u32)
});

static USER_HEADER: LazyLock<Option<String>> = LazyLock::new(|| {
    std::env::var("SYMBIOTE_BEHAVIOR_USER_HEADER").ok().map(|v| v.trim().to_ascii_lowercase()).filter(|v| !v.is_empty())
});

#[derive(Default)]
struct Gate {
    seen: HashMap<String, i64>,
}

impl Gate {
    fn allow(&mut self, key: String, now: i64, window: i64) -> bool {
        if self.seen.get(&key).is_some_and(|at| now - at < window) {
            return false;
        }
        if self.seen.len() >= GATE_CAP {
            self.seen.retain(|_, at| now - *at < ALERT_WINDOW_MS);
            if self.seen.len() >= GATE_CAP {
                self.seen.clear();
            }
        }
        self.seen.insert(key, now);
        true
    }
}

pub struct Hub {
    book: Mutex<Book>,
    pub engine: Engine,
    ready: OnceCell<()>,
    gate: Mutex<Gate>,
    slots: Arc<Semaphore>,
    cap: usize,
}

impl Default for Hub {
    fn default() -> Self {
        let cap = env_num("SYMBIOTE_BEHAVIOR_PROFILES").filter(|v| *v >= 100).unwrap_or(5000) as usize;
        Self {
            book: Mutex::new(Book::new(cap)),
            engine: Engine::new(Settings::from_env()),
            ready: OnceCell::new(),
            gate: Mutex::new(Gate::default()),
            slots: Arc::new(Semaphore::new(IN_FLIGHT)),
            cap,
        }
    }
}

impl Hub {
    pub fn book(&self) -> MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn gate(&self, key: String, now: i64, window: i64) -> bool {
        self.gate.lock().unwrap_or_else(|err| err.into_inner()).allow(key, now, window)
    }
}

pub async fn hub(state: &AppState) -> Arc<Hub> {
    let hub = state.ext.get::<Hub>();
    hub.ready
        .get_or_init(|| async {
            load(state, &hub).await;
            start_jobs(state);
        })
        .await;
    hub
}

async fn load(state: &AppState, hub: &Hub) {
    let rows = match state.store.load_behavior_profiles(hub.cap as i64).await {
        Ok(rows) => rows,
        Err(err) => {
            warn!(%err, "load behavior profiles");
            return;
        }
    };
    let mut book = hub.book();
    for row in rows {
        if let Ok(profile) = serde_json::from_str::<Profile>(&row) {
            book.global.total_requests += profile.request_count;
            book.global.total_threats += profile.threat_count;
            book.load(profile);
        }
    }
}

fn start_jobs(state: &AppState) {
    crate::jobs::every(state, "behavior-flush", Duration::from_secs(15), Duration::from_secs(15), |state| async move {
        flush(&state).await;
        Ok(())
    });
    crate::jobs::every(state, "behavior-prune", Duration::from_secs(3600), Duration::from_secs(120), |state| async move {
        prune(&state).await
    });
    let last = state.clone();
    tokio::spawn(async move {
        last.shutdown.wait().await;
        flush(&last).await;
    });
}

pub async fn flush(state: &AppState) {
    let hub = state.ext.get::<Hub>();
    let dirty = hub.book().take_dirty();
    for chunk in dirty.chunks(FLUSH_BATCH) {
        let rows: Vec<SavedProfile> = chunk
            .iter()
            .filter_map(|p| {
                serde_json::to_string(p).ok().map(|data| SavedProfile {
                    key: p.key.clone(),
                    data,
                    risk_score: i64::from(p.risk_score),
                    threat_level: p.threat_level.as_str().into(),
                    request_count: p.request_count as i64,
                    last_seen: p.last_seen(),
                })
            })
            .collect();
        if let Err(err) = state.store.save_behavior_profiles(&rows).await {
            warn!(%err, "save behavior profiles");
            let mut book = hub.book();
            for row in &rows {
                if let Some(p) = book.get_mut(&row.key) {
                    p.dirty = true;
                }
            }
        }
    }
}

async fn prune(state: &AppState) -> anyhow::Result<()> {
    let hub = hub(state).await;
    let ttl = env_num("PROFILE_TTL_MS").filter(|v| *v > 60_000).unwrap_or(7 * 24 * 3_600_000);
    let now = Utc::now();
    let cutoff_ms = now.timestamp_millis() - ttl;
    hub.book().expire(cutoff_ms);
    let profile_cutoff = (now - chrono::Duration::milliseconds(ttl)).to_rfc3339();
    let days = state.store.setting_or("behavior.event_retention_days", 30i64).await.unwrap_or(30).clamp(1, 3650);
    let event_cutoff = (now - chrono::Duration::days(days)).to_rfc3339();
    let keep_profiles = (hub.cap as i64 * 4).max(20_000);
    state.store.prune_behavior(&profile_cutoff, keep_profiles, &event_cutoff, 50_000).await?;
    Ok(())
}

fn alertable(activity: &Activity, anomalies: &[Signal]) -> Vec<Signal> {
    let skip_signatures = matches!(activity.source.as_str(), "proxy" | "ingest");
    let local_console = activity.source == "console" && activity.ip.as_deref().is_some_and(crate::proxy::protected_ip);
    anomalies
        .iter()
        .filter(|a| !(skip_signatures && is_signature(&a.kind)))
        .filter(|a| !local_console || is_signature(&a.kind) || matches!(a.kind.as_str(), "brute_force" | "repeated_failures"))
        .cloned()
        .collect()
}

fn short(key: &str) -> String {
    if key.len() > 24 && key.chars().all(|c| c.is_ascii_hexdigit()) {
        key[..16].to_string()
    } else {
        key.chars().take(80).collect()
    }
}

pub async fn observe(state: &AppState, activity: Activity) -> Outcome {
    let hub = hub(state).await;
    let outcome = hub.book().observe(&hub.engine, &activity);
    let kinds: Vec<&str> = outcome.anomalies.iter().map(|a| a.kind.as_str()).collect();
    state.bus.publish(
        topics::TELEMETRY,
        json!({
            "key": outcome.profile_key,
            "ip": activity.ip,
            "method": activity.method,
            "endpoint": activity.path(),
            "status": activity.status,
            "source": activity.source,
            "service": activity.service,
            "riskScore": outcome.risk_score,
            "threatLevel": outcome.threat_level,
            "anomalies": kinds,
            "newProfile": outcome.new_profile,
        }),
    );
    if !outcome.anomalies.is_empty() {
        react(state, &hub, &activity, &outcome).await;
    }
    outcome
}

async fn react(state: &AppState, hub: &Hub, activity: &Activity, outcome: &Outcome) {
    let now = activity.at_ms;
    let detail: Vec<Value> = outcome
        .anomalies
        .iter()
        .map(|a| json!({ "type": a.kind, "severity": a.severity, "description": a.description }))
        .collect();
    state.bus.publish(
        topics::THREAT,
        json!({
            "key": outcome.profile_key,
            "ip": activity.ip,
            "userId": activity.user_id,
            "method": activity.method,
            "endpoint": activity.path(),
            "status": activity.status,
            "source": activity.source,
            "service": activity.service,
            "riskScore": outcome.risk_score,
            "threatLevel": outcome.threat_level,
            "severity": outcome.severity,
            "anomalies": detail,
        }),
    );
    let mut kinds: Vec<&str> = outcome.anomalies.iter().map(|a| a.kind.as_str()).collect();
    kinds.sort_unstable();
    let event_key = format!("ev|{}|{}", outcome.profile_key, kinds.join(","));
    let raise = alertable(activity, &outcome.anomalies);
    let top = raise
        .iter()
        .filter(|a| !matches!(a.kind.as_str(), "compound_anomaly" | "missing_user_agent" | "automation_ua" | "missing_ua"))
        .max_by_key(|a| a.severity)
        .cloned();
    let severest = raise.iter().map(|a| a.severity).max().unwrap_or(Level::Info);
    let wants_alert = top.is_some() && (outcome.risk_score >= 30 || severest >= Level::High);
    let alert_key = top.as_ref().map(|t| format!("al|{}|{}", outcome.profile_key, t.kind));
    let alert_now = wants_alert && alert_key.is_some_and(|k| hub.gate(k, now, ALERT_WINDOW_MS));
    if !alert_now && !hub.gate(event_key, now, EVENT_WINDOW_MS) {
        return;
    }
    let device = json!({
        "fingerprint": activity.dna,
        "deviceId": activity.device_id,
        "deviceType": activity.device_type,
        "location": activity.location,
    });
    let event = state
        .store
        .insert_behavior_event(&NewBehaviorEvent {
            profile_key: outcome.profile_key.clone(),
            source: activity.source.clone(),
            service: activity.service.clone(),
            ip: activity.ip.clone(),
            user_id: activity.user_id.clone(),
            dna: activity.dna.clone(),
            method: activity.method.clone(),
            endpoint: activity.endpoint.clone(),
            status: activity.status.map(i64::from),
            user_agent: activity.user_agent.clone(),
            risk_score: i64::from(outcome.risk_score),
            threat_level: outcome.threat_level.as_str().into(),
            severity: outcome.severity.as_str().into(),
            anomalies: json!(outcome.anomalies),
            device,
        })
        .await;
    let event = match event {
        Ok(event) => event,
        Err(err) => {
            warn!(%err, "record behavior event");
            return;
        }
    };
    if !alert_now {
        return;
    }
    let Some(top) = top else { return };
    let service = activity.service.clone().unwrap_or_else(|| activity.source.clone());
    let path = activity.path();
    let others: Vec<&str> = raise.iter().map(|a| a.kind.as_str()).filter(|k| *k != top.kind).take(6).collect();
    let message = format!(
        "{} from {} · risk {}/100 ({}){} · profile {}",
        top.description.chars().take(240).collect::<String>(),
        activity.ip.as_deref().unwrap_or("unknown"),
        outcome.risk_score,
        outcome.threat_level.as_str(),
        if others.is_empty() { String::new() } else { format!(" · also {}", others.join(", ")) },
        short(&outcome.profile_key),
    );
    let severity = match severest {
        Level::Info | Level::Low => "low",
        other => other.as_str(),
    };
    let rule = format!("behavior.{}", top.kind);
    match state
        .store
        .open_alert(&service, if path.is_empty() { None } else { Some(path) }, &rule, severity, &message, None, None)
        .await
    {
        Ok(alert) => {
            if let Err(err) = state.store.link_behavior_alert(&event.id, &alert.id).await {
                warn!(%err, "link behavior alert");
            }
        }
        Err(err) => warn!(%err, "open behavior alert"),
    }
}

pub fn client_headers(headers: &HeaderMap) -> ClientHeaders {
    ClientHeaders::from_lookup(|name| headers.get(name).and_then(|v| v.to_str().ok()))
}

pub fn geo_for(state: &AppState, ip: &str) -> Option<(Place, GeoHint)> {
    let info = state.intel.lookup_str(ip)?;
    let place = Place { country: info.country.clone(), city: info.city.clone(), region: None, private: info.private };
    let hint = GeoHint { private: info.private, country: info.country, region: info.city };
    Some((place, hint))
}

pub fn client_dna(state: &AppState, headers: &HeaderMap, ip: &str, path: &str) -> dna::Dna {
    let hint = geo_for(state, ip).map(|g| g.1);
    dna::compute(&client_headers(headers), ip, path, hint.as_ref(), Utc::now())
}

fn is_asset(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("/vendor/")
        || lower.starts_with("/assets/")
        || [".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".map", ".woff", ".woff2", ".ttf", ".txt"]
            .iter()
            .any(|ext| lower.ends_with(ext))
}

fn is_stream(headers: &HeaderMap, path: &str) -> bool {
    headers.get(header::ACCEPT).and_then(|v| v.to_str().ok()).is_some_and(|v| v.contains("text/event-stream"))
        || path.ends_with("/stream")
        || path.ends_with("/feed")
        || path.ends_with("/live")
}

fn activity_type(method: &Method, path: &str, status: u16) -> &'static str {
    let lower = path.to_ascii_lowercase();
    let login = *method == Method::POST && (lower.contains("login") || lower.contains("signin") || lower.contains("sign-in") || lower.ends_with("/auth"));
    if login && matches!(status, 400 | 401 | 403) {
        "failed_login"
    } else if login {
        "login"
    } else {
        "api_call"
    }
}

struct Seen {
    method: Method,
    path: String,
    query: String,
    headers: HeaderMap,
    ip: Option<String>,
    started: Instant,
    size: Option<f64>,
}

impl Seen {
    fn capture(state: &AppState, request: &Request) -> Self {
        let peer = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|info| info.0);
        let headers = request.headers().clone();
        Self {
            method: request.method().clone(),
            path: request.uri().path().chars().take(2048).collect(),
            query: request.uri().query().unwrap_or("").chars().take(2048).collect(),
            ip: crate::auth::client_ip_from(state, &headers, peer),
            size: headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<f64>().ok()),
            headers,
            started: Instant::now(),
        }
    }

    fn activity(&self, state: &AppState, source: &str, status: u16, blocked: bool) -> Activity {
        let ip = self.ip.clone().unwrap_or_default();
        let hints = client_headers(&self.headers);
        let geo = geo_for(state, &ip);
        let mut a = Activity::now();
        a.activity_type = activity_type(&self.method, &self.path, status).into();
        a.ip = (!ip.is_empty()).then(|| ip.clone());
        a.user_agent = Some(hints.user_agent.clone());
        a.device_id = Some(dna::device_id(&hints));
        a.dna = Some(dna::fingerprint(&hints, &ip));
        a.device_type = Some(format!("{} · {} · {}", dna::browser(&hints.user_agent, &hints.sec_ch_ua), dna::os(&hints.user_agent, &hints.sec_ch_ua_platform), dna::device_class(&hints.user_agent, &hints.sec_ch_ua_mobile)));
        a.location = geo.map(|g| g.0);
        a.method = Some(self.method.to_string());
        a.endpoint = Some(if self.query.is_empty() { self.path.clone() } else { format!("{}?{}", self.path, self.query) });
        a.query = self.query.clone();
        a.status = Some(status);
        a.response_time = Some(self.started.elapsed().as_secs_f64() * 1000.0);
        a.request_size = self.size;
        a.source = source.into();
        a.asset = is_asset(&self.path);
        a.blocked = blocked;
        a
    }
}

pub async fn console_observe(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if is_asset(path) || is_stream(request.headers(), path) || path == "/api/health" || path == "/health" {
        return next.run(request).await;
    }
    let hub = state.ext.get::<Hub>();
    let Ok(permit) = hub.slots.clone().try_acquire_owned() else {
        return next.run(request).await;
    };
    let seen = Seen::capture(&state, &request);
    let response = next.run(request).await;
    let status = response.status().as_u16();
    let worker = state.clone();
    tokio::spawn(async move {
        let _permit = permit;
        let mut activity = seen.activity(&worker, "console", status, status == 429 || status == 403);
        activity.service = Some("console".into());
        if let Ok(Some(user)) = crate::auth::resolve(&worker, &seen.headers, seen.ip.clone()).await {
            activity.account_id = Some("symbiote".into());
            activity.user_id = Some(user.user.id.clone());
            activity.user_label = Some(user.user.email.clone());
            activity.trusted = true;
        }
        observe(&worker, activity).await;
    });
    response
}

pub async fn proxy_observe(State(state): State<AppState>, request: Request, next: Next) -> Response {
    if request.uri().path() == "/health" {
        return next.run(request).await;
    }
    let seen = Seen::capture(&state, &request);
    let service = state.store.proxied_service().await.ok().flatten().map(|s| s.name);
    let user = USER_HEADER.as_deref().and_then(|name| seen.headers.get(name)).and_then(|v| v.to_str().ok()).map(|v| v.chars().take(128).collect::<String>());
    let mut held = None;
    if let Some(threshold) = *BLOCK {
        let ip = seen.ip.clone().unwrap_or_default();
        let key = match &user {
            Some(u) => format!("{}::{u}", service.as_deref().unwrap_or("default")),
            None => dna::fingerprint(&client_headers(&seen.headers), &ip),
        };
        let hub = hub(&state).await;
        held = hub.book().get(&key).filter(|p| p.risk_score >= threshold && p.threat_count > 0).map(|p| (p.risk_score, p.threat_level));
        if held.is_some() && (crate::proxy::protected_ip(&ip) || crate::proxy::allowlisted(&state, &ip).await) {
            held = None;
        }
    }
    let response = match held {
        Some((risk, level)) => blocked_response(risk, level),
        None => next.run(request).await,
    };
    let status = response.status().as_u16();
    let blocked = held.is_some() || response.headers().get("x-symbiote").is_some_and(|v| v == "blocked");
    let hub = state.ext.get::<Hub>();
    if let Ok(permit) = hub.slots.clone().try_acquire_owned() {
        let worker = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut activity = seen.activity(&worker, "proxy", status, blocked);
            activity.service = service;
            if let Some(u) = user {
                activity.account_id = activity.service.clone();
                activity.user_id = Some(u);
            }
            observe(&worker, activity).await;
        });
    }
    response
}

fn blocked_response(risk: u32, level: Level) -> Response {
    let body = json!({
        "success": false,
        "error": "Request blocked: suspicious behavior detected",
        "riskScore": risk,
        "threatLevel": level,
    });
    let mut response = (StatusCode::FORBIDDEN, axum::Json(body)).into_response();
    let headers = response.headers_mut();
    headers.insert("x-blocked-by", HeaderValue::from_static("BehavioralDNA"));
    headers.insert("x-symbiote", HeaderValue::from_static("blocked"));
    if let Ok(value) = HeaderValue::from_str(&risk.to_string()) {
        headers.insert("x-risk-score", value);
    }
    headers.insert("x-threat-level", HeaderValue::from_static(level.as_str()));
    response
}

pub async fn observe_ingest(state: &AppState, event: &symbiote_behavior::event::NormalEvent) {
    let mut a = Activity::now();
    a.source = "ingest".into();
    a.service = Some(event.service.clone());
    a.method = Some(event.method.clone());
    a.endpoint = Some(if event.query.is_empty() { event.path.clone() } else { format!("{}?{}", event.path, event.query) });
    a.query = event.query.clone();
    a.status = event.status.and_then(|s| u16::try_from(s).ok());
    a.user_agent = Some(event.user_agent.clone());
    a.blocked = event.blocked;
    if !event.src_ip.is_empty() {
        a.ip = Some(event.src_ip.clone());
        a.location = geo_for(state, &event.src_ip).map(|g| g.0);
    }
    if let Some(user) = &event.user_id {
        a.account_id = Some(event.service.clone());
        a.user_id = Some(user.clone());
    }
    a.activity_type = activity_type(&a.method.as_deref().unwrap_or("GET").parse().unwrap_or(Method::GET), &event.path, a.status.unwrap_or(200)).into();
    observe(state, a).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_throttles_repeats_and_stays_bounded() {
        let mut gate = Gate::default();
        assert!(gate.allow("a".into(), 0, 1000));
        assert!(!gate.allow("a".into(), 500, 1000));
        assert!(gate.allow("a".into(), 1500, 1000));
        for i in 0..(GATE_CAP + 10) {
            gate.allow(format!("k{i}"), 0, 1000);
        }
        assert!(gate.seen.len() <= GATE_CAP);
    }

    #[test]
    fn logins_are_classified_by_status() {
        assert_eq!(activity_type(&Method::POST, "/api/auth/login", 401), "failed_login");
        assert_eq!(activity_type(&Method::POST, "/login", 200), "login");
        assert_eq!(activity_type(&Method::GET, "/login", 401), "api_call");
        assert!(is_asset("/vendor/chart.js"));
        assert!(!is_asset("/api/dna"));
    }

    #[test]
    fn proxy_signatures_are_left_to_the_ids() {
        let mut a = Activity::now();
        a.source = "proxy".into();
        let sig = Signal::new("sql_injection", Level::Critical, "x", json!({}), 1.0);
        let beh = Signal::new("automated_access", Level::High, "x", json!({}), 1.0);
        assert_eq!(alertable(&a, &[sig.clone(), beh.clone()]).len(), 1);
        a.source = "console".into();
        assert_eq!(alertable(&a, &[sig, beh]).len(), 2);
    }
}
