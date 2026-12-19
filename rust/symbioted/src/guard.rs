use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderValue};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

use crate::api::ApiError;
use crate::state::AppState;

const MAX_KEYS: usize = 50_000;

pub struct WindowLimiter {
    max: u32,
    window: Duration,
    hits: Mutex<HashMap<String, (Instant, u32)>>,
}

pub enum Verdict {
    Allow { remaining: u32, reset: u64 },
    Deny { reset: u64 },
}

impl WindowLimiter {
    pub fn new(max: u32, window: Duration) -> Self {
        Self { max, window, hits: Mutex::new(HashMap::new()) }
    }

    pub fn enabled(&self) -> bool {
        self.max > 0
    }

    pub fn check(&self, key: &str) -> Verdict {
        let now = Instant::now();
        let mut hits = self.hits.lock().unwrap_or_else(|err| err.into_inner());
        if hits.len() >= MAX_KEYS && !hits.contains_key(key) {
            let window = self.window;
            hits.retain(|_, (start, _)| now.duration_since(*start) < window);
            if hits.len() >= MAX_KEYS {
                hits.clear();
            }
        }
        let entry = hits.entry(key.to_string()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        let reset = self.window.saturating_sub(now.duration_since(entry.0)).as_secs().max(1);
        if entry.1 >= self.max {
            return Verdict::Deny { reset };
        }
        entry.1 += 1;
        Verdict::Allow { remaining: self.max - entry.1, reset }
    }
}

pub struct ApiLimiter(pub WindowLimiter);

impl Default for ApiLimiter {
    fn default() -> Self {
        let max = std::env::var("API_RATE_LIMIT_MAX").ok().and_then(|value| value.trim().parse().ok()).unwrap_or(1200);
        let minutes = std::env::var("API_RATE_LIMIT_WINDOW_MIN").ok().and_then(|value| value.trim().parse().ok()).filter(|m: &u64| *m > 0).unwrap_or(15);
        Self(WindowLimiter::new(max, Duration::from_secs(minutes * 60)))
    }
}

fn is_stream(request: &Request) -> bool {
    request
        .headers()
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("text/event-stream"))
}

pub async fn api_rate_limit(State(state): State<AppState>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    if !path.starts_with("/api/") || path == "/api/health" || is_stream(&request) {
        return next.run(request).await;
    }
    let limiter = state.ext.get::<ApiLimiter>();
    if !limiter.0.enabled() {
        return next.run(request).await;
    }
    let peer = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|info| info.0);
    let key = crate::auth::client_ip_from(&state, request.headers(), peer).unwrap_or_else(|| "local".into());
    let limit = limiter.0.max;
    match limiter.0.check(&key) {
        Verdict::Allow { remaining, reset } => {
            let mut response = next.run(request).await;
            let headers = response.headers_mut();
            for (name, value) in [("ratelimit-limit", limit as u64), ("ratelimit-remaining", remaining as u64), ("ratelimit-reset", reset)] {
                if let Ok(value) = HeaderValue::from_str(&value.to_string()) {
                    headers.insert(name, value);
                }
            }
            response
        }
        Verdict::Deny { reset } => ApiError::too_many(reset).into_response(),
    }
}
