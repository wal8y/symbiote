use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::HeaderValue;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use futures_util::stream::{self, BoxStream, Stream, StreamExt};
use serde::Serialize;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;
use tokio_stream::wrappers::BroadcastStream;

use crate::api::ApiError;
use crate::auth::CurrentUser;
use crate::bus::BusEvent;
use crate::state::AppState;

pub const HEARTBEAT: Duration = Duration::from_secs(15);
pub const MAX_STREAMS_PER_USER: usize = 16;

#[derive(Default)]
struct Slots {
    open: Mutex<HashMap<String, usize>>,
}

struct SlotGuard {
    slots: Arc<Slots>,
    user: String,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        let mut open = self.slots.open.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(count) = open.get_mut(&self.user) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                open.remove(&self.user);
            }
        }
    }
}

fn claim(state: &AppState, user: &CurrentUser) -> Result<SlotGuard, ApiError> {
    let slots = state.ext.get::<Slots>();
    {
        let mut open = slots.open.lock().unwrap_or_else(|err| err.into_inner());
        let count = open.entry(user.user.id.clone()).or_insert(0);
        if *count >= MAX_STREAMS_PER_USER {
            return Err(ApiError::too_many(5).with_code("too_many_streams"));
        }
        *count += 1;
    }
    Ok(SlotGuard { slots, user: user.user.id.clone() })
}

pub fn event<T: Serialize>(name: &str, data: &T) -> Event {
    Event::default().event(name).data(serde_json::to_string(data).unwrap_or_else(|_| "null".into()))
}

pub fn message<T: Serialize>(data: &T) -> Event {
    Event::default().data(serde_json::to_string(data).unwrap_or_else(|_| "null".into()))
}

pub fn from_stream<S>(state: &AppState, user: &CurrentUser, events: S) -> Result<Response, ApiError>
where
    S: Stream<Item = Event> + Send + 'static,
{
    let guard = claim(state, user)?;
    let shutdown = state.shutdown.clone();
    let stopped = async move { shutdown.wait().await };
    let body: BoxStream<'static, Result<Event, Infallible>> = events
        .take_until(stopped)
        .map(move |event| {
            let _held = &guard;
            Ok(event)
        })
        .boxed();
    let mut response = Sse::new(body).keep_alive(KeepAlive::new().interval(HEARTBEAT).text("ping")).into_response();
    let headers = response.headers_mut();
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    headers.insert("cache-control", HeaderValue::from_static("no-store"));
    Ok(response)
}

pub fn bus<F>(state: &AppState, user: &CurrentUser, initial: Vec<Event>, mut map: F) -> Result<Response, ApiError>
where
    F: FnMut(&BusEvent) -> Option<Event> + Send + 'static,
{
    let live = BroadcastStream::new(state.bus.subscribe()).filter_map(move |item| {
        let out = match item {
            Ok(event) => map(&event),
            Err(BroadcastStreamRecvError::Lagged(skipped)) => Some(Event::default().event("lagged").data(skipped.to_string())),
        };
        async move { out }
    });
    from_stream(state, user, stream::iter(initial).chain(live))
}

pub fn topics(state: &AppState, user: &CurrentUser, wanted: &'static [&'static str]) -> Result<Response, ApiError> {
    bus(state, user, Vec::new(), move |event| wanted.contains(&event.topic.as_ref()).then(|| self::event(&event.topic, &event.data)))
}

pub fn poll<F, Fut>(state: &AppState, user: &CurrentUser, period: Duration, max_age: Duration, mut tick: F) -> Result<Response, ApiError>
where
    F: FnMut(u64) -> Fut + Send + 'static,
    Fut: Future<Output = Vec<Event>> + Send + 'static,
{
    let started = Instant::now();
    let period = period.max(Duration::from_millis(250));
    let ticks = stream::unfold(0u64, move |count| {
        let wait = if count == 0 { Duration::ZERO } else { period };
        let next = tick(count);
        async move {
            if started.elapsed() >= max_age {
                return None;
            }
            tokio::time::sleep(wait).await;
            Some((next.await, count + 1))
        }
    })
    .flat_map(stream::iter);
    from_stream(state, user, ticks)
}
