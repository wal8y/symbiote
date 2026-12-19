use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::sync::{mpsc, Notify};

use super::deliver::{deliver, Dest, Payload};
use super::kinds::Mode;
use super::router::{Breaker, BreakerState, Digest, RateWindow};
use super::schema::{self, Record, Stream};
use super::transport::Outcome;
use crate::bus::topics;
use crate::state::AppState;

pub const QUEUE_CAP: usize = 1000;
pub const RETRY_DELAYS: &[u64] = &[0, 2, 8, 30];
const TICK: Duration = Duration::from_millis(500);

#[derive(Default)]
pub struct Stats {
    pub queued: AtomicUsize,
    pub sent: AtomicU64,
    pub failed: AtomicU64,
    pub dropped: AtomicU64,
    pub dead: AtomicU64,
    pub batches: AtomicU64,
    pub rate_limited: AtomicU64,
    pub digest_pending: AtomicUsize,
    pub breaker: Mutex<Breaker>,
    pub last_ok: Mutex<Option<String>>,
    pub last_error: Mutex<Option<String>>,
}

impl Stats {
    pub fn json(&self) -> Value {
        let now = Instant::now();
        let breaker = self.breaker.lock().unwrap_or_else(|e| e.into_inner());
        let state = breaker.state(now);
        json!({
            "queued": self.queued.load(Ordering::Relaxed),
            "queueCap": QUEUE_CAP,
            "sent": self.sent.load(Ordering::Relaxed),
            "failed": self.failed.load(Ordering::Relaxed),
            "dropped": self.dropped.load(Ordering::Relaxed),
            "deadLetters": self.dead.load(Ordering::Relaxed),
            "batches": self.batches.load(Ordering::Relaxed),
            "rateLimited": self.rate_limited.load(Ordering::Relaxed),
            "digestPending": self.digest_pending.load(Ordering::Relaxed),
            "breaker": state,
            "consecutiveFailures": breaker.failures,
            "retryInSeconds": breaker.open_until.filter(|_| state == BreakerState::Open).map(|t| t.saturating_duration_since(now).as_secs()),
            "lastOkAt": self.last_ok.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            "lastError": self.last_error.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        })
    }
}

struct Worker {
    tx: mpsc::Sender<Record>,
    stats: Arc<Stats>,
    stamp: String,
    wake: Arc<Notify>,
    stop: Arc<Notify>,
}

#[derive(Default)]
pub struct Hub {
    workers: Mutex<HashMap<String, Worker>>,
    dests: Mutex<Vec<Dest>>,
    loaded: Mutex<Option<Instant>>,
    stats: Mutex<HashMap<String, Arc<Stats>>>,
    seen: Mutex<(HashSet<String>, VecDeque<String>)>,
    pub routed: AtomicU64,
}

impl Hub {
    pub fn stats_for(&self, id: &str) -> Arc<Stats> {
        self.stats.lock().unwrap_or_else(|e| e.into_inner()).entry(id.to_string()).or_default().clone()
    }

    pub fn invalidate(&self) {
        *self.loaded.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    pub fn reset_breaker(&self, id: &str) {
        self.stats_for(id).breaker.lock().unwrap_or_else(|e| e.into_inner()).reset();
        if let Some(w) = self.workers.lock().unwrap_or_else(|e| e.into_inner()).get(id) {
            w.wake.notify_one();
        }
    }

    fn first(&self, key: &str) -> bool {
        let mut guard = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let (set, order) = &mut *guard;
        if !set.insert(key.to_string()) {
            return false;
        }
        order.push_back(key.to_string());
        while order.len() > 8192 {
            if let Some(old) = order.pop_front() {
                set.remove(&old);
            }
        }
        true
    }

    pub fn wants_stream(&self, stream: Stream) -> bool {
        self.dests.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|d| d.row.enabled && d.streams.contains(&stream))
    }
}

pub fn hub(state: &AppState) -> Arc<Hub> {
    state.ext.get::<Hub>()
}

pub async fn refresh(state: &AppState, force: bool) {
    let hub = hub(state);
    let stale = force || hub.loaded.lock().unwrap_or_else(|e| e.into_inner()).is_none_or(|t| t.elapsed() > Duration::from_secs(30));
    if !stale {
        return;
    }
    let rows = match state.store.list_destinations().await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!("notify: destinations not loaded: {err}");
            return;
        }
    };
    let dests: Vec<Dest> = rows.into_iter().filter_map(Dest::from_row).filter(|d| d.spec.mode != Mode::Enrich).collect();
    let mut workers = hub.workers.lock().unwrap_or_else(|e| e.into_inner());
    let live: HashSet<String> = dests.iter().filter(|d| d.row.enabled).map(|d| d.row.id.clone()).collect();
    workers.retain(|id, w| {
        let keep = live.contains(id);
        if !keep {
            w.stop.notify_one();
        }
        keep
    });
    for dest in dests.iter().filter(|d| d.row.enabled) {
        let stamp = format!("{}|{}", dest.row.updated_at, dest.row.url.len());
        if workers.get(&dest.row.id).is_some_and(|w| w.stamp == stamp) {
            continue;
        }
        if let Some(old) = workers.remove(&dest.row.id) {
            old.stop.notify_one();
        }
        let (tx, rx) = mpsc::channel(QUEUE_CAP);
        let stats = hub.stats_for(&dest.row.id);
        let wake = Arc::new(Notify::new());
        let stop = Arc::new(Notify::new());
        spawn_worker(state, dest.clone(), rx, stats.clone(), wake.clone(), stop.clone());
        workers.insert(dest.row.id.clone(), Worker { tx, stats, stamp, wake, stop });
    }
    drop(workers);
    *hub.dests.lock().unwrap_or_else(|e| e.into_inner()) = dests;
    *hub.loaded.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
}

pub async fn route(state: &AppState, mut record: Record) {
    refresh(state, false).await;
    let hub = hub(state);
    schema::with_geo(&mut record, &state.intel);
    if record.link.is_none() {
        if let Some(base) = state.store.setting("notify.base_url").await.ok().flatten().filter(|s| !s.is_empty()) {
            let page = match record.stream {
                Stream::Incidents => "incidents",
                Stream::Audit => "audit",
                Stream::Requests => "requests",
                _ => "alerts",
            };
            record.link = Some(format!("{}/#{page}", base.trim_end_matches('/')));
        }
    }
    let targets: Vec<String> = hub.dests.lock().unwrap_or_else(|e| e.into_inner()).iter().filter(|d| d.wants(&record)).map(|d| d.row.id.clone()).collect();
    if targets.is_empty() {
        return;
    }
    hub.routed.fetch_add(1, Ordering::Relaxed);
    let workers = hub.workers.lock().unwrap_or_else(|e| e.into_inner());
    for id in targets {
        let Some(w) = workers.get(&id) else { continue };
        match w.tx.try_send(record.clone()) {
            Ok(()) => {
                w.stats.queued.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                w.stats.dropped.fetch_add(1, Ordering::Relaxed);
                w.stats.dead.fetch_add(1, Ordering::Relaxed);
                let store = state.store.clone();
                let id = id.clone();
                tokio::spawn(async move {
                    let _ = store.add_destination_counts(&id, 0, 1).await;
                });
            }
        }
    }
}

fn spawn_worker(state: &AppState, dest: Dest, mut rx: mpsc::Receiver<Record>, stats: Arc<Stats>, wake: Arc<Notify>, stop: Arc<Notify>) {
    let state2 = state.clone();
    crate::jobs::spawn(state, "notify-destination", async move {
        let state = state2;
        let mut batch: Vec<Record> = Vec::new();
        let mut batch_opened: Option<Instant> = None;
        let mut digest = Digest::default();
        let mut rate = RateWindow::default();
        let routing = dest.routing.clone();
        let mode = dest.spec.mode;
        loop {
            let incoming = tokio::select! {
                _ = stop.notified() => break,
                item = tokio::time::timeout(TICK, rx.recv()) => item,
            };
            let now = Instant::now();
            let utc_minutes = {
                let t = chrono::Utc::now();
                (chrono::Timelike::hour(&t) * 60 + chrono::Timelike::minute(&t)) as u32
            };
            let quiet = routing.quiet_now(utc_minutes);
            match incoming {
                Ok(Some(record)) => {
                    let _ = stats.queued.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| Some(v.saturating_sub(1)));
                    match mode {
                        Mode::Siem => {
                            if batch.is_empty() {
                                batch_opened = Some(now);
                            }
                            batch.push(record);
                            if batch.len() >= routing.batch_size {
                                let items = std::mem::take(&mut batch);
                                batch_opened = None;
                                send_with_retry(&state, &dest, &stats, &wake, Payload::Records(&items, 0), items.len()).await;
                            }
                        }
                        Mode::Chat | Mode::Email => {
                            let hold = (quiet && !routing.bypasses_quiet(&record)) || routing.digest_seconds > 0;
                            if hold {
                                digest.push(record, now);
                            } else if !rate.allow(routing.rate_per_minute, now) {
                                stats.rate_limited.fetch_add(1, Ordering::Relaxed);
                                digest.push(record, now);
                            } else {
                                send_with_retry(&state, &dest, &stats, &wake, Payload::Records(std::slice::from_ref(&record), 0), 1).await;
                            }
                        }
                        _ => {
                            if !record.is_resolution() && !rate.allow(routing.rate_per_minute, now) {
                                stats.rate_limited.fetch_add(1, Ordering::Relaxed);
                                stats.dead.fetch_add(1, Ordering::Relaxed);
                                let _ = state.store.add_destination_counts(&dest.row.id, 0, 1).await;
                                continue;
                            }
                            send_with_retry(&state, &dest, &stats, &wake, Payload::Records(std::slice::from_ref(&record), 0), 1).await;
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => {}
            }
            stats.digest_pending.store(digest.len(), Ordering::Relaxed);
            let now = Instant::now();
            if !batch.is_empty() && batch_opened.is_some_and(|t| now.duration_since(t) >= Duration::from_secs(routing.flush_seconds)) {
                let items = std::mem::take(&mut batch);
                batch_opened = None;
                send_with_retry(&state, &dest, &stats, &wake, Payload::Records(&items, 0), items.len()).await;
            }
            let window = Duration::from_secs(if routing.digest_seconds > 0 { routing.digest_seconds } else { 60 });
            if digest.len() > 0 && !quiet && digest.due(window, now) {
                let (items, dropped) = digest.take();
                stats.digest_pending.store(0, Ordering::Relaxed);
                let n = items.len() + dropped;
                send_with_retry(&state, &dest, &stats, &wake, Payload::Records(&items, dropped), n).await;
            }
        }
        if !batch.is_empty() {
            send_with_retry(&state, &dest, &stats, &wake, Payload::Records(&batch, 0), batch.len()).await;
        }
    });
}

async fn send_with_retry(state: &AppState, dest: &Dest, stats: &Stats, wake: &Notify, payload: Payload<'_>, count: usize) {
    loop {
        let wait = {
            let breaker = stats.breaker.lock().unwrap_or_else(|e| e.into_inner());
            match breaker.state(Instant::now()) {
                BreakerState::Open => breaker.open_until.map(|t| t.saturating_duration_since(Instant::now())),
                _ => None,
            }
        };
        match wait {
            Some(d) => {
                tokio::select! {
                    _ = tokio::time::sleep(d) => {}
                    _ = wake.notified() => {}
                }
            }
            None => break,
        }
    }
    let label = event_label(&payload, count);
    let mut attempts = 0i64;
    let mut last = Outcome::failed("not sent", false);
    for delay in RETRY_DELAYS {
        if *delay > 0 {
            tokio::time::sleep(Duration::from_secs(*delay)).await;
        }
        attempts += 1;
        last = deliver(state, dest, reborrow(&payload)).await;
        if last.ok || !last.retry {
            break;
        }
    }
    finish(state, dest, stats, &label, attempts, count, &last).await;
}

fn reborrow<'a>(payload: &'a Payload<'a>) -> Payload<'a> {
    match payload {
        Payload::Records(r, d) => Payload::Records(r, *d),
        Payload::Notice(n) => Payload::Notice(n),
    }
}

fn event_label(payload: &Payload<'_>, count: usize) -> String {
    match payload {
        Payload::Notice(_) => "notice".into(),
        Payload::Records([one], 0) => one.event_name(),
        Payload::Records(_, _) => format!("batch({count})"),
    }
}

pub async fn finish(state: &AppState, dest: &Dest, stats: &Stats, label: &str, attempts: i64, count: usize, out: &Outcome) {
    stats.batches.fetch_add(1, Ordering::Relaxed);
    let stamp = chrono::Utc::now().to_rfc3339();
    if out.ok {
        stats.sent.fetch_add(count as u64, Ordering::Relaxed);
        stats.breaker.lock().unwrap_or_else(|e| e.into_inner()).success();
        *stats.last_ok.lock().unwrap_or_else(|e| e.into_inner()) = Some(stamp);
        let _ = state.store.add_destination_counts(&dest.row.id, count as i64, 0).await;
    } else {
        stats.failed.fetch_add(1, Ordering::Relaxed);
        stats.dead.fetch_add(count as u64, Ordering::Relaxed);
        let tripped = stats.breaker.lock().unwrap_or_else(|e| e.into_inner()).failure(Instant::now());
        if tripped {
            tracing::warn!("notify: circuit opened for {}", dest.row.name);
        }
        *stats.last_error.lock().unwrap_or_else(|e| e.into_inner()) = out.error.clone();
        let _ = state.store.add_destination_counts(&dest.row.id, 0, count as i64).await;
        tracing::warn!("notify: {} delivery failed: {}", dest.row.name, out.error.as_deref().unwrap_or(""));
    }
    if let Err(err) = state.store.record_delivery(&dest.row.id, label, out.ok, out.status.map(i64::from), attempts, out.error.as_deref()).await {
        tracing::warn!("notify: delivery log not saved: {err}");
    }
}

async fn resolved_alert(state: &AppState, id: &str) -> Option<Record> {
    let alert = state.store.soc_alert(id).await.ok()?;
    let json = crate::soc::alert_json(&alert);
    schema::from_alert("resolved", &json).filter(|r| r.is_resolution())
}

pub async fn records_from_bus(state: &AppState, topic: &str, data: &Value) -> Vec<Record> {
    let hub = hub(state);
    match topic {
        t if t == topics::ALERT => {
            let action = data["action"].as_str().unwrap_or("created");
            let alert = if data["alert"].is_object() { &data["alert"] } else { data };
            let Some(record) = schema::from_alert(action, alert) else { return Vec::new() };
            if record.action == "created" && matches!(record.status.as_deref(), Some("false_positive" | "resolved")) {
                return Vec::new();
            }
            let key = match record.action.as_str() {
                "created" => format!("c:{}", record.id),
                "resolved" => format!("r:{}", record.id),
                _ => format!("u:{}:{}", record.id, record.timestamp),
            };
            if hub.first(&key) { vec![record] } else { Vec::new() }
        }
        "incident" => {
            let action = data["action"].as_str().unwrap_or("updated");
            let Some(record) = data.get("incident").and_then(|i| schema::from_incident(action, i)) else { return Vec::new() };
            let key = format!("i:{}:{}:{}", record.id, record.action, record.status.clone().unwrap_or_default());
            if record.action != "updated" && !hub.first(&key) {
                return Vec::new();
            }
            vec![record]
        }
        t if t == topics::AUDIT => {
            let mut out = Vec::new();
            if let Some(record) = schema::from_audit(data) {
                out.push(record);
            }
            let action = data["action"].as_str().unwrap_or("");
            let resolved = matches!(action, "alert.resolved" | "alert.false_positive") || (action == "threat.event.update" && data["metadata"]["status"].as_str().is_some_and(|s| !matches!(s, "open" | "new" | "acknowledged" | "investigating" | "in_progress")));
            if resolved && data["resourceType"] == "alert" {
                if let Some(id) = data["resourceId"].as_str() {
                    if let Some(record) = resolved_alert(state, id).await {
                        if hub.first(&format!("r:{}", record.id)) {
                            out.push(record);
                        }
                    }
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

pub fn spawn(state: &AppState) {
    let worker = state.clone();
    crate::jobs::spawn(state, "notify-fanout", async move {
        refresh(&worker, true).await;
        let mut rx = worker.bus.subscribe();
        loop {
            let event = match rx.recv().await {
                Ok(e) => e,
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!("notify: skipped {n} bus events");
                    continue;
                }
                Err(_) => break,
            };
            if !matches!(event.topic.as_ref(), "alert" | "incident" | "audit") {
                continue;
            }
            for record in records_from_bus(&worker, &event.topic, &event.data).await {
                route(&worker, record).await;
            }
        }
    });
    let poller = state.clone();
    crate::jobs::spawn(state, "notify-requests", async move {
        let mut cursor = poller.store.request_log_head().await.unwrap_or(0);
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            refresh(&poller, false).await;
            if !hub(&poller).wants_stream(Stream::Requests) {
                cursor = poller.store.request_log_head().await.unwrap_or(cursor);
                continue;
            }
            let rows = poller.store.request_log_after(cursor, 500).await.unwrap_or_default();
            if let Some(last) = rows.last() {
                cursor = last.seq;
            }
            for row in rows {
                route(&poller, schema::from_request(&row.event)).await;
            }
        }
    });
}

pub async fn send_direct(state: &AppState, dest: &Dest, payload: Payload<'_>) -> Outcome {
    let stats = hub(state).stats_for(&dest.row.id);
    let label = event_label(&payload, 1);
    let out = deliver(state, dest, reborrow(&payload)).await;
    finish(state, dest, &stats, &label, 1, 1, &out).await;
    out
}
