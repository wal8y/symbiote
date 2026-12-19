use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde_json::{json, Map, Value};
use symbiote_store::{IncidentRow, PlaybookApprovalRow, PlaybookRow, PlaybookRunRow, StoreError};
use tokio::sync::{RwLock, Semaphore};

use super::actions::{self, Control, Exec};
use super::catalog;
use super::model::{self, Definition, Op};
use super::template;
use super::trigger::{self, Event};
use crate::api::ApiError;
use crate::audit::Actor;
use crate::state::AppState;

pub const TOPIC: &str = "playbook";
const CAUSE_TTL: Duration = Duration::from_secs(600);
const MAX_CHAIN: usize = 4;
const MAX_INFLIGHT: usize = 2000;
const FINAL: &[&str] = &["succeeded", "failed", "rejected", "cancelled"];

pub struct Loaded {
    pub row: PlaybookRow,
    pub def: Definition,
}

#[derive(Default)]
struct Inner {
    windows: HashMap<String, VecDeque<Instant>>,
    causes: HashMap<String, (Vec<String>, Instant)>,
    incident_status: HashMap<String, String>,
    skipped: HashMap<String, u64>,
    next_fire: HashMap<String, chrono::DateTime<Utc>>,
}

pub struct Engine {
    inner: Mutex<Inner>,
    permits: Arc<Semaphore>,
    inflight: AtomicUsize,
    cache: RwLock<Option<Arc<Vec<Loaded>>>>,
}

impl Default for Engine {
    fn default() -> Self {
        let workers = std::env::var("SYMBIOTE_PLAYBOOK_WORKERS").ok().and_then(|v| v.parse::<usize>().ok()).unwrap_or(8).clamp(1, 64);
        Self { inner: Mutex::new(Inner::default()), permits: Arc::new(Semaphore::new(workers)), inflight: AtomicUsize::new(0), cache: RwLock::new(None) }
    }
}

impl Engine {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn skipped(&self, id: &str) -> u64 {
        self.lock().skipped.get(id).copied().unwrap_or(0)
    }

    fn note_skip(&self, id: &str) {
        let mut inner = self.lock();
        if inner.skipped.len() < 10_000 || inner.skipped.contains_key(id) {
            *inner.skipped.entry(id.to_string()).or_default() += 1;
        }
    }

    fn allow_rate(&self, id: &str, per_hour: u32) -> bool {
        if per_hour == 0 {
            return true;
        }
        let mut inner = self.lock();
        let now = Instant::now();
        let window = inner.windows.entry(id.to_string()).or_default();
        while window.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(3600)) {
            window.pop_front();
        }
        if window.len() >= per_hour as usize {
            return false;
        }
        window.push_back(now);
        true
    }

    pub fn record_causes(&self, keys: &[String], chain: &[String]) {
        if keys.is_empty() {
            return;
        }
        let mut inner = self.lock();
        let now = Instant::now();
        if inner.causes.len() > 20_000 {
            inner.causes.retain(|_, (_, at)| now.duration_since(*at) < CAUSE_TTL);
        }
        for key in keys {
            let entry = inner.causes.entry(key.clone()).or_insert_with(|| (Vec::new(), now));
            if now.duration_since(entry.1) >= CAUSE_TTL {
                entry.0.clear();
            }
            for id in chain {
                if !entry.0.contains(id) && entry.0.len() < 16 {
                    entry.0.push(id.clone());
                }
            }
            entry.1 = now;
        }
    }

    pub fn chain_for(&self, keys: &[String]) -> Vec<String> {
        let inner = self.lock();
        let now = Instant::now();
        let mut out: Vec<String> = Vec::new();
        for key in keys {
            if let Some((chain, at)) = inner.causes.get(key) {
                if now.duration_since(*at) < CAUSE_TTL {
                    for id in chain {
                        if !out.contains(id) {
                            out.push(id.clone());
                        }
                    }
                }
            }
        }
        out
    }

    fn status_change(&self, id: &str, status: &str) -> Option<String> {
        let mut inner = self.lock();
        if inner.incident_status.len() > 20_000 {
            inner.incident_status.clear();
        }
        inner.incident_status.insert(id.to_string(), status.to_string()).filter(|prev| prev != status)
    }
}

pub fn engine(state: &AppState) -> Arc<Engine> {
    state.ext.get::<Engine>()
}

pub async fn invalidate(state: &AppState) {
    *engine(state).cache.write().await = None;
}

pub async fn loaded(state: &AppState) -> Arc<Vec<Loaded>> {
    let eng = engine(state);
    if let Some(cached) = eng.cache.read().await.clone() {
        return cached;
    }
    let rows = state.store.enabled_playbooks().await.unwrap_or_default();
    let list: Vec<Loaded> = rows
        .into_iter()
        .filter_map(|row| {
            let def = model::parse(&row.definition).ok()?;
            Some(Loaded { row, def })
        })
        .collect();
    let list = Arc::new(list);
    *eng.cache.write().await = Some(list.clone());
    list
}

fn public_base(state: &AppState) -> String {
    if let Ok(url) = std::env::var("SYMBIOTE_PUBLIC_URL") {
        let url = url.trim().trim_end_matches('/').to_string();
        if url.starts_with("http") {
            return url;
        }
    }
    let host = match state.config.console_host.as_str() {
        "0.0.0.0" | "::" | "" => "127.0.0.1".to_string(),
        h if h.contains(':') => format!("[{h}]"),
        h => h.to_string(),
    };
    format!("http://{host}:{}", state.config.console_port)
}

pub fn alert_value(state: &AppState, alert: &Value) -> Value {
    let mut out = alert.clone();
    if out.is_object() {
        out["ip"] = alert.get("ipAddress").cloned().unwrap_or(Value::Null);
        out["verdict"] = alert.pointer("/rawActivity/arcade/verdict").cloned().unwrap_or(Value::Null);
        if let Some(id) = alert["id"].as_str() {
            out["link"] = json!(format!("{}/#alerts?alert={id}", public_base(state)));
        }
    }
    out
}

pub fn incident_value(state: &AppState, row: &IncidentRow) -> Value {
    let mut out = crate::soc::incident_json(row, &[]);
    out["link"] = json!(format!("{}/#incidents?incident={}", public_base(state), row.id));
    out
}

async fn alert_by_id(state: &AppState, id: &str) -> Option<Value> {
    let alert = state.store.soc_alert(id).await.ok()?;
    Some(alert_value(state, &crate::soc::alert_json(&alert)))
}

pub async fn base_context(state: &AppState, row: &PlaybookRow, def: &Definition, event: &Event, run_id: &str, dry: bool, input: Value) -> Value {
    let mut incident = event.incident.clone().unwrap_or(Value::Null);
    if incident.is_null() {
        if let Some(id) = event.alert.as_ref().and_then(|a| a["incidentId"].as_str()) {
            if let Ok(row) = state.store.incident(id).await {
                incident = incident_value(state, &row);
            }
        }
    }
    json!({
        "trigger": {"type": def.trigger.kind, "event": event.action},
        "alert": event.alert.clone().unwrap_or(Value::Null),
        "incident": incident,
        "input": input,
        "steps": {},
        "playbook": {"id": row.id, "name": row.name, "version": row.version},
        "run": {"id": run_id, "dryRun": dry},
        "now": Utc::now().to_rfc3339(),
    })
}

fn cause_keys(event: &Event) -> Vec<String> {
    let mut keys = Vec::new();
    if let Some(alert) = &event.alert {
        if let Some(id) = alert["id"].as_str() {
            keys.push(format!("alert:{id}"));
        }
        if let Some(id) = alert["incidentId"].as_str() {
            keys.push(format!("incident:{id}"));
        }
        if alert["rule"].as_str() == Some("denied_ip") {
            if let Some(ip) = alert["ip"].as_str() {
                keys.push(format!("ip:{ip}"));
            }
        }
    }
    if let Some(id) = event.incident.as_ref().and_then(|i| i["id"].as_str()) {
        keys.push(format!("incident:{id}"));
    }
    keys
}

pub fn loop_guard(chain: &[String], playbook_id: &str) -> Result<Vec<String>, &'static str> {
    if chain.iter().any(|c| c == playbook_id) {
        return Err("loop");
    }
    if chain.len() >= MAX_CHAIN {
        return Err("depth");
    }
    let mut next = chain.to_vec();
    next.push(playbook_id.to_string());
    Ok(next)
}

pub fn dedupe_key(row: &PlaybookRow, def: &Definition, event: &Event) -> Option<String> {
    let (kind, id) = event.subject()?;
    let base = format!("{}:v{}:{kind}:{id}", row.id, row.version);
    if def.settings.rerun_on_update {
        let stamp = event.alert.as_ref().or(event.incident.as_ref()).map(|v| template::to_text(&v["updatedAt"])).unwrap_or_default();
        return Some(format!("{base}:{}:{stamp}", event.action));
    }
    if event.kind == "incident" && event.action == "status_changed" {
        let status = event.incident.as_ref().map(|i| template::to_text(&i["status"])).unwrap_or_default();
        return Some(format!("{base}:status:{status}"));
    }
    Some(base)
}

pub fn spawn(state: &AppState) {
    let worker = state.clone();
    crate::jobs::spawn(state, "playbooks-recover", async move {
        recover(&worker).await;
    });
    let listener = state.clone();
    crate::jobs::spawn(state, "playbooks-dispatch", async move {
        let mut rx = listener.bus.subscribe();
        loop {
            match rx.recv().await {
                Ok(event) => {
                    if matches!(event.topic.as_ref(), "alert" | "incident") {
                        on_bus(&listener, &event.topic, &event.data).await;
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => tracing::warn!("playbooks: missed {n} bus events"),
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    });
    let ticker = state.clone();
    crate::jobs::spawn(state, "playbooks-tick", async move {
        let mut tick: u64 = 0;
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            tick += 1;
            schedules(&ticker).await;
            resume_due(&ticker).await;
            if tick % 5 == 0 {
                expire_approvals(&ticker).await;
            }
            if tick % 30 == 0 {
                expire_blocks(&ticker).await;
            }
            if tick % 3600 == 10 {
                let days = ticker.store.setting_or("playbooks.retention_days", 30i64).await.unwrap_or(30).clamp(1, 3650);
                let before = (Utc::now() - chrono::Duration::days(days)).to_rfc3339();
                if let Err(err) = ticker.store.prune_playbook_runs(&before).await {
                    tracing::warn!("playbooks: prune: {err}");
                }
            }
        }
    });
}

async fn recover(state: &AppState) {
    let Ok(runs) = state.store.interrupted_playbook_runs().await else { return };
    for mut run in runs {
        if run.status == "queued" {
            launch(state, run.id.clone());
            continue;
        }
        run.status = "failed".into();
        run.error = Some("Interrupted by a restart while a step was running".into());
        run.finished_at = Some(Utc::now().to_rfc3339());
        let _ = state.store.save_playbook_run(&run).await;
    }
}

pub async fn on_bus(state: &AppState, topic: &str, data: &Value) {
    let action = data["action"].as_str().unwrap_or("updated").to_string();
    let event = match topic {
        "alert" => {
            let Some(alert) = data.get("alert").filter(|a| a.is_object()) else { return };
            Event { kind: "alert".into(), action, alert: Some(alert_value(state, alert)), incident: None }
        }
        "incident" => {
            let Some(incident) = data.get("incident").filter(|i| i.is_object()) else { return };
            let id = incident["id"].as_str().unwrap_or_default();
            let status = incident["status"].as_str().unwrap_or_default();
            let previous = engine(state).status_change(id, status);
            let mut value = incident.clone();
            let mut action = action;
            if action == "updated" {
                if let Some(prev) = previous {
                    action = "status_changed".into();
                    value["previousStatus"] = json!(prev);
                }
            }
            if let Ok(row) = state.store.incident(id).await {
                let full = incident_value(state, &row);
                let previous = value["previousStatus"].clone();
                value = full;
                value["previousStatus"] = previous;
            }
            Event { kind: "incident".into(), action, alert: None, incident: Some(value) }
        }
        _ => return,
    };
    dispatch(state, &event).await;
}

pub async fn dispatch(state: &AppState, event: &Event) -> Vec<String> {
    let list = loaded(state).await;
    let eng = engine(state);
    let keys = cause_keys(event);
    let mut started = Vec::new();
    for item in list.iter() {
        if !trigger::matches(&item.def, event) {
            continue;
        }
        let chain = match loop_guard(&eng.chain_for(&keys), &item.row.id) {
            Ok(chain) => chain,
            Err(_) => {
                eng.note_skip(&item.row.id);
                continue;
            }
        };
        let run_id = uuid::Uuid::new_v4().to_string();
        let ctx = base_context(state, &item.row, &item.def, event, &run_id, false, Value::Null).await;
        if !trigger::eval(&item.def.conditions, &ctx) {
            continue;
        }
        if !eng.allow_rate(&item.row.id, item.def.settings.max_runs_per_hour) {
            eng.note_skip(&item.row.id);
            continue;
        }
        let dedupe = dedupe_key(&item.row, &item.def, event);
        match create_run(state, &item.row, &item.def, event, run_id, ctx, "system", dedupe, chain).await {
            Ok(Some(run)) => {
                started.push(run.id.clone());
                launch(state, run.id);
            }
            Ok(None) => {}
            Err(err) => tracing::warn!("playbooks: run not created: {err}"),
        }
    }
    started
}

#[allow(clippy::too_many_arguments)]
pub async fn create_run(state: &AppState, row: &PlaybookRow, def: &Definition, event: &Event, run_id: String, ctx: Value, by: &str, dedupe: Option<String>, chain: Vec<String>) -> Result<Option<PlaybookRunRow>, StoreError> {
    let subject = event.subject();
    let run = PlaybookRunRow {
        id: run_id,
        playbook_id: row.id.clone(),
        playbook_name: row.name.clone(),
        version: row.version,
        status: "queued".into(),
        dry_run: false,
        trigger_kind: def.trigger.kind.clone(),
        trigger_event: Some(event.action.clone()).filter(|a| !a.is_empty()),
        subject_type: subject.as_ref().map(|s| s.0.to_string()),
        subject_id: subject.map(|s| s.1),
        dedupe_key: dedupe,
        started_by: by.to_string(),
        context: persistable(&ctx),
        steps: json!([]),
        chain,
        created_at: Utc::now().to_rfc3339(),
        ..PlaybookRunRow::default()
    };
    let made = state.store.insert_playbook_run(&run).await?;
    if let Some(run) = &made {
        publish(state, run);
    }
    Ok(made)
}

fn persistable(value: &Value) -> Value {
    crate::redact::clip_json(&crate::redact::redact(value), 64 * 1024)
}

pub fn run_summary(run: &PlaybookRunRow) -> Value {
    json!({
        "id": run.id, "playbookId": run.playbook_id, "playbookName": run.playbook_name, "version": run.version, "status": run.status,
        "dryRun": run.dry_run, "triggerKind": run.trigger_kind, "triggerEvent": run.trigger_event, "subjectType": run.subject_type,
        "subjectId": run.subject_id, "startedBy": run.started_by, "error": run.error, "createdAt": run.created_at,
        "finishedAt": run.finished_at, "durationMs": run.duration_ms, "stepCount": run.steps.as_array().map(Vec::len).unwrap_or(0),
    })
}

fn publish(state: &AppState, run: &PlaybookRunRow) {
    if !run.dry_run {
        state.bus.publish(TOPIC, json!({"kind": "run", "run": run_summary(run)}));
    }
}

pub fn launch(state: &AppState, run_id: String) {
    let eng = engine(state);
    if eng.inflight.load(Ordering::Relaxed) >= MAX_INFLIGHT {
        let state = state.clone();
        tokio::spawn(async move {
            if let Ok(mut run) = state.store.playbook_run(&run_id).await {
                finish(&state, &mut run, "failed", Some("Too many playbook runs are waiting; this one was dropped".into())).await;
            }
        });
        return;
    }
    eng.inflight.fetch_add(1, Ordering::Relaxed);
    let worker = state.clone();
    crate::jobs::spawn(state, "playbook-run", async move {
        let eng = engine(&worker);
        if let Ok(_permit) = eng.permits.clone().acquire_owned().await {
            drive(&worker, &run_id).await;
        }
        eng.inflight.fetch_sub(1, Ordering::Relaxed);
    });
}

async fn drive(state: &AppState, run_id: &str) {
    let Ok(mut run) = state.store.playbook_run(run_id).await else { return };
    if run.status == "queued" {
        match state.store.claim_playbook_run(run_id, "queued").await {
            Ok(true) => run.status = "running".into(),
            _ => return,
        }
    }
    if run.status != "running" {
        return;
    }
    let def = match state.store.playbook_version(&run.playbook_id, run.version).await.map_err(|e| e.to_string()).and_then(|v| model::parse(&v.definition)) {
        Ok(def) => def,
        Err(err) => {
            let message = format!("Playbook version {} cannot be loaded: {err}", run.version);
            finish(state, &mut run, "failed", Some(message)).await;
            return;
        }
    };
    if run.started_at.is_none() {
        run.started_at = Some(Utc::now().to_rfc3339());
    }
    execute(state, &mut run, &def).await;
}

pub async fn finish(state: &AppState, run: &mut PlaybookRunRow, status: &str, error: Option<String>) {
    let now = Utc::now();
    run.status = status.to_string();
    run.error = error;
    run.resume_at = None;
    run.finished_at = Some(now.to_rfc3339());
    let start = run.started_at.as_deref().or(Some(run.created_at.as_str())).and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok());
    run.duration_ms = start.map(|s| (now - s.with_timezone(&Utc)).num_milliseconds().max(0));
    if !run.dry_run {
        if let Err(err) = state.store.save_playbook_run(run).await {
            tracing::warn!("playbooks: run {} not saved: {err}", run.id);
        }
        publish(state, run);
    }
}

fn log_entry(step_id: &str, name: &str, action: &str, status: &str, started: chrono::DateTime<Utc>, input: Value, output: Value, summary: &str, error: Option<&str>, attempts: u32) -> Value {
    let finished = Utc::now();
    json!({
        "id": step_id, "name": name, "action": action, "status": status,
        "startedAt": started.to_rfc3339(), "finishedAt": finished.to_rfc3339(),
        "durationMs": (finished - started).num_milliseconds().max(0),
        "input": crate::redact::clip_json(&crate::redact::redact(&input), 8 * 1024),
        "output": crate::redact::clip_json(&crate::redact::redact(&output), 16 * 1024),
        "summary": summary.chars().take(500).collect::<String>(),
        "error": error.map(|e| e.chars().take(1000).collect::<String>()),
        "attempts": attempts,
    })
}

fn push_log(run: &mut PlaybookRunRow, entry: Value) {
    if !run.steps.is_array() {
        run.steps = json!([]);
    }
    if let Some(list) = run.steps.as_array_mut() {
        if list.len() < 500 {
            list.push(entry);
        }
    }
}

fn params_for(step: &model::Step) -> Map<String, Value> {
    let mut params = catalog::default_params(&step.action);
    for (k, v) in &step.params {
        params.insert(k.clone(), v.clone());
    }
    params
}

async fn is_cancelled(state: &AppState, run: &PlaybookRunRow) -> bool {
    !run.dry_run && state.store.playbook_run(&run.id).await.map(|r| r.status == "cancelled").unwrap_or(false)
}

pub async fn execute(state: &AppState, run: &mut PlaybookRunRow, def: &Definition) {
    let ops = model::compile(def);
    let mut ctx = run.context.clone();
    if !ctx.is_object() {
        ctx = json!({});
    }
    if !ctx["steps"].is_object() {
        ctx["steps"] = json!({});
    }
    let dry = run.dry_run;
    let mut guard = 0usize;
    let mut exec = Exec {
        state,
        dry,
        actor: Actor::named(format!("playbook:{}", run.playbook_name.chars().take(80).collect::<String>()), None),
        playbook_id: run.playbook_id.clone(),
        playbook_name: run.playbook_name.clone(),
        run_id: run.id.clone(),
        touched: Vec::new(),
    };
    let eng = engine(state);
    loop {
        guard += 1;
        if guard > 1000 {
            run.context = persistable(&ctx);
            finish(state, run, "failed", Some("Too many steps executed".into())).await;
            return;
        }
        let pc = run.pc.max(0) as usize;
        let Some(op) = ops.get(pc) else {
            run.context = persistable(&ctx);
            finish(state, run, "succeeded", None).await;
            return;
        };
        if is_cancelled(state, run).await {
            return;
        }
        match op {
            Op::Jump(target) => run.pc = *target as i64,
            Op::Branch { step, cond, otherwise } => {
                let started = Utc::now();
                let result = trigger::eval(cond, &ctx);
                ctx["steps"][&step.id] = json!({"result": result});
                let label = if step.name.is_empty() { "If" } else { step.name.as_str() };
                let summary = format!("{label}: {}", if result { "yes, took the Then path" } else { "no, took the Else path" });
                push_log(run, log_entry(&step.id, &step.name, "branch", if result { "then" } else { "else" }, started, json!(cond), json!({"result": result}), &summary, None, 1));
                run.pc = if result { pc as i64 + 1 } else { *otherwise as i64 };
            }
            Op::Act(step) => {
                let started = Utc::now();
                let mut missing = Vec::new();
                let raw = params_for(step);
                let rendered = match template::render_value(&Value::Object(raw), &ctx, &mut missing, 0) {
                    Ok(Value::Object(map)) => map,
                    Ok(_) => Map::new(),
                    Err(err) => {
                        push_log(run, log_entry(&step.id, &step.name, &step.action, "failed", started, Value::Null, Value::Null, "Template error", Some(&err), 0));
                        run.context = persistable(&ctx);
                        finish(state, run, "failed", Some(format!("Step {}: {err}", step.id))).await;
                        return;
                    }
                };
                let mut shown = rendered.clone();
                if shown.contains_key("authToken") {
                    shown.insert("authToken".into(), json!("••••"));
                }
                if !missing.is_empty() {
                    shown.insert("_missing".into(), json!(missing));
                }
                let spec = catalog::action(&step.action);
                let network = spec.is_some_and(|s| s.network);
                let retries = if network { step.retries.unwrap_or(def.settings.max_retries).min(5) } else { 0 };
                let default_timeout = if step.action == "ai_investigate" { def.settings.step_timeout_secs.max(120) } else { def.settings.step_timeout_secs };
                let timeout = Duration::from_secs(step.timeout_secs.unwrap_or(default_timeout).clamp(1, 600));
                let mut attempts = 0u32;
                let result = loop {
                    attempts += 1;
                    let outcome = match tokio::time::timeout(timeout, actions::run(&mut exec, &step.action, &rendered, &mut ctx)).await {
                        Ok(result) => result,
                        Err(_) => Err(format!("timed out after {} s", timeout.as_secs())),
                    };
                    match outcome {
                        Err(err) if attempts <= retries && !dry => {
                            tracing::debug!("playbook step {} attempt {attempts} failed: {err}", step.id);
                            tokio::time::sleep(Duration::from_secs(3u64.pow(attempts - 1))).await;
                        }
                        other => break other,
                    }
                };
                if !exec.touched.is_empty() {
                    eng.record_causes(&exec.touched, &run.chain);
                    exec.touched.clear();
                }
                match result {
                    Ok(outcome) => {
                        let status = if dry && spec.is_some_and(|s| s.side_effect) { "simulated" } else { "succeeded" };
                        ctx["steps"][&step.id] = outcome.output.clone();
                        match outcome.control {
                            Control::Next => {
                                push_log(run, log_entry(&step.id, &step.name, &step.action, status, started, Value::Object(shown), outcome.output, &outcome.summary, None, attempts));
                                run.pc = pc as i64 + 1;
                            }
                            Control::Stop { status: end, reason } => {
                                push_log(run, log_entry(&step.id, &step.name, &step.action, "succeeded", started, Value::Object(shown), outcome.output, &outcome.summary, None, attempts));
                                run.pc = pc as i64 + 1;
                                run.context = persistable(&ctx);
                                finish(state, run, &end, Some(reason).filter(|r| !r.is_empty() && end == "failed")).await;
                                return;
                            }
                            Control::Wait(at) => {
                                push_log(run, log_entry(&step.id, &step.name, &step.action, "waiting", started, Value::Object(shown), outcome.output, &outcome.summary, None, attempts));
                                run.pc = pc as i64 + 1;
                                run.status = "waiting".into();
                                run.resume_at = Some(at.to_rfc3339());
                                run.context = persistable(&ctx);
                                let _ = state.store.save_playbook_run(run).await;
                                publish(state, run);
                                return;
                            }
                            Control::Approval { message, timeout_minutes, on_timeout, on_reject } => {
                                let expires = (Utc::now() + chrono::Duration::minutes(timeout_minutes)).to_rfc3339();
                                let row = PlaybookApprovalRow {
                                    run_id: run.id.clone(),
                                    playbook_id: run.playbook_id.clone(),
                                    playbook_name: run.playbook_name.clone(),
                                    step_id: step.id.clone(),
                                    message: message.clone(),
                                    on_timeout,
                                    expires_at: expires.clone(),
                                    ..PlaybookApprovalRow::default()
                                };
                                let approval = match state.store.create_playbook_approval(&row).await {
                                    Ok(a) => a,
                                    Err(err) => {
                                        run.context = persistable(&ctx);
                                        finish(state, run, "failed", Some(format!("Approval could not be requested: {err}"))).await;
                                        return;
                                    }
                                };
                                ctx["_approval"] = json!({"id": approval.id, "stepId": step.id, "onReject": on_reject});
                                push_log(run, log_entry(&step.id, &step.name, &step.action, "waiting", started, Value::Object(shown), json!({"approvalId": approval.id, "expiresAt": expires}), &outcome.summary, None, attempts));
                                run.status = "waiting_approval".into();
                                run.context = persistable(&ctx);
                                let _ = state.store.save_playbook_run(run).await;
                                publish(state, run);
                                state.bus.publish(TOPIC, json!({"kind": "approval", "approval": approval}));
                                return;
                            }
                        }
                    }
                    Err(err) => {
                        push_log(run, log_entry(&step.id, &step.name, &step.action, "failed", started, Value::Object(shown), Value::Null, &format!("Failed: {err}"), Some(&err), attempts));
                        ctx["steps"][&step.id] = json!({"error": err});
                        if step.continue_on_error {
                            run.pc = pc as i64 + 1;
                        } else {
                            run.context = persistable(&ctx);
                            finish(state, run, "failed", Some(format!("Step \"{}\" failed: {err}", if step.name.is_empty() { &step.id } else { &step.name }))).await;
                            return;
                        }
                    }
                }
            }
        }
        if !dry {
            run.context = persistable(&ctx);
            let _ = state.store.save_playbook_run(run).await;
        }
    }
}

pub async fn decide(state: &AppState, approval_id: &str, approved: bool, by: &str, comment: Option<&str>, expired: bool) -> Result<PlaybookRunRow, ApiError> {
    let decision = if expired { "expired" } else if approved { "approved" } else { "rejected" };
    let row = state.store.decide_playbook_approval(approval_id, decision, by, comment).await?.ok_or_else(|| ApiError::conflict("This approval was already decided"))?;
    let effective = if expired { row.on_timeout == "approve" } else { approved };
    if !state.store.claim_playbook_run(&row.run_id, "waiting_approval").await? {
        return Err(ApiError::conflict("The run is no longer waiting for approval"));
    }
    let mut run = state.store.playbook_run(&row.run_id).await?;
    let mut ctx = run.context.clone();
    let on_reject = ctx["_approval"]["onReject"].as_str().unwrap_or("stop").to_string();
    if let Some(map) = ctx.as_object_mut() {
        map.remove("_approval");
    }
    let output = json!({"approved": effective, "decision": decision, "by": by, "comment": comment});
    ctx["steps"][&row.step_id] = output.clone();
    if let Some(list) = run.steps.as_array_mut() {
        if let Some(entry) = list.iter_mut().rev().find(|e| e["id"].as_str() == Some(row.step_id.as_str()) && e["status"] == "waiting") {
            entry["status"] = json!(if effective { "approved" } else { "rejected" });
            entry["output"] = output.clone();
            entry["finishedAt"] = json!(Utc::now().to_rfc3339());
            entry["summary"] = json!(match decision {
                "expired" => format!("No answer in time: treated as {}", if effective { "approved" } else { "rejected" }),
                d => format!("{} by {by}{}", if d == "approved" { "Approved" } else { "Rejected" }, comment.filter(|c| !c.is_empty()).map(|c| format!(": {c}")).unwrap_or_default()),
            });
        }
    }
    run.context = ctx;
    state.bus.publish(TOPIC, json!({"kind": "approval", "approval": row}));
    if !effective && on_reject != "continue" {
        finish(state, &mut run, "rejected", Some(format!("Approval {decision} by {by}"))).await;
        return Ok(run);
    }
    run.pc += 1;
    run.status = "queued".into();
    state.store.save_playbook_run(&run).await?;
    launch(state, run.id.clone());
    Ok(run)
}

pub async fn cancel(state: &AppState, run_id: &str) -> Result<PlaybookRunRow, ApiError> {
    let mut run = state.store.playbook_run(run_id).await.map_err(|_| ApiError::not_found("Run not found"))?;
    if FINAL.contains(&run.status.as_str()) {
        return Err(ApiError::conflict("The run has already finished"));
    }
    state.store.cancel_run_approvals(run_id).await?;
    finish(state, &mut run, "cancelled", Some("Cancelled".into())).await;
    Ok(run)
}

async fn resume_due(state: &AppState) {
    let Ok(runs) = state.store.due_playbook_runs(&Utc::now().to_rfc3339(), 50).await else { return };
    for run in runs {
        if let Ok(true) = state.store.claim_playbook_run(&run.id, "waiting").await {
            if let Ok(mut fresh) = state.store.playbook_run(&run.id).await {
                fresh.status = "queued".into();
                let _ = state.store.save_playbook_run(&fresh).await;
                launch(state, fresh.id);
            }
        }
    }
}

async fn expire_approvals(state: &AppState) {
    let Ok(rows) = state.store.expired_playbook_approvals(&Utc::now().to_rfc3339()).await else { return };
    for row in rows {
        if let Err(err) = decide(state, &row.id, false, "timeout", None, true).await {
            tracing::debug!("playbooks: approval {} not expired: {}", row.id, err.message);
        }
    }
}

async fn expire_blocks(state: &AppState) {
    let Ok(ips) = state.store.expired_playbook_blocks(&Utc::now().to_rfc3339()).await else { return };
    for ip in ips {
        match state.store.set_ip_denied_entry(&ip, false).await {
            Ok(_) => {
                let _ = state.store.forget_playbook_block(&ip).await;
                crate::audit::record(state, Actor::named("playbooks", None), "playbook.block_expired", Some(("ip", &ip)), json!({})).await;
            }
            Err(err) => tracing::warn!("playbooks: block on {ip} not lifted: {err}"),
        }
    }
}

async fn schedules(state: &AppState) {
    let list = loaded(state).await;
    let now = Utc::now();
    let eng = engine(state);
    for item in list.iter().filter(|l| l.def.trigger.kind == "schedule") {
        let Some(cron) = item.def.trigger.cron.as_deref() else { continue };
        let Ok(schedule) = model::cron_schedule(cron) else { continue };
        let key = format!("{}:{}", item.row.id, item.row.version);
        let due = {
            let mut inner = eng.lock();
            if inner.next_fire.len() > 5000 {
                inner.next_fire.clear();
            }
            let next = match inner.next_fire.get(&key) {
                Some(next) => *next,
                None => {
                    if let Some(next) = schedule.after(&now).next() {
                        inner.next_fire.insert(key.clone(), next);
                    }
                    continue;
                }
            };
            if next > now {
                continue;
            }
            match schedule.after(&now).next() {
                Some(after) => inner.next_fire.insert(key.clone(), after),
                None => inner.next_fire.remove(&key),
            };
            next
        };
        if !eng.allow_rate(&item.row.id, item.def.settings.max_runs_per_hour) {
            eng.note_skip(&item.row.id);
            continue;
        }
        let event = Event { kind: "schedule".into(), action: "scheduled".into(), alert: None, incident: None };
        let run_id = uuid::Uuid::new_v4().to_string();
        let ctx = base_context(state, &item.row, &item.def, &event, &run_id, false, json!({"scheduledFor": due.to_rfc3339()})).await;
        if !trigger::eval(&item.def.conditions, &ctx) {
            continue;
        }
        let dedupe = Some(format!("{}:v{}:cron:{}", item.row.id, item.row.version, due.timestamp()));
        match create_run(state, &item.row, &item.def, &event, run_id, ctx, "schedule", dedupe, vec![item.row.id.clone()]).await {
            Ok(Some(run)) => launch(state, run.id),
            Ok(None) => {}
            Err(err) => tracing::warn!("playbooks: scheduled run not created: {err}"),
        }
    }
}

pub async fn subject_event(state: &AppState, alert_id: Option<&str>, incident_id: Option<&str>, trigger: &str) -> Result<Event, ApiError> {
    let mut event = Event { kind: if incident_id.is_some() && alert_id.is_none() { "incident".into() } else { "alert".into() }, action: "manual".into(), alert: None, incident: None };
    if let Some(id) = alert_id.filter(|s| !s.is_empty()) {
        event.alert = Some(alert_by_id(state, id).await.ok_or_else(|| ApiError::not_found("Alert not found"))?);
        event.kind = "alert".into();
    }
    if let Some(id) = incident_id.filter(|s| !s.is_empty()) {
        let row = state.store.incident(id).await.map_err(|_| ApiError::not_found("Incident not found"))?;
        event.incident = Some(incident_value(state, &row));
        if event.alert.is_none() {
            event.kind = "incident".into();
        }
    }
    if trigger == "schedule" && event.alert.is_none() && event.incident.is_none() {
        event.kind = "schedule".into();
    }
    Ok(event)
}

pub async fn run_manual(state: &AppState, row: &PlaybookRow, def: &Definition, event: Event, by: &str, input: Value) -> Result<PlaybookRunRow, ApiError> {
    let run_id = uuid::Uuid::new_v4().to_string();
    let ctx = base_context(state, row, def, &event, &run_id, false, input).await;
    let run = create_run(state, row, def, &event, run_id, ctx, by, None, vec![row.id.clone()]).await?.ok_or_else(|| ApiError::conflict("Run not created"))?;
    launch(state, run.id.clone());
    Ok(run)
}

pub async fn dry_run(state: &AppState, row: &PlaybookRow, def: &Definition, event: Event, by: &str, persist: bool) -> PlaybookRunRow {
    let run_id = uuid::Uuid::new_v4().to_string();
    let ctx = base_context(state, row, def, &event, &run_id, true, Value::Null).await;
    let subject = event.subject();
    let mut run = PlaybookRunRow {
        id: run_id,
        playbook_id: row.id.clone(),
        playbook_name: row.name.clone(),
        version: row.version,
        status: "running".into(),
        dry_run: true,
        trigger_kind: def.trigger.kind.clone(),
        trigger_event: Some("dry_run".into()),
        subject_type: subject.as_ref().map(|s| s.0.to_string()),
        subject_id: subject.map(|s| s.1),
        started_by: by.to_string(),
        context: ctx.clone(),
        steps: json!([]),
        chain: vec![row.id.clone()],
        created_at: Utc::now().to_rfc3339(),
        started_at: Some(Utc::now().to_rfc3339()),
        ..PlaybookRunRow::default()
    };
    let matched = trigger::eval(&def.conditions, &ctx);
    if !matched {
        push_log(&mut run, json!({"id": "conditions", "name": "Conditions", "action": "conditions", "status": "skipped", "summary": "The conditions do not match this input, so a real run would not start. Steps are shown anyway.", "input": def.conditions, "output": {"result": false}}));
    }
    if tokio::time::timeout(Duration::from_secs(60), execute(state, &mut run, def)).await.is_err() {
        finish(state, &mut run, "failed", Some("Dry run took longer than 60 s".into())).await;
    }
    run.context = persistable(&run.context);
    if persist && !row.id.is_empty() {
        let mut stored = run.clone();
        stored.dedupe_key = None;
        if state.store.insert_playbook_run(&stored).await.is_ok() {
            let _ = state.store.save_playbook_run(&stored).await;
        }
    }
    run
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_guard_refuses_cycles_and_deep_chains() {
        assert_eq!(loop_guard(&[], "p").unwrap(), vec!["p".to_string()]);
        assert!(loop_guard(&["p".into()], "p").is_err());
        assert!(loop_guard(&["a".into(), "p".into()], "p").is_err());
        assert_eq!(loop_guard(&["a".into()], "b").unwrap(), vec!["a".to_string(), "b".to_string()]);
        assert!(loop_guard(&["a".into(), "b".into(), "c".into(), "d".into()], "e").is_err());
    }

    #[test]
    fn causes_expire_merge_and_feed_the_guard() {
        let eng = Engine::default();
        eng.record_causes(&["alert:1".into()], &["p".into()]);
        eng.record_causes(&["alert:1".into()], &["q".into()]);
        let chain = eng.chain_for(&["alert:1".into(), "incident:9".into()]);
        assert_eq!(chain, vec!["p".to_string(), "q".to_string()]);
        assert!(loop_guard(&chain, "p").is_err());
        assert!(loop_guard(&eng.chain_for(&["alert:2".into()]), "p").is_ok());
    }

    #[test]
    fn rate_limit_counts_per_playbook() {
        let eng = Engine::default();
        assert!(eng.allow_rate("p", 2));
        assert!(eng.allow_rate("p", 2));
        assert!(!eng.allow_rate("p", 2));
        assert!(eng.allow_rate("q", 2));
        assert!(eng.allow_rate("p", 0));
    }

    #[test]
    fn dedupe_is_one_run_per_subject_and_version() {
        let row = PlaybookRow { id: "p".into(), version: 3, ..PlaybookRow::default() };
        let def = Definition::default();
        let ev = Event { kind: "alert".into(), action: "updated".into(), alert: Some(json!({"id": "a1", "updatedAt": "t1"})), incident: None };
        assert_eq!(dedupe_key(&row, &def, &ev).unwrap(), "p:v3:alert:a1");
        let mut rerun = def.clone();
        rerun.settings.rerun_on_update = true;
        assert_eq!(dedupe_key(&row, &rerun, &ev).unwrap(), "p:v3:alert:a1:updated:t1");
        let inc = Event { kind: "incident".into(), action: "status_changed".into(), alert: None, incident: Some(json!({"id": "i", "status": "resolved"})) };
        assert_eq!(dedupe_key(&row, &def, &inc).unwrap(), "p:v3:incident:i:status:resolved");
        let sched = Event { kind: "schedule".into(), ..Event::default() };
        assert!(dedupe_key(&row, &def, &sched).is_none());
    }

    #[test]
    fn incident_status_changes_are_detected() {
        let eng = Engine::default();
        assert_eq!(eng.status_change("i", "open"), None);
        assert_eq!(eng.status_change("i", "open"), None);
        assert_eq!(eng.status_change("i", "resolved"), Some("open".into()));
    }
}
