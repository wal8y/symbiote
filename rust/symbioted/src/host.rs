use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use symbiote_host::{
    hash_node_token, node_token_from_hex, node_token_matches, now_ms, valid_node_token, Collector, Detection, HistoryPoint,
    HostWatch, Snapshot, WatchStatus,
};
use symbiote_mcp::ActionError;
use symbiote_store::{require, Capability, Store};
use tokio::sync::mpsc;
use tracing::{info, warn};

use crate::http::{caller, AppError};
use crate::state::AppState;

const HISTORY: usize = 120;
const NODES_SETTING: &str = "host_nodes";
const INTEGRITY_SETTING: &str = "host_integrity";
const SEVERITIES: &[&str] = &["low", "medium", "high", "critical"];

#[derive(Default)]
struct View {
    name: String,
    snap: Option<Arc<Snapshot>>,
    history: VecDeque<HistoryPoint>,
    status: Option<WatchStatus>,
    last_seen: u64,
}

impl View {
    fn push(&mut self, snap: Snapshot, status: Option<WatchStatus>) {
        self.history.push_back(snap.point());
        while self.history.len() > HISTORY {
            self.history.pop_front();
        }
        self.last_seen = now_ms();
        self.snap = Some(Arc::new(snap));
        if status.is_some() {
            self.status = status;
        }
    }
}

#[derive(Default)]
pub struct HostHub {
    local: Mutex<View>,
    nodes: Mutex<HashMap<String, View>>,
    watched_at: AtomicU64,
    emitted: Mutex<HashMap<String, u64>>,
    enabled: std::sync::atomic::AtomicBool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NodeRecord {
    id: String,
    name: String,
    token_hash: String,
    created_at: String,
    created_by: String,
}

#[derive(Serialize, Deserialize)]
pub struct NodePush {
    snapshot: Snapshot,
    #[serde(default)]
    status: Option<WatchStatus>,
    #[serde(default)]
    detections: Vec<Detection>,
}

impl HostHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn touch(&self) {
        self.watched_at.store(now_ms(), Ordering::Relaxed);
    }

    fn watched(&self) -> bool {
        now_ms().saturating_sub(self.watched_at.load(Ordering::Relaxed)) < 10_000
    }

    pub(crate) fn local_vitals(&self) -> (Option<Arc<Snapshot>>, Vec<HistoryPoint>, Option<WatchStatus>, u64, bool) {
        self.touch();
        let enabled = self.enabled.load(Ordering::Relaxed);
        match self.local.lock() {
            Ok(view) => (view.snap.clone(), view.history.iter().cloned().collect(), view.status.clone(), view.last_seen, enabled),
            Err(_) => (None, Vec::new(), None, 0, enabled),
        }
    }

    fn local_service(&self) -> String {
        let name = self.local.lock().map(|v| v.name.clone()).unwrap_or_default();
        format!("host:{}", if name.is_empty() { "local".into() } else { name })
    }

    fn should_emit(&self, service: &str, det: &Detection) -> bool {
        let key = format!("{service}|{}|{}", det.rule, det.key);
        let now = now_ms();
        let Ok(mut emitted) = self.emitted.lock() else { return true };
        if emitted.len() > 5_000 {
            emitted.retain(|_, at| now.saturating_sub(*at) < 600_000);
        }
        match emitted.get(&key) {
            Some(at) if now.saturating_sub(*at) < 600_000 => false,
            _ => {
                emitted.insert(key, now);
                true
            }
        }
    }
}

fn now_secs() -> u64 {
    now_ms() / 1000
}

enum Msg {
    Detections(String, Vec<Detection>),
    Baseline(BTreeMap<String, String>),
    AuthLines(Vec<String>),
}

async fn record(store: &Store, hub: &HostHub, service: &str, detections: Vec<Detection>) {
    for det in detections {
        if !hub.should_emit(service, &det) {
            continue;
        }
        let severity = if SEVERITIES.contains(&det.severity.as_str()) { det.severity.as_str() } else { "medium" };
        match store.open_alert(service, Some(&det.key), &det.rule, severity, &det.message, None, None).await {
            Ok(_) => info!(service, rule = %det.rule, key = %det.key, "host detection"),
            Err(err) => warn!(%err, "host detection could not be stored"),
        }
    }
}

pub fn spawn(state: AppState) {
    if matches!(std::env::var("SYMBIOTE_HOST_MONITOR").as_deref(), Ok("off" | "0" | "false")) {
        return;
    }
    state.host.enabled.store(true, Ordering::Relaxed);
    let (tx, mut rx) = mpsc::unbounded_channel::<Msg>();
    let store = state.store.clone();
    let hub = state.host.clone();
    let detections = state.clone();
    tokio::spawn(async move {
        let seed: BTreeMap<String, String> = match store.setting(INTEGRITY_SETTING).await {
            Ok(Some(text)) => serde_json::from_str(&text).unwrap_or_default(),
            _ => BTreeMap::new(),
        };
        let sampler_hub = hub.clone();
        std::thread::Builder::new()
            .name("symbiote-host".into())
            .spawn(move || sample_loop(sampler_hub, seed, tx))
            .ok();
        while let Some(msg) = rx.recv().await {
            match msg {
                Msg::Detections(service, list) => record(&store, &hub, &service, list).await,
                Msg::AuthLines(lines) => crate::detections::auth_lines(&detections, lines),
                Msg::Baseline(map) => {
                    if let Ok(text) = serde_json::to_string(&map) {
                        let _ = store.set_setting(INTEGRITY_SETTING, &text).await;
                    }
                }
            }
        }
    });
}

fn sample_loop(hub: Arc<HostHub>, seed: BTreeMap<String, String>, tx: mpsc::UnboundedSender<Msg>) {
    let mut collector = Collector::new();
    let mut watch = HostWatch::from_env(now_secs());
    watch.seed_integrity(seed);
    if let Ok(mut local) = hub.local.lock() {
        local.name = collector.hostname().to_string();
    }
    let service = hub.local_service();
    let mut last_auth = 0u64;
    let mut last_integrity = 0u64;
    let mut last_baseline: BTreeMap<String, String> = BTreeMap::new();
    std::thread::sleep(Duration::from_millis(400));
    loop {
        let started = std::time::Instant::now();
        let snap = collector.sample(Duration::from_secs(5));
        let now = now_secs();
        let mut found = watch.scan_snapshot(&snap, now);
        if now.saturating_sub(last_auth) >= 5 {
            let (hits, lines) = watch.scan_auth_lines(now);
            found.extend(hits);
            if !lines.is_empty() && tx.send(Msg::AuthLines(lines)).is_err() {
                return;
            }
            last_auth = now;
        }
        if now.saturating_sub(last_integrity) >= 30 {
            found.extend(watch.scan_integrity(now));
            last_integrity = now;
            let baseline = watch.integrity.baseline();
            if baseline != last_baseline {
                last_baseline = baseline.clone();
                if tx.send(Msg::Baseline(baseline)).is_err() {
                    return;
                }
            }
        }
        let status = watch.status(now);
        if let Ok(mut local) = hub.local.lock() {
            local.push(snap, Some(status));
        }
        if !found.is_empty() && tx.send(Msg::Detections(service.clone(), found)).is_err() {
            return;
        }
        let interval = if hub.watched() { Duration::from_secs(1) } else { Duration::from_secs(15) };
        while started.elapsed() < interval {
            std::thread::sleep(Duration::from_millis(200));
            if hub.watched() && started.elapsed() >= Duration::from_secs(1) {
                break;
            }
        }
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/host/snapshot", get(snapshot))
        .route("/api/host/history", get(history))
        .route("/api/host/processes", get(processes))
        .route("/api/host/ports", get(ports))
        .route("/api/host/detections", get(detections))
        .route("/api/host/nodes", get(list_nodes).post(create_node))
        .route("/api/host/nodes/{id}", delete(revoke_node))
        .route("/api/host/ingest", post(ingest))
        .route("/api/host/block", post(block))
}

#[derive(Deserialize, Default)]
struct HostQuery {
    node: Option<String>,
    processes: Option<String>,
    sort: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
    all: Option<bool>,
}

fn node_id(q: &HostQuery) -> Option<&str> {
    q.node.as_deref().filter(|n| !n.is_empty() && *n != "local")
}

fn with_view<T>(state: &AppState, q: &HostQuery, f: impl FnOnce(&View) -> T) -> Result<T, AppError> {
    match node_id(q) {
        None => {
            let view = state.host.local.lock().map_err(|_| AppError::bad("host monitor unavailable"))?;
            Ok(f(&view))
        }
        Some(id) => {
            let nodes = state.host.nodes.lock().map_err(|_| AppError::bad("host monitor unavailable"))?;
            let view = nodes.get(id).ok_or(ActionError::NotFound("no data from that node yet".into()))?;
            Ok(f(view))
        }
    }
}

async fn reader(state: &AppState, headers: &HeaderMap) -> Result<symbiote_store::User, AppError> {
    let user = caller(state, headers).await?;
    require(&user, Capability::ReadMonitor)?;
    Ok(user)
}

fn filter_processes(snap: &Snapshot, q: &HostQuery, default_limit: usize) -> Value {
    let mut copy = Snapshot { processes: snap.processes.clone(), ..Default::default() };
    copy.sort_processes(q.sort.as_deref().unwrap_or("cpu"));
    let needle = q.q.as_deref().unwrap_or("").trim().to_lowercase();
    let limit = q.limit.unwrap_or(default_limit).clamp(1, 2000);
    let list: Vec<_> = copy
        .processes
        .into_iter()
        .filter(|p| needle.is_empty() || p.name.to_lowercase().contains(&needle) || p.cmd.to_lowercase().contains(&needle) || p.pid.to_string() == needle || p.user.as_deref().is_some_and(|u| u.to_lowercase() == needle))
        .take(limit)
        .collect();
    json!(list)
}

async fn snapshot(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<HostQuery>) -> Result<Json<Value>, AppError> {
    reader(&state, &headers).await?;
    state.host.touch();
    let enabled = state.host.enabled.load(Ordering::Relaxed);
    let watched = state.host.watched();
    with_view(&state, &q, |view| {
        let Some(snap) = view.snap.clone() else {
            return Json(json!({"node": node_id(&q).unwrap_or("local"), "name": view.name, "snapshot": null, "enabled": enabled}));
        };
        let processes = match q.processes.as_deref() {
            Some("all") => filter_processes(&snap, &q, 2000),
            Some(n) => filter_processes(&snap, &HostQuery { limit: n.parse().ok(), ..Default::default() }, 25),
            None => filter_processes(&snap, &HostQuery { sort: q.sort.clone(), q: q.q.clone(), ..Default::default() }, 25),
        };
        let mut body = serde_json::to_value(&*snap).unwrap_or(json!({}));
        body["processes"] = processes;
        let age = now_ms().saturating_sub(view.last_seen);
        Json(json!({
            "node": node_id(&q).unwrap_or("local"),
            "name": view.name,
            "snapshot": body,
            "status": view.status,
            "age_ms": age,
            "stale": age > if node_id(&q).is_some() { 30_000 } else { 20_000 },
            "sampling": if node_id(&q).is_some() { "push" } else if watched { "live" } else { "idle" },
            "enabled": enabled,
        }))
    })
}

async fn history(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<HostQuery>) -> Result<Json<Value>, AppError> {
    reader(&state, &headers).await?;
    state.host.touch();
    with_view(&state, &q, |view| Json(json!({"points": view.history, "capacity": HISTORY})))
}

async fn processes(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<HostQuery>) -> Result<Json<Value>, AppError> {
    reader(&state, &headers).await?;
    with_view(&state, &q, |view| match &view.snap {
        Some(snap) => Json(json!({"total": snap.process_count, "processes": filter_processes(snap, &q, 300)})),
        None => Json(json!({"total": 0, "processes": []})),
    })
}

async fn ports(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<HostQuery>) -> Result<Json<Value>, AppError> {
    reader(&state, &headers).await?;
    with_view(&state, &q, |view| Json(json!({"ports": view.snap.as_ref().map(|s| s.ports.clone()).unwrap_or_default()})))
}

async fn service_for(state: &AppState, q: &HostQuery) -> Result<String, AppError> {
    match node_id(q) {
        None => Ok(state.host.local_service()),
        Some(id) => {
            let nodes = load_nodes(&state.store).await?;
            let node = nodes.iter().find(|n| n.id == id).ok_or(ActionError::NotFound("unknown node".into()))?;
            Ok(format!("node:{}", node.name))
        }
    }
}

async fn detections(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<HostQuery>) -> Result<Json<Value>, AppError> {
    reader(&state, &headers).await?;
    let service = service_for(&state, &q).await?;
    let rows = state.store.list_alerts_with_rule_prefix("host.", Some(&service), q.all.unwrap_or(false), q.limit.unwrap_or(100) as i64).await?;
    let status = with_view(&state, &q, |view| view.status.clone()).unwrap_or(None);
    Ok(Json(json!({"service": service, "status": status, "detections": rows})))
}

async fn load_nodes(store: &Store) -> Result<Vec<NodeRecord>, AppError> {
    Ok(match store.setting(NODES_SETTING).await? {
        Some(text) => serde_json::from_str(&text).unwrap_or_default(),
        None => Vec::new(),
    })
}

async fn save_nodes(store: &Store, nodes: &[NodeRecord]) -> Result<(), AppError> {
    let text = serde_json::to_string(nodes).map_err(|e| AppError::bad(e.to_string()))?;
    store.set_setting(NODES_SETTING, &text).await?;
    Ok(())
}

async fn list_nodes(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    reader(&state, &headers).await?;
    let nodes = load_nodes(&state.store).await?;
    let live = state.host.nodes.lock().map_err(|_| AppError::bad("host monitor unavailable"))?;
    let local = state.host.local.lock().map(|v| v.name.clone()).unwrap_or_default();
    let list: Vec<Value> = nodes
        .iter()
        .map(|n| {
            let view = live.get(&n.id);
            let last_seen = view.map(|v| v.last_seen).unwrap_or(0);
            json!({
                "id": n.id,
                "name": n.name,
                "created_at": n.created_at,
                "created_by": n.created_by,
                "last_seen": (last_seen > 0).then_some(last_seen),
                "online": last_seen > 0 && now_ms().saturating_sub(last_seen) < 30_000,
                "hostname": view.and_then(|v| v.snap.as_ref().map(|s| s.host.hostname.clone())),
            })
        })
        .collect();
    Ok(Json(json!({"local": {"id": "local", "name": local}, "nodes": list})))
}

#[derive(Deserialize)]
struct CreateNode {
    name: String,
}

fn valid_node_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 48 && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

async fn create_node(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<CreateNode>) -> Result<(StatusCode, Json<Value>), AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::AttachService)?;
    let name = body.name.trim().to_string();
    if !valid_node_name(&name) {
        return Err(AppError::bad("node name: 1-48 letters, digits, dot, dash or underscore"));
    }
    let mut nodes = load_nodes(&state.store).await?;
    if nodes.iter().any(|n| n.name == name) {
        return Err(ActionError::Conflict("a node with that name exists".into()).into());
    }
    if nodes.len() >= 200 {
        return Err(AppError::bad("node limit reached"));
    }
    let token = node_token_from_hex(&symbiote_core::random_hex(24));
    let record = NodeRecord {
        id: symbiote_core::random_hex(8),
        name: name.clone(),
        token_hash: hash_node_token(&token),
        created_at: chrono::Utc::now().to_rfc3339(),
        created_by: user.email.clone(),
    };
    nodes.push(record.clone());
    save_nodes(&state.store, &nodes).await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "node": {"id": record.id, "name": record.name, "created_at": record.created_at},
            "token": token,
            "command": format!("symbiote node --server <console url> --token {token}"),
        })),
    ))
}

async fn revoke_node(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::AttachService)?;
    let mut nodes = load_nodes(&state.store).await?;
    let before = nodes.len();
    nodes.retain(|n| n.id != id);
    if nodes.len() == before {
        return Err(ActionError::NotFound("unknown node".into()).into());
    }
    save_nodes(&state.store, &nodes).await?;
    if let Ok(mut live) = state.host.nodes.lock() {
        live.remove(&id);
    }
    Ok(Json(json!({"revoked": id})))
}

fn sanitize(mut snap: Snapshot) -> Snapshot {
    snap.host.hostname = symbiote_host::truncate(&snap.host.hostname, 128);
    snap.host.os = symbiote_host::truncate(&snap.host.os, 128);
    snap.host.kernel = symbiote_host::truncate(&snap.host.kernel, 128);
    snap.cpu.cores.truncate(1024);
    snap.disks.truncate(64);
    snap.net.truncate(64);
    snap.temps.truncate(64);
    snap.ports.truncate(1000);
    snap.sort_processes("cpu");
    snap.processes.truncate(500);
    for p in &mut snap.processes {
        p.name = symbiote_host::truncate(&p.name, 64);
        p.cmd = symbiote_host::truncate(&p.cmd, 300);
    }
    snap.taken_at = now_ms();
    snap
}

async fn ingest(State(state): State<AppState>, headers: HeaderMap, raw: axum::body::Bytes) -> Result<Json<Value>, AppError> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|t| valid_node_token(t))
        .ok_or(ActionError::Unauthorized)?;
    let nodes = load_nodes(&state.store).await?;
    let node = nodes.iter().find(|n| node_token_matches(token, &n.token_hash)).ok_or(ActionError::Unauthorized)?;
    let body: NodePush = serde_json::from_slice(&raw).map_err(|e| AppError::bad(format!("invalid node payload: {e}")))?;
    {
        let mut live = state.host.nodes.lock().map_err(|_| AppError::bad("host monitor unavailable"))?;
        let view = live.entry(node.id.clone()).or_default();
        if now_ms().saturating_sub(view.last_seen) < 900 {
            return Err(AppError::Rate { retry: 1 });
        }
        view.name = node.name.clone();
        view.push(sanitize(body.snapshot), body.status);
    }
    let detections: Vec<Detection> = body
        .detections
        .into_iter()
        .take(200)
        .filter(|d| d.rule.starts_with("host.") && d.rule.len() <= 40)
        .map(|d| Detection::new(&d.rule, &d.key, &d.severity, d.message, d.ip, d.at))
        .collect();
    let accepted = detections.len();
    record(&state.store, &state.host, &format!("node:{}", node.name), detections).await;
    Ok(Json(json!({"ok": true, "node": node.name, "accepted": accepted})))
}

#[derive(Deserialize)]
struct BlockBody {
    ip: String,
}

pub fn firewall_commands(ip: &IpAddr) -> Value {
    let v6 = ip.is_ipv6();
    let family = if v6 { "ip6" } else { "ip" };
    json!({
        "nftables": format!("sudo nft add table inet symbiote; sudo nft add chain inet symbiote input '{{ type filter hook input priority -10; }}'; sudo nft add rule inet symbiote input {family} saddr {ip} drop"),
        "iptables": format!("sudo {} -I INPUT -s {ip} -j DROP", if v6 { "ip6tables" } else { "iptables" }),
        "ufw": format!("sudo ufw insert 1 deny from {ip}"),
        "pf": format!("sudo pfctl -t symbiote_block -T add {ip}   (needs table <symbiote_block> persist and block in quick from <symbiote_block> in /etc/pf.conf)"),
        "windows": format!("netsh advfirewall firewall add rule name=\"Symbiote block {ip}\" dir=in action=block remoteip={ip}"),
    })
}

async fn block(State(state): State<AppState>, headers: HeaderMap, Json(body): Json<BlockBody>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::AttachService)?;
    let ip: IpAddr = body.ip.trim().parse().map_err(|_| AppError::bad("ip must be a single IPv4 or IPv6 address"))?;
    if ip.is_loopback() || ip.is_unspecified() {
        return Err(AppError::bad("refusing to block a loopback or unspecified address"));
    }
    let added = state.store.deny_ip(&ip.to_string()).await?;
    info!(ip = %ip, by = %user.email, "host block requested");
    Ok(Json(json!({
        "ip": ip.to_string(),
        "deny_list": if added { "added" } else { "already listed or allow-listed" },
        "note": "Symbiote now rejects this IP at its proxy. To drop it at the host firewall run one of these as an administrator; Symbiote never runs privileged commands itself.",
        "commands": firewall_commands(&ip),
    })))
}

fn arg_value(args: &[String], name: &str) -> Option<String> {
    let flag = format!("--{name}");
    let prefix = format!("--{name}=");
    args.iter().enumerate().find_map(|(i, a)| {
        if a == &flag {
            args.get(i + 1).cloned()
        } else {
            a.strip_prefix(&prefix).map(str::to_string)
        }
    })
}

fn allowed_server(url: &str) -> Result<String, String> {
    let url = url.trim().trim_end_matches('/').to_string();
    let lower = url.to_lowercase();
    if lower.starts_with("https://") {
        return Ok(url);
    }
    if let Some(rest) = lower.strip_prefix("http://") {
        let host = rest.split(['/', ':']).next().unwrap_or("");
        if matches!(host, "localhost" | "127.0.0.1") || rest.starts_with("[::1]") || std::env::var("SYMBIOTE_NODE_ALLOW_HTTP").is_ok_and(|v| v == "1") {
            return Ok(url);
        }
        return Err("--server must use https:// (plain http is only allowed for localhost, or with SYMBIOTE_NODE_ALLOW_HTTP=1)".into());
    }
    Err("--server must be an http(s) URL of the Symbiote console".into())
}

pub async fn run_node() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(2).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("usage: symbiote node --server <console url> --token <node token> [--interval <seconds>]\n\nPushes this machine's metrics and host threat detections to a central Symbiote.\nCreate the token on the Infrastructure page of the central console.\nEnvironment: SYMBIOTE_NODE_SERVER, SYMBIOTE_NODE_TOKEN, SYMBIOTE_AUTH_LOG and the SYMBIOTE_HOST_* detection settings.");
        return Ok(());
    }
    let server = arg_value(&args, "server").or_else(|| std::env::var("SYMBIOTE_NODE_SERVER").ok()).ok_or_else(|| anyhow::anyhow!("--server is required"))?;
    let token = arg_value(&args, "token").or_else(|| std::env::var("SYMBIOTE_NODE_TOKEN").ok()).ok_or_else(|| anyhow::anyhow!("--token is required"))?;
    if !valid_node_token(&token) {
        anyhow::bail!("that does not look like a Symbiote node token (sym_node_...)");
    }
    let interval = arg_value(&args, "interval").and_then(|v| v.parse::<u64>().ok()).unwrap_or(5).clamp(2, 300);
    let server = allowed_server(&server).map_err(|e| anyhow::anyhow!(e))?;
    let url = format!("{server}/api/host/ingest");
    let client = reqwest::Client::builder().timeout(Duration::from_secs(15)).build()?;
    let mut collector = Collector::new();
    let mut watch = HostWatch::from_env(now_secs());
    let mut pending: Vec<Detection> = Vec::new();
    let mut last_auth = 0u64;
    let mut last_integrity = 0u64;
    let mut failures = 0u32;
    info!(server = %server, interval, "node mode: pushing host telemetry");
    tokio::time::sleep(Duration::from_millis(400)).await;
    loop {
        let (c, w, snap, found, la, li) = tokio::task::spawn_blocking(move || {
            let snap = collector.sample(Duration::from_secs(5));
            let now = now_secs();
            let mut found = watch.scan_snapshot(&snap, now);
            if now.saturating_sub(last_auth) >= 5 {
                found.extend(watch.scan_auth(now));
                last_auth = now;
            }
            if now.saturating_sub(last_integrity) >= 30 {
                found.extend(watch.scan_integrity(now));
                last_integrity = now;
            }
            (collector, watch, snap, found, last_auth, last_integrity)
        })
        .await?;
        collector = c;
        watch = w;
        last_auth = la;
        last_integrity = li;
        pending.extend(found);
        if pending.len() > 500 {
            let drop = pending.len() - 500;
            pending.drain(..drop);
        }
        let push = NodePush { snapshot: snap.trimmed(200), status: Some(watch.status(now_secs())), detections: pending.clone() };
        match client.post(&url).bearer_auth(&token).json(&push).send().await {
            Ok(resp) if resp.status().is_success() => {
                if failures > 0 {
                    info!("node mode: connection restored");
                }
                failures = 0;
                pending.clear();
            }
            Ok(resp) if resp.status() == StatusCode::UNAUTHORIZED => {
                anyhow::bail!("the console rejected this node token (revoked or wrong server)");
            }
            Ok(resp) => {
                failures += 1;
                warn!(status = %resp.status(), "node push rejected");
            }
            Err(err) => {
                failures += 1;
                if failures == 1 || failures % 12 == 0 {
                    warn!(%err, "node push failed; will retry");
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(interval)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_server_must_be_https_unless_local() {
        assert!(allowed_server("https://soc.example.com/").is_ok());
        assert!(allowed_server("http://127.0.0.1:7731").is_ok());
        assert!(allowed_server("http://localhost:7731").is_ok());
        assert!(allowed_server("http://soc.example.com").is_err());
        assert!(allowed_server("ftp://x").is_err());
    }

    #[test]
    fn firewall_commands_cover_families() {
        let v4 = firewall_commands(&"203.0.113.7".parse().unwrap());
        assert!(v4["iptables"].as_str().unwrap().contains("iptables -I INPUT -s 203.0.113.7 -j DROP"));
        assert!(v4["nftables"].as_str().unwrap().contains("ip saddr 203.0.113.7 drop"));
        let v6 = firewall_commands(&"2001:db8::1".parse().unwrap());
        assert!(v6["iptables"].as_str().unwrap().starts_with("sudo ip6tables"));
        assert!(v6["nftables"].as_str().unwrap().contains("ip6 saddr 2001:db8::1"));
    }

    #[test]
    fn node_names_are_restricted() {
        assert!(valid_node_name("web-01.eu"));
        assert!(!valid_node_name(""));
        assert!(!valid_node_name("a b"));
        assert!(!valid_node_name(&"x".repeat(49)));
    }
}
