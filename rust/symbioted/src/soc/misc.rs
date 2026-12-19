use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde_json::{json, Value};
use symbiote_store::HuntFilter;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::api::{ok, ApiError, ApiResult};
use crate::audit::{record, Actor};
use crate::auth::{CurrentUser, RequireAdmin, RequireAnalyst};
use crate::state::AppState;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const PROTOCOL: &str = "2025-06-18";
pub const GAMES: [(&str, &str); 3] = [("hexworm", "Hexworm"), ("volley", "Neon Volley"), ("stackfall", "Stackfall")];

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/version", get(version))
        .route("/arcade-play/{game}", get(arcade_play))
        .route("/api/lab/fire", post(lab_fire))
        .route("/api/mcp/info", get(mcp_info))
        .route("/api/mcp/test", post(mcp_test))
}

async fn version(_user: CurrentUser) -> ApiResult {
    Ok(ok(json!({"name": "Symbiote", "version": VERSION, "games": GAMES.iter().map(|(id, _)| *id).collect::<Vec<_>>()})))
}

fn safe_json(value: &Value) -> String {
    value.to_string().replace('<', "\\u003c").replace('>', "\\u003e").replace('&', "\\u0026")
}

pub fn play_page(game: &str, nonce: &str) -> Option<String> {
    let (id, title) = GAMES.iter().find(|(id, _)| *id == game)?;
    let script = match *id {
        "hexworm" => crate::arcade::HEXWORM,
        "volley" => crate::arcade::VOLLEY,
        _ => crate::arcade::STACKFALL,
    };
    let config = json!({"game": id, "play": true, "title": title, "version": VERSION});
    Some(
        crate::arcade::GAME
            .replace("{{TITLE}}", title)
            .replace("{{NONCE}}", nonce)
            .replacen("{{STYLE}}", crate::arcade::STYLE, 1)
            .replacen("{{CONFIG}}", &safe_json(&config), 1)
            .replacen("{{COMMON}}", crate::arcade::COMMON, 1)
            .replacen("{{GAME}}", script, 1),
    )
}

async fn arcade_play(_user: CurrentUser, Path(game): Path<String>) -> Response {
    let nonce = symbiote_core::random_hex(16);
    let Some(html) = play_page(&game, &nonce) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; img-src data:; frame-ancestors 'self'; base-uri 'none'; form-action 'none'"
    );
    let mut response = Response::new(Body::from(html));
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Ok(value) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, value);
    }
    response
}

const SAMPLES: [(&str, &str, &str); 3] = [
    ("8.8.8.8", "GET", "/search?q=1%20union%20select%20password%20from%20users"),
    ("1.1.1.1", "GET", "/login?user=admin&pass=1%27%20or%20%271%27=%271"),
    ("208.67.222.222", "POST", "/api/users?q=%3Cscript%3Ealert(1)%3C/script%3E"),
];

#[derive(Default)]
struct Lab {
    state: Mutex<(usize, Option<Instant>)>,
}

fn proxy_base(state: &AppState) -> String {
    let host = state.config.proxy_host.as_str();
    let host = match host {
        "0.0.0.0" | "" => "127.0.0.1".to_string(),
        "::" => "[::1]".to_string(),
        h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
        h => h.to_string(),
    };
    format!("http://{host}:{}", state.config.proxy_port)
}

async fn lab_fire(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst) -> ApiResult {
    let index = {
        let lab = state.ext.get::<Lab>();
        let mut guard = lab.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.1.is_some_and(|at| at.elapsed() < Duration::from_millis(400)) {
            return Err(ApiError::too_many(1).with_code("lab_busy"));
        }
        guard.1 = Some(Instant::now());
        guard.0 = guard.0.wrapping_add(1);
        guard.0 - 1
    };
    let (ip, method, path) = SAMPLES[index % SAMPLES.len()];
    let marker = format!("symbiote-lab/{}", symbiote_core::random_hex(6));
    let url = format!("{}{}", proxy_base(&state), path);
    let request = if method == "POST" { state.http.post(&url).body("{}") } else { state.http.get(&url) };
    let reply = request
        .header("x-forwarded-for", ip)
        .header("user-agent", &marker)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|_| ApiError::unavailable("The proxy did not answer. Is it running?").with_code("proxy_unreachable"))?;
    let status = reply.status().as_u16();
    let mut event = None;
    for _ in 0..10 {
        let found = state.store.hunt_requests(&HuntFilter { text: Some(marker.clone()), limit: 1, ..HuntFilter::default() }).await.unwrap_or_default();
        if let Some(row) = found.into_iter().next() {
            event = Some(row);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let src = event.as_ref().and_then(|e| e.event.src_ip.clone()).unwrap_or_else(|| ip.to_string());
    let geo = state.intel.lookup_str(ip);
    let risk = event.as_ref().map(|e| e.event.risk_score).unwrap_or(0);
    let rule = event.as_ref().and_then(|e| e.event.rule.clone().or_else(|| e.rules.first().cloned()));
    let blocked = event.as_ref().is_some_and(|e| e.event.blocked);
    let severity = if blocked || risk >= 60 { Some("critical") } else if risk >= 30 { Some("high") } else if risk > 0 { Some("medium") } else { None };
    record(&state, Actor::from(&user), "lab.fire", Some(("lab", ip)), json!({"path": path, "status": status, "rule": rule})).await;
    crate::soc::engine::wake(&state);
    Ok(ok(json!({
        "ip": ip,
        "sourceIp": src,
        "path": path,
        "status": status,
        "city": geo.as_ref().and_then(|g| g.city.clone()),
        "country": geo.as_ref().and_then(|g| g.country_name.clone().or_else(|| g.country.clone())),
        "lat": geo.as_ref().and_then(|g| g.lat),
        "lon": geo.as_ref().and_then(|g| g.lon),
        "severity": severity,
        "rule": rule,
        "risk": risk,
        "blocked": blocked,
        "alert": blocked || risk >= state.config.alert_threshold as i64,
        "eventId": event.map(|e| e.event.id),
    })))
}

fn binary() -> Option<(String, Option<String>)> {
    let exe = std::env::current_exe().ok()?;
    let text = exe.display().to_string();
    let path = match text.strip_suffix(" (deleted)") {
        Some(original) if std::path::Path::new(original).is_file() => std::path::PathBuf::from(original),
        _ => exe,
    };
    let built = std::fs::metadata(&path).ok().and_then(|m| m.modified().ok()).map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339());
    Some((path.display().to_string(), built))
}

async fn mcp_info(State(state): State<AppState>, RequireAnalyst(_user): RequireAnalyst) -> ApiResult {
    let bin = binary();
    let cwd = std::env::current_dir().map(|p| p.display().to_string()).unwrap_or_default();
    Ok(ok(json!({
        "protocol": PROTOCOL,
        "transport": "stdio",
        "binary": bin.as_ref().map(|b| b.0.clone()),
        "builtAt": bin.as_ref().and_then(|b| b.1.clone()),
        "command": bin.as_ref().map(|b| b.0.clone()).unwrap_or_else(|| "symbiote".into()),
        "args": ["mcp"],
        "cwd": cwd,
        "dataDir": state.config.data_dir,
        "version": VERSION,
        "buildCommand": "cargo build --release --manifest-path rust/Cargo.toml -p symbioted",
        "devCommand": "cargo run --manifest-path rust/Cargo.toml -p symbioted -- mcp",
        "tokenEnv": "SYMBIOTE_MCP_TOKEN",
    })))
}

fn tail(text: &str, max: usize) -> String {
    let count = text.chars().count();
    text.chars().skip(count.saturating_sub(max)).collect()
}

async fn handshake(path: &str, data_dir: &str) -> Result<Value, String> {
    let mut child = tokio::process::Command::new(path)
        .arg("mcp")
        .env("DATA_DIR", data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| e.to_string())?;
    let started = Instant::now();
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    let stdout = child.stdout.take().ok_or("no stdout")?;
    let stderr = child.stderr.take();
    let messages = [
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": PROTOCOL, "capabilities": {}, "clientInfo": {"name": "symbiote-console", "version": "1"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
    ];
    for message in &messages {
        stdin.write_all(format!("{message}\n").as_bytes()).await.map_err(|e| e.to_string())?;
    }
    stdin.flush().await.map_err(|e| e.to_string())?;
    let mut lines = BufReader::new(stdout).lines();
    let mut init = None;
    let mut tools = None;
    let mut read = 0usize;
    let outcome = tokio::time::timeout(Duration::from_secs(8), async {
        while let Ok(Some(line)) = lines.next_line().await {
            read += line.len();
            if read > 4 * 1024 * 1024 {
                break;
            }
            let Ok(msg) = serde_json::from_str::<Value>(line.trim()) else { continue };
            match msg.get("id").and_then(Value::as_i64) {
                Some(1) => init = Some(msg),
                Some(2) => tools = Some(msg),
                _ => {}
            }
            if init.is_some() && tools.is_some() {
                break;
            }
        }
    })
    .await;
    drop(stdin);
    let _ = child.start_kill();
    let err_text = match stderr {
        Some(mut e) => {
            let mut buf = Vec::new();
            let _ = tokio::time::timeout(Duration::from_millis(300), tokio::io::AsyncReadExt::read_to_end(&mut e, &mut buf)).await;
            tail(&String::from_utf8_lossy(&buf), 800)
        }
        None => String::new(),
    };
    let _ = child.wait().await;
    let (Some(init), Some(tools)) = (init, tools) else {
        return Err(if outcome.is_err() { format!("No reply from symbiote mcp within 8s. {err_text}") } else { format!("symbiote mcp exited early. {err_text}") });
    };
    if let Some(err) = init.get("error").or_else(|| tools.get("error")) {
        return Err(err.get("message").and_then(Value::as_str).unwrap_or("JSON-RPC error").to_string());
    }
    let list: Vec<Value> = tools["result"]["tools"]
        .as_array()
        .map(|t| t.iter().map(|tool| json!({"name": tool["name"], "description": tool["description"]})).collect())
        .unwrap_or_default();
    Ok(json!({
        "ms": started.elapsed().as_millis() as u64,
        "serverInfo": init["result"]["serverInfo"],
        "protocolVersion": init["result"]["protocolVersion"],
        "tools": list,
    }))
}

async fn mcp_test(State(state): State<AppState>, RequireAdmin(user): RequireAdmin) -> Response {
    let Some((path, _)) = binary() else {
        return axum::Json(json!({"success": false, "error": "The symbiote binary path is unknown", "code": "not_built"})).into_response();
    };
    let outcome = handshake(&path, &state.config.data_dir).await;
    record(&state, Actor::from(&user), "mcp.test", None, json!({"ok": outcome.is_ok()})).await;
    match outcome {
        Ok(data) => axum::Json(json!({"success": true, "data": data})).into_response(),
        Err(error) => axum::Json(json!({"success": false, "error": error})).into_response(),
    }
}
