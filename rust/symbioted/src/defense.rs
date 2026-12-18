use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use symbiote_mcp::{change_honeypot, honeypot_settings, list_arcade_sessions, scan_findings, set_scan_finding, ActionError, HoneypotChange};
use symbiote_store::{require, Capability};

use crate::http::{caller, to_json, AppError};
use crate::scanners::Tool;
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/shield", get(shield))
        .route("/api/honeypot", get(honeypot).post(update_honeypot))
        .route("/api/arcade/sessions", get(arcade_sessions))
        .route("/api/scan-findings", get(findings))
        .route("/api/scan-findings/{id}", post(finding_status))
        .route("/api/self-scan/{tool}", post(run_scan))
}

async fn shield(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ReadMonitor)?;
    let honeypot = state.shield.honeypot();
    Ok(Json(json!({
        "crs": state.shield.crs_status(),
        "crowdsec": state.shield.crowdsec_status(),
        "honeypot": {
            "enabled": honeypot.enabled,
            "auto_deny": honeypot.auto_deny,
            "traps": honeypot.traps.iter().filter(|t| t.enabled).count(),
            "arcade": honeypot.enabled && honeypot.arcade.enabled,
        },
        "gitleaks": state.scanners.status(Tool::Gitleaks),
        "nuclei": state.scanners.status(Tool::Nuclei),
    })))
}

async fn honeypot(State(state): State<AppState>, headers: HeaderMap) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(to_json(honeypot_settings(&state.store, &user).await?))
}

async fn update_honeypot(State(state): State<AppState>, headers: HeaderMap, Json(change): Json<HoneypotChange>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    let out = change_honeypot(&state.store, &user, change).await?;
    state.shield.reload_honeypot(&state.store).await;
    Ok(to_json(out))
}

#[derive(Deserialize)]
struct ArcadeQuery {
    limit: Option<usize>,
}

async fn arcade_sessions(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<ArcadeQuery>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    let sessions = list_arcade_sessions(&state.store, &user, Some(state.arcade.visitors()), q.limit.unwrap_or(100)).await?;
    let honeypot = state.shield.honeypot();
    Ok(Json(json!({
        "enabled": honeypot.enabled && honeypot.arcade.enabled,
        "lure": honeypot.arcade_lure().map(|l| json!({"page": l.page, "api": l.api})),
        "proxy_port": state.config.proxy_port,
        "live_games": state.arcade.live_sessions(),
        "sessions": sessions,
    })))
}

#[derive(Deserialize)]
struct FindingsQuery {
    source: Option<String>,
    all: Option<bool>,
    limit: Option<i64>,
}

async fn findings(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<FindingsQuery>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    let source = q.source.as_deref().filter(|s| !s.is_empty());
    Ok(to_json(scan_findings(&state.store, &user, source, q.all.unwrap_or(false), q.limit.unwrap_or(200)).await?))
}

#[derive(Deserialize)]
struct StatusBody {
    status: String,
}

async fn finding_status(State(state): State<AppState>, headers: HeaderMap, Path(id): Path<String>, Json(body): Json<StatusBody>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    Ok(Json(set_scan_finding(&state.store, &user, &id, &body.status).await?))
}

#[derive(Deserialize, Default)]
struct ScanBody {
    target: Option<String>,
}

async fn run_scan(State(state): State<AppState>, headers: HeaderMap, Path(tool): Path<String>, body: Option<Json<ScanBody>>) -> Result<(StatusCode, Json<Value>), AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::Scan)?;
    let target = body.and_then(|Json(b)| b.target).filter(|t| !t.trim().is_empty());
    match tool.as_str() {
        "gitleaks" => {
            let repos = state.store.watch_paths().await?;
            let repos: Vec<String> = match target {
                Some(repo) if repos.contains(&repo) => vec![repo],
                Some(_) => return Err(AppError::bad("target must be a watched repository")),
                None => repos,
            };
            if repos.is_empty() {
                return Err(AppError::bad("no watched repositories; attach a service with a repo first"));
            }
            let status = state.scanners.status(Tool::Gitleaks);
            if !status.installed {
                return Err(ActionError::Failed(status.hint.unwrap_or_default()).into());
            }
            let worker = state.clone();
            let count = repos.len();
            tokio::spawn(async move {
                for repo in repos {
                    let _ = worker.scanners.gitleaks(&worker.store, &repo, None).await;
                }
            });
            Ok((StatusCode::ACCEPTED, Json(json!({"started": "gitleaks", "repositories": count}))))
        }
        "nuclei" => {
            let services = state.store.list_services().await?;
            let service = match target {
                Some(name) => services.into_iter().find(|s| s.name == name).ok_or_else(|| AppError::bad("unknown service"))?,
                None => match state.store.proxied_service().await? {
                    Some(service) => service,
                    None => return Err(AppError::bad("attach a service first")),
                },
            };
            let status = state.scanners.status(Tool::Nuclei);
            if !status.installed {
                return Err(ActionError::Failed(status.hint.unwrap_or_default()).into());
            }
            if status.running {
                return Err(ActionError::Conflict("a nuclei scan is already running".into()).into());
            }
            let worker = state.clone();
            let (upstream, name) = (service.upstream.clone(), service.name.clone());
            tokio::spawn(async move {
                let _ = worker.scanners.nuclei(&worker.store, &upstream, &name).await;
            });
            Ok((StatusCode::ACCEPTED, Json(json!({"started": "nuclei", "service": service.name, "target": service.upstream}))))
        }
        _ => Err(AppError::bad("tool must be gitleaks or nuclei")),
    }
}
