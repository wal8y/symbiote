use std::path::Path;
use std::time::Duration;

use symbiote_cve::inspect_commit;
use symbiote_store::ObserveHead;
use tracing::warn;

use crate::state::AppState;

pub fn spawn(state: AppState) {
    let health = state.clone();
    tokio::spawn(async move { health_loop(health).await });
    let git = state.clone();
    tokio::spawn(async move { git_loop(git).await });
    let retain = state.clone();
    tokio::spawn(async move { retention_loop(retain).await });
    let audit = state.clone();
    tokio::spawn(async move { db_audit_loop(audit).await });
    let watch = state.clone();
    tokio::spawn(async move { db_watch_loop(watch).await });
    let scan = state.clone();
    tokio::spawn(async move { self_scan_loop(scan).await });
}

async fn self_scan_loop(state: AppState) {
    let hours: u64 = std::env::var("SYMBIOTE_NUCLEI_INTERVAL_HOURS").ok().and_then(|v| v.parse().ok()).unwrap_or(24);
    if hours == 0 {
        return;
    }
    tokio::time::sleep(Duration::from_secs(10 * 60)).await;
    loop {
        if crate::scanners::locate(crate::scanners::Tool::Nuclei).is_some() {
            if let Ok(Some(service)) = state.store.proxied_service().await {
                let _ = state.scanners.nuclei(&state.store, &service.upstream, &service.name).await;
            }
        }
        tokio::time::sleep(Duration::from_secs(hours * 3600)).await;
    }
}

fn env_secs(name: &str, default: u64) -> Duration {
    Duration::from_secs(std::env::var(name).ok().and_then(|v| v.parse().ok()).filter(|v| *v >= 5).unwrap_or(default))
}

async fn db_audit_loop(state: AppState) {
    let every = env_secs("SYMBIOTE_DB_AUDIT_SECS", 600);
    loop {
        tokio::time::sleep(every).await;
        let Ok(targets) = state.store.list_db_targets().await else { continue };
        for target in targets {
            if let Err(err) = symbiote_mcp::scan_target(&state.store, &target.name).await {
                warn!(database = %target.name, %err, "database audit");
            }
        }
    }
}

async fn db_watch_loop(state: AppState) {
    let every = env_secs("SYMBIOTE_DB_WATCH_SECS", 15);
    loop {
        tokio::time::sleep(every).await;
        let Ok(targets) = state.store.list_db_targets().await else { continue };
        for target in targets {
            match symbiote_mcp::watch_target(&state.store, &target.name, target.terminate_threats).await {
                Ok(fresh) if !fresh.is_empty() => warn!(database = %target.name, count = fresh.len(), "database attack queries detected"),
                Ok(_) => {}
                Err(err) => warn!(database = %target.name, %err, "database watch"),
            }
        }
    }
}

async fn health_loop(state: AppState) {
    loop {
        tokio::time::sleep(Duration::from_secs(15)).await;
        let services = match state.store.list_services().await {
            Ok(services) => services,
            Err(err) => {
                warn!(%err, "list services");
                continue;
            }
        };
        for service in services {
            let result = state
                .http
                .get(&service.upstream)
                .timeout(Duration::from_secs(5))
                .send()
                .await;
            match result {
                Ok(response) => {
                    let status = response.status();
                    let ok = status.as_u16() < 500;
                    let detail = if ok {
                        None
                    } else {
                        Some(format!("status {}", status.as_u16()))
                    };
                    if let Err(err) = state.store.mark_health(&service.name, ok, detail.as_deref()).await {
                        warn!(%err, service = %service.name, "mark health");
                    }
                }
                Err(err) => {
                    let detail = err.to_string();
                    if let Err(store_err) = state.store.mark_health(&service.name, false, Some(&detail)).await {
                        warn!(%store_err, service = %service.name, "mark health");
                    }
                }
            }
        }
    }
}

async fn git_loop(state: AppState) {
    tokio::time::sleep(Duration::from_secs(2)).await;
    loop {
        let repos = match state.store.watch_paths().await {
            Ok(repos) => repos,
            Err(err) => {
                warn!(%err, "watch paths");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        for repo in repos {
            let path = Path::new(&repo);
            if !path.is_dir() {
                continue;
            }
            let info = match inspect_commit(path) {
                Ok(info) => info,
                Err(err) => {
                    warn!(%repo, %err, "git watch");
                    continue;
                }
            };
            match state.store.observe_head(&repo, &info.sha).await {
                Ok(ObserveHead::Changed) => {
                    let rule = if info.new_surface { "new_surface" } else { "new_commit" };
                    let severity = if info.new_surface { "high" } else { "medium" };
                    let short = &info.sha[..info.sha.len().min(7)];
                    let message = format!("new commit {short}: {}", info.subject);
                    if let Err(err) = state
                        .store
                        .open_alert("git", Some(&repo), rule, severity, &message, Some(&repo), Some(&info.sha))
                        .await
                    {
                        warn!(%err, "commit alert");
                    }
                    if crate::scanners::locate(crate::scanners::Tool::Gitleaks).is_some() {
                        let worker = state.clone();
                        let (repo, sha) = (repo.clone(), info.sha.clone());
                        tokio::spawn(async move {
                            let _ = worker.scanners.gitleaks(&worker.store, &repo, Some(&sha)).await;
                        });
                    }
                }
                Ok(_) => {}
                Err(err) => warn!(%err, "observe head"),
            }
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn retention_loop(state: AppState) {
    loop {
        if let Err(err) = state.store.purge_events(state.config.event_retention_days).await {
            warn!(%err, "purge events");
        }
        let keep = std::env::var("SYMBIOTE_REQUEST_CAPTURE_KEEP").ok().and_then(|v| v.parse().ok()).unwrap_or(5000);
        if let Err(err) = state.store.prune_request_details(keep).await {
            warn!(%err, "prune request details");
        }
        tokio::time::sleep(Duration::from_secs(60 * 60)).await;
    }
}
