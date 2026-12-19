use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{json, Value};
use symbiote_ai::{self, investigation_prompt};
use symbiote_core::{valid_service_name, valid_upstream};
use symbiote_cve::{apply_patch, scan_repo, ApplyResult, PatchRequest};
use symbiote_store::{
    require, AlertRow, AuthzError, Capability, FindingRow, ProposalRow, ServiceRow, Store,
    StoreError, User, UserOut,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ActionError {
    #[error("unauthorized")]
    Unauthorized,
    #[error("insufficient permissions")]
    Forbidden,
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Failed(String),
}

impl From<StoreError> for ActionError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::AlreadySetup => ActionError::Conflict(err.to_string()),
            StoreError::InvalidCredentials => ActionError::Unauthorized,
            StoreError::NotFound => ActionError::NotFound("not found".into()),
            StoreError::Bad(message) => ActionError::BadRequest(message),
            StoreError::Db(_) | StoreError::Io(_) => ActionError::Failed("storage error".into()),
        }
    }
}

impl From<AuthzError> for ActionError {
    fn from(err: AuthzError) -> Self {
        match err {
            AuthzError::Forbidden => ActionError::Forbidden,
            AuthzError::Disabled => ActionError::Forbidden,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SetupStatus {
    pub needs_setup: bool,
    pub user_count: i64,
}

#[derive(Debug, Serialize)]
pub struct CreatedAdmin {
    pub user: UserOut,
    pub mcp_token: String,
}

#[derive(Debug, Serialize)]
pub struct ServiceOut {
    pub name: String,
    pub upstream: String,
    pub repo_path: Option<String>,
    pub auto_apply: bool,
    pub proxied: bool,
    pub last_ok: Option<bool>,
    pub last_error: Option<String>,
    pub last_check_at: Option<String>,
}

impl From<ServiceRow> for ServiceOut {
    fn from(row: ServiceRow) -> Self {
        Self {
            name: row.name,
            upstream: row.upstream,
            repo_path: row.repo_path,
            auto_apply: row.auto_apply,
            proxied: row.proxied,
            last_ok: row.last_ok,
            last_error: row.last_error,
            last_check_at: row.last_check_at,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct RouteOut {
    pub method: String,
    pub path: String,
}

#[derive(Debug, Serialize)]
pub struct ScanOut {
    pub repo: String,
    pub routes: Vec<RouteOut>,
    pub findings: usize,
    pub proposals: usize,
    pub applied: usize,
    pub notes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct FindingsOut {
    pub findings: Vec<FindingRow>,
    pub proposals: Vec<ProposalRow>,
}

#[derive(Debug, Serialize)]
pub struct InvestigationOut {
    pub id: String,
    pub event_id: String,
    pub reply: String,
    pub provider: String,
    pub model: String,
}

pub async fn setup_status(store: &Store) -> Result<SetupStatus, ActionError> {
    let user_count = store.user_count().await?;
    Ok(SetupStatus {
        needs_setup: user_count == 0,
        user_count,
    })
}

pub async fn create_admin(
    store: &Store,
    email: &str,
    name: &str,
    password: &str,
) -> Result<CreatedAdmin, ActionError> {
    let user = store.bootstrap(email, name, password).await?;
    let mcp_token = store.create_mcp_token(&user.id).await?;
    Ok(CreatedAdmin {
        user: UserOut::from(&user),
        mcp_token,
    })
}

pub async fn set_ai(
    store: &Store,
    caller: &User,
    provider: &str,
    model: &str,
    base_url: &str,
    api_key: Option<&str>,
) -> Result<Value, ActionError> {
    require(caller, Capability::ManageAi)?;
    let existing = store.get_ai().await?;
    let key = match api_key.map(str::trim).filter(|key| !key.is_empty()) {
        Some(key) => key.to_string(),
        None => existing.as_ref().map(|row| row.api_key.clone()).unwrap_or_default(),
    };
    let resolved = symbiote_ai::resolve(provider, model, base_url, &key)
        .map_err(|err| ActionError::BadRequest(err.to_string()))?;
    let stored_key = if resolved.api_key.is_empty() {
        None
    } else {
        Some(resolved.api_key.as_str())
    };
    store
        .set_ai(&resolved.provider, &resolved.model, &resolved.base_url, stored_key)
        .await?;
    Ok(json!({
        "provider": resolved.provider,
        "model": resolved.model,
        "base_url": resolved.base_url,
        "has_key": stored_key.is_some() || !key.is_empty(),
    }))
}

pub async fn attach_service(
    store: &Store,
    caller: &User,
    name: &str,
    upstream: &str,
    repo: Option<&str>,
) -> Result<ServiceOut, ActionError> {
    require(caller, Capability::AttachService)?;
    if !valid_service_name(name) {
        return Err(ActionError::BadRequest("service name is invalid".into()));
    }
    if !valid_upstream(upstream) {
        return Err(ActionError::BadRequest(
            "upstream must be an http or https URL".into(),
        ));
    }
    let repo_buf = match repo.map(str::trim).filter(|path| !path.is_empty()) {
        Some(path) => Some(canon_dir(path)?.to_string_lossy().into_owned()),
        None => None,
    };
    let row = store
        .attach_service(name, upstream, repo_buf.as_deref())
        .await?;
    Ok(ServiceOut::from(row))
}

pub async fn list_services(store: &Store, caller: &User) -> Result<Vec<ServiceOut>, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    Ok(store
        .list_services()
        .await?
        .into_iter()
        .map(ServiceOut::from)
        .collect())
}

pub async fn list_alerts(store: &Store, caller: &User) -> Result<Vec<AlertRow>, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    Ok(store.list_alerts(100).await?)
}

pub async fn list_findings(store: &Store, caller: &User) -> Result<FindingsOut, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    Ok(FindingsOut {
        findings: store.list_findings(100).await?,
        proposals: store.list_proposals(100).await?,
    })
}

pub async fn grant_capability(
    store: &Store,
    caller: &User,
    email: &str,
    preset: Option<&str>,
    capabilities: Option<Vec<Capability>>,
) -> Result<UserOut, ActionError> {
    require(caller, Capability::ManageUsers)?;
    let caps = if let Some(list) = capabilities {
        list
    } else if let Some(name) = preset {
        symbiote_store::preset(name)
            .ok_or_else(|| ActionError::BadRequest("preset must be admin, analyst, operator, or viewer".into()))?
    } else {
        return Err(ActionError::BadRequest("preset or capabilities required".into()));
    };
    let user = store.set_capabilities(email, &caps).await?;
    Ok(UserOut::from(&user))
}

pub async fn start_scan(
    store: &Store,
    http: &reqwest::Client,
    caller: &User,
    service: Option<&str>,
    alert_id: Option<&str>,
) -> Result<ScanOut, ActionError> {
    require(caller, Capability::Scan)?;
    let repo = resolve_repo(store, service, alert_id).await?;
    if !store.is_configured_repo(&repo).await? {
        return Err(ActionError::BadRequest(
            "scan only runs on a repo attached to Symbiote".into(),
        ));
    }
    let report = scan_repo(&repo, http)
        .await
        .map_err(|err| ActionError::Failed(err.to_string()))?;
    let service_row = store.service_for_repo(&report.repo).await?;
    let auto = service_row.as_ref().is_some_and(|row| row.auto_apply);
    let service_name = service_row.as_ref().map(|row| row.name.as_str());
    let mut findings = 0;
    let mut proposals = 0;
    let mut applied = 0;
    let mut notes = report.notes;
    for hit in &report.hits {
        let Some(id) = store
            .insert_finding(
                &report.repo,
                service_name,
                &hit.osv_id,
                &hit.severity,
                &hit.package,
                &hit.ecosystem,
                &hit.installed_version,
                hit.fixed_version.as_deref(),
                Some(&hit.lockfile),
            )
            .await?
        else {
            continue;
        };
        findings += 1;
        let Some(fixed) = hit.fixed_version.as_deref() else {
            notes.push(format!("{} has no fixed version on {}", hit.osv_id, hit.package));
            continue;
        };
        let proposal = store
            .insert_proposal(
                &id,
                &report.repo,
                &hit.lockfile,
                &hit.package,
                &hit.ecosystem,
                &hit.installed_version,
                fixed,
            )
            .await?;
        proposals += 1;
        if auto {
            match try_apply(&proposal).await {
                Ok(ApplyResult::Applied { detail }) => {
                    store.set_proposal(&proposal.id, "applied", Some(&detail)).await?;
                    applied += 1;
                }
                Ok(ApplyResult::Manual { instruction }) => {
                    store
                        .set_proposal(&proposal.id, "proposed", Some(&instruction))
                        .await?;
                    notes.push(instruction);
                }
                Err(err) => {
                    store.set_proposal(&proposal.id, "proposed", Some(&err)).await?;
                    notes.push(err);
                }
            }
        }
    }
    Ok(ScanOut {
        repo: report.repo,
        routes: report
            .routes
            .into_iter()
            .map(|route| RouteOut {
                method: route.method,
                path: route.path,
            })
            .collect(),
        findings,
        proposals,
        applied,
        notes,
    })
}

pub async fn apply_proposal(store: &Store, caller: &User, id: &str) -> Result<ProposalRow, ActionError> {
    require(caller, Capability::ApprovePatch)?;
    let proposal = store.get_proposal(id).await?;
    if proposal.status == "applied" {
        return Ok(proposal);
    }
    let repo = PathBuf::from(&proposal.repo_path);
    if !store.is_configured_repo(&repo).await? {
        return Err(ActionError::BadRequest("repo is not attached".into()));
    }
    match try_apply(&proposal).await {
        Ok(ApplyResult::Applied { detail }) => Ok(store.set_proposal(id, "applied", Some(&detail)).await?),
        Ok(ApplyResult::Manual { instruction }) => {
            Ok(store.set_proposal(id, "proposed", Some(&instruction)).await?)
        }
        Err(err) => Err(ActionError::Failed(err)),
    }
}

pub async fn reject_proposal(store: &Store, caller: &User, id: &str) -> Result<ProposalRow, ActionError> {
    require(caller, Capability::ApprovePatch)?;
    Ok(store.set_proposal(id, "rejected", None).await?)
}

pub async fn investigation_input(
    store: &Store,
    caller: &User,
    event_id: &str,
) -> Result<(&'static str, String), ActionError> {
    require(caller, Capability::Investigate)?;
    let event = store.get_event(event_id).await?;
    let redacted = json!({
        "id": event.id,
        "service": event.service,
        "method": event.method,
        "path": event.path,
        "status": event.status,
        "src_ip": event.src_ip,
        "user_agent": event.user_agent,
        "rule": event.rule,
        "risk_score": event.risk_score,
        "blocked": event.blocked,
        "failure": event.failure,
        "mark": event.mark,
        "occurred_at": event.occurred_at,
    });
    Ok(investigation_prompt(&redacted))
}

pub async fn save_investigation(
    store: &Store,
    caller: &User,
    event_id: &str,
    reply: &str,
    provider: &str,
    model: &str,
) -> Result<InvestigationOut, ActionError> {
    let summary: String = reply.chars().take(180).collect();
    let row = store
        .record_investigation(event_id, &summary, reply, provider, model, &caller.email)
        .await?;
    Ok(InvestigationOut {
        id: row.id,
        event_id: row.event_id,
        reply: row.reply,
        provider: row.provider,
        model: row.model,
    })
}

pub async fn start_investigation(
    store: &Store,
    http: &reqwest::Client,
    caller: &User,
    event_id: &str,
) -> Result<InvestigationOut, ActionError> {
    let (system, user_prompt) = investigation_input(store, caller, event_id).await?;
    let ai = store
        .get_ai()
        .await?
        .ok_or_else(|| ActionError::BadRequest("no AI provider configured".into()))?;
    let resolved = symbiote_ai::resolve(&ai.provider, &ai.model, &ai.base_url, &ai.api_key)
        .map_err(|err| ActionError::BadRequest(err.to_string()))?;
    let reply = symbiote_ai::complete(http, &resolved, system, &user_prompt)
        .await
        .map_err(|err| ActionError::Failed(err.to_string()))?;
    save_investigation(store, caller, event_id, &reply, &resolved.provider, &resolved.model).await
}

async fn resolve_repo(
    store: &Store,
    service: Option<&str>,
    alert_id: Option<&str>,
) -> Result<PathBuf, ActionError> {
    if let Some(id) = alert_id.map(str::trim).filter(|id| !id.is_empty()) {
        let alert = store.get_alert(id).await?;
        let path = alert
            .repo_path
            .ok_or_else(|| ActionError::BadRequest("alert has no repo".into()))?;
        return canon_dir(&path);
    }
    if let Some(name) = service.map(str::trim).filter(|name| !name.is_empty()) {
        let row = store
            .get_service(name)
            .await?
            .ok_or_else(|| ActionError::NotFound("service not found".into()))?;
        let path = row
            .repo_path
            .ok_or_else(|| ActionError::BadRequest("service has no repo".into()))?;
        return canon_dir(&path);
    }
    Err(ActionError::BadRequest("service or alert_id required".into()))
}

fn canon_dir(path: &str) -> Result<PathBuf, ActionError> {
    let path = Path::new(path);
    if !path.is_dir() {
        return Err(ActionError::BadRequest("repo path is not a directory".into()));
    }
    path.canonicalize()
        .map_err(|err| ActionError::BadRequest(err.to_string()))
}

async fn try_apply(proposal: &ProposalRow) -> Result<ApplyResult, String> {
    let request = PatchRequest {
        repo: PathBuf::from(&proposal.repo_path),
        ecosystem: proposal.ecosystem.clone(),
        package: proposal.package.clone(),
        to_version: proposal.to_version.clone(),
        lockfile: proposal.lockfile.clone(),
    };
    tokio::task::spawn_blocking(move || apply_patch(&request))
        .await
        .map_err(|err| err.to_string())?
}
