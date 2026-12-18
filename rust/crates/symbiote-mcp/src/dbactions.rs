use serde::Serialize;
use symbiote_core::valid_service_name;
use symbiote_dbguard::{severity_rank, Report};
use symbiote_store::{require, Capability, DbFindingRow, DbTarget, DbThreatRow, NewDbFinding, Store, StoreError, User};

use crate::actions::ActionError;

#[derive(Debug, Serialize)]
pub struct DatabaseOut {
    #[serde(flatten)]
    pub target: DbTarget,
    pub open: OpenCounts,
}

#[derive(Debug, Serialize, Default)]
pub struct OpenCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub fixable: usize,
}

#[derive(Debug, Serialize)]
pub struct DbScanOut {
    pub database: String,
    pub engine: String,
    pub version: String,
    pub user: String,
    pub superuser: bool,
    pub findings: usize,
    pub new_findings: usize,
    pub skipped: Vec<String>,
}

fn counts(rows: &[DbFindingRow]) -> OpenCounts {
    let mut out = OpenCounts::default();
    for row in rows {
        match row.severity.as_str() {
            "critical" => out.critical += 1,
            "high" => out.high += 1,
            "medium" => out.medium += 1,
            _ => out.low += 1,
        }
        if row.fix_sql.is_some() {
            out.fixable += 1;
        }
    }
    out
}

async fn dsn_for(store: &Store, name: &str) -> Result<String, ActionError> {
    store.db_target_dsn(name).await.map_err(|err| match err {
        StoreError::NotFound => ActionError::NotFound(format!("no database named {name}")),
        other => other.into(),
    })
}

pub async fn attach_database(store: &Store, caller: &User, name: &str, dsn: &str, terminate_threats: bool) -> Result<DbScanOut, ActionError> {
    require(caller, Capability::AttachService)?;
    let name = name.trim();
    if !valid_service_name(name) {
        return Err(ActionError::BadRequest("name must be 1-64 letters, digits, dots, dashes or underscores".into()));
    }
    let (engine, dsn) = symbiote_dbguard::normalize_dsn(dsn).map_err(ActionError::BadRequest)?;
    let report = symbiote_dbguard::audit(&dsn)
        .await
        .map_err(|err| ActionError::BadRequest(format!("could not connect and audit: {err}")))?;
    store
        .add_db_target(name, engine.as_str(), &symbiote_dbguard::redact(&dsn), &dsn, terminate_threats)
        .await?;
    record(store, name, report).await
}

async fn record(store: &Store, name: &str, report: Report) -> Result<DbScanOut, ActionError> {
    let findings: Vec<NewDbFinding> = report
        .findings
        .iter()
        .map(|f| NewDbFinding {
            key: f.key.clone(),
            category: f.category.clone(),
            severity: f.severity.clone(),
            title: f.title.clone(),
            detail: f.detail.clone(),
            fix_sql: f.fix_sql.clone(),
            rollback_sql: f.rollback_sql.clone(),
            transactional: f.transactional,
        })
        .collect();
    let raised = store.sync_db_findings(name, &findings).await?;
    store.record_db_scan(name, Some(&report.version), Some(&report.user), None).await?;
    store.resolve_stale_db_alerts(name).await?;
    for row in raised.iter().filter(|row| severity_rank(&row.severity) >= 3) {
        let _ = store
            .open_alert(&format!("db:{name}"), Some(&row.key), "db_vulnerability", &row.severity, &format!("{name}: {}", row.title), None, None)
            .await;
    }
    Ok(DbScanOut {
        database: name.to_string(),
        engine: report.engine,
        version: report.version,
        user: report.user,
        superuser: report.superuser,
        findings: findings.len(),
        new_findings: raised.len(),
        skipped: report.skipped,
    })
}

pub async fn scan_database(store: &Store, caller: &User, name: &str) -> Result<DbScanOut, ActionError> {
    require(caller, Capability::Scan)?;
    scan_target(store, name).await
}

pub async fn scan_target(store: &Store, name: &str) -> Result<DbScanOut, ActionError> {
    let dsn = dsn_for(store, name).await?;
    match symbiote_dbguard::audit(&dsn).await {
        Ok(report) => record(store, name, report).await,
        Err(err) => {
            store.record_db_scan(name, None, None, Some(&err)).await?;
            Err(ActionError::Failed(format!("scan of {name} failed: {err}")))
        }
    }
}

pub async fn list_databases(store: &Store, caller: &User) -> Result<Vec<DatabaseOut>, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let mut out = Vec::new();
    for target in store.list_db_targets().await? {
        let open = store.list_db_findings(Some(&target.name), false).await?;
        out.push(DatabaseOut { open: counts(&open), target });
    }
    Ok(out)
}

pub async fn remove_database(store: &Store, caller: &User, name: &str) -> Result<(), ActionError> {
    require(caller, Capability::AttachService)?;
    store.remove_db_target(name).await.map_err(|err| match err {
        StoreError::NotFound => ActionError::NotFound(format!("no database named {name}")),
        other => other.into(),
    })
}

pub async fn set_db_protection(store: &Store, caller: &User, name: &str, terminate_threats: bool) -> Result<DbTarget, ActionError> {
    require(caller, Capability::AttachService)?;
    Ok(store.set_db_protection(name, terminate_threats).await?)
}

pub async fn list_db_findings(store: &Store, caller: &User, name: Option<&str>, include_closed: bool) -> Result<Vec<DbFindingRow>, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    Ok(store.list_db_findings(name, include_closed).await?)
}

pub async fn list_db_threats(store: &Store, caller: &User, name: Option<&str>) -> Result<Vec<DbThreatRow>, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    Ok(store.list_db_threats(name, 200).await?)
}

async fn finding(store: &Store, id: &str) -> Result<DbFindingRow, ActionError> {
    store
        .get_db_finding(id)
        .await?
        .ok_or_else(|| ActionError::NotFound(format!("no database finding {id}")))
}

pub async fn apply_db_fix(store: &Store, caller: &User, id: &str) -> Result<DbFindingRow, ActionError> {
    require(caller, Capability::ApprovePatch)?;
    let row = finding(store, id).await?;
    if !matches!(row.status.as_str(), "open" | "failed") {
        return Err(ActionError::Conflict(format!("finding is {}, not open", row.status)));
    }
    let Some(sql) = row.fix_sql.clone() else {
        return Err(ActionError::BadRequest("this finding has no automatic fix; follow the advice in its detail".into()));
    };
    let dsn = dsn_for(store, &row.target).await?;
    if let Err(err) = symbiote_dbguard::apply(&dsn, &sql, row.transactional).await {
        return Ok(store.set_db_finding_status(id, "failed", Some(&format!("fix failed: {err}"))).await?);
    }
    let still_present = match symbiote_dbguard::audit(&dsn).await {
        Ok(report) => {
            let present = report.findings.iter().any(|f| f.key == row.key);
            let _ = record(store, &row.target, report).await;
            Some(present)
        }
        Err(_) => None,
    };
    let (status, result) = match still_present {
        Some(false) => ("applied", format!("applied by {} and verified by a fresh audit", caller.email)),
        Some(true) => ("failed", "the fix ran but the next audit still reports the problem".to_string()),
        None => ("applied", format!("applied by {}; re-audit could not connect to verify", caller.email)),
    };
    Ok(store.set_db_finding_status(id, status, Some(&result)).await?)
}

pub async fn rollback_db_fix(store: &Store, caller: &User, id: &str) -> Result<DbFindingRow, ActionError> {
    require(caller, Capability::ApprovePatch)?;
    let row = finding(store, id).await?;
    if row.status != "applied" {
        return Err(ActionError::Conflict("only an applied fix can be rolled back".into()));
    }
    let Some(sql) = row.rollback_sql.clone() else {
        return Err(ActionError::BadRequest("this fix has no rollback".into()));
    };
    let dsn = dsn_for(store, &row.target).await?;
    symbiote_dbguard::apply(&dsn, &sql, row.transactional)
        .await
        .map_err(|err| ActionError::Failed(format!("rollback failed: {err}")))?;
    Ok(store
        .set_db_finding_status(id, "rolled_back", Some(&format!("rolled back by {}", caller.email)))
        .await?)
}

pub async fn dismiss_db_finding(store: &Store, caller: &User, id: &str) -> Result<DbFindingRow, ActionError> {
    require(caller, Capability::ApprovePatch)?;
    let row = finding(store, id).await?;
    if !matches!(row.status.as_str(), "open" | "failed") {
        return Err(ActionError::Conflict(format!("finding is {}, not open", row.status)));
    }
    let row = store
        .set_db_finding_status(id, "dismissed", Some(&format!("dismissed by {}", caller.email)))
        .await?;
    store.resolve_stale_db_alerts(&row.target).await?;
    Ok(row)
}

pub async fn watch_target(store: &Store, name: &str, terminate: bool) -> Result<Vec<DbThreatRow>, ActionError> {
    let dsn = dsn_for(store, name).await?;
    let threats = symbiote_dbguard::watch(&dsn).await.map_err(ActionError::Failed)?;
    let mut fresh = Vec::new();
    for threat in threats {
        let mut row = DbThreatRow {
            target: name.to_string(),
            key: threat.key.clone(),
            rule: threat.rule.clone(),
            severity: threat.severity.clone(),
            query: threat.query.clone(),
            db_user: Some(threat.user.clone()).filter(|u| !u.is_empty()),
            client: threat.client.clone(),
            action: Some("alerted".into()),
            seen_at: chrono::Utc::now().to_rfc3339(),
        };
        if !store.record_db_threat(&row).await? {
            continue;
        }
        if let (true, Some(session)) = (terminate, threat.session) {
            let action = match symbiote_dbguard::terminate(&dsn, session).await {
                Ok(()) => format!("terminated session {session}"),
                Err(err) => format!("could not terminate session {session}: {err}"),
            };
            store.set_db_threat_action(name, &threat.key, &action).await?;
            row.action = Some(action);
        }
        let _ = store
            .open_alert(
                &format!("db:{name}"),
                Some(&threat.key),
                &threat.rule,
                &threat.severity,
                &format!("{name}: {} by {}: {}", threat.title, if threat.user.is_empty() { "unknown user" } else { &threat.user }, threat.query.chars().take(160).collect::<String>()),
                None,
                None,
            )
            .await;
        fresh.push(row);
    }
    Ok(fresh)
}
