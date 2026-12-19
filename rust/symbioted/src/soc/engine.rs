use std::time::Duration;

use serde_json::{json, Value};
use symbiote_store::{IncidentRow, SocAlert, StoreError, SuppressionRow};
use tokio::sync::{Mutex, Notify};

use super::map::{self, Arcade, Mapped};
use crate::audit::{record, Actor};
use crate::bus::topics;
use crate::state::AppState;

pub const INCIDENT_TOPIC: &str = "incident";
const CORE_ACTOR: &str = "symbiote-core";
const BATCH: i64 = 200;

#[derive(Default)]
pub struct Engine {
    lock: Mutex<()>,
    wake: Notify,
}

pub fn spawn(state: &AppState) {
    let worker = state.clone();
    crate::jobs::spawn(state, "soc-alerts", async move {
        let engine = worker.ext.get::<Engine>();
        loop {
            sync(&worker).await;
            tokio::select! {
                _ = engine.wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    });
}

pub fn wake(state: &AppState) {
    state.ext.get::<Engine>().wake.notify_one();
}

pub async fn sync(state: &AppState) {
    let engine = state.ext.get::<Engine>();
    let _held = engine.lock.lock().await;
    for _ in 0..10 {
        let pending = match state.store.soc_pending_alerts(BATCH).await {
            Ok(rows) => rows,
            Err(err) => {
                tracing::warn!("soc: pending alerts: {err}");
                return;
            }
        };
        if pending.is_empty() {
            return;
        }
        let count = pending.len() as i64;
        for alert in pending {
            let (id, rev) = (alert.id.clone(), alert.rev);
            if let Err(err) = process(state, alert).await {
                tracing::warn!("soc: alert {id}: {err}");
            }
            if let Err(err) = state.store.soc_mark_done(&id, rev).await {
                tracing::warn!("soc: alert {id} not marked: {err}");
            }
        }
        if count < BATCH {
            return;
        }
    }
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339()
}

pub fn fallback_ip_needed(alert: &SocAlert) -> bool {
    let s = alert.service.as_str();
    alert.path.as_deref().is_some_and(|p| !p.is_empty()) && !s.starts_with("host:") && !s.starts_with("node:") && !s.starts_with("db:") && s != "git"
}

pub fn mapped_for(alert: &SocAlert) -> Mapped {
    map::map_alert(&alert.rule, &alert.service, alert.path.as_deref(), &alert.severity, &alert.message, alert.ip.as_deref())
}

fn source_for(rule: &str) -> &'static str {
    match map::rule_info(rule, None, "").category {
        "behavior" => "behavioral_dna",
        "waf" if !rule.starts_with("crs_") && rule != "risk" => "behavioral_dna",
        _ => "external_monitor",
    }
}

fn apply(alert: &mut SocAlert, mapped: &Mapped) {
    alert.title = Some(mapped.title.clone());
    alert.description = Some(mapped.description.clone());
    alert.category = Some(mapped.category.to_string());
    alert.soc_severity = Some(mapped.severity.to_string());
    alert.tactics = mapped.tactics.clone();
    alert.techniques = mapped.techniques.clone();
    alert.risk_score = Some(mapped.risk);
    alert.ip = mapped.ip.clone();
    alert.source = Some(source_for(&alert.rule).to_string());
    let mut tags = mapped.tags.clone();
    for tag in &alert.tags {
        if !tags.contains(tag) && tags.len() < 20 {
            tags.push(tag.clone());
        }
    }
    alert.tags = tags;
    alert.details = map::details_for(alert, mapped);
}

async fn process(state: &AppState, alert: SocAlert) -> Result<(), StoreError> {
    let store = &state.store;
    let created = alert.soc_status.is_none();
    let previous = alert.description.clone();
    let fallback = if map::extract_ip(&alert.rule, alert.path.as_deref(), &alert.message).is_some() {
        None
    } else if alert.ip.is_some() {
        alert.ip.clone()
    } else if fallback_ip_needed(&alert) {
        store.soc_event_ip(&alert.rule, alert.path.as_deref().unwrap_or_default()).await.ok().flatten()
    } else {
        None
    };
    let mapped = map::map_alert(&alert.rule, &alert.service, alert.path.as_deref(), &alert.severity, &alert.message, fallback.as_deref());
    let mut next = alert.clone();
    apply(&mut next, &mapped);
    let mut was_resolved = false;
    let mut suppressed = false;
    let stamp = now();
    if created {
        let status = map::initial_status(&alert.status);
        next.soc_status = Some(status.to_string());
        match status {
            "resolved" => {
                next.resolved_at = Some(stamp.clone());
                next.resolution_notes = Some("Resolved in Symbiote core".into());
            }
            "acknowledged" => next.acknowledged_at = Some(stamp.clone()),
            _ => {
                let rows = store.active_suppressions().await.unwrap_or_default();
                if map::suppressed(&rows, &alert.service, alert.path.as_deref().unwrap_or("/"), &alert.rule) {
                    suppressed = true;
                    next.soc_status = Some("false_positive".into());
                    next.resolved_at = Some(stamp.clone());
                    next.resolution_notes = Some("Suppressed: matches an earlier false positive".into());
                }
            }
        }
    } else if next.soc_native.as_deref() != Some(alert.status.as_str()) {
        let current = next.soc_status.clone().unwrap_or_else(|| "new".into());
        if let Some(status) = map::from_native(&alert.status, &current) {
            was_resolved = matches!(current.as_str(), "resolved" | "false_positive") && status == "new";
            next.soc_status = Some(status.to_string());
            match status {
                "resolved" => {
                    next.resolved_at = Some(stamp.clone());
                    next.resolution_notes = Some("Resolved in Symbiote core".into());
                }
                "acknowledged" => next.acknowledged_at = Some(stamp.clone()),
                _ => {
                    next.resolved_at = None;
                }
            }
        }
    }
    next.soc_native = Some(alert.status.clone());
    store.soc_save_alert(&next).await?;
    let changed = created || previous.as_deref() != Some(mapped.description.as_str()) || was_resolved;
    if changed && !suppressed {
        sync_incident(state, &next, &mapped, created, was_resolved).await?;
    }
    if created {
        record(
            state,
            Actor::named(CORE_ACTOR, None),
            "alert.created",
            Some(("alert", &next.id)),
            json!({"severity": mapped.severity, "rule": alert.rule, "suppressed": suppressed}),
        )
        .await;
    }
    let fresh = store.soc_alert(&next.id).await.unwrap_or(next);
    state.bus.publish(topics::ALERT, json!({"action": if created { "created" } else { "updated" }, "alert": super::alert_json(&fresh)}));
    Ok(())
}

fn timeline_entry(kind: &str, message: &str, actor: &str) -> Value {
    json!({"type": kind, "message": message, "actor": actor, "at": now()})
}

pub async fn sync_incident(state: &AppState, alert: &SocAlert, mapped: &Mapped, created: bool, was_resolved: bool) -> Result<(), StoreError> {
    let Some(plan) = map::incident_plan(alert, mapped) else { return Ok(()) };
    let store = &state.store;
    let arcade_ctx = mapped.arcade.as_ref().map(|a| json!({"arcade": a})).unwrap_or_else(|| json!({}));
    let Some(mut incident) = store.incident_by_key(&plan.key).await? else {
        if alert.status == "resolved" {
            return Ok(());
        }
        let row = IncidentRow {
            key: Some(plan.key.clone()),
            kind: Some(plan.kind.to_string()),
            title: plan.title.clone(),
            summary: Some(plan.summary.clone()),
            severity: plan.severity.to_string(),
            status: "open".into(),
            priority: plan.priority,
            tactics: mapped.tactics.clone(),
            tags: vec!["symbiote-core".into(), format!("core-key:{}", plan.key), plan.kind.to_string()],
            timeline: vec![timeline_entry("created", "Incident opened", CORE_ACTOR)],
            context: arcade_ctx,
            created_by: Some(CORE_ACTOR.into()),
            ..IncidentRow::default()
        };
        let made = match store.create_incident(&row).await {
            Ok(made) => made,
            Err(StoreError::Db(_)) => match store.incident_by_key(&plan.key).await? {
                Some(existing) => existing,
                None => return Ok(()),
            },
            Err(err) => return Err(err),
        };
        store.soc_link_alert(&alert.id, &made.id).await?;
        record(state, Actor::named(CORE_ACTOR, None), "incident.created", Some(("incident", &made.id)), json!({"key": plan.key, "alertId": alert.id})).await;
        publish_incident(state, "created", &made.id).await;
        return Ok(());
    };
    let linked = alert.incident_id.as_deref() == Some(incident.id.as_str());
    let mut notes = Vec::new();
    if !linked {
        notes.push(format!("Linked new core alert {}", alert.id.chars().take(8).collect::<String>()));
    }
    if let Some(next) = &mapped.arcade {
        let prev: Option<Arcade> = incident.context.get("arcade").and_then(|v| serde_json::from_value(v.clone()).ok());
        if let Some(note) = map::arcade_note(prev.as_ref(), next) {
            notes.push(note);
        }
        incident.context["arcade"] = json!(next);
    }
    incident.title = plan.title.clone();
    incident.summary = Some(plan.summary.clone());
    if map::rank(plan.severity) > map::rank(&incident.severity) {
        incident.severity = plan.severity.to_string();
    }
    for tactic in &mapped.tactics {
        if !incident.tactics.contains(tactic) {
            incident.tactics.push(tactic.clone());
        }
    }
    let reopen = alert.status != "resolved" && (created || was_resolved) && matches!(incident.status.as_str(), "resolved" | "closed" | "contained");
    if reopen {
        incident.status = "open".into();
        incident.closed_at = None;
        incident.timeline.push(timeline_entry("reopened", "Reopened: new activity reported by Symbiote core", CORE_ACTOR));
    }
    if !notes.is_empty() {
        incident.timeline.push(timeline_entry("core_update", &notes.join("; "), CORE_ACTOR));
    }
    let saved = store.save_incident(&incident).await?;
    if !linked {
        store.soc_link_alert(&alert.id, &saved.id).await?;
    }
    if reopen {
        record(state, Actor::named(CORE_ACTOR, None), "incident.reopened", Some(("incident", &saved.id)), json!({"alertId": alert.id})).await;
    }
    publish_incident(state, "updated", &saved.id).await;
    Ok(())
}

pub async fn publish_incident(state: &AppState, action: &str, id: &str) {
    if let Ok(row) = state.store.incident(id).await {
        state.bus.publish(INCIDENT_TOPIC, json!({"action": action, "incident": super::incident_json(&row, &[])}));
    }
}

pub struct StatusChange<'a> {
    pub status: &'a str,
    pub notes: Option<String>,
    pub assignee: Option<Option<String>>,
}

pub async fn set_status(state: &AppState, actor: Actor, id: &str, change: StatusChange<'_>) -> Result<SocAlert, StoreError> {
    if !map::ALERT_STATUSES.contains(&change.status) {
        return Err(StoreError::Bad("unknown alert status".into()));
    }
    sync(state).await;
    let store = &state.store;
    let mut alert = store.soc_alert(id).await?;
    if alert.soc_status.is_none() {
        let mapped = mapped_for(&alert);
        apply(&mut alert, &mapped);
    }
    let stamp = now();
    alert.soc_status = Some(change.status.to_string());
    match change.status {
        "acknowledged" => alert.acknowledged_at = Some(stamp),
        "resolved" | "false_positive" => {
            alert.resolved_at = Some(stamp);
            alert.resolution_notes = change.notes.clone().filter(|n| !n.trim().is_empty()).map(|n| n.chars().take(4000).collect());
        }
        "new" => alert.resolved_at = None,
        _ => {}
    }
    if let Some(assignee) = change.assignee {
        alert.assignee = assignee.map(|a| a.chars().take(128).collect());
    }
    let native = map::to_native(change.status);
    if let Some(native) = native {
        alert.soc_native = Some(native.to_string());
    }
    store.soc_save_alert(&alert).await?;
    store.soc_touch_alert(id, native).await?;
    record(state, actor.clone(), &format!("alert.{}", change.status), Some(("alert", id)), json!({"resolutionNotes": change.notes})).await;
    if change.status == "false_positive" {
        suppress(state, &alert, &actor).await;
    }
    wake(state);
    store.soc_alert(id).await
}

async fn suppress(state: &AppState, alert: &SocAlert, actor: &Actor) {
    let days = state.store.setting_or("soc.suppression_days", 7i64).await.unwrap_or(7).clamp(1, 365);
    let expires = (chrono::Utc::now() + chrono::Duration::days(days)).to_rfc3339();
    let row = SuppressionRow {
        service: if alert.service.is_empty() { "*".into() } else { alert.service.clone() },
        path: alert.path.clone().filter(|p| !p.is_empty()).unwrap_or_else(|| "/".into()),
        rule: alert.rule.clone(),
        note: Some(alert.resolution_notes.clone().unwrap_or_else(|| "Marked false positive".into())),
        alert_id: Some(alert.id.clone()),
        created_by: Some(actor.name.clone()),
        expires_at: Some(expires),
        ..SuppressionRow::default()
    };
    if let Err(err) = state.store.add_suppression(&row).await {
        tracing::warn!("soc: suppression not saved: {err}");
    }
}

pub async fn link_alert(state: &AppState, actor: &str, incident_id: &str, alert_id: &str) -> Result<IncidentRow, StoreError> {
    let store = &state.store;
    store.soc_alert(alert_id).await?;
    let mut incident = store.incident(incident_id).await?;
    store.soc_link_alert(alert_id, incident_id).await?;
    store.soc_touch_alert(alert_id, None).await?;
    incident.timeline.push(timeline_entry("alert_linked", &format!("Alert {alert_id} linked"), actor));
    let saved = store.save_incident(&incident).await?;
    wake(state);
    Ok(saved)
}

pub async fn close_linked(state: &AppState, actor: Actor, incident_id: &str, status: &str) -> Result<(), StoreError> {
    let alerts = state.store.soc_incident_alerts(incident_id, 1000).await?;
    for alert in alerts {
        if matches!(alert.soc_status.as_deref(), Some("resolved" | "false_positive")) {
            continue;
        }
        set_status(state, actor.clone(), &alert.id, StatusChange { status: "resolved", notes: Some(format!("Incident {status}")), assignee: None }).await?;
    }
    Ok(())
}
