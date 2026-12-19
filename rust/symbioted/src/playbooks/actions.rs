use std::net::IpAddr;
use std::time::Duration;

use chrono::Utc;
use serde_json::{json, Map, Value};
use symbiote_store::{IncidentRow, SocAlertQuery, StoreError};

use super::template::to_text;
use crate::audit::{record, Actor};
use crate::soc::engine::{self as soc_engine, StatusChange};
use crate::soc::map;
use crate::state::AppState;

pub enum Control {
    Next,
    Wait(chrono::DateTime<Utc>),
    Approval { message: String, timeout_minutes: i64, on_timeout: String, on_reject: String },
    Stop { status: String, reason: String },
}

pub struct Outcome {
    pub output: Value,
    pub summary: String,
    pub control: Control,
}

impl Outcome {
    fn next(output: Value, summary: impl Into<String>) -> Self {
        Self { output, summary: summary.into(), control: Control::Next }
    }
}

pub struct Exec<'a> {
    pub state: &'a AppState,
    pub dry: bool,
    pub actor: Actor,
    pub playbook_id: String,
    pub playbook_name: String,
    pub run_id: String,
    pub touched: Vec<String>,
}

impl Exec<'_> {
    async fn audit(&self, action: &str, resource: Option<(&str, &str)>, meta: Value) {
        if self.dry {
            return;
        }
        let mut meta = meta;
        if let Value::Object(map) = &mut meta {
            map.insert("playbookId".into(), json!(self.playbook_id));
            map.insert("playbook".into(), json!(self.playbook_name));
            map.insert("runId".into(), json!(self.run_id));
        }
        record(self.state, self.actor.clone(), action, resource, meta).await;
    }

    fn touch(&mut self, key: String) {
        if !self.touched.contains(&key) && self.touched.len() < 50 {
            self.touched.push(key);
        }
    }
}

fn s(params: &Map<String, Value>, key: &str) -> String {
    params.get(key).map(to_text).unwrap_or_default().trim().to_string()
}

fn num(params: &Map<String, Value>, key: &str, fallback: f64) -> f64 {
    match params.get(key) {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(fallback),
        Some(Value::String(t)) => t.trim().parse().unwrap_or(fallback),
        _ => fallback,
    }
}

fn flag(params: &Map<String, Value>, key: &str) -> bool {
    match params.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(t)) => matches!(t.trim(), "true" | "yes" | "1"),
        _ => false,
    }
}

fn alert_id(params: &Map<String, Value>, ctx: &Value) -> Option<String> {
    let explicit = s(params, "alertId");
    if !explicit.is_empty() {
        return Some(explicit);
    }
    ctx["alert"]["id"].as_str().map(str::to_string)
}

fn incident_id(params: &Map<String, Value>, ctx: &Value) -> Option<String> {
    let explicit = s(params, "incidentId");
    if !explicit.is_empty() {
        return Some(explicit);
    }
    ctx["incident"]["id"].as_str().or_else(|| ctx["alert"]["incidentId"].as_str()).map(str::to_string)
}

fn store_err(err: StoreError) -> String {
    match err {
        StoreError::NotFound => "not found".into(),
        StoreError::Bad(m) => m,
        other => {
            tracing::warn!("playbook storage error: {other}");
            "storage error".into()
        }
    }
}

fn parse_ip(text: &str) -> Result<IpAddr, String> {
    if text.is_empty() {
        return Err("no IP address (the alert has none)".into());
    }
    text.parse::<IpAddr>().map_err(|_| format!("\"{}\" is not an IP address", text.chars().take(60).collect::<String>()))
}

pub fn private_ip(ip: IpAddr) -> bool {
    crate::integrations::blocked_ip(ip)
}

pub async fn run(exec: &mut Exec<'_>, action: &str, params: &Map<String, Value>, ctx: &mut Value) -> Result<Outcome, String> {
    match action {
        "block_ip" => block_ip(exec, params).await,
        "unblock_ip" => unblock_ip(exec, params).await,
        "exempt_ip" => exempt_ip(exec, params).await,
        "rotate_bait" => rotate_bait(exec).await,
        "set_alert_status" => set_alert_status(exec, params, ctx).await,
        "assign_alert" => assign_alert(exec, params, ctx).await,
        "tag_alert" => tag_alert(exec, params, ctx).await,
        "add_note" => add_note(exec, params, ctx).await,
        "create_incident" => create_incident(exec, params, ctx).await,
        "set_incident_status" => set_incident_status(exec, params, ctx).await,
        "escalate" => escalate(exec, params, ctx).await,
        "notify" => notify(exec, params, ctx).await,
        "webhook" => webhook(exec, params).await,
        "ai_investigate" => ai_investigate(exec, params, ctx).await,
        "enrich_ip" => enrich_ip(exec, params),
        "find_incidents" => find_incidents(exec, params).await,
        "find_alerts" => find_alerts(exec, params).await,
        "approval" => {
            let message = s(params, "message");
            let timeout = num(params, "timeoutMinutes", 60.0).clamp(1.0, 7.0 * 24.0 * 60.0) as i64;
            let on_timeout = if s(params, "onTimeout") == "approve" { "approve" } else { "reject" }.to_string();
            let on_reject = if s(params, "onReject") == "continue" { "continue" } else { "stop" }.to_string();
            if exec.dry {
                return Ok(Outcome::next(json!({"approved": true, "decision": "simulated", "by": "dry run"}), format!("Would wait up to {timeout} min for approval: {message}")));
            }
            Ok(Outcome { output: json!({"pending": true}), summary: format!("Waiting for approval: {message}"), control: Control::Approval { message, timeout_minutes: timeout, on_timeout, on_reject } })
        }
        "wait" => {
            let seconds = num(params, "seconds", 60.0).clamp(0.0, 7.0 * 86_400.0);
            let at = Utc::now() + chrono::Duration::milliseconds((seconds * 1000.0) as i64);
            if exec.dry {
                return Ok(Outcome::next(json!({"seconds": seconds}), format!("Would wait {seconds} s")));
            }
            Ok(Outcome { output: json!({"seconds": seconds, "until": at.to_rfc3339()}), summary: format!("Waiting {seconds} s"), control: Control::Wait(at) })
        }
        "stop" => {
            let status = if s(params, "status") == "failed" { "failed" } else { "succeeded" }.to_string();
            let reason = s(params, "reason");
            Ok(Outcome { output: json!({"status": status, "reason": reason}), summary: format!("Stop ({status}){}", if reason.is_empty() { String::new() } else { format!(": {reason}") }), control: Control::Stop { status, reason } })
        }
        other => Err(format!("unknown action {other}")),
    }
}

async fn block_ip(exec: &mut Exec<'_>, params: &Map<String, Value>) -> Result<Outcome, String> {
    let text = s(params, "ip");
    let ip = parse_ip(&text)?;
    let ip_text = ip.to_string();
    if ip.is_loopback() || ip.is_unspecified() || crate::proxy::protected_ip(&ip_text) {
        return Err(format!("{ip_text} is a loopback or unspecified address and is never blocked"));
    }
    if crate::proxy::allowlisted(exec.state, &ip_text).await {
        return Err(format!("{ip_text} is on the allowlist and is never blocked"));
    }
    if private_ip(ip) && !flag(params, "allowPrivate") {
        return Err(format!("{ip_text} is a private or reserved address; turn on \"Allow private addresses\" to block it"));
    }
    let minutes = num(params, "durationMinutes", 1440.0).clamp(0.0, 525_600.0) as i64;
    let expires = (minutes > 0).then(|| (Utc::now() + chrono::Duration::minutes(minutes)).to_rfc3339());
    let span = if minutes > 0 { format!("for {minutes} min") } else { "until lifted".to_string() };
    if exec.dry {
        return Ok(Outcome::next(json!({"ip": ip_text, "blocked": true, "already": false, "expiresAt": expires, "simulated": true}), format!("Would block {ip_text} {span}")));
    }
    let added = exec.state.store.set_ip_denied_entry(&ip_text, true).await.map_err(store_err)?;
    let ours = exec.state.store.playbook_blocks().await.map_err(store_err)?.iter().any(|(b, ..)| b == &ip_text);
    if added || ours {
        exec.state.store.record_playbook_block(&ip_text, &exec.playbook_id, &exec.run_id, expires.as_deref()).await.map_err(store_err)?;
    }
    exec.touch(format!("ip:{ip_text}"));
    exec.audit("playbook.block_ip", Some(("ip", &ip_text)), json!({"expiresAt": expires, "added": added})).await;
    let summary = if added || ours { format!("Blocked {ip_text} {span}") } else { format!("{ip_text} was already blocked by someone else; left as it is") };
    Ok(Outcome::next(json!({"ip": ip_text, "blocked": true, "already": !added, "expiresAt": if added || ours { expires } else { None }}), summary))
}

async fn unblock_ip(exec: &mut Exec<'_>, params: &Map<String, Value>) -> Result<Outcome, String> {
    let ip_text = parse_ip(&s(params, "ip"))?.to_string();
    if exec.dry {
        return Ok(Outcome::next(json!({"ip": ip_text, "changed": true, "simulated": true}), format!("Would unblock {ip_text}")));
    }
    let changed = exec.state.store.set_ip_denied_entry(&ip_text, false).await.map_err(store_err)?;
    exec.state.store.forget_playbook_block(&ip_text).await.map_err(store_err)?;
    exec.touch(format!("ip:{ip_text}"));
    exec.audit("playbook.unblock_ip", Some(("ip", &ip_text)), json!({"changed": changed})).await;
    Ok(Outcome::next(json!({"ip": ip_text, "changed": changed}), if changed { format!("Unblocked {ip_text}") } else { format!("{ip_text} was not blocked") }))
}

async fn exempt_ip(exec: &mut Exec<'_>, params: &Map<String, Value>) -> Result<Outcome, String> {
    let entry = s(params, "ip");
    if symbiote_intel::ranges::parse_cidr(&entry).is_none() {
        return Err(format!("\"{}\" is not an IP or CIDR", entry.chars().take(60).collect::<String>()));
    }
    if exec.dry {
        return Ok(Outcome::next(json!({"ip": entry, "changed": true, "simulated": true}), format!("Would add {entry} to the allowlist")));
    }
    let changed = exec.state.store.set_ip_allowed_entry(&entry, true).await.map_err(store_err)?;
    exec.audit("playbook.exempt_ip", Some(("ip", &entry)), json!({"changed": changed})).await;
    Ok(Outcome::next(json!({"ip": entry, "changed": changed}), if changed { format!("Added {entry} to the allowlist") } else { format!("{entry} was already allowlisted") }))
}

async fn rotate_bait(exec: &mut Exec<'_>) -> Result<Outcome, String> {
    if exec.dry {
        return Ok(Outcome::next(json!({"rotated": true, "simulated": true}), "Would issue a new honeypot bait credential"));
    }
    let state = exec.state;
    let mut config = symbiote_mcp::load_honeypot(&state.store).await.map_err(|e| e.to_string())?.unwrap_or_else(|| (*state.shield.honeypot()).clone());
    config.token = crate::shield::random_hex(16);
    let text = serde_json::to_string(&config).map_err(|e| e.to_string())?;
    state.store.set_setting(symbiote_mcp::HONEYPOT_SETTING, &text).await.map_err(store_err)?;
    state.shield.reload_honeypot(&state.store).await;
    exec.audit("playbook.rotate_bait", Some(("honeypot", "bait")), json!({})).await;
    Ok(Outcome::next(json!({"rotated": true}), "Issued a new honeypot bait credential"))
}

async fn current_alert(exec: &Exec<'_>, params: &Map<String, Value>, ctx: &Value) -> Result<symbiote_store::SocAlert, String> {
    let id = alert_id(params, ctx).ok_or_else(|| "this run has no alert".to_string())?;
    exec.state.store.soc_alert(&id).await.map_err(|_| format!("alert {id} not found"))
}

async fn set_alert_status(exec: &mut Exec<'_>, params: &Map<String, Value>, ctx: &mut Value) -> Result<Outcome, String> {
    let status = s(params, "status");
    if !map::ALERT_STATUSES.contains(&status.as_str()) {
        return Err(format!("unknown alert status \"{status}\""));
    }
    let alert = current_alert(exec, params, ctx).await?;
    if exec.dry {
        return Ok(Outcome::next(json!({"status": status, "simulated": true}), format!("Would set alert {} to {status}", short(&alert.id))));
    }
    let notes = Some(s(params, "notes")).filter(|n| !n.is_empty());
    let saved = soc_engine::set_status(exec.state, exec.actor.clone(), &alert.id, StatusChange { status: &status, notes, assignee: None }).await.map_err(store_err)?;
    exec.touch(format!("alert:{}", alert.id));
    ctx["alert"]["status"] = json!(status);
    Ok(Outcome::next(json!({"status": saved.soc_status}), format!("Alert {} is now {status}", short(&alert.id))))
}

async fn assign_alert(exec: &mut Exec<'_>, params: &Map<String, Value>, ctx: &mut Value) -> Result<Outcome, String> {
    let assignee = s(params, "assignee");
    if assignee.is_empty() {
        return Err("nobody to assign".into());
    }
    let alert = current_alert(exec, params, ctx).await?;
    if exec.dry {
        return Ok(Outcome::next(json!({"assignee": assignee, "simulated": true}), format!("Would assign the alert to {assignee}")));
    }
    let status = alert.soc_status.clone().unwrap_or_else(|| map::initial_status(&alert.status).to_string());
    soc_engine::set_status(exec.state, exec.actor.clone(), &alert.id, StatusChange { status: &status, notes: None, assignee: Some(Some(assignee.clone())) }).await.map_err(store_err)?;
    exec.touch(format!("alert:{}", alert.id));
    Ok(Outcome::next(json!({"assignee": assignee}), format!("Assigned the alert to {assignee}")))
}

async fn tag_alert(exec: &mut Exec<'_>, params: &Map<String, Value>, ctx: &mut Value) -> Result<Outcome, String> {
    let tags: Vec<String> = s(params, "tags").split(',').map(|t| t.trim().chars().take(64).collect::<String>()).filter(|t| !t.is_empty()).take(10).collect();
    if tags.is_empty() {
        return Err("no tags".into());
    }
    let mut alert = current_alert(exec, params, ctx).await?;
    if exec.dry {
        return Ok(Outcome::next(json!({"tags": tags, "simulated": true}), format!("Would tag the alert {}", tags.join(", "))));
    }
    for tag in &tags {
        if !alert.tags.contains(tag) && alert.tags.len() < 20 {
            alert.tags.push(tag.clone());
        }
    }
    exec.state.store.soc_save_alert(&alert).await.map_err(store_err)?;
    exec.state.store.soc_touch_alert(&alert.id, None).await.map_err(store_err)?;
    soc_engine::wake(exec.state);
    exec.touch(format!("alert:{}", alert.id));
    exec.audit("playbook.tag_alert", Some(("alert", &alert.id)), json!({"tags": tags})).await;
    Ok(Outcome::next(json!({"tags": alert.tags}), format!("Tagged the alert {}", tags.join(", "))))
}

fn timeline(kind: &str, message: &str, actor: &str) -> Value {
    json!({"type": kind, "message": message, "actor": actor, "at": Utc::now().to_rfc3339()})
}

async fn incident_note(exec: &mut Exec<'_>, id: &str, kind: &str, text: &str) -> Result<(), String> {
    let mut row = exec.state.store.incident(id).await.map_err(store_err)?;
    if row.timeline.len() >= 1000 {
        row.timeline.remove(0);
    }
    row.timeline.push(timeline(kind, &text.chars().take(8000).collect::<String>(), &exec.actor.name));
    exec.state.store.save_incident(&row).await.map_err(store_err)?;
    exec.touch(format!("incident:{id}"));
    soc_engine::publish_incident(exec.state, "updated", id).await;
    Ok(())
}

async fn add_note(exec: &mut Exec<'_>, params: &Map<String, Value>, ctx: &mut Value) -> Result<Outcome, String> {
    let text = s(params, "text");
    if text.is_empty() {
        return Err("the note is empty".into());
    }
    let target = s(params, "target");
    if target == "incident" {
        let id = incident_id(params, ctx).ok_or_else(|| "this run has no incident".to_string())?;
        if exec.dry {
            return Ok(Outcome::next(json!({"incidentId": id, "simulated": true}), format!("Would add a note to incident {}", short(&id))));
        }
        incident_note(exec, &id, "note", &text).await?;
        exec.audit("playbook.note", Some(("incident", &id)), json!({})).await;
        return Ok(Outcome::next(json!({"incidentId": id}), format!("Added a note to incident {}", short(&id))));
    }
    let alert = current_alert(exec, params, ctx).await?;
    if exec.dry {
        return Ok(Outcome::next(json!({"alertId": alert.id, "simulated": true}), format!("Would add a note to alert {}", short(&alert.id))));
    }
    exec.state.store.add_subject_note("alert", &alert.id, "note", &exec.actor.name, &text).await.map_err(store_err)?;
    exec.touch(format!("alert:{}", alert.id));
    exec.audit("playbook.note", Some(("alert", &alert.id)), json!({})).await;
    Ok(Outcome::next(json!({"alertId": alert.id}), format!("Added a note to alert {}", short(&alert.id))))
}

fn short(id: &str) -> String {
    id.chars().take(8).collect()
}

async fn incident_context(state: &AppState, id: &str) -> Value {
    match state.store.incident(id).await {
        Ok(row) => super::engine::incident_value(state, &row),
        Err(_) => Value::Null,
    }
}

async fn create_incident(exec: &mut Exec<'_>, params: &Map<String, Value>, ctx: &mut Value) -> Result<Outcome, String> {
    let title: String = s(params, "title").chars().take(512).collect();
    if title.is_empty() {
        return Err("the incident needs a title".into());
    }
    let severity = Some(s(params, "severity")).filter(|v| map::INCIDENT_SEVERITIES.contains(&v.as_str())).unwrap_or_else(|| "high".into());
    let summary = Some(s(params, "summary")).filter(|v| !v.is_empty()).map(|v| v.chars().take(8000).collect::<String>());
    let alert = match alert_id(params, ctx) {
        Some(id) => exec.state.store.soc_alert(&id).await.ok(),
        None => None,
    };
    let reuse = s(params, "mode") != "new";
    if let (true, Some(existing)) = (reuse, alert.as_ref().and_then(|a| a.incident_id.clone())) {
        if exec.dry {
            return Ok(Outcome::next(json!({"id": existing, "created": false, "simulated": true}), format!("Would update incident {}", short(&existing))));
        }
        let mut row = exec.state.store.incident(&existing).await.map_err(store_err)?;
        if map::rank(&severity) > map::rank(&row.severity) {
            row.severity = severity.clone();
        }
        row.timeline.push(timeline("playbook", &format!("Playbook {} ran: {title}", exec.playbook_name), &exec.actor.name));
        let saved = exec.state.store.save_incident(&row).await.map_err(store_err)?;
        exec.touch(format!("incident:{existing}"));
        exec.audit("playbook.incident_updated", Some(("incident", &existing)), json!({})).await;
        soc_engine::publish_incident(exec.state, "updated", &existing).await;
        ctx["incident"] = incident_context(exec.state, &existing).await;
        return Ok(Outcome::next(json!({"id": saved.id, "title": saved.title, "created": false}), format!("Updated incident {}", short(&existing))));
    }
    if exec.dry {
        return Ok(Outcome::next(json!({"id": "dry-run-incident", "title": title, "created": true, "simulated": true}), format!("Would open incident \"{title}\" ({severity})")));
    }
    let row = IncidentRow {
        title: title.clone(),
        summary,
        severity: severity.clone(),
        status: "open".into(),
        priority: match severity.as_str() {
            "critical" => 1,
            "high" => 2,
            "medium" => 3,
            _ => 4,
        },
        tactics: alert.as_ref().map(|a| a.tactics.clone()).unwrap_or_default(),
        tags: vec!["playbook".into()],
        timeline: vec![timeline("created", &format!("Opened by playbook {}", exec.playbook_name), &exec.actor.name)],
        created_by: Some(exec.actor.name.clone()),
        context: json!({"playbookId": exec.playbook_id, "runId": exec.run_id}),
        ..IncidentRow::default()
    };
    let made = exec.state.store.create_incident(&row).await.map_err(store_err)?;
    if let Some(alert) = &alert {
        exec.state.store.soc_link_alert(&alert.id, &made.id).await.map_err(store_err)?;
        exec.state.store.soc_touch_alert(&alert.id, None).await.map_err(store_err)?;
        exec.touch(format!("alert:{}", alert.id));
        ctx["alert"]["incidentId"] = json!(made.id);
    }
    exec.touch(format!("incident:{}", made.id));
    exec.audit("playbook.incident_created", Some(("incident", &made.id)), json!({"alertId": alert.as_ref().map(|a| a.id.clone())})).await;
    soc_engine::wake(exec.state);
    soc_engine::publish_incident(exec.state, "created", &made.id).await;
    ctx["incident"] = incident_context(exec.state, &made.id).await;
    Ok(Outcome::next(json!({"id": made.id, "title": made.title, "created": true}), format!("Opened incident \"{title}\" ({severity})")))
}

async fn set_incident_status(exec: &mut Exec<'_>, params: &Map<String, Value>, ctx: &mut Value) -> Result<Outcome, String> {
    let status = s(params, "status");
    if !map::INCIDENT_STATUSES.contains(&status.as_str()) {
        return Err(format!("unknown incident status \"{status}\""));
    }
    let id = incident_id(params, ctx).ok_or_else(|| "this run has no incident".to_string())?;
    if exec.dry {
        return Ok(Outcome::next(json!({"status": status, "simulated": true}), format!("Would set incident {} to {status}", short(&id))));
    }
    let mut row = exec.state.store.incident(&id).await.map_err(store_err)?;
    let stamp = Utc::now().to_rfc3339();
    row.status = status.clone();
    row.closed_at = matches!(status.as_str(), "resolved" | "closed").then(|| stamp.clone());
    row.timeline.push(timeline("status_change", &format!("Status → {status} (playbook {})", exec.playbook_name), &exec.actor.name));
    let note = s(params, "note");
    if !note.is_empty() {
        row.timeline.push(timeline("note", &note, &exec.actor.name));
    }
    exec.state.store.save_incident(&row).await.map_err(store_err)?;
    exec.touch(format!("incident:{id}"));
    exec.audit(&format!("playbook.incident_{status}"), Some(("incident", &id)), json!({})).await;
    if matches!(status.as_str(), "resolved" | "closed") {
        soc_engine::close_linked(exec.state, exec.actor.clone(), &id, &status).await.map_err(store_err)?;
    }
    soc_engine::publish_incident(exec.state, "updated", &id).await;
    ctx["incident"]["status"] = json!(status);
    Ok(Outcome::next(json!({"status": status}), format!("Incident {} is now {status}", short(&id))))
}

fn raise(current: &str, wanted: &str) -> String {
    if wanted == "raise" || wanted.is_empty() {
        return match current {
            "low" => "medium",
            "medium" => "high",
            _ => "critical",
        }
        .into();
    }
    if map::rank(wanted) > map::rank(current) {
        wanted.into()
    } else {
        current.into()
    }
}

async fn escalate(exec: &mut Exec<'_>, params: &Map<String, Value>, ctx: &mut Value) -> Result<Outcome, String> {
    let wanted = s(params, "severity");
    let target = s(params, "target");
    if target == "alert" {
        let alert = current_alert(exec, params, ctx).await?;
        if exec.dry {
            return Ok(Outcome::next(json!({"status": "escalated", "simulated": true}), "Would mark the alert escalated and raise its incident"));
        }
        soc_engine::set_status(exec.state, exec.actor.clone(), &alert.id, StatusChange { status: "escalated", notes: None, assignee: None }).await.map_err(store_err)?;
        exec.touch(format!("alert:{}", alert.id));
        if let Some(incident) = alert.incident_id.clone() {
            let mut row = exec.state.store.incident(&incident).await.map_err(store_err)?;
            let next = raise(&row.severity, &wanted);
            row.severity = next.clone();
            row.timeline.push(timeline("escalated", &format!("Severity → {next} (playbook {})", exec.playbook_name), &exec.actor.name));
            exec.state.store.save_incident(&row).await.map_err(store_err)?;
            exec.touch(format!("incident:{incident}"));
            soc_engine::publish_incident(exec.state, "updated", &incident).await;
            return Ok(Outcome::next(json!({"status": "escalated", "severity": next}), format!("Escalated the alert; incident severity is now {next}")));
        }
        return Ok(Outcome::next(json!({"status": "escalated"}), "Marked the alert escalated"));
    }
    let id = incident_id(params, ctx).ok_or_else(|| "this run has no incident".to_string())?;
    let mut row = exec.state.store.incident(&id).await.map_err(store_err)?;
    let next = raise(&row.severity, &wanted);
    if exec.dry {
        return Ok(Outcome::next(json!({"severity": next, "simulated": true}), format!("Would raise incident {} from {} to {next}", short(&id), row.severity)));
    }
    let before = row.severity.clone();
    row.severity = next.clone();
    row.timeline.push(timeline("escalated", &format!("Severity {before} → {next} (playbook {})", exec.playbook_name), &exec.actor.name));
    exec.state.store.save_incident(&row).await.map_err(store_err)?;
    exec.touch(format!("incident:{id}"));
    exec.audit("playbook.escalate", Some(("incident", &id)), json!({"from": before, "to": next})).await;
    soc_engine::publish_incident(exec.state, "updated", &id).await;
    ctx["incident"]["severity"] = json!(next);
    Ok(Outcome::next(json!({"severity": next}), format!("Incident {} severity {before} → {next}", short(&id))))
}

async fn notify(exec: &mut Exec<'_>, params: &Map<String, Value>, ctx: &Value) -> Result<Outcome, String> {
    let destination = s(params, "destination");
    if destination.is_empty() {
        return Err("pick a destination".into());
    }
    let subject: String = s(params, "subject").chars().take(300).collect();
    let text: String = s(params, "text").chars().take(20_000).collect();
    let severity = Some(s(params, "severity")).filter(|v| map::INCIDENT_SEVERITIES.contains(&v.as_str())).unwrap_or_else(|| "medium".into());
    let destinations = crate::notify::list_destinations(exec.state).await.map_err(|e| e.message)?;
    let Some(dest) = destinations.iter().find(|d| d.id == destination) else {
        return Err("the destination no longer exists".into());
    };
    if exec.dry {
        return Ok(Outcome::next(json!({"ok": true, "destination": dest.name, "subject": subject, "simulated": true}), format!("Would send \"{subject}\" to {}", dest.name)));
    }
    let mut fields = Vec::new();
    let alert = &ctx["alert"];
    if alert.is_object() {
        for (label, key) in [("Severity", "severity"), ("Source IP", "ip"), ("Rule", "rule"), ("Service", "service")] {
            let v = to_text(&alert[key]);
            if !v.is_empty() {
                fields.push((label.to_string(), v));
            }
        }
    }
    let link = alert["link"].as_str().or_else(|| ctx["incident"]["link"].as_str()).map(str::to_string);
    let notice = crate::notify::Notice { subject: subject.clone(), text, html: None, severity, link, fields, attachments: Vec::new() };
    let outcome = crate::notify::send(exec.state, &destination, notice).await.map_err(|e| e.message)?;
    exec.audit("playbook.notify", Some(("destination", &destination)), json!({"ok": outcome.ok, "status": outcome.status})).await;
    if !outcome.ok {
        return Err(format!("{} did not accept the message: {}", dest.name, outcome.detail));
    }
    Ok(Outcome::next(json!({"ok": true, "status": outcome.status, "detail": outcome.detail}), format!("Sent \"{subject}\" to {}", dest.name)))
}

async fn webhook(exec: &mut Exec<'_>, params: &Map<String, Value>) -> Result<Outcome, String> {
    let raw = s(params, "url");
    let target = url::Url::parse(&raw).map_err(|_| "the URL is not valid".to_string())?;
    if !matches!(target.scheme(), "http" | "https") || target.host_str().is_none_or(str::is_empty) {
        return Err("the URL must be http or https with a host".into());
    }
    let method = match s(params, "method").as_str() {
        "PUT" => reqwest::Method::PUT,
        "PATCH" => reqwest::Method::PATCH,
        _ => reqwest::Method::POST,
    };
    let body = match params.get("body") {
        Some(Value::String(text)) if !text.trim().is_empty() => serde_json::from_str::<Value>(text).unwrap_or_else(|_| json!({"text": text})),
        Some(Value::Null) | None => json!({}),
        Some(Value::String(_)) => json!({}),
        Some(other) => other.clone(),
    };
    let shown = format!("{}://{}{}", target.scheme(), target.host_str().unwrap_or_default(), target.path());
    let pinned = crate::integrations::resolve_target(&target, flag(params, "allowPrivate")).await?;
    if exec.dry {
        return Ok(Outcome::next(json!({"status": null, "url": shown, "body": body, "simulated": true}), format!("Would {method} {shown}")));
    }
    let mut builder = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(10)).connect_timeout(Duration::from_secs(3));
    if let (Some(addr), Some(host)) = (pinned, target.host_str()) {
        if host.parse::<IpAddr>().is_err() {
            builder = builder.resolve(host, addr);
        }
    }
    let client = builder.build().map_err(|e| e.to_string())?;
    let mut request = client.request(method.clone(), target).header("content-type", "application/json").header("user-agent", "Symbiote-Playbooks");
    let token = s(params, "authToken");
    if !token.is_empty() {
        let plain = match token.strip_prefix("sealed:") {
            Some(sealed) => exec.state.store.open_secret(sealed).map_err(|_| "the stored token cannot be read".to_string())?,
            None => token,
        };
        request = request.bearer_auth(plain);
    }
    let response = request.body(body.to_string()).send().await.map_err(|e| if e.is_timeout() { format!("{shown} timed out") } else { format!("{shown} could not be reached") })?;
    let status = response.status();
    let mut bytes = Vec::new();
    let mut response = response;
    while let Ok(Some(chunk)) = response.chunk().await {
        bytes.extend_from_slice(&chunk);
        if bytes.len() > 64 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).to_string();
    let parsed = serde_json::from_str::<Value>(&text).unwrap_or(Value::String(text));
    exec.audit("playbook.webhook", Some(("url", &shown)), json!({"status": status.as_u16()})).await;
    if !status.is_success() {
        return Err(format!("{shown} answered {status}"));
    }
    Ok(Outcome::next(json!({"status": status.as_u16(), "body": parsed}), format!("{method} {shown} → {}", status.as_u16())))
}

async fn ai_investigate(exec: &mut Exec<'_>, params: &Map<String, Value>, ctx: &mut Value) -> Result<Outcome, String> {
    let prompt = s(params, "prompt");
    if prompt.is_empty() {
        return Err("the question is empty".into());
    }
    let save_to = s(params, "saveTo");
    if exec.dry {
        return Ok(Outcome::next(json!({"text": "(dry run: the AI is not called)", "simulated": true, "prompt": prompt}), "Would ask the AI and save the answer"));
    }
    if !crate::ai_engine::is_configured(exec.state).await {
        return Err("no AI provider is configured (AI Engine page)".into());
    }
    let reply = crate::ai_engine::complete(
        exec.state,
        crate::ai_engine::AiRequest { system: Some(crate::ai_engine::SOC_SYSTEM.to_string()), prompt, max_tokens: Some(900), json: false, provider_id: None, user_id: None },
    )
    .await
    .map_err(|e| e.message)?;
    let text: String = reply.text.chars().take(20_000).collect();
    match save_to.as_str() {
        "incident" => {
            if let Some(id) = incident_id(params, ctx) {
                incident_note(exec, &id, "ai_analysis", &format!("AI ({}): {text}", reply.model)).await?;
            }
        }
        "none" => {}
        _ => {
            if let Some(id) = alert_id(params, ctx) {
                exec.state.store.add_subject_note("alert", &id, "ai", &format!("{} ({})", exec.actor.name, reply.model), &text).await.map_err(store_err)?;
                exec.touch(format!("alert:{id}"));
            }
        }
    }
    exec.audit("playbook.ai_investigate", None, json!({"provider": reply.provider, "model": reply.model})).await;
    Ok(Outcome::next(json!({"text": text, "provider": reply.provider, "model": reply.model}), format!("AI answered ({} chars, {})", text.chars().count(), reply.model)))
}

fn enrich_ip(exec: &mut Exec<'_>, params: &Map<String, Value>) -> Result<Outcome, String> {
    let ip = parse_ip(&s(params, "ip"))?;
    let info = exec.state.intel.lookup(ip);
    let out = json!({
        "ip": info.ip, "private": info.private, "country": info.country, "countryName": info.country_name, "city": info.city,
        "asn": info.asn, "org": info.org, "datacenter": info.datacenter, "tor": info.tor, "listed": info.listed, "verdict": info.verdict,
    });
    let place = info.country_name.clone().or(info.country.clone()).unwrap_or_else(|| if info.private { "private network".into() } else { "unknown".into() });
    Ok(Outcome::next(out, format!("{ip}: {place}{}{}", info.org.map(|o| format!(", {o}")).unwrap_or_default(), if info.tor { ", Tor exit" } else { "" })))
}

async fn find_incidents(exec: &mut Exec<'_>, params: &Map<String, Value>) -> Result<Outcome, String> {
    let status = s(params, "status");
    let limit = num(params, "limit", 50.0).clamp(1.0, 200.0) as i64;
    let (rows, _) = match status.as_str() {
        "all" | "active" => exec.state.store.list_incidents(None, 500, 0).await.map_err(store_err)?,
        other => exec.state.store.list_incidents(Some(if other.is_empty() { "open" } else { other }), limit, 0).await.map_err(store_err)?,
    };
    let rows: Vec<_> = rows.into_iter().filter(|r| status != "active" || !matches!(r.status.as_str(), "resolved" | "closed")).take(limit as usize).collect();
    let text = rows.iter().map(|r| format!("- [{}] {} ({}, {} alerts, since {})", r.severity.to_uppercase(), r.title, r.status, r.alert_count, r.created_at.chars().take(16).collect::<String>())).collect::<Vec<_>>().join("\n");
    let items: Vec<Value> = rows.iter().map(|r| json!({"id": r.id, "title": r.title, "severity": r.severity, "status": r.status, "alertCount": r.alert_count, "createdAt": r.created_at})).collect();
    Ok(Outcome::next(json!({"count": items.len(), "text": text, "items": items}), format!("Found {} incidents", rows.len())))
}

async fn find_alerts(exec: &mut Exec<'_>, params: &Map<String, Value>) -> Result<Outcome, String> {
    let status = s(params, "status");
    let severity = s(params, "severity");
    let hours = num(params, "sinceHours", 24.0).clamp(1.0, 24.0 * 90.0) as i64;
    let limit = num(params, "limit", 50.0).clamp(1.0, 200.0) as i64;
    let query = SocAlertQuery {
        status: Some(status).filter(|v| !v.is_empty() && v != "any"),
        severity: Some(severity).filter(|v| !v.is_empty() && v != "any"),
        since: Some((Utc::now() - chrono::Duration::hours(hours)).to_rfc3339()),
        limit,
        ..SocAlertQuery::default()
    };
    let (rows, total) = exec.state.store.soc_alerts(&query).await.map_err(store_err)?;
    let items: Vec<Value> = rows.iter().map(|a| {
        let j = crate::soc::alert_json(a);
        json!({"id": j["id"], "title": j["title"], "severity": j["severity"], "status": j["status"], "ip": j["ipAddress"], "createdAt": j["createdAt"]})
    }).collect();
    let text = items.iter().map(|a| format!("- [{}] {} {}", to_text(&a["severity"]).to_uppercase(), to_text(&a["title"]), to_text(&a["ip"]))).collect::<Vec<_>>().join("\n");
    Ok(Outcome::next(json!({"count": total, "text": text, "items": items}), format!("Found {total} alerts")))
}
