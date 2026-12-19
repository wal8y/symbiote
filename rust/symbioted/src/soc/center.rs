use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use axum::extract::{Query, State};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DurationRound, Utc};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use symbiote_store::{require, AuditFilter, Capability, HuntFilter, SocAlertQuery};

use super::{alert_json, engine, iso, map};
use crate::api::{ok, ok_items, ok_with, ApiError, ApiResult};
use crate::auth::{CurrentUser, RequireAdmin, WriterFor};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/soc/command-center", get(command_center))
        .route("/api/soc/overview", get(overview))
        .route("/api/soc/overview/stream", get(overview_stream))
        .route("/api/soc/feed", get(feed))
        .route("/api/hunt/query", post(hunt_query))
        .route("/api/hunt/iocs", get(hunt_iocs))
        .route("/api/policies", get(policies))
        .route("/api/audit", get(audit))
}

const VERSION: &str = env!("CARGO_PKG_VERSION");
const EPOCH: &str = "1970-01-01T00:00:00+00:00";

fn stamp(t: chrono::DateTime<Utc>) -> String {
    t.to_rfc3339()
}

pub fn coverage(rows: &[(Vec<String>, Vec<String>)]) -> Value {
    let mut matrix: BTreeMap<String, (String, i64, BTreeMap<String, i64>)> =
        map::TACTICS.iter().map(|(id, label)| (id.to_string(), (label.to_string(), 0, BTreeMap::new()))).collect();
    for (tactics, techniques) in rows {
        for tactic in tactics {
            let entry = matrix.entry(tactic.clone()).or_insert_with(|| (map::tactic_label(tactic).to_string(), 0, BTreeMap::new()));
            entry.1 += 1;
            for tech in techniques {
                *entry.2.entry(tech.clone()).or_default() += 1;
            }
        }
    }
    let mut out = Map::new();
    for (id, _) in map::TACTICS.iter() {
        if let Some((label, count, techniques)) = matrix.remove(*id) {
            out.insert(id.to_string(), json!({"label": label, "count": count, "techniques": techniques}));
        }
    }
    for (id, (label, count, techniques)) in matrix {
        out.insert(id, json!({"label": label, "count": count, "techniques": techniques}));
    }
    Value::Object(out)
}

async fn volume(state: &AppState) -> Vec<Value> {
    let hours = 24 * 7;
    let now = Utc::now();
    let floor = now.duration_trunc(chrono::Duration::hours(1)).unwrap_or(now);
    let start = floor - chrono::Duration::hours(hours - 1);
    let mut grid: Vec<Value> = (0..hours)
        .map(|i| {
            let t = start + chrono::Duration::hours(i);
            json!({"t": t.format("%Y-%m-%dT%H:00:00.000Z").to_string(), "hour": t.format("%H").to_string().parse::<u32>().unwrap_or(0),
                   "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0})
        })
        .collect();
    let rows = state.store.soc_alert_volume(&stamp(start)).await.unwrap_or_default();
    for (severity, created) in rows {
        let Ok(at) = chrono::DateTime::parse_from_rfc3339(&created) else { continue };
        let hours_in = (at.with_timezone(&Utc) - start).num_hours();
        if hours_in < 0 || hours_in >= hours {
            continue;
        }
        let key = if map::SEVERITIES.contains(&severity.as_str()) { severity } else { "info".to_string() };
        if let Some(bucket) = grid.get_mut(hours_in as usize) {
            bucket[&key] = json!(bucket[&key].as_i64().unwrap_or(0) + 1);
        }
    }
    grid
}

fn mttd(recent: &[symbiote_store::SocAlert]) -> Value {
    if recent.is_empty() {
        return json!(0);
    }
    let gaps: Vec<i64> = recent
        .iter()
        .filter_map(|a| {
            let ack = chrono::DateTime::parse_from_rfc3339(a.acknowledged_at.as_deref()?).ok()?;
            let made = chrono::DateTime::parse_from_rfc3339(&a.created_at).ok()?;
            Some((ack - made).num_milliseconds().max(0))
        })
        .collect();
    if gaps.is_empty() {
        return Value::Null;
    }
    json!(((gaps.iter().sum::<i64>() as f64 / gaps.len() as f64) / 60000.0).round() as i64)
}

async fn detection(state: &AppState) -> Value {
    let now = Utc::now();
    let store = &state.store;
    let until = stamp(now + chrono::Duration::seconds(5));
    let all = store.traffic_totals(EPOCH, &until).await.unwrap_or((0, 0, 0, 0));
    let day = stamp(now - chrono::Duration::hours(24));
    let sources = store.traffic_sources(&day, 400).await.unwrap_or_default();
    let critical = sources.iter().filter(|s| s.4 >= 70).count();
    let breakdown: BTreeMap<String, i64> = store.request_rule_counts(&day).await.unwrap_or_default().into_iter().collect();
    json!({
        "totalProfiles": sources.len(),
        "criticalProfiles": critical,
        "globalStats": {"totalRequests": all.0, "totalThreats": all.1 + all.2, "anomalyBreakdown": breakdown},
    })
}

pub async fn command_center_data(state: &AppState) -> Value {
    engine::sync(state).await;
    let store = &state.store;
    let counts = store.soc_alert_counts().await.unwrap_or_default();
    let (incident_total, incident_status) = store.incident_counts().await.unwrap_or_default();
    let recent = store.soc_alerts(&SocAlertQuery { limit: 15, ..SocAlertQuery::default() }).await.map(|r| r.0).unwrap_or_default();
    let mitre = coverage(&store.soc_mitre_rows(500).await.unwrap_or_default());
    let det = detection(state).await;
    let open: i64 = map::OPEN_STATUSES.iter().map(|s| counts.by_status.get(*s).copied().unwrap_or(0)).sum();
    let open_incidents = incident_status.get("open").copied().unwrap_or(0) + incident_status.get("investigating").copied().unwrap_or(0);
    json!({
        "platform": "Symbiote",
        "version": VERSION,
        "persistence": "sqlite",
        "kpis": {
            "openAlerts": open,
            "totalAlerts": counts.total,
            "openIncidents": open_incidents,
            "totalIncidents": incident_total,
            "activeProfiles": det["totalProfiles"],
            "criticalProfiles": det["criticalProfiles"],
            "totalThreats": det["globalStats"]["totalThreats"],
            "requestsAnalyzed": det["globalStats"]["totalRequests"],
            "mttdMinutes": mttd(&recent),
        },
        "alertStats": {"total": counts.total, "byStatus": counts.by_status, "bySeverity": counts.by_severity},
        "incidentStats": {"total": incident_total, "byStatus": incident_status},
        "anomalyBreakdown": det["globalStats"]["anomalyBreakdown"],
        "detectionStats": det,
        "recentAlerts": recent.iter().map(alert_json).collect::<Vec<_>>(),
        "mitreCoverage": mitre,
        "volume": volume(state).await,
    })
}

async fn command_center(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    Ok(ok(command_center_data(&state).await))
}

pub fn posture(open: &BTreeMap<String, i64>, core: Option<&Value>, incidents: i64) -> Value {
    let mut sev: BTreeMap<String, i64> = map::SEVERITIES.iter().rev().map(|s| (s.to_string(), open.get(*s).copied().unwrap_or(0))).collect();
    if let Some(core_open) = core.and_then(|c| c["core_alerts"]["open"].as_object()) {
        for (key, value) in sev.iter_mut() {
            *value = (*value).max(core_open.get(key).and_then(Value::as_i64).unwrap_or(0));
        }
    }
    let get = |k: &str| sev.get(k).copied().unwrap_or(0);
    let mut factors = Vec::new();
    let alert_pts = (get("critical") * 25 + get("high") * 8 + get("medium") * 2).min(45);
    if alert_pts > 0 {
        factors.push(json!({"label": "Open alerts", "detail": format!("{} critical, {} high", get("critical"), get("high")), "points": alert_pts}));
    }
    let totals = core.map(|c| &c["totals"]);
    let requests = totals.and_then(|t| t["requests"].as_i64()).unwrap_or(0);
    let blocked = totals.and_then(|t| t["blocked"].as_i64()).unwrap_or(0);
    let mut block_pts = 0;
    if requests >= 10 {
        let rate = blocked as f64 / requests as f64;
        block_pts = ((rate * 50.0).round() as i64).min(25);
        if block_pts > 0 {
            factors.push(json!({"label": "Block rate", "detail": format!("{}% of {} requests", (rate * 100.0).round() as i64, requests), "points": block_pts}));
        }
    }
    let recent: i64 = core
        .and_then(|c| c["series"].as_array())
        .map(|s| s.iter().rev().take(5).map(|b| b["blocked"].as_i64().unwrap_or(0) + b["flagged"].as_i64().unwrap_or(0)).sum())
        .unwrap_or(0);
    let live_pts = (recent * 2).min(20);
    if live_pts > 0 {
        factors.push(json!({"label": "Active detections", "detail": format!("{recent} in the last 5 min"), "points": live_pts}));
    }
    let inc_pts = (incidents * 5).min(10);
    if inc_pts > 0 {
        factors.push(json!({"label": "Open incidents", "detail": incidents.to_string(), "points": inc_pts}));
    }
    let score = (alert_pts + block_pts + live_pts + inc_pts).min(100);
    let level = if score >= 70 {
        "critical"
    } else if score >= 45 {
        "elevated"
    } else if score >= 20 {
        "guarded"
    } else {
        "calm"
    };
    json!({"score": score, "level": level, "factors": factors, "openBySeverity": sev})
}

fn round1(n: f64) -> f64 {
    (n * 10.0).round() / 10.0
}

fn host_vitals(state: &AppState) -> Value {
    let (snap, history, status, last_seen, enabled) = state.host.local_vitals();
    let points: Vec<Value> = history
        .iter()
        .rev()
        .take(60)
        .rev()
        .map(|p| json!({"t": p.t, "cpu": round1(p.cpu as f64), "mem": round1(p.mem as f64), "rx": p.rx.round(), "tx": p.tx.round()}))
        .collect();
    let Some(s) = snap else {
        return json!({"ok": true, "enabled": enabled, "sampling": "live", "snapshot": null, "points": points});
    };
    let mut disks: Vec<_> = s.disks.iter().filter(|d| d.total > 0).collect();
    disks.sort_by(|a, b| b.total.cmp(&a.total));
    let temps: Vec<f32> = s.temps.iter().map(|t| t.celsius).filter(|c| c.is_finite()).collect();
    let age = symbiote_host::now_ms().saturating_sub(last_seen);
    json!({
        "ok": true,
        "enabled": enabled,
        "sampling": "live",
        "stale": age > 20_000,
        "points": points,
        "snapshot": {
            "hostname": s.host.hostname,
            "os": s.host.os,
            "uptime": s.host.uptime,
            "load": s.host.load,
            "cores": s.cpu.cores.len(),
            "cpu": round1(s.cpu.total as f64),
            "mem": {"used": s.mem.used, "total": s.mem.total},
            "swap": {"used": s.mem.swap_used, "total": s.mem.swap_total},
            "disks": disks.iter().take(3).map(|d| json!({"mount": d.mount, "used": d.used, "total": d.total})).collect::<Vec<_>>(),
            "rx": s.net.iter().map(|n| n.rx_bps).sum::<f64>(),
            "tx": s.net.iter().map(|n| n.tx_bps).sum::<f64>(),
            "temp": temps.iter().cloned().fold(None, |m: Option<f32>, t| Some(m.map_or(t, |m| m.max(t)))),
            "processes": s.process_count,
            "ports": s.ports.len(),
        },
        "watch": status,
    })
}

pub async fn overview_data(state: &AppState, user: &CurrentUser, minutes: i64) -> Value {
    let minutes = minutes.clamp(5, 1440);
    let command = command_center_data(state).await;
    let open: BTreeMap<String, i64> = state.store.soc_open_by_severity().await.unwrap_or_default().into_iter().collect();
    let core = if require(&user.user, Capability::ReadMonitor).is_err() {
        json!({"ok": false, "reason": "forbidden", "error": "Your account cannot read monitoring data"})
    } else {
        match crate::overview::build(state, &user.user, minutes).await {
            Ok(Value::Object(mut data)) => {
                data.insert("ok".into(), json!(true));
                Value::Object(data)
            }
            Ok(_) => json!({"ok": false, "reason": "error", "error": "overview unavailable"}),
            Err(err) => json!({"ok": false, "reason": "error", "error": crate::api::ApiError::from(err).message}),
        }
    };
    let incidents = state.store.list_incidents(None, 6, 0).await.map(|r| r.0).unwrap_or_default();
    let open_incidents = command["kpis"]["openIncidents"].as_i64().unwrap_or(0);
    let core_ref = core["ok"].as_bool().unwrap_or(false).then_some(&core);
    let posture = posture(&open, core_ref, open_incidents);
    let det = &command["detectionStats"];
    json!({
        "generatedAt": Utc::now().to_rfc3339(),
        "minutes": minutes,
        "persistence": "sqlite",
        "version": VERSION,
        "kpis": command["kpis"],
        "alertStats": command["alertStats"],
        "incidentStats": command["incidentStats"],
        "detection": {
            "totalProfiles": det["totalProfiles"],
            "criticalProfiles": det["criticalProfiles"],
            "totalRequests": det["globalStats"]["totalRequests"],
            "totalThreats": det["globalStats"]["totalThreats"],
        },
        "anomalyBreakdown": command["anomalyBreakdown"],
        "mitreCoverage": command["mitreCoverage"],
        "volume": command["volume"],
        "recentAlerts": command["recentAlerts"].as_array().map(|list| list.iter().take(12).map(|a| json!({
            "id": a["id"], "title": a["title"], "severity": a["severity"], "status": a["status"],
            "detectedAt": a["detectedAt"], "ipAddress": a["ipAddress"], "source": a["source"],
        })).collect::<Vec<_>>()).unwrap_or_default(),
        "recentIncidents": incidents.iter().map(|i| json!({
            "id": i.id, "title": i.title, "severity": i.severity, "status": i.status, "createdAt": i.created_at, "alertCount": i.alert_count,
        })).collect::<Vec<_>>(),
        "posture": posture,
        "core": core,
        "host": host_vitals(state),
        "ai": crate::ai_engine::summary(state).await,
    })
}

#[derive(Deserialize)]
struct OverviewQuery {
    minutes: Option<String>,
    every: Option<String>,
}

fn minutes_of(q: &OverviewQuery) -> i64 {
    q.minutes.as_deref().and_then(|m| m.trim().parse().ok()).unwrap_or(60)
}

async fn overview(State(state): State<AppState>, user: CurrentUser, Query(q): Query<OverviewQuery>) -> ApiResult {
    Ok(ok(overview_data(&state, &user, minutes_of(&q)).await))
}

async fn overview_stream(State(state): State<AppState>, user: CurrentUser, Query(q): Query<OverviewQuery>) -> Result<Response, ApiError> {
    let minutes = minutes_of(&q);
    let every = q.every.as_deref().and_then(|e| e.trim().parse::<u64>().ok()).unwrap_or(5000).clamp(3000, 60_000);
    let worker = state.clone();
    let viewer = user.clone();
    crate::sse::poll(&state, &user, Duration::from_millis(every), Duration::from_secs(600), move |_| {
        let state = worker.clone();
        let user = viewer.clone();
        async move {
            let job = tokio::time::timeout(Duration::from_secs(20), overview_data(&state, &user, minutes)).await;
            match job {
                Ok(data) => vec![crate::sse::event("overview", &data)],
                Err(_) => vec![crate::sse::event("fail", &json!({"error": "overview timed out"}))],
            }
        }
    })
}

async fn feed(State(state): State<AppState>, user: CurrentUser) -> Result<Response, ApiError> {
    let worker = state.clone();
    crate::sse::poll(&state, &user, Duration::from_secs(5), Duration::from_secs(1800), move |_| {
        let state = worker.clone();
        async move {
            let command = command_center_data(&state).await;
            let detection = command["detectionStats"].clone();
            vec![crate::sse::message(&json!({"command": command, "detection": detection}))]
        }
    })
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct HuntBody {
    q: Option<String>,
    ip: Option<String>,
    profile_key: Option<String>,
    severity: Option<String>,
    status: Option<String>,
    mitre_tactic: Option<String>,
    mitre_technique: Option<String>,
    since: Option<String>,
    until: Option<String>,
    limit: Option<Value>,
}

fn blank(value: &Option<String>) -> Option<String> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(|v| v.chars().take(200).collect())
}

async fn hunt_query(State(state): State<AppState>, WriterFor(_user): WriterFor, Json(body): Json<HuntBody>) -> ApiResult {
    engine::sync(&state).await;
    let limit = body.limit.as_ref().and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok()))).unwrap_or(100).clamp(1, 500);
    let alerts = match blank(&body.profile_key).and_then(|k| k.strip_prefix("core:").map(str::to_string)) {
        Some(id) => state.store.soc_alert(&id).await.map(|a| vec![a]).unwrap_or_default(),
        None => {
            let filter = SocAlertQuery {
                status: blank(&body.status),
                severity: blank(&body.severity),
                q: blank(&body.q),
                ip: blank(&body.ip),
                since: iso(&body.since),
                until: iso(&body.until),
                tactic: blank(&body.mitre_tactic),
                technique: blank(&body.mitre_technique),
                limit,
                ..SocAlertQuery::default()
            };
            state.store.soc_alerts(&filter).await?.0
        }
    };
    let ip = blank(&body.ip).filter(|ip| ip.parse::<std::net::IpAddr>().is_ok());
    let text = blank(&body.q);
    let requests = if ip.is_some() || text.is_some() {
        state.store.hunt_requests(&HuntFilter { ip, text, limit: 50, ..HuntFilter::default() }).await.unwrap_or_default()
    } else {
        Vec::new()
    };
    let items: Vec<Value> = alerts.iter().map(alert_json).collect();
    Ok(ok_with(json!({"count": items.len(), "data": {"alerts": items, "requests": requests}})))
}

async fn hunt_iocs(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    engine::sync(&state).await;
    let (rows, _) = state.store.soc_alerts(&SocAlertQuery { limit: 200, ..SocAlertQuery::default() }).await?;
    let mut ips: HashMap<String, i64> = HashMap::new();
    let mut techniques: HashMap<String, i64> = HashMap::new();
    for alert in rows.iter().map(alert_json) {
        if let Some(ip) = alert["ipAddress"].as_str() {
            *ips.entry(ip.to_string()).or_default() += 1;
        }
        for t in alert["mitreTechniques"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            *techniques.entry(t.to_string()).or_default() += 1;
        }
    }
    let top = |map: HashMap<String, i64>| {
        let mut list: Vec<(String, i64)> = map.into_iter().collect();
        list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        list.truncate(20);
        list.into_iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>()
    };
    Ok(ok(json!({"topIps": top(ips), "topTechniques": top(techniques)})))
}

pub fn policy_list(state: &AppState) -> Vec<Value> {
    let config = &state.config;
    let per_minute = ((config.rate_limit_per_window as f64) * 60_000.0 / (config.rate_limit_window_ms.max(1) as f64)).round() as i64;
    let honeypot = state.shield.honeypot();
    vec![
        json!({
            "id": "proxy-enforcement",
            "name": "Proxy enforcement",
            "description": "The reverse proxy blocks requests whose risk score reaches the block threshold and rate-limits each client address",
            "enabled": true,
            "blockOnThreat": true,
            "riskBlockThreshold": config.block_threshold,
            "rateLimitPerWindow": per_minute,
            "autoEscalateCritical": true,
            "rules": [{"type": "block_threshold", "value": config.block_threshold}, {"type": "rate_limit", "value": config.rate_limit_per_window, "windowMs": config.rate_limit_window_ms}],
        }),
        json!({
            "id": "alerting",
            "name": "Alerting and escalation",
            "description": "Requests at or above the alert threshold raise alerts; critical alerts, honeypot and arcade players open incidents automatically",
            "enabled": true,
            "blockOnThreat": false,
            "riskBlockThreshold": config.alert_threshold,
            "rateLimitPerWindow": per_minute,
            "autoEscalateCritical": true,
            "rules": [{"type": "alert_threshold", "value": config.alert_threshold}, {"type": "auto_incident", "value": "critical"}],
        }),
        json!({
            "id": "deception",
            "name": "Honeypot and arcade trap",
            "description": if honeypot.auto_deny { "Decoy paths and the arcade trap catch scanners and agents; trapped addresses are denied" } else { "Decoy paths and the arcade trap catch scanners and agents; addresses are observed, not denied" },
            "enabled": honeypot.enabled,
            "blockOnThreat": honeypot.auto_deny,
            "riskBlockThreshold": config.block_threshold,
            "rateLimitPerWindow": per_minute,
            "autoEscalateCritical": true,
            "rules": [{"type": "honeypot_traps", "value": honeypot.traps.iter().filter(|t| t.enabled).count()}, {"type": "arcade", "value": honeypot.arcade.enabled}],
        }),
    ]
}

async fn policies(State(state): State<AppState>, RequireAdmin(_user): RequireAdmin) -> ApiResult {
    Ok(ok(policy_list(&state)))
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<String>,
    offset: Option<String>,
    action: Option<String>,
    actor: Option<String>,
}

async fn audit(State(state): State<AppState>, _user: CurrentUser, Query(q): Query<AuditQuery>) -> ApiResult {
    let filter = AuditFilter {
        action: blank(&q.action),
        actor: blank(&q.actor),
        limit: q.limit.as_deref().and_then(|v| v.parse().ok()).unwrap_or(100).clamp(1, 1000),
        offset: q.offset.as_deref().and_then(|v| v.parse().ok()).unwrap_or(0),
    };
    let (rows, total) = state.store.list_audit(&filter).await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let mut item = json!(row);
            if item["resourceType"].is_null() {
                item["resourceType"] = json!(row.action.split('.').next().unwrap_or(""));
            }
            item
        })
        .collect();
    Ok(ok_items(items, total))
}
