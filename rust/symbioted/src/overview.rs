use std::collections::HashMap;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Duration, DurationRound, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use symbiote_mcp::list_arcade_sessions;
use symbiote_store::{require, Capability, HuntFilter};

use crate::http::{caller, AppError};
use crate::scanners::Tool;
use crate::state::AppState;

const TOP_IPS: usize = 12;
const ORIGINS: usize = 160;

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/overview", get(overview))
}

#[derive(Deserialize)]
struct OverviewQuery {
    minutes: Option<i64>,
}

fn stamp(t: DateTime<Utc>) -> String {
    t.to_rfc3339()
}

fn dense(buckets: &[(String, i64, i64, i64)], start: DateTime<Utc>, step: Duration, count: i64, width: usize) -> Vec<Value> {
    let index: HashMap<&str, &(String, i64, i64, i64)> = buckets.iter().map(|b| (b.0.as_str(), b)).collect();
    (0..count)
        .map(|i| {
            let t = start + step * i as i32;
            let key = t.format("%Y-%m-%dT%H:%M:%S").to_string();
            let key = &key[..width.min(key.len())];
            let (total, blocked, flagged) = index.get(key).map(|b| (b.1, b.2, b.3)).unwrap_or((0, 0, 0));
            json!({
                "t": stamp(t),
                "total": total,
                "blocked": blocked,
                "flagged": flagged,
                "allowed": (total - blocked - flagged).max(0),
            })
        })
        .collect()
}

async fn overview(State(state): State<AppState>, headers: HeaderMap, Query(q): Query<OverviewQuery>) -> Result<Json<Value>, AppError> {
    let user = caller(&state, &headers).await?;
    require(&user, Capability::ReadMonitor)?;
    build(&state, &user, q.minutes.unwrap_or(60)).await.map(Json)
}

pub(crate) async fn build(state: &AppState, user: &symbiote_store::User, minutes: i64) -> Result<Value, AppError> {
    let minutes = minutes.clamp(5, 1440);
    let now = Utc::now();
    let (step, width, count) = if minutes <= 180 {
        (Duration::minutes(1), 16usize, minutes)
    } else {
        (Duration::minutes(10), 15usize, minutes / 10)
    };
    let floor = if width == 16 {
        now.duration_trunc(Duration::minutes(1)).unwrap_or(now)
    } else {
        now.duration_trunc(Duration::minutes(10)).unwrap_or(now)
    };
    let start = floor - step * (count as i32 - 1);
    let since = now - Duration::minutes(minutes);
    let previous = since - Duration::minutes(minutes);
    let hour_floor = now.duration_trunc(Duration::hours(1)).unwrap_or(now);
    let day_start = hour_floor - Duration::hours(23);

    let store = &state.store;
    let series = store.traffic_buckets(&stamp(start), width as i64).await?;
    let hourly = store.traffic_buckets(&stamp(day_start), 13).await?;
    let current = store.traffic_totals(&stamp(since), &stamp(now + Duration::seconds(5))).await?;
    let before = store.traffic_totals(&stamp(previous), &stamp(since)).await?;
    let day = store.traffic_totals(&stamp(now - Duration::hours(24)), &stamp(now + Duration::seconds(5))).await?;
    let rules = store.request_rule_counts(&stamp(since)).await?;
    let day_rules = store.request_rule_counts(&stamp(now - Duration::hours(24))).await?;
    let sources = store.traffic_sources(&stamp(since), 400).await?;

    let mut countries: HashMap<String, (String, i64, i64, f64, f64, i64)> = HashMap::new();
    let mut top_ips = Vec::new();
    let mut origins = Vec::new();
    for (ip, total, blocked, flagged, risk, rule, last_seen) in &sources {
        let info = state.intel.lookup_str(ip);
        let (code, name, lat, lon, verdict, city, org, private) = match &info {
            Some(i) => (i.country.clone(), i.country_name.clone(), i.lat, i.lon, i.verdict.clone(), i.city.clone(), i.org.clone(), i.private),
            None => (None, None, None, None, "unknown".to_string(), None, None, false),
        };
        let key = code.clone().unwrap_or_else(|| if private { "LAN".into() } else { "??".into() });
        let entry = countries.entry(key).or_insert_with(|| (name.clone().unwrap_or_else(|| if private { "Private network".into() } else { "Unknown".into() }), 0, 0, 0.0, 0.0, 0));
        entry.1 += total;
        entry.2 += blocked;
        if let (Some(la), Some(lo)) = (lat, lon) {
            entry.3 += la * *total as f64;
            entry.4 += lo * *total as f64;
            entry.5 += total;
        }
        let row = json!({
            "ip": ip,
            "requests": total,
            "blocked": blocked,
            "flagged": flagged,
            "risk": risk,
            "rule": rule,
            "last_seen": last_seen,
            "country": code,
            "country_name": name,
            "city": city,
            "org": org,
            "verdict": verdict,
            "lat": lat,
            "lon": lon,
        });
        if top_ips.len() < TOP_IPS {
            top_ips.push(row.clone());
        }
        if origins.len() < ORIGINS && lat.is_some() && lon.is_some() {
            origins.push(row);
        }
    }
    let mut countries: Vec<Value> = countries
        .into_iter()
        .map(|(code, (name, total, blocked, la, lo, weight))| {
            let (lat, lon) = if weight > 0 { (Some(la / weight as f64), Some(lo / weight as f64)) } else { (None, None) };
            json!({"country": code, "name": name, "requests": total, "blocked": blocked, "lat": lat, "lon": lon})
        })
        .collect();
    countries.sort_by(|a, b| b["requests"].as_i64().cmp(&a["requests"].as_i64()));
    countries.truncate(30);

    let recent = store
        .hunt_requests(&HuntFilter { flagged: true, limit: 16, ..HuntFilter::default() })
        .await?
        .into_iter()
        .map(|r| {
            let country = r.event.src_ip.as_deref().and_then(|ip| state.intel.lookup_str(ip)).and_then(|i| i.country);
            json!({
                "id": r.event.id,
                "at": r.event.occurred_at,
                "method": r.event.method,
                "path": r.event.path,
                "ip": r.event.src_ip,
                "country": country,
                "status": r.event.status,
                "rule": r.event.rule,
                "rules": r.rules,
                "risk": r.event.risk_score,
                "blocked": r.event.blocked,
            })
        })
        .collect::<Vec<_>>();

    let mut alert_open: HashMap<String, i64> = HashMap::new();
    let alerts = store.list_alerts(500).await?;
    let mut latest_alerts = Vec::new();
    for alert in &alerts {
        if alert.status != "resolved" {
            *alert_open.entry(alert.severity.clone()).or_default() += 1;
            if latest_alerts.len() < 10 {
                latest_alerts.push(json!({
                    "id": alert.id,
                    "rule": alert.rule,
                    "severity": alert.severity,
                    "message": alert.message,
                    "service": alert.service,
                    "status": alert.status,
                    "at": alert.updated_at,
                }));
            }
        }
    }

    let honeypot = state.shield.honeypot();
    let sessions = list_arcade_sessions(store, user, Some(state.arcade.visitors()), 500).await.unwrap_or_default();
    let arcade_wasted: u64 = sessions.iter().map(|s| s.time_wasted_secs).sum();
    let arcade_moves: u64 = sessions.iter().map(|s| s.moves).sum();
    let arcade_claims: u64 = sessions.iter().map(|s| s.claims).sum();
    let mut arcade_verdicts: HashMap<String, i64> = HashMap::new();
    for s in &sessions {
        *arcade_verdicts.entry(s.verdict.clone()).or_default() += 1;
    }

    let targets = store.list_db_targets().await.unwrap_or_default();
    let day_ago = stamp(now - Duration::hours(24));
    let db_threats = store.list_db_threats(None, 500).await.unwrap_or_default();
    let db_threats_day = db_threats.iter().filter(|t| t.seen_at >= day_ago).count();
    let db_findings = store.list_db_findings(None, false).await.unwrap_or_default();
    let scan_findings = store.list_scan_findings(None, false, 500).await.unwrap_or_default();
    let mut scan_open: HashMap<String, i64> = HashMap::new();
    for f in &scan_findings {
        *scan_open.entry(f.source.clone()).or_default() += 1;
    }
    let service = store.proxied_service().await.ok().flatten().map(|s| s.name);

    let pick = |list: &[(String, i64)], name: &str| list.iter().filter(|(r, _)| r == name).map(|(_, n)| *n).sum::<i64>();

    Ok(json!({
        "generated_at": stamp(now),
        "minutes": minutes,
        "step_seconds": step.num_seconds(),
        "series": dense(&series, start, step, count, width),
        "hourly": dense(&hourly, day_start, Duration::hours(1), 24, 13),
        "totals": {"requests": current.0, "blocked": current.1, "flagged": current.2, "allowed": (current.0 - current.1 - current.2).max(0), "ips": current.3},
        "previous": {"requests": before.0, "blocked": before.1, "flagged": before.2, "ips": before.3},
        "day": {"requests": day.0, "blocked": day.1, "flagged": day.2, "ips": day.3},
        "rules": rules.iter().map(|(rule, hits)| json!({"rule": rule, "hits": hits})).collect::<Vec<_>>(),
        "day_rules": day_rules.iter().map(|(rule, hits)| json!({"rule": rule, "hits": hits})).collect::<Vec<_>>(),
        "honeypot_hits": {"window": pick(&rules, "honeypot") + pick(&rules, "honeytoken"), "day": pick(&day_rules, "honeypot") + pick(&day_rules, "honeytoken")},
        "top_ips": top_ips,
        "origins": origins,
        "countries": countries,
        "recent": recent,
        "core_alerts": {"open": alert_open, "latest": latest_alerts},
        "proxy": {"port": state.config.proxy_port, "service": service, "trust_proxy": state.config.trust_proxy, "block_threshold": state.config.block_threshold},
        "shield": {
            "crs": state.shield.crs_status(),
            "crowdsec": state.shield.crowdsec_status(),
            "honeypot": {
                "enabled": honeypot.enabled,
                "auto_deny": honeypot.auto_deny,
                "traps": honeypot.traps.iter().filter(|t| t.enabled).count(),
            },
            "gitleaks": state.scanners.status(Tool::Gitleaks),
            "nuclei": state.scanners.status(Tool::Nuclei),
            "scan_open": scan_open,
        },
        "arcade": {
            "enabled": honeypot.enabled && honeypot.arcade.enabled,
            "live_games": state.arcade.live_sessions(),
            "players": sessions.len(),
            "moves": arcade_moves,
            "claims": arcade_claims,
            "time_wasted_secs": arcade_wasted,
            "verdicts": arcade_verdicts,
        },
        "db_guard": {
            "targets": targets.len(),
            "protected": targets.iter().filter(|t| t.terminate_threats).count(),
            "threats_day": db_threats_day,
            "open_findings": db_findings.len(),
        },
    }))
}
