use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, Duration, Utc};
use chrono_tz::Tz;
use serde_json::{json, Value};
use symbiote_store::{AlertBrief, Capability, StoreError, User};

use super::doc::{count, duration_label, pct, Block, Cell, Doc, Kind, Kpi, Section, Table, Tone};
use crate::soc::map;
use crate::state::AppState;

pub struct Period {
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub tz: Tz,
}

impl Period {
    fn bounds(&self) -> (String, String) {
        (self.start.to_rfc3339(), self.end.to_rfc3339())
    }

    fn local(&self, ts: &str) -> String {
        DateTime::parse_from_rfc3339(ts)
            .map(|t| t.with_timezone(&self.tz).format("%Y-%m-%d %H:%M").to_string())
            .unwrap_or_else(|_| ts.to_string())
    }

    fn label(&self) -> String {
        let days = (self.end - self.start).num_hours() as f64 / 24.0;
        let fmt = |t: DateTime<Utc>| t.with_timezone(&self.tz).format("%-d %b %Y %H:%M").to_string();
        let span = if days >= 1.0 && (days - days.round()).abs() < 0.05 {
            format!("{} day{}", days.round() as i64, if days.round() as i64 == 1 { "" } else { "s" })
        } else {
            format!("{:.0} hours", (self.end - self.start).num_minutes() as f64 / 60.0)
        };
        format!("{} \u{2013} {} ({span})", fmt(self.start), fmt(self.end))
    }

    fn days(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut day = self.start.date_naive();
        let last = (self.end - Duration::seconds(1)).date_naive();
        while day <= last && out.len() < 400 {
            out.push(day.format("%Y-%m-%d").to_string());
            match day.succ_opt() {
                Some(next) => day = next,
                None => break,
            }
        }
        out
    }
}

fn level(score: f64) -> &'static str {
    match score {
        s if s >= 90.0 => "critical",
        s if s >= 70.0 => "high",
        s if s >= 40.0 => "medium",
        s if s > 0.0 => "low",
        _ => "none",
    }
}

fn level_tone(level: &str) -> Tone {
    match level {
        "critical" | "high" => Tone::Bad,
        "medium" => Tone::Warn,
        "low" => Tone::Soft,
        _ => Tone::Good,
    }
}

fn rule_title(rule: &str) -> String {
    map::rule_info(rule, None, "").title
}

fn list(text: Option<&str>) -> Vec<String> {
    text.and_then(|t| serde_json::from_str::<Vec<String>>(t).ok()).unwrap_or_default()
}

fn day_label(day: &str) -> String {
    chrono::NaiveDate::parse_from_str(day, "%Y-%m-%d").map(|d| d.format("%-d %b").to_string()).unwrap_or_else(|_| day.to_string())
}

fn table(id: &str, title: &str, columns: &[&str], rows: Vec<Vec<String>>, limit: usize) -> Block {
    Block::Table(Table { id: id.into(), title: title.into(), columns: columns.iter().map(|c| c.to_string()).collect(), rows, limit, pdf_columns: Vec::new() })
}

fn narrow(block: Block, pdf_columns: &[usize]) -> Block {
    match block {
        Block::Table(mut t) => {
            t.pdf_columns = pdf_columns.to_vec();
            Block::Table(t)
        }
        other => other,
    }
}

async fn posture(state: &AppState) -> Result<(i64, Vec<(String, i64)>), StoreError> {
    let open = state.store.soc_open_by_severity().await?;
    let mut penalty = 0;
    for (severity, n) in &open {
        penalty += n * match severity.as_str() {
            "critical" => 12,
            "high" => 6,
            "medium" => 2,
            "low" => 1,
            _ => 0,
        };
    }
    Ok(((100 - penalty).clamp(0, 100), open))
}

async fn executive(state: &AppState, p: &Period) -> Result<(String, Vec<Section>, Value), StoreError> {
    let (s, e) = p.bounds();
    let store = &state.store;
    let traffic = store.report_traffic(&s, &e).await?;
    let days = store.report_traffic_days(&s, &e).await?;
    let rules = store.report_event_rules(&s, &e, 12).await?;
    let sources = store.report_top_sources(&s, &e, 10).await?;
    let timing = store.report_alert_timing(&s, &e).await?;
    let (opened, closed, open_now, close_avg) = store.report_incident_flow(&s, &e).await?;
    let incidents = store.report_incidents(&s, &e, 200).await?;
    let (honeypot_hits, honeypot_ips) = store.report_event_count_rule(&s, &e, "honeypot").await?;
    let arcade = store.report_alert_count_rules(&s, &e, &[crate::arcade::RULE]).await?;
    let honeytoken = store.report_alert_count_rules(&s, &e, &["honeytoken"]).await?;
    let (ai_requests, ai_in, ai_out, ai_cost) = store
        .report_ai_usage(&p.start.format("%Y-%m-%d").to_string(), &(p.end + Duration::days(1)).format("%Y-%m-%d").to_string())
        .await?;
    let (score, open) = posture(state).await?;
    let by_day: HashMap<&str, &symbiote_store::DayTraffic> = days.iter().map(|d| (d.day.as_str(), d)).collect();
    let labels: Vec<String> = p.days();
    let pick = |f: &dyn Fn(&symbiote_store::DayTraffic) -> f64| -> Vec<f64> { labels.iter().map(|d| by_day.get(d.as_str()).map(|x| f(x)).unwrap_or(0.0)).collect() };
    let peak = days.iter().map(|d| d.max_risk).max().unwrap_or(0) as f64;
    let peak_level = level(peak);
    let allowed_clean = (traffic.total - traffic.flagged).max(0);
    let allowed_flagged = (traffic.flagged - traffic.blocked).max(0);
    let catches = honeypot_hits + arcade + honeytoken;
    let headline = format!(
        "Symbiote inspected {} requests, flagged {} as attacks and blocked {} ({}). Peak threat level was {}. {} incident{} opened and {} closed; posture score is {}/100 with {} open alert{}.",
        count(traffic.total),
        count(traffic.flagged),
        count(traffic.blocked),
        pct(traffic.blocked, traffic.total),
        peak_level,
        count(opened),
        if opened == 1 { "" } else { "s" },
        count(closed),
        score,
        count(open.iter().map(|o| o.1).sum()),
        if open.iter().map(|o| o.1).sum::<i64>() == 1 { "" } else { "s" }
    );
    let overview = vec![
        Kpi::new("Posture score", format!("{score}/100"), Some("from open alerts by severity".into()), if score >= 80 { Tone::Good } else if score >= 50 { Tone::Warn } else { Tone::Bad }),
        Kpi::new("Peak threat level", peak_level.to_uppercase(), Some(format!("highest risk score {peak:.0}")), level_tone(peak_level)),
        Kpi::new("Requests inspected", count(traffic.total), Some(format!("{} unique sources", count(traffic.unique_ips))), Tone::Brand),
        Kpi::new("Blocked", count(traffic.blocked), Some(format!("{} of traffic", pct(traffic.blocked, traffic.total))), Tone::Bad),
        Kpi::new("Attacks flagged", count(traffic.flagged), Some(format!("risk 40+ or blocked; {} allowed", count(allowed_flagged))), Tone::Warn),
        Kpi::new("Incidents", format!("{} / {}", count(opened), count(closed)), Some(format!("opened / closed, {} open now", count(open_now))), Tone::Brand),
        Kpi::new("MTTD", duration_label(timing.ack_avg_secs), Some(format!("alert to triage, {} alerts", count(timing.acknowledged))), Tone::Soft),
        Kpi::new("MTTR", duration_label(timing.resolve_avg_secs), Some(format!("alert to resolution, {} alerts", count(timing.resolved))), Tone::Soft),
    ];
    let attack_bars: Vec<(String, f64, Tone)> = rules
        .iter()
        .map(|(rule, n, blocked)| (format!("{} ({})", rule_title(rule), rule), *n as f64, if *blocked >= *n { Tone::Bad } else { Tone::Brand }))
        .collect();
    let source_bars: Vec<(String, f64, Tone)> = sources
        .iter()
        .map(|(ip, n, blocked, risk)| (format!("{ip} \u{b7} risk {risk}{}", if *blocked > 0 { " \u{b7} blocked" } else { "" }), *n as f64, level_tone(level(*risk as f64))))
        .collect();
    let incident_rows: Vec<Vec<String>> = incidents
        .iter()
        .map(|(id, title, severity, status, created, closed_at, assignee)| {
            vec![
                id.chars().take(8).collect(),
                title.clone(),
                severity.clone(),
                status.clone(),
                p.local(created),
                closed_at.as_deref().map(|c| p.local(c)).unwrap_or_default(),
                assignee.clone().unwrap_or_default(),
            ]
        })
        .collect();
    let sections = vec![
        Section { title: "Posture at a glance".into(), blocks: vec![
            Block::Kpis(overview),
            Block::Text("Posture score starts at 100 and loses 12 points per open critical alert, 6 per high, 2 per medium and 1 per low. Threat level follows the risk score of flagged requests: 90+ critical, 70+ high, 40+ medium. MTTD is the mean time from an alert being raised to an analyst acknowledging it; MTTR is the mean time to resolution.".into()),
        ]},
        Section { title: "Threat level trend".into(), blocks: vec![
            Block::Trend { title: "Flagged and blocked requests per day".into(), labels: labels.iter().map(|d| day_label(d)).collect(), series: vec![
                ("Flagged".into(), pick(&|d| d.flagged as f64), Tone::Brand),
                ("Blocked".into(), pick(&|d| d.blocked as f64), Tone::Bad),
            ]},
            Block::Trend { title: "Peak risk score per day".into(), labels: labels.iter().map(|d| day_label(d)).collect(), series: vec![
                ("Peak risk".into(), pick(&|d| d.max_risk as f64), Tone::Warn),
            ]},
        ]},
        Section { title: "Top attacks".into(), blocks: vec![
            Block::Split { title: "Blocked vs allowed".into(), parts: vec![
                ("Allowed, clean".into(), allowed_clean as f64, Tone::Good),
                ("Allowed, flagged".into(), allowed_flagged as f64, Tone::Warn),
                ("Blocked".into(), traffic.blocked as f64, Tone::Bad),
            ]},
            Block::Bars { title: "Most frequent detections".into(), items: attack_bars, unit: String::new() },
            Block::Bars { title: "Top attacking sources".into(), items: source_bars, unit: "req".into() },
        ]},
        Section { title: "Incidents and response".into(), blocks: vec![
            Block::Kpis(vec![
                Kpi::new("Opened", count(opened), None, Tone::Warn),
                Kpi::new("Closed", count(closed), None, Tone::Good),
                Kpi::new("Open now", count(open_now), None, if open_now > 0 { Tone::Bad } else { Tone::Good }),
                Kpi::new("Mean time to close", duration_label(close_avg), None, Tone::Soft),
            ]),
            table("incidents", "Incidents opened or closed in this period", &["ID", "Title", "Severity", "Status", "Opened", "Closed", "Assignee"], incident_rows, 60),
        ]},
        Section { title: "Deception and AI".into(), blocks: vec![
            Block::Kpis(vec![
                Kpi::new("Honeypot hits", count(honeypot_hits), Some(format!("{} distinct sources", count(honeypot_ips))), Tone::Brand),
                Kpi::new("Arcade players", count(arcade), Some("caught by the arcade trap".into()), Tone::Soft),
                Kpi::new("Honeytokens used", count(honeytoken), None, if honeytoken > 0 { Tone::Bad } else { Tone::Good }),
                Kpi::new("AI requests", count(ai_requests), Some(format!("{} tokens in / {} out{}", count(ai_in), count(ai_out), if ai_cost > 0.0 { format!(", ${ai_cost:.2}") } else { String::new() })), Tone::Brand),
            ]),
        ]},
    ];
    let summary = json!({
        "headline": headline,
        "posture": score, "threatLevel": peak_level, "requests": traffic.total, "blocked": traffic.blocked, "flagged": traffic.flagged,
        "incidentsOpened": opened, "incidentsClosed": closed, "mttdSecs": timing.ack_avg_secs, "mttrSecs": timing.resolve_avg_secs,
        "deceptionCatches": catches, "aiRequests": ai_requests,
    });
    Ok((headline, sections, summary))
}

#[derive(Clone, Copy)]
struct Sla {
    ack_minutes: i64,
    resolve_hours: i64,
}

async fn sla_policy(state: &AppState) -> BTreeMap<String, Sla> {
    let mut out: BTreeMap<String, Sla> = [
        ("critical", Sla { ack_minutes: 15, resolve_hours: 4 }),
        ("high", Sla { ack_minutes: 60, resolve_hours: 24 }),
        ("medium", Sla { ack_minutes: 240, resolve_hours: 72 }),
        ("low", Sla { ack_minutes: 1440, resolve_hours: 168 }),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    if let Ok(Some(custom)) = state.store.setting_json::<Value>("reports.sla").await {
        for (severity, sla) in out.iter_mut() {
            if let Some(v) = custom[severity.as_str()]["ackMinutes"].as_i64().filter(|v| *v > 0) {
                sla.ack_minutes = v;
            }
            if let Some(v) = custom[severity.as_str()]["resolveHours"].as_i64().filter(|v| *v > 0) {
                sla.resolve_hours = v;
            }
        }
    }
    out
}

fn ts(text: Option<&str>) -> Option<DateTime<Utc>> {
    text.and_then(|t| DateTime::parse_from_rfc3339(t).ok()).map(|t| t.with_timezone(&Utc))
}

fn breaches<'a>(alerts: &'a [AlertBrief], policy: &BTreeMap<String, Sla>, now: DateTime<Utc>) -> Vec<(&'a AlertBrief, &'static str, DateTime<Utc>, Option<DateTime<Utc>>)> {
    let mut out = Vec::new();
    for alert in alerts {
        let Some(sla) = policy.get(&alert.severity) else { continue };
        let Some(created) = ts(Some(&alert.created_at)) else { continue };
        let closed_status = matches!(alert.status.as_str(), "resolved" | "false_positive");
        let acked = ts(alert.acknowledged_at.as_deref()).or_else(|| if closed_status { ts(alert.resolved_at.as_deref()) } else { None });
        let ack_due = created + Duration::minutes(sla.ack_minutes);
        if acked.map(|t| t > ack_due).unwrap_or(now > ack_due) {
            out.push((alert, "acknowledge", ack_due, acked));
        }
        let resolved = ts(alert.resolved_at.as_deref());
        let resolve_due = created + Duration::hours(sla.resolve_hours);
        if resolved.map(|t| t > resolve_due).unwrap_or(!closed_status && now > resolve_due) {
            out.push((alert, "resolve", resolve_due, resolved));
        }
    }
    out
}

async fn soc_ops(state: &AppState, p: &Period) -> Result<(String, Vec<Section>, Value), StoreError> {
    let (s, e) = p.bounds();
    let store = &state.store;
    let alerts = store.report_alerts(&s, &e, 20_000).await?;
    let timing = store.report_alert_timing(&s, &e).await?;
    let actors = store.report_audit_actors(&s, &e).await?;
    let actions = store.report_audit_actions(&s, &e, 12).await?;
    let policy = sla_policy(state).await;
    let found = breaches(&alerts, &policy, Utc::now());
    let mut by_rule: BTreeMap<String, (i64, u8)> = BTreeMap::new();
    let mut by_severity: BTreeMap<String, i64> = BTreeMap::new();
    let mut by_status: BTreeMap<String, i64> = BTreeMap::new();
    let mut per_day: BTreeMap<String, [f64; 3]> = BTreeMap::new();
    for a in &alerts {
        let entry = by_rule.entry(a.rule.clone()).or_insert((0, 0));
        entry.0 += 1;
        entry.1 = entry.1.max(map::rank(&a.severity));
        *by_severity.entry(a.severity.clone()).or_default() += 1;
        *by_status.entry(a.status.clone()).or_default() += 1;
        let day = a.created_at.get(..10).unwrap_or("").to_string();
        let slot = match a.severity.as_str() {
            "critical" | "high" => 0,
            "medium" => 1,
            _ => 2,
        };
        per_day.entry(day).or_insert([0.0; 3])[slot] += 1.0;
    }
    let labels = p.days();
    let series = |i: usize| labels.iter().map(|d| per_day.get(d).map(|v| v[i]).unwrap_or(0.0)).collect::<Vec<f64>>();
    let mut rule_bars: Vec<(String, f64, Tone)> = by_rule
        .iter()
        .map(|(rule, (n, rank))| {
            let tone = match rank {
                4 | 3 => Tone::Bad,
                2 => Tone::Warn,
                1 => Tone::Soft,
                _ => Tone::Muted,
            };
            (format!("{} ({rule})", rule_title(rule)), *n as f64, tone)
        })
        .collect();
    rule_bars.sort_by(|a, b| b.1.total_cmp(&a.1));
    let severity_parts: Vec<(String, f64, Tone)> = ["critical", "high", "medium", "low", "info"]
        .iter()
        .map(|s| (s.to_string(), *by_severity.get(*s).unwrap_or(&0) as f64, match *s {
            "critical" => Tone::Bad,
            "high" => Tone::Warn,
            "medium" => Tone::Brand,
            "low" => Tone::Soft,
            _ => Tone::Muted,
        }))
        .filter(|p| p.1 > 0.0)
        .collect();
    let status_parts: Vec<(String, f64, Tone)> = by_status
        .iter()
        .map(|(s, n)| (s.replace('_', " "), *n as f64, match s.as_str() {
            "resolved" => Tone::Good,
            "false_positive" => Tone::Muted,
            "new" => Tone::Bad,
            "escalated" => Tone::Warn,
            _ => Tone::Brand,
        }))
        .collect();
    let high = by_severity.get("critical").copied().unwrap_or(0) + by_severity.get("high").copied().unwrap_or(0);
    let open = alerts.iter().filter(|a| map::OPEN_STATUSES.contains(&a.status.as_str())).count() as i64;
    let analyst_rows: Vec<Vec<String>> = actors.iter().map(|(actor, n, last)| vec![actor.clone(), count(*n), p.local(last)]).collect();
    let breach_rows: Vec<Vec<String>> = found
        .iter()
        .map(|(a, kind, due, done)| {
            vec![
                a.id.chars().take(8).collect(),
                a.title.clone().unwrap_or_else(|| rule_title(&a.rule)),
                a.severity.clone(),
                kind.to_string(),
                p.local(&a.created_at),
                due.with_timezone(&p.tz).format("%Y-%m-%d %H:%M").to_string(),
                done.map(|d| d.with_timezone(&p.tz).format("%Y-%m-%d %H:%M").to_string()).unwrap_or_else(|| "not yet".into()),
                a.assignee.clone().unwrap_or_default(),
            ]
        })
        .collect();
    let alert_rows: Vec<Vec<String>> = alerts
        .iter()
        .map(|a| {
            vec![
                p.local(&a.created_at),
                a.id.clone(),
                a.rule.clone(),
                a.title.clone().unwrap_or_default(),
                a.severity.clone(),
                a.status.clone(),
                a.service.clone(),
                a.ip.clone().unwrap_or_default(),
                a.acknowledged_at.as_deref().map(|t| p.local(t)).unwrap_or_default(),
                a.resolved_at.as_deref().map(|t| p.local(t)).unwrap_or_default(),
            ]
        })
        .collect();
    let policy_text = policy
        .iter()
        .map(|(sev, sla)| format!("{sev}: acknowledge within {}, resolve within {}", duration_label(Some(sla.ack_minutes as f64 * 60.0)), duration_label(Some(sla.resolve_hours as f64 * 3600.0))))
        .collect::<Vec<_>>()
        .join("; ");
    let headline = format!(
        "{} alerts were raised ({} critical or high); {} remain open. {} SLA breach{} across {} analyst{} active in the audit trail. Mean time to acknowledge {}, to resolve {}.",
        count(alerts.len() as i64),
        count(high),
        count(open),
        count(found.len() as i64),
        if found.len() == 1 { "" } else { "es" },
        count(actors.len() as i64),
        if actors.len() == 1 { "" } else { "s" },
        duration_label(timing.ack_avg_secs),
        duration_label(timing.resolve_avg_secs)
    );
    let sections = vec![
        Section { title: "Queue health".into(), blocks: vec![Block::Kpis(vec![
            Kpi::new("Alerts raised", count(alerts.len() as i64), None, Tone::Brand),
            Kpi::new("Critical / high", count(high), None, if high > 0 { Tone::Bad } else { Tone::Good }),
            Kpi::new("Still open", count(open), None, if open > 0 { Tone::Warn } else { Tone::Good }),
            Kpi::new("SLA breaches", count(found.len() as i64), None, if found.is_empty() { Tone::Good } else { Tone::Bad }),
            Kpi::new("Mean time to acknowledge", duration_label(timing.ack_avg_secs), Some(format!("{} acknowledged", count(timing.acknowledged))), Tone::Soft),
            Kpi::new("Mean time to resolve", duration_label(timing.resolve_avg_secs), Some(format!("{} resolved", count(timing.resolved))), Tone::Soft),
            Kpi::new("Active analysts", count(actors.len() as i64), None, Tone::Brand),
            Kpi::new("Audit events", count(actions.iter().map(|a| a.1).sum()), Some("top actions below".into()), Tone::Muted),
        ])]},
        Section { title: "Alerts by rule and severity".into(), blocks: vec![
            Block::Trend { title: "Alerts per day".into(), labels: labels.iter().map(|d| day_label(d)).collect(), series: vec![
                ("Critical + high".into(), series(0), Tone::Bad),
                ("Medium".into(), series(1), Tone::Warn),
                ("Low + info".into(), series(2), Tone::Soft),
            ]},
            Block::Split { title: "By severity".into(), parts: severity_parts },
            Block::Split { title: "By status".into(), parts: status_parts },
            Block::Bars { title: "By detection rule".into(), items: rule_bars, unit: String::new() },
        ]},
        Section { title: "Analyst activity".into(), blocks: vec![
            table("analysts", "Analyst activity from the audit trail", &["Actor", "Actions", "Last action"], analyst_rows, 50),
            Block::Bars { title: "Most frequent audited actions".into(), items: actions.iter().map(|(a, n)| (a.clone(), *n as f64, Tone::Brand)).collect(), unit: String::new() },
        ]},
        Section { title: "SLA breaches".into(), blocks: vec![
            Block::Text(format!("SLA policy (change it with the reports.sla setting): {policy_text}.")),
            table("sla_breaches", "Alerts that missed an SLA", &["Alert", "Title", "Severity", "Missed", "Raised", "Due", "Done", "Assignee"], breach_rows, 120),
        ]},
        Section { title: "Alert register".into(), blocks: vec![
            narrow(table("alerts", "All alerts raised in this period", &["Raised", "ID", "Rule", "Title", "Severity", "Status", "Service", "Source IP", "Acknowledged", "Resolved"], alert_rows, 80), &[0, 3, 4, 5, 7, 9]),
        ]},
    ];
    let summary = json!({
        "headline": headline, "alerts": alerts.len(), "criticalHigh": high, "open": open, "slaBreaches": found.len(),
        "mttaSecs": timing.ack_avg_secs, "mttrSecs": timing.resolve_avg_secs, "analysts": actors.len(),
    });
    Ok((headline, sections, summary))
}

fn technique_name(id: &str) -> &'static str {
    match id {
        "T1595" => "Active Scanning",
        "T1595.002" => "Vulnerability Scanning",
        "T1595.003" => "Wordlist Scanning",
        "T1552" => "Unsecured Credentials",
        "T1552.001" => "Credentials In Files",
        "T1083" => "File and Directory Discovery",
        "T1078" => "Valid Accounts",
        "T1110" => "Brute Force",
        "T1110.004" => "Credential Stuffing",
        "T1571" => "Non-Standard Port",
        "T1205" => "Traffic Signaling",
        "T1098" => "Account Manipulation",
        "T1098.004" => "SSH Authorized Keys",
        "T1496" => "Resource Hijacking",
        "T1059" => "Command and Scripting Interpreter",
        "T1059.007" => "JavaScript",
        "T1070.004" => "File Deletion",
        "T1499" => "Endpoint Denial of Service",
        "T1190" => "Exploit Public-Facing Application",
        "T1189" => "Drive-by Compromise",
        "T1539" => "Steal Web Session Cookie",
        "T1068" => "Exploitation for Privilege Escalation",
        "T1005" => "Data from Local System",
        "T1136" => "Create Account",
        "T1136.001" => "Local Account",
        "T1090.003" => "Multi-hop Proxy",
        "T1583" => "Acquire Infrastructure",
        "T1485" => "Data Destruction",
        "T1036" => "Masquerading",
        "T1046" => "Network Service Discovery",
        "T1053.003" => "Cron",
        "T1543.002" => "Systemd Service",
        "T1548.003" => "Sudo and Sudo Caching",
        "T1574.006" => "Dynamic Linker Hijacking",
        "T1556" => "Modify Authentication Process",
        "T1546.004" => "Unix Shell Configuration Modification",
        "T1565.001" => "Stored Data Manipulation",
        _ => "",
    }
}

async fn mitre(state: &AppState, p: &Period) -> Result<(String, Vec<Section>, Value), StoreError> {
    let (s, e) = p.bounds();
    let alerts = state.store.report_alerts(&s, &e, 20_000).await?;
    let catalog = map::catalog();
    let mut available: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for (title, _, tactics, techniques) in &catalog {
        for technique in techniques {
            let entry = available.entry(technique.to_string()).or_default();
            entry.0.extend(tactics.iter().map(|t| t.to_string()));
            entry.1.insert(title.clone());
        }
    }
    let mut observed: BTreeMap<String, (i64, BTreeSet<String>, String, String)> = BTreeMap::new();
    let mut unmapped = 0;
    for a in &alerts {
        let techniques = list(a.techniques.as_deref());
        let tactics = list(a.tactics.as_deref());
        if techniques.is_empty() {
            unmapped += 1;
        }
        for technique in techniques {
            let entry = observed.entry(technique.clone()).or_insert((0, BTreeSet::new(), a.created_at.clone(), a.created_at.clone()));
            entry.0 += 1;
            entry.1.extend(tactics.iter().cloned());
            if a.created_at < entry.2 {
                entry.2 = a.created_at.clone();
            }
            if a.created_at > entry.3 {
                entry.3 = a.created_at.clone();
            }
        }
    }
    let mut columns: Vec<(String, Vec<Cell>)> = Vec::new();
    let mut gaps = Vec::new();
    for (tactic_id, tactic_label) in map::TACTICS {
        let mut ids: BTreeSet<String> = available.iter().filter(|(_, v)| v.0.contains(tactic_id)).map(|(k, _)| k.clone()).collect();
        ids.extend(observed.iter().filter(|(k, v)| v.1.contains(tactic_id) && !available.contains_key(*k)).map(|(k, _)| k.clone()));
        if ids.is_empty() {
            gaps.push(format!("{tactic_label} ({tactic_id})"));
            continue;
        }
        let cells = ids
            .into_iter()
            .map(|id| Cell { name: technique_name(&id).to_string(), observed: observed.get(&id).map(|o| o.0).unwrap_or(0), id })
            .collect();
        columns.push((format!("{tactic_label} ({tactic_id})"), cells));
    }
    let covered = available.len();
    let seen_covered = observed.keys().filter(|k| available.contains_key(*k)).count();
    let seen_uncovered: Vec<&String> = observed.keys().filter(|k| !available.contains_key(*k)).collect();
    let tactics_active: BTreeSet<&String> = observed.values().flat_map(|v| v.1.iter()).collect();
    let mut observed_rows: Vec<(i64, Vec<String>)> = observed
        .iter()
        .map(|(id, (n, tactics, first, last))| {
            (*n, vec![
                id.clone(),
                technique_name(id).to_string(),
                tactics.iter().map(|t| map::tactic_label(t).to_string()).collect::<Vec<_>>().join(", "),
                count(*n),
                available.get(id).map(|a| a.1.len().to_string()).unwrap_or_else(|| "0".into()),
                p.local(first),
                p.local(last),
            ])
        })
        .collect();
    observed_rows.sort_by(|a, b| b.0.cmp(&a.0));
    let catalog_rows: Vec<Vec<String>> = available
        .iter()
        .map(|(id, (tactics, titles))| {
            vec![
                id.clone(),
                technique_name(id).to_string(),
                tactics.iter().map(|t| map::tactic_label(t).to_string()).collect::<Vec<_>>().join(", "),
                titles.iter().cloned().collect::<Vec<_>>().join("; "),
                if observed.contains_key(id) { "observed".into() } else { "not observed".into() },
            ]
        })
        .collect();
    let headline = format!(
        "{} of {} techniques with Symbiote detections were observed in {} alerts across {} tactic{}. {} tactic{} have no detection yet.",
        seen_covered,
        covered,
        count(alerts.len() as i64 - unmapped),
        tactics_active.len(),
        if tactics_active.len() == 1 { "" } else { "s" },
        gaps.len(),
        if gaps.len() == 1 { "" } else { "s" }
    );
    let mut coverage_blocks = vec![
        Block::Kpis(vec![
            Kpi::new("Techniques with detections", count(covered as i64), None, Tone::Brand),
            Kpi::new("Techniques observed", count(observed.len() as i64), Some(format!("{} outside the built-in catalog", seen_uncovered.len())), Tone::Warn),
            Kpi::new("Detection exercise", pct(seen_covered as i64, covered as i64), Some("detections that fired this period".into()), Tone::Soft),
            Kpi::new("Tactics with activity", format!("{} / {}", tactics_active.len(), map::TACTICS.len()), None, Tone::Brand),
        ]),
        Block::Matrix { title: "ATT&CK matrix: filled = observed (darker = more alerts), outlined = detection available".into(), columns },
    ];
    if !gaps.is_empty() {
        coverage_blocks.push(Block::Text(format!("Tactics without detections: {}. Consider Sigma rules or host sensors for these.", gaps.join(", "))));
    }
    let sections = vec![
        Section { title: "Coverage".into(), blocks: coverage_blocks },
        Section { title: "Observed techniques".into(), blocks: vec![
            table("techniques_observed", "Techniques observed in alerts", &["Technique", "Name", "Tactics", "Alerts", "Detections", "First seen", "Last seen"], observed_rows.into_iter().map(|r| r.1).collect(), 120),
            Block::Text(format!("{} alert{} had no ATT&CK mapping.", count(unmapped), if unmapped == 1 { "" } else { "s" })),
        ]},
        Section { title: "Detection catalog".into(), blocks: vec![
            table("detections", "Detections available per technique", &["Technique", "Name", "Tactics", "Detections", "This period"], catalog_rows, 200),
        ]},
    ];
    let summary = json!({
        "headline": headline, "techniquesAvailable": covered, "techniquesObserved": observed.len(), "observedCovered": seen_covered,
        "tacticsActive": tactics_active.len(), "gaps": gaps, "alerts": alerts.len(),
    });
    Ok((headline, sections, summary))
}

async fn compliance(state: &AppState, p: &Period) -> Result<(String, Vec<Section>, Value), StoreError> {
    let (s, e) = p.bounds();
    let store = &state.store;
    let audit = store.report_audit_rows(&s, &e, 100_000).await?;
    let actions = store.report_audit_actions(&s, &e, 14).await?;
    let users = store.report_access_review().await?;
    let stale_cutoff = Utc::now() - Duration::days(90);
    let mut admins = 0;
    let mut stale = 0;
    let mut mfa = 0;
    let mut sso = 0;
    let mut tokens = 0;
    let mut rows = Vec::new();
    for u in &users {
        let capabilities: Vec<Capability> = serde_json::from_str(&u.capabilities).unwrap_or_default();
        let user = User { id: u.id.clone(), email: u.email.clone(), name: u.name.clone(), capabilities: capabilities.clone(), active: u.active };
        let role = crate::auth::Role::of(&user).as_str();
        let mut flags = Vec::new();
        if role == "admin" && u.active {
            admins += 1;
        }
        let last = ts(u.last_login_at.as_deref());
        if u.active && last.map(|t| t < stale_cutoff).unwrap_or_else(|| ts(Some(&u.created_at)).is_some_and(|c| c < stale_cutoff)) {
            stale += 1;
            flags.push("no login in 90 days");
        }
        if u.mfa {
            mfa += 1;
        } else if u.active && role == "admin" && u.auth_source == "local" {
            flags.push("admin without MFA");
        }
        if u.sso_identities > 0 {
            sso += 1;
        }
        if u.tokens > 0 {
            tokens += u.tokens;
            if u.active {
                flags.push("has API tokens");
            }
        }
        if !u.active {
            flags.push("disabled");
        }
        rows.push(vec![
            u.email.clone(),
            u.name.clone(),
            role.to_string(),
            u.custom_role.clone().unwrap_or_default(),
            capabilities.iter().map(|c| serde_json::to_value(c).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()).collect::<Vec<_>>().join(" "),
            u.auth_source.clone(),
            if u.mfa { "yes".into() } else { "no".into() },
            u.sso_identities.to_string(),
            u.tokens.to_string(),
            u.sessions.to_string(),
            if u.active { "active".into() } else { "disabled".into() },
            u.last_login_at.as_deref().map(|t| p.local(t)).unwrap_or_else(|| "never".into()),
            p.local(&u.created_at),
            flags.join("; "),
        ]);
    }
    let actors: BTreeSet<&String> = audit.iter().filter_map(|r| r.get(1)).collect();
    let audit_rows: Vec<Vec<String>> = audit
        .iter()
        .map(|r| {
            let mut row = r.clone();
            if let Some(first) = row.first_mut() {
                *first = p.local(first);
            }
            row
        })
        .collect();
    let active = users.iter().filter(|u| u.active).count();
    let headline = format!(
        "The audit trail holds {} events from {} actors in this period. {} accounts ({} active, {} admins); {} use MFA, {} are SSO-linked and {} have not signed in for 90 days.",
        count(audit.len() as i64),
        actors.len(),
        users.len(),
        active,
        admins,
        mfa,
        sso,
        stale
    );
    let sections = vec![
        Section { title: "Evidence summary".into(), blocks: vec![
            Block::Kpis(vec![
                Kpi::new("Audit events", count(audit.len() as i64), Some(format!("{} distinct actors", actors.len())), Tone::Brand),
                Kpi::new("Accounts", count(users.len() as i64), Some(format!("{active} active")), Tone::Brand),
                Kpi::new("Admins", count(admins), None, if admins > 3 { Tone::Warn } else { Tone::Soft }),
                Kpi::new("Stale accounts", count(stale), Some("active, no login in 90 days".into()), if stale > 0 { Tone::Warn } else { Tone::Good }),
                Kpi::new("MFA enrolled", count(mfa), None, Tone::Good),
                Kpi::new("SSO-linked", count(sso), None, Tone::Soft),
                Kpi::new("Active API tokens", count(tokens), None, Tone::Muted),
                Kpi::new("Period", { let d = ((p.end - p.start).num_hours() as f64 / 24.0).round().max(1.0) as i64; format!("{d} day{}", if d == 1 { "" } else { "s" }) }, None, Tone::Muted),
            ]),
            Block::Bars { title: "Audited actions".into(), items: actions.iter().map(|(a, n)| (a.clone(), *n as f64, Tone::Brand)).collect(), unit: String::new() },
        ]},
        Section { title: "User and access review".into(), blocks: vec![
            Block::Text("Review each account: confirm the person still needs access, that the role matches their duties, and that flagged items are expected. Sign and date below when the review is complete.".into()),
            narrow(table("access_review", "Accounts, roles and access", &["Email", "Name", "Role", "Custom role", "Capabilities", "Sign-in", "MFA", "SSO", "Tokens", "Sessions", "Status", "Last login", "Created", "Review flags"], rows, 400), &[0, 2, 3, 5, 6, 8, 10, 11, 13]),
            Block::Text("Reviewed by: ______________________    Date: ______________    Signature: ______________________".into()),
        ]},
        Section { title: "Audit trail".into(), blocks: vec![
            narrow(table("audit_trail", "Audit trail export", &["Time", "Actor", "Action", "Resource", "IP", "Details"], audit_rows, 150), &[0, 1, 2, 3, 4]),
        ]},
    ];
    let summary = json!({
        "headline": headline, "auditEvents": audit.len(), "actors": actors.len(), "accounts": users.len(), "activeAccounts": active,
        "admins": admins, "staleAccounts": stale, "mfa": mfa, "sso": sso, "tokens": tokens,
    });
    Ok((headline, sections, summary))
}

pub async fn build(state: &AppState, kind: Kind, period: &Period) -> Result<(Doc, Value), StoreError> {
    let (headline, sections, summary) = match kind {
        Kind::Executive => executive(state, period).await?,
        Kind::SocOps => soc_ops(state, period).await?,
        Kind::Mitre => mitre(state, period).await?,
        Kind::Compliance => compliance(state, period).await?,
    };
    let generated = Utc::now().with_timezone(&period.tz).format("%-d %b %Y %H:%M %Z").to_string();
    let doc = Doc {
        kind,
        title: kind.label().to_string(),
        period_label: period.label(),
        generated,
        timezone: period.tz.name().to_string(),
        headline,
        sections,
    };
    Ok((doc, summary))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(severity: &str, status: &str, created: &str, acked: Option<&str>, resolved: Option<&str>) -> AlertBrief {
        AlertBrief {
            id: "a".into(),
            rule: "sql_injection".into(),
            severity: severity.into(),
            status: status.into(),
            created_at: created.into(),
            acknowledged_at: acked.map(str::to_string),
            resolved_at: resolved.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn sla_breaches_cover_ack_and_resolve() {
        let policy: BTreeMap<String, Sla> = [("critical".to_string(), Sla { ack_minutes: 15, resolve_hours: 4 })].into_iter().collect();
        let now = DateTime::parse_from_rfc3339("2026-01-02T00:00:00Z").unwrap().with_timezone(&Utc);
        let on_time = alert("critical", "resolved", "2026-01-01T00:00:00+00:00", Some("2026-01-01T00:10:00+00:00"), Some("2026-01-01T01:00:00+00:00"));
        let late_ack = alert("critical", "resolved", "2026-01-01T00:00:00+00:00", Some("2026-01-01T00:30:00+00:00"), Some("2026-01-01T01:00:00+00:00"));
        let open = alert("critical", "new", "2026-01-01T00:00:00+00:00", None, None);
        let low = alert("low", "new", "2026-01-01T00:00:00+00:00", None, None);
        let alerts = vec![on_time, late_ack, open, low];
        let found = breaches(&alerts, &policy, now);
        let kinds: Vec<&str> = found.iter().map(|f| f.1).collect();
        assert_eq!(kinds, vec!["acknowledge", "acknowledge", "resolve"]);
    }

    #[test]
    fn period_labels_and_days() {
        let start = DateTime::parse_from_rfc3339("2026-03-01T00:00:00Z").unwrap().with_timezone(&Utc);
        let p = Period { start, end: start + Duration::days(7), tz: Tz::UTC };
        assert_eq!(p.days().len(), 7);
        assert!(p.label().contains("7 days"));
        assert_eq!(level(95.0), "critical");
        assert_eq!(level(0.0), "none");
    }
}
