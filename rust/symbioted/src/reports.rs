mod data;
pub mod doc;
mod html;
mod pdf;
mod pdfdoc;
pub mod schedule;

use std::time::Duration as StdDuration;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, Utc};
use chrono_tz::Tz;
use serde::Deserialize;
use serde_json::{json, Value};
use symbiote_store::{NewReportFile, ReportRow, ReportSchedule, StoreError};

use crate::api::{done, ok, ok_items, ok_with, ApiError, ApiResult};
use crate::audit::{self, Actor};
use crate::auth::{CurrentUser, RequireAnalyst};
use crate::state::AppState;
use doc::{Kind, KINDS};
use schedule::{Frequency, Rule};

const MAX_DESTINATIONS: usize = 10;
const MAX_DAYS: i64 = 366;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/reports", get(list))
        .route("/api/reports/kinds", get(kinds))
        .route("/api/reports/generate", post(generate_now))
        .route("/api/reports/destinations", get(destinations))
        .route("/api/reports/settings", get(get_settings).put(put_settings))
        .route("/api/reports/schedules", get(list_schedules).post(create_schedule))
        .route("/api/reports/schedules/{id}", get(get_schedule).put(update_schedule).patch(update_schedule).delete(delete_schedule))
        .route("/api/reports/schedules/{id}/run", post(run_schedule))
        .route("/api/reports/{id}", get(get_report).delete(delete_report))
        .route("/api/reports/{id}/deliver", post(deliver_report))
        .route("/api/reports/{id}/{format}", get(download))
}

pub fn spawn(state: &AppState) {
    crate::jobs::every(state, "reports", StdDuration::from_secs(30), StdDuration::from_secs(20), |state| async move {
        run_due(&state).await;
        Ok(())
    });
    crate::jobs::every(state, "reports-retention", StdDuration::from_secs(6 * 3600), StdDuration::from_secs(120), |state| async move {
        let (days, max) = retention(&state).await;
        if let Ok(removed) = state.store.prune_reports(days, max).await {
            if removed > 0 {
                tracing::info!(removed, "pruned old reports");
            }
        }
        Ok(())
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Html,
    Pdf,
    Csv,
}

impl Format {
    fn parse(text: &str) -> Option<Format> {
        match text.trim().to_ascii_lowercase().as_str() {
            "html" => Some(Format::Html),
            "pdf" => Some(Format::Pdf),
            "csv" => Some(Format::Csv),
            _ => None,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Format::Html => "html",
            Format::Pdf => "pdf",
            Format::Csv => "csv",
        }
    }
}

fn parse_formats(items: &[String]) -> Result<Vec<Format>, ApiError> {
    let mut out = vec![Format::Html];
    for item in items {
        let format = Format::parse(item).ok_or_else(|| ApiError::bad(format!("unknown format {item}; use html, pdf or csv")))?;
        if !out.contains(&format) {
            out.push(format);
        }
    }
    Ok(out)
}

pub struct Request {
    pub kind: Kind,
    pub start: DateTime<Utc>,
    pub end: DateTime<Utc>,
    pub tz: Tz,
    pub formats: Vec<Format>,
    pub created_by: Option<String>,
    pub schedule_id: Option<String>,
}

fn slug(kind: Kind, end: DateTime<Utc>) -> String {
    format!("symbiote-{}-{}", kind.id().replace('_', "-"), end.format("%Y%m%d"))
}

pub async fn generate(state: &AppState, req: Request) -> Result<ReportRow, ApiError> {
    let period = data::Period { start: req.start, end: req.end, tz: req.tz };
    let (doc, mut summary) = data::build(state, req.kind, &period).await?;
    let mut files = Vec::new();
    for format in &req.formats {
        match format {
            Format::Html => files.push(NewReportFile { format: "html".into(), content_type: "text/html; charset=utf-8".into(), bytes: html::render(&doc).into_bytes() }),
            Format::Pdf => files.push(NewReportFile { format: "pdf".into(), content_type: "application/pdf".into(), bytes: pdf::render(&doc) }),
            Format::Csv => {
                for table in doc.tables() {
                    files.push(NewReportFile { format: format!("csv:{}", table.id), content_type: "text/csv; charset=utf-8".into(), bytes: doc::csv(table) });
                }
            }
        }
    }
    summary["kpis"] = Value::Array(doc.kpis().iter().take(8).map(|k| json!({"label": k.label, "value": k.value})).collect());
    summary["periodLabel"] = json!(doc.period_label);
    summary["timezone"] = json!(doc.timezone);
    let title = format!("{} \u{b7} {}", doc.title, req.end.with_timezone(&req.tz).format("%-d %b %Y"));
    let row = state
        .store
        .insert_report(req.kind.id(), &title, (&req.start.to_rfc3339(), &req.end.to_rfc3339()), req.created_by.as_deref(), req.schedule_id.as_deref(), &summary, &files)
        .await?;
    Ok(row)
}

fn public_base(state: &AppState) -> String {
    std::env::var("SYMBIOTE_PUBLIC_URL")
        .ok()
        .map(|value| value.trim().trim_end_matches('/').to_string())
        .filter(|value| value.starts_with("http://") || value.starts_with("https://"))
        .unwrap_or_else(|| {
            let host = &state.config.console_host;
            let host = if host == "0.0.0.0" || host == "::" { "127.0.0.1".to_string() } else if host.contains(':') { format!("[{host}]") } else { host.clone() };
            format!("http://{host}:{}", state.config.console_port)
        })
}

pub fn links(state: &AppState, row: &ReportRow) -> Value {
    let base = public_base(state);
    let mut out = serde_json::Map::new();
    out.insert("view".into(), json!(format!("{base}/api/reports/{}/html?inline=1", row.id)));
    for file in &row.files {
        out.insert(file.format.clone(), json!(format!("{base}/api/reports/{}/{}", row.id, file.format)));
    }
    Value::Object(out)
}

fn report_json(state: &AppState, row: &ReportRow) -> Value {
    let mut value = serde_json::to_value(row).unwrap_or(json!({}));
    value["links"] = links(state, row);
    value["kindLabel"] = json!(Kind::parse(&row.kind).map(Kind::label).unwrap_or(""));
    value
}

pub async fn deliver(state: &AppState, row: &ReportRow, destinations: &[String], actor: Actor) -> Vec<Value> {
    let mut outcomes = Vec::new();
    if destinations.is_empty() {
        return outcomes;
    }
    let html = state.store.report_file(&row.id, "html").await.ok().flatten().map(|(_, b)| b);
    let pdf = state.store.report_file(&row.id, "pdf").await.ok().flatten();
    let kind = Kind::parse(&row.kind).unwrap_or(Kind::Executive);
    let end = DateTime::parse_from_rfc3339(&row.period_end).map(|t| t.with_timezone(&Utc)).unwrap_or_else(|_| Utc::now());
    let name = slug(kind, end);
    let mut attachments = Vec::new();
    if let Some((content_type, bytes)) = pdf {
        attachments.push(crate::notify::Attachment { filename: format!("{name}.pdf"), content_type, bytes });
    }
    if let Some(bytes) = &html {
        attachments.push(crate::notify::Attachment { filename: format!("{name}.html"), content_type: "text/html; charset=utf-8".into(), bytes: bytes.clone() });
    }
    let headline = row.summary["headline"].as_str().unwrap_or("").to_string();
    let period = row.summary["periodLabel"].as_str().unwrap_or("").to_string();
    let fields: Vec<(String, String)> = row.summary["kpis"]
        .as_array()
        .map(|items| items.iter().map(|k| (k["label"].as_str().unwrap_or("").to_string(), k["value"].as_str().unwrap_or("").to_string())).collect())
        .unwrap_or_default();
    let link = links(state, row)["view"].as_str().map(str::to_string);
    for id in destinations.iter().take(MAX_DESTINATIONS) {
        let notice = crate::notify::Notice {
            subject: format!("Symbiote report: {}", row.title),
            text: format!("{}\n{}\n\n{}", row.title, period, headline),
            html: html.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()),
            severity: "info".into(),
            link: link.clone(),
            fields: fields.clone(),
            attachments: attachments.clone(),
        };
        let outcome = match crate::notify::send(state, id, notice).await {
            Ok(result) => json!({"destination": id, "ok": result.ok, "status": result.status, "detail": result.detail, "at": Utc::now().to_rfc3339()}),
            Err(err) => json!({"destination": id, "ok": false, "status": null, "detail": err.message, "at": Utc::now().to_rfc3339()}),
        };
        audit::record(state, actor.clone(), "report.deliver", Some(("report", &row.id)), json!({"destination": id, "ok": outcome["ok"], "detail": outcome["detail"]})).await;
        outcomes.push(outcome);
    }
    let mut all = row.deliveries.as_array().cloned().unwrap_or_default();
    all.extend(outcomes.iter().cloned());
    let keep = all.len().saturating_sub(50);
    let _ = state.store.set_report_deliveries(&row.id, &Value::Array(all.split_off(keep))).await;
    outcomes
}

async fn retention(state: &AppState) -> (i64, i64) {
    let settings: Value = state.store.setting_json("reports.retention").await.ok().flatten().unwrap_or(json!({}));
    (
        settings["days"].as_i64().filter(|d| (1..=3650).contains(d)).unwrap_or(180),
        settings["max"].as_i64().filter(|m| (1..=10_000).contains(m)).unwrap_or(500),
    )
}

fn rule_of(s: &ReportSchedule) -> Option<Rule> {
    Some(Rule {
        frequency: Frequency::parse(&s.frequency)?,
        hour: s.hour.clamp(0, 23) as u32,
        minute: s.minute.clamp(0, 59) as u32,
        weekday: s.weekday.clamp(1, 7) as u32,
        day_of_month: s.day_of_month.clamp(1, 28) as u32,
        tz: schedule::parse_tz(&s.timezone)?,
    })
}

async fn run_one(state: &AppState, s: &ReportSchedule, end: DateTime<Utc>, actor: Actor) -> Result<(ReportRow, Vec<Value>), ApiError> {
    let rule = rule_of(s).ok_or_else(|| ApiError::bad("schedule has an invalid frequency or timezone"))?;
    let kind = Kind::parse(&s.kind).ok_or_else(|| ApiError::bad("schedule has an unknown report kind"))?;
    let formats = parse_formats(&s.formats)?;
    let start = schedule::period_start(rule.frequency, end, rule.tz);
    let row = generate(state, Request { kind, start, end, tz: rule.tz, formats, created_by: Some(format!("schedule:{}", s.name)), schedule_id: Some(s.id.clone()) }).await?;
    audit::record(state, actor.clone(), "report.generate", Some(("report", &row.id)), json!({"kind": kind.id(), "schedule": s.id, "files": row.files.len()})).await;
    let outcomes = deliver(state, &row, &s.destinations, actor).await;
    Ok((row, outcomes))
}

async fn run_due(state: &AppState) {
    let now = Utc::now();
    let due = match state.store.due_report_schedules(&now.to_rfc3339()).await {
        Ok(due) => due,
        Err(err) => {
            tracing::warn!("report schedules not read: {err}");
            return;
        }
    };
    for s in due {
        let next = rule_of(&s).and_then(|rule| schedule::next_run(&rule, now)).map(|t| t.to_rfc3339());
        let end = s.next_run_at.as_deref().and_then(|t| DateTime::parse_from_rfc3339(t).ok()).map(|t| t.with_timezone(&Utc)).filter(|t| *t <= now && now - *t < Duration::hours(6)).unwrap_or(now);
        let _ = state.store.mark_report_schedule(&s.id, next.as_deref(), "running", None).await;
        match run_one(state, &s, end, Actor::named(format!("schedule:{}", s.name), None)).await {
            Ok((row, outcomes)) => {
                let failed = outcomes.iter().filter(|o| o["ok"] != json!(true)).count();
                let status = if failed == 0 { "ok".to_string() } else { format!("delivery failed for {failed} of {}", outcomes.len()) };
                let _ = state.store.mark_report_schedule(&s.id, next.as_deref(), &status, Some(&row.id)).await;
            }
            Err(err) => {
                tracing::warn!(schedule = %s.id, "scheduled report failed: {}", err.message);
                let _ = state.store.mark_report_schedule(&s.id, next.as_deref(), &format!("error: {}", err.message), None).await;
            }
        }
    }
}

async fn kinds(_user: CurrentUser) -> ApiResult {
    Ok(ok(KINDS.iter().map(|k| json!({"id": k.id(), "label": k.label(), "description": k.blurb()})).collect::<Vec<_>>()))
}

#[derive(Deserialize)]
struct ListQuery {
    kind: Option<String>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn list(State(state): State<AppState>, _user: CurrentUser, Query(q): Query<ListQuery>) -> ApiResult {
    let kind = q.kind.as_deref().filter(|k| !k.is_empty()).map(|k| Kind::parse(k).map(Kind::id).ok_or_else(|| ApiError::bad("unknown report kind"))).transpose()?;
    let (rows, total) = state.store.list_reports(kind, q.limit.unwrap_or(50), q.offset.unwrap_or(0)).await?;
    Ok(ok_items(rows.iter().map(|r| report_json(&state, r)).collect(), total))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct GenerateBody {
    #[serde(default)]
    pub kind: String,
    pub days: Option<i64>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub timezone: Option<String>,
    #[serde(default)]
    pub formats: Vec<String>,
    #[serde(default)]
    pub destinations: Vec<String>,
}

fn parse_time(text: &str) -> Result<DateTime<Utc>, ApiError> {
    if let Ok(t) = DateTime::parse_from_rfc3339(text) {
        return Ok(t.with_timezone(&Utc));
    }
    chrono::NaiveDate::parse_from_str(text, "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|d| d.and_utc())
        .ok_or_else(|| ApiError::bad(format!("{text} is not a date (YYYY-MM-DD) or RFC 3339 time")))
}

async fn generate_now(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Json(body): Json<GenerateBody>) -> ApiResult {
    let kind = Kind::parse(&body.kind).ok_or_else(|| ApiError::bad("kind must be executive, soc_ops, mitre or compliance"))?;
    let tz = schedule::parse_tz(body.timezone.as_deref().unwrap_or("UTC")).ok_or_else(|| ApiError::bad("unknown timezone; use an IANA name such as Europe/Berlin"))?;
    let end = match body.to.as_deref().filter(|t| !t.is_empty()) {
        Some(t) => parse_time(t)?,
        None => Utc::now(),
    };
    let start = match body.from.as_deref().filter(|t| !t.is_empty()) {
        Some(t) => parse_time(t)?,
        None => end - Duration::days(body.days.unwrap_or(7).clamp(1, MAX_DAYS)),
    };
    if start >= end || end - start > Duration::days(MAX_DAYS) {
        return Err(ApiError::bad("the period must be positive and at most 366 days"));
    }
    if body.destinations.len() > MAX_DESTINATIONS {
        return Err(ApiError::bad("at most 10 destinations"));
    }
    let formats = if body.formats.is_empty() { vec![Format::Html, Format::Pdf, Format::Csv] } else { parse_formats(&body.formats)? };
    let started = std::time::Instant::now();
    let row = generate(&state, Request { kind, start, end, tz, formats, created_by: Some(user.email().to_string()), schedule_id: None }).await?;
    audit::record(&state, Actor::from(&user), "report.generate", Some(("report", &row.id)), json!({"kind": kind.id(), "from": row.period_start, "to": row.period_end, "files": row.files.len()})).await;
    let deliveries = deliver(&state, &row, &body.destinations, Actor::from(&user)).await;
    let row = state.store.report(&row.id).await?;
    let mut value = report_json(&state, &row);
    value["deliveries"] = json!(deliveries);
    value["elapsedMs"] = json!(started.elapsed().as_millis() as u64);
    Ok(ok(value))
}

async fn get_report(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<String>) -> ApiResult {
    let row = state.store.report(&id).await.map_err(not_found)?;
    Ok(ok(report_json(&state, &row)))
}

fn not_found(err: StoreError) -> ApiError {
    match err {
        StoreError::NotFound => ApiError::not_found("Report not found"),
        other => other.into(),
    }
}

async fn delete_report(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Path(id): Path<String>) -> ApiResult {
    if !state.store.delete_report(&id).await? {
        return Err(ApiError::not_found("Report not found"));
    }
    audit::record(&state, Actor::from(&user), "report.delete", Some(("report", &id)), json!({})).await;
    Ok(done())
}

#[derive(Deserialize)]
struct DownloadQuery {
    inline: Option<String>,
}

async fn download(State(state): State<AppState>, _user: CurrentUser, Path((id, format)): Path<(String, String)>, Query(q): Query<DownloadQuery>) -> Result<Response, ApiError> {
    let valid = format == "html" || format == "pdf" || format.strip_prefix("csv:").is_some_and(|t| !t.is_empty() && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    if !valid {
        return Err(ApiError::bad("format must be html, pdf or csv:<table>"));
    }
    let row = state.store.report(&id).await.map_err(not_found)?;
    let (content_type, bytes) = state.store.report_file(&id, &format).await?.ok_or_else(|| ApiError::not_found("This report has no file in that format"))?;
    let kind = Kind::parse(&row.kind).unwrap_or(Kind::Executive);
    let end = DateTime::parse_from_rfc3339(&row.period_end).map(|t| t.with_timezone(&Utc)).unwrap_or_else(|_| Utc::now());
    let filename = match format.strip_prefix("csv:") {
        Some(table) => format!("{}-{table}.csv", slug(kind, end)),
        None => format!("{}.{format}", slug(kind, end)),
    };
    let inline = q.inline.as_deref().is_some_and(|v| v == "1" || v == "true") && format != "csv";
    let mut response = (StatusCode::OK, bytes).into_response();
    let headers = response.headers_mut();
    if let Ok(value) = HeaderValue::from_str(&content_type) {
        headers.insert(header::CONTENT_TYPE, value);
    }
    if let Ok(value) = HeaderValue::from_str(&format!("{}; filename=\"{filename}\"", if inline { "inline" } else { "attachment" })) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'; sandbox allow-popups allow-modals"),
    );
    Ok(response)
}

#[derive(Deserialize)]
struct DeliverBody {
    #[serde(default)]
    destinations: Vec<String>,
}

async fn deliver_report(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Path(id): Path<String>, Json(body): Json<DeliverBody>) -> ApiResult {
    if body.destinations.is_empty() || body.destinations.len() > MAX_DESTINATIONS {
        return Err(ApiError::bad("pick between 1 and 10 destinations"));
    }
    let row = state.store.report(&id).await.map_err(not_found)?;
    let outcomes = deliver(&state, &row, &body.destinations, Actor::from(&user)).await;
    Ok(ok_with(json!({"deliveries": outcomes})))
}

async fn destinations(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    Ok(ok(crate::notify::list_destinations(&state).await?))
}

async fn get_settings(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let (days, max) = retention(&state).await;
    Ok(ok(json!({"retentionDays": days, "maxReports": max})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SettingsBody {
    retention_days: Option<i64>,
    max_reports: Option<i64>,
}

async fn put_settings(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Json(body): Json<SettingsBody>) -> ApiResult {
    user.require(crate::auth::Role::Admin)?;
    let (days, max) = retention(&state).await;
    let days = body.retention_days.unwrap_or(days);
    let max = body.max_reports.unwrap_or(max);
    if !(1..=3650).contains(&days) || !(1..=10_000).contains(&max) {
        return Err(ApiError::bad("retention must be 1-3650 days and 1-10000 reports"));
    }
    state.store.set_setting_json("reports.retention", &json!({"days": days, "max": max})).await?;
    let removed = state.store.prune_reports(days, max).await?;
    audit::record(&state, Actor::from(&user), "report.retention", None, json!({"days": days, "max": max, "removed": removed})).await;
    Ok(ok(json!({"retentionDays": days, "maxReports": max, "removed": removed})))
}

fn schedule_json(s: &ReportSchedule) -> Value {
    let mut value = serde_json::to_value(s).unwrap_or(json!({}));
    value["kindLabel"] = json!(Kind::parse(&s.kind).map(Kind::label).unwrap_or(""));
    value
}

async fn list_schedules(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let rows = state.store.list_report_schedules().await?;
    let total = rows.len() as i64;
    Ok(ok_items(rows.iter().map(schedule_json).collect(), total))
}

async fn get_schedule(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<String>) -> ApiResult {
    let row = state.store.report_schedule(&id).await.map_err(|_| ApiError::not_found("Schedule not found"))?;
    Ok(ok(schedule_json(&row)))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ScheduleBody {
    name: Option<String>,
    kind: Option<String>,
    frequency: Option<String>,
    hour: Option<i64>,
    minute: Option<i64>,
    weekday: Option<i64>,
    day_of_month: Option<i64>,
    timezone: Option<String>,
    formats: Option<Vec<String>>,
    destinations: Option<Vec<String>>,
    enabled: Option<bool>,
}

async fn apply_schedule(state: &AppState, mut s: ReportSchedule, body: ScheduleBody) -> Result<ReportSchedule, ApiError> {
    if let Some(name) = body.name {
        s.name = name.trim().chars().take(80).collect();
    }
    if let Some(kind) = body.kind {
        s.kind = Kind::parse(&kind).ok_or_else(|| ApiError::bad("kind must be executive, soc_ops, mitre or compliance"))?.id().into();
    }
    if let Some(frequency) = body.frequency {
        s.frequency = Frequency::parse(&frequency).ok_or_else(|| ApiError::bad("frequency must be daily, weekly or monthly"))?.as_str().into();
    }
    let range = |value: Option<i64>, current: i64, lo: i64, hi: i64, what: &str| -> Result<i64, ApiError> {
        match value {
            Some(v) if (lo..=hi).contains(&v) => Ok(v),
            Some(_) => Err(ApiError::bad(format!("{what} must be between {lo} and {hi}"))),
            None => Ok(current),
        }
    };
    s.hour = range(body.hour, s.hour, 0, 23, "hour")?;
    s.minute = range(body.minute, s.minute, 0, 59, "minute")?;
    s.weekday = range(body.weekday, s.weekday, 1, 7, "weekday (1 = Monday)")?;
    s.day_of_month = range(body.day_of_month, s.day_of_month, 1, 28, "dayOfMonth")?;
    if let Some(tz) = body.timezone {
        let parsed = schedule::parse_tz(&tz).ok_or_else(|| ApiError::bad("unknown timezone; use an IANA name such as Europe/Berlin"))?;
        s.timezone = parsed.name().to_string();
    }
    if let Some(formats) = body.formats {
        s.formats = parse_formats(&formats)?.into_iter().map(|f| f.as_str().to_string()).collect();
    }
    if let Some(destinations) = body.destinations {
        if destinations.len() > MAX_DESTINATIONS {
            return Err(ApiError::bad("at most 10 destinations"));
        }
        let known: Vec<String> = crate::notify::list_destinations(state).await?.into_iter().map(|d| d.id).collect();
        if let Some(missing) = destinations.iter().find(|d| !known.contains(d)) {
            return Err(ApiError::bad(format!("unknown destination {missing}")));
        }
        s.destinations = destinations;
    }
    if let Some(enabled) = body.enabled {
        s.enabled = enabled;
    }
    if s.name.is_empty() {
        s.name = format!("{} ({})", Kind::parse(&s.kind).map(Kind::label).unwrap_or("Report"), s.frequency);
    }
    s.next_run_at = if s.enabled { rule_of(&s).and_then(|rule| schedule::next_run(&rule, Utc::now())).map(|t| t.to_rfc3339()) } else { None };
    Ok(state.store.save_report_schedule(&s).await?)
}

async fn create_schedule(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Json(body): Json<ScheduleBody>) -> Result<(StatusCode, Json<Value>), ApiError> {
    if body.kind.is_none() || body.frequency.is_none() {
        return Err(ApiError::bad("kind and frequency are required"));
    }
    if state.store.list_report_schedules().await?.len() >= 100 {
        return Err(ApiError::bad("at most 100 schedules"));
    }
    let base = ReportSchedule {
        hour: 8,
        weekday: 1,
        day_of_month: 1,
        timezone: "UTC".into(),
        formats: vec!["html".into(), "pdf".into()],
        enabled: true,
        created_by: Some(user.email().to_string()),
        ..Default::default()
    };
    let row = apply_schedule(&state, base, body).await?;
    audit::record(&state, Actor::from(&user), "report.schedule.create", Some(("report_schedule", &row.id)), json!({"kind": row.kind, "frequency": row.frequency, "destinations": row.destinations.len()})).await;
    Ok((StatusCode::CREATED, ok(schedule_json(&row))))
}

async fn update_schedule(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Path(id): Path<String>, Json(body): Json<ScheduleBody>) -> ApiResult {
    let current = state.store.report_schedule(&id).await.map_err(|_| ApiError::not_found("Schedule not found"))?;
    let row = apply_schedule(&state, current, body).await?;
    audit::record(&state, Actor::from(&user), "report.schedule.update", Some(("report_schedule", &row.id)), json!({"enabled": row.enabled, "nextRunAt": row.next_run_at})).await;
    Ok(ok(schedule_json(&row)))
}

async fn delete_schedule(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Path(id): Path<String>) -> ApiResult {
    if !state.store.delete_report_schedule(&id).await? {
        return Err(ApiError::not_found("Schedule not found"));
    }
    audit::record(&state, Actor::from(&user), "report.schedule.delete", Some(("report_schedule", &id)), json!({})).await;
    Ok(done())
}

async fn run_schedule(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Path(id): Path<String>) -> ApiResult {
    let s = state.store.report_schedule(&id).await.map_err(|_| ApiError::not_found("Schedule not found"))?;
    let (row, outcomes) = run_one(&state, &s, Utc::now(), Actor::from(&user)).await?;
    let failed = outcomes.iter().filter(|o| o["ok"] != json!(true)).count();
    let status = if failed == 0 { "ok".to_string() } else { format!("delivery failed for {failed} of {}", outcomes.len()) };
    state.store.mark_report_schedule(&s.id, s.next_run_at.as_deref(), &status, Some(&row.id)).await?;
    let row = state.store.report(&row.id).await?;
    let mut value = report_json(&state, &row);
    value["deliveries"] = json!(outcomes);
    Ok(ok(value))
}
