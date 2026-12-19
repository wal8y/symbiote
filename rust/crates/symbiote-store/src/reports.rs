use serde::Serialize;
use serde_json::Value;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::db::{now, Store, StoreError};
use crate::migrations;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS report_schedules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  frequency TEXT NOT NULL,
  hour INTEGER NOT NULL DEFAULT 8,
  minute INTEGER NOT NULL DEFAULT 0,
  weekday INTEGER NOT NULL DEFAULT 1,
  day_of_month INTEGER NOT NULL DEFAULT 1,
  timezone TEXT NOT NULL DEFAULT 'UTC',
  formats TEXT NOT NULL DEFAULT '["html","pdf"]',
  destinations TEXT NOT NULL DEFAULT '[]',
  enabled INTEGER NOT NULL DEFAULT 1,
  next_run_at TEXT,
  last_run_at TEXT,
  last_status TEXT,
  last_report_id TEXT,
  created_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_report_schedules_next ON report_schedules(next_run_at);
CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  period_start TEXT NOT NULL,
  period_end TEXT NOT NULL,
  created_at TEXT NOT NULL,
  created_by TEXT,
  schedule_id TEXT,
  summary TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL,
  deliveries TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_reports_created ON reports(created_at);
CREATE TABLE IF NOT EXISTS report_files (
  report_id TEXT NOT NULL,
  format TEXT NOT NULL,
  content_type TEXT NOT NULL,
  bytes BLOB NOT NULL,
  PRIMARY KEY (report_id, format)
)
"#;

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    migrations::apply(pool, SCHEMA).await
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ReportSchedule {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub frequency: String,
    pub hour: i64,
    pub minute: i64,
    pub weekday: i64,
    pub day_of_month: i64,
    pub timezone: String,
    pub formats: Vec<String>,
    pub destinations: Vec<String>,
    pub enabled: bool,
    pub next_run_at: Option<String>,
    pub last_run_at: Option<String>,
    pub last_status: Option<String>,
    pub last_report_id: Option<String>,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportFileInfo {
    pub format: String,
    pub content_type: String,
    pub size: i64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportRow {
    pub id: String,
    pub kind: String,
    pub title: String,
    pub period_start: String,
    pub period_end: String,
    pub created_at: String,
    pub created_by: Option<String>,
    pub schedule_id: Option<String>,
    pub summary: Value,
    pub status: String,
    pub deliveries: Value,
    pub files: Vec<ReportFileInfo>,
}

#[derive(Debug, Clone)]
pub struct NewReportFile {
    pub format: String,
    pub content_type: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct DayTraffic {
    pub day: String,
    pub total: i64,
    pub blocked: i64,
    pub flagged: i64,
    pub max_risk: i64,
    pub avg_risk: f64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct TrafficSummary {
    pub total: i64,
    pub blocked: i64,
    pub flagged: i64,
    pub unique_ips: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AlertTiming {
    pub acknowledged: i64,
    pub ack_avg_secs: Option<f64>,
    pub resolved: i64,
    pub resolve_avg_secs: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AlertBrief {
    pub id: String,
    pub rule: String,
    pub title: Option<String>,
    pub severity: String,
    pub status: String,
    pub service: String,
    pub ip: Option<String>,
    pub tactics: Option<String>,
    pub techniques: Option<String>,
    pub created_at: String,
    pub acknowledged_at: Option<String>,
    pub resolved_at: Option<String>,
    pub assignee: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct AccessReviewRow {
    pub id: String,
    pub email: String,
    pub name: String,
    pub capabilities: String,
    pub active: bool,
    pub last_login_at: Option<String>,
    pub created_at: String,
    pub tokens: i64,
    pub sessions: i64,
    pub auth_source: String,
    pub custom_role: Option<String>,
    pub mfa: bool,
    pub sso_identities: i64,
}

fn list_text(text: Option<String>) -> Vec<String> {
    text.and_then(|t| serde_json::from_str::<Vec<String>>(&t).ok()).unwrap_or_default()
}

fn to_json_text<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "[]".into())
}

fn schedule_from_row(row: &sqlx::sqlite::SqliteRow) -> ReportSchedule {
    ReportSchedule {
        id: row.get("id"),
        name: row.get("name"),
        kind: row.get("kind"),
        frequency: row.get("frequency"),
        hour: row.get("hour"),
        minute: row.get("minute"),
        weekday: row.get("weekday"),
        day_of_month: row.get("day_of_month"),
        timezone: row.get("timezone"),
        formats: list_text(row.get("formats")),
        destinations: list_text(row.get("destinations")),
        enabled: row.get::<i64, _>("enabled") != 0,
        next_run_at: row.get("next_run_at"),
        last_run_at: row.get("last_run_at"),
        last_status: row.get("last_status"),
        last_report_id: row.get("last_report_id"),
        created_by: row.get("created_by"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

macro_rules! schedule_select {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, kind, frequency, hour, minute, weekday, day_of_month, timezone, formats, destinations, enabled, next_run_at,
                    last_run_at, last_status, last_report_id, created_by, created_at, updated_at FROM report_schedules ",
            $tail
        )
    };
}

macro_rules! report_select {
    ($tail:literal) => {
        concat!(
            "SELECT id, kind, title, period_start, period_end, created_at, created_by, schedule_id, summary, status, deliveries FROM reports ",
            $tail
        )
    };
}

fn report_from_row(row: &sqlx::sqlite::SqliteRow) -> ReportRow {
    let summary: String = row.get("summary");
    let deliveries: String = row.get("deliveries");
    ReportRow {
        id: row.get("id"),
        kind: row.get("kind"),
        title: row.get("title"),
        period_start: row.get("period_start"),
        period_end: row.get("period_end"),
        created_at: row.get("created_at"),
        created_by: row.get("created_by"),
        schedule_id: row.get("schedule_id"),
        summary: serde_json::from_str(&summary).unwrap_or(Value::Null),
        status: row.get("status"),
        deliveries: serde_json::from_str(&deliveries).unwrap_or(Value::Array(vec![])),
        files: Vec::new(),
    }
}

fn opt_avg(value: Option<f64>) -> Option<f64> {
    value.filter(|v| v.is_finite())
}

impl Store {
    pub async fn save_report_schedule(&self, schedule: &ReportSchedule) -> Result<ReportSchedule, StoreError> {
        let id = if schedule.id.is_empty() { Uuid::new_v4().to_string() } else { schedule.id.clone() };
        let stamp = now();
        sqlx::query(
            "INSERT INTO report_schedules (id, name, kind, frequency, hour, minute, weekday, day_of_month, timezone, formats, destinations, enabled,
                next_run_at, created_by, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15)
             ON CONFLICT(id) DO UPDATE SET name = excluded.name, kind = excluded.kind, frequency = excluded.frequency, hour = excluded.hour,
                minute = excluded.minute, weekday = excluded.weekday, day_of_month = excluded.day_of_month, timezone = excluded.timezone,
                formats = excluded.formats, destinations = excluded.destinations, enabled = excluded.enabled, next_run_at = excluded.next_run_at,
                updated_at = excluded.updated_at",
        )
        .bind(&id)
        .bind(&schedule.name)
        .bind(&schedule.kind)
        .bind(&schedule.frequency)
        .bind(schedule.hour)
        .bind(schedule.minute)
        .bind(schedule.weekday)
        .bind(schedule.day_of_month)
        .bind(&schedule.timezone)
        .bind(to_json_text(&schedule.formats))
        .bind(to_json_text(&schedule.destinations))
        .bind(i64::from(schedule.enabled))
        .bind(&schedule.next_run_at)
        .bind(&schedule.created_by)
        .bind(&stamp)
        .execute(&self.pool)
        .await?;
        self.report_schedule(&id).await
    }

    pub async fn report_schedule(&self, id: &str) -> Result<ReportSchedule, StoreError> {
        let row = sqlx::query(schedule_select!("WHERE id = ?")).bind(id).fetch_optional(&self.pool).await?.ok_or(StoreError::NotFound)?;
        Ok(schedule_from_row(&row))
    }

    pub async fn list_report_schedules(&self) -> Result<Vec<ReportSchedule>, StoreError> {
        let rows = sqlx::query(schedule_select!("ORDER BY created_at LIMIT 500")).fetch_all(&self.pool).await?;
        Ok(rows.iter().map(schedule_from_row).collect())
    }

    pub async fn due_report_schedules(&self, at: &str) -> Result<Vec<ReportSchedule>, StoreError> {
        let rows = sqlx::query(schedule_select!("WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ? ORDER BY next_run_at LIMIT 20"))
            .bind(at)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(schedule_from_row).collect())
    }

    pub async fn mark_report_schedule(&self, id: &str, next_run_at: Option<&str>, status: &str, report_id: Option<&str>) -> Result<(), StoreError> {
        sqlx::query("UPDATE report_schedules SET next_run_at = ?, last_run_at = ?, last_status = ?, last_report_id = COALESCE(?, last_report_id) WHERE id = ?")
            .bind(next_run_at)
            .bind(now())
            .bind(status)
            .bind(report_id)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_report_schedule(&self, id: &str) -> Result<bool, StoreError> {
        Ok(sqlx::query("DELETE FROM report_schedules WHERE id = ?").bind(id).execute(&self.pool).await?.rows_affected() > 0)
    }

    pub async fn insert_report(
        &self,
        kind: &str,
        title: &str,
        period: (&str, &str),
        created_by: Option<&str>,
        schedule_id: Option<&str>,
        summary: &Value,
        files: &[NewReportFile],
    ) -> Result<ReportRow, StoreError> {
        let id = Uuid::new_v4().to_string();
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO reports (id, kind, title, period_start, period_end, created_at, created_by, schedule_id, summary, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ready')",
        )
        .bind(&id)
        .bind(kind)
        .bind(title)
        .bind(period.0)
        .bind(period.1)
        .bind(now())
        .bind(created_by)
        .bind(schedule_id)
        .bind(summary.to_string())
        .execute(tx.as_mut())
        .await?;
        for file in files {
            sqlx::query("INSERT INTO report_files (report_id, format, content_type, bytes) VALUES (?, ?, ?, ?)")
                .bind(&id)
                .bind(&file.format)
                .bind(&file.content_type)
                .bind(&file.bytes)
                .execute(tx.as_mut())
                .await?;
        }
        tx.commit().await?;
        self.report(&id).await
    }

    pub async fn set_report_deliveries(&self, id: &str, deliveries: &Value) -> Result<(), StoreError> {
        sqlx::query("UPDATE reports SET deliveries = ? WHERE id = ?").bind(deliveries.to_string()).bind(id).execute(&self.pool).await?;
        Ok(())
    }

    async fn report_file_infos(&self, id: &str) -> Result<Vec<ReportFileInfo>, StoreError> {
        let rows = sqlx::query("SELECT format, content_type, length(bytes) AS size FROM report_files WHERE report_id = ? ORDER BY format")
            .bind(id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| ReportFileInfo { format: r.get("format"), content_type: r.get("content_type"), size: r.get("size") }).collect())
    }

    pub async fn report(&self, id: &str) -> Result<ReportRow, StoreError> {
        let row = sqlx::query(report_select!("WHERE id = ?")).bind(id).fetch_optional(&self.pool).await?.ok_or(StoreError::NotFound)?;
        let mut report = report_from_row(&row);
        report.files = self.report_file_infos(id).await?;
        Ok(report)
    }

    pub async fn list_reports(&self, kind: Option<&str>, limit: i64, offset: i64) -> Result<(Vec<ReportRow>, i64), StoreError> {
        let rows = sqlx::query(report_select!("WHERE (?1 IS NULL OR kind = ?1) ORDER BY created_at DESC LIMIT ?2 OFFSET ?3"))
            .bind(kind)
            .bind(limit.clamp(1, 500))
            .bind(offset.max(0))
            .fetch_all(&self.pool)
            .await?;
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM reports WHERE (?1 IS NULL OR kind = ?1)").bind(kind).fetch_one(&self.pool).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let mut report = report_from_row(row);
            report.files = self.report_file_infos(&report.id).await?;
            out.push(report);
        }
        Ok((out, total))
    }

    pub async fn report_file(&self, id: &str, format: &str) -> Result<Option<(String, Vec<u8>)>, StoreError> {
        let row = sqlx::query("SELECT content_type, bytes FROM report_files WHERE report_id = ? AND format = ?")
            .bind(id)
            .bind(format)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|r| (r.get("content_type"), r.get("bytes"))))
    }

    pub async fn delete_report(&self, id: &str) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM report_files WHERE report_id = ?").bind(id).execute(tx.as_mut()).await?;
        let removed = sqlx::query("DELETE FROM reports WHERE id = ?").bind(id).execute(tx.as_mut()).await?.rows_affected();
        tx.commit().await?;
        Ok(removed > 0)
    }

    pub async fn prune_reports(&self, keep_days: i64, keep_max: i64) -> Result<u64, StoreError> {
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(keep_days.clamp(1, 3650))).to_rfc3339();
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT id FROM reports WHERE created_at < ?1 OR id NOT IN (SELECT id FROM reports ORDER BY created_at DESC LIMIT ?2)",
        )
        .bind(cutoff)
        .bind(keep_max.clamp(1, 100_000))
        .fetch_all(&self.pool)
        .await?;
        let mut removed = 0;
        for id in ids {
            if self.delete_report(&id).await? {
                removed += 1;
            }
        }
        Ok(removed)
    }

    pub async fn report_traffic_days(&self, start: &str, end: &str) -> Result<Vec<DayTraffic>, StoreError> {
        let rows = sqlx::query(
            "SELECT substr(occurred_at, 1, 10) AS day, COUNT(*) AS total, SUM(blocked) AS blocked,
                    SUM(CASE WHEN blocked = 1 OR risk_score >= 40 THEN 1 ELSE 0 END) AS flagged,
                    MAX(risk_score) AS max_risk, AVG(CASE WHEN blocked = 1 OR risk_score >= 40 THEN risk_score END) AS avg_risk
             FROM events WHERE occurred_at >= ? AND occurred_at < ? GROUP BY day ORDER BY day",
        )
        .bind(start)
        .bind(end)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| DayTraffic {
                day: r.get("day"),
                total: r.get("total"),
                blocked: r.get::<Option<i64>, _>("blocked").unwrap_or(0),
                flagged: r.get::<Option<i64>, _>("flagged").unwrap_or(0),
                max_risk: r.get::<Option<i64>, _>("max_risk").unwrap_or(0),
                avg_risk: r.get::<Option<f64>, _>("avg_risk").unwrap_or(0.0),
            })
            .collect())
    }

    pub async fn report_traffic(&self, start: &str, end: &str) -> Result<TrafficSummary, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS total, COALESCE(SUM(blocked), 0) AS blocked,
                    COALESCE(SUM(CASE WHEN blocked = 1 OR risk_score >= 40 THEN 1 ELSE 0 END), 0) AS flagged,
                    COUNT(DISTINCT src_ip) AS ips
             FROM events WHERE occurred_at >= ? AND occurred_at < ?",
        )
        .bind(start)
        .bind(end)
        .fetch_one(&self.pool)
        .await?;
        Ok(TrafficSummary { total: row.get("total"), blocked: row.get("blocked"), flagged: row.get("flagged"), unique_ips: row.get("ips") })
    }

    pub async fn report_event_rules(&self, start: &str, end: &str, limit: i64) -> Result<Vec<(String, i64, i64)>, StoreError> {
        let rows = sqlx::query(
            "SELECT rule, COUNT(*) AS n, COALESCE(SUM(blocked), 0) AS b FROM events
             WHERE occurred_at >= ? AND occurred_at < ? AND rule IS NOT NULL AND rule != '' GROUP BY rule ORDER BY n DESC LIMIT ?",
        )
        .bind(start)
        .bind(end)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| (r.get("rule"), r.get("n"), r.get("b"))).collect())
    }

    pub async fn report_top_sources(&self, start: &str, end: &str, limit: i64) -> Result<Vec<(String, i64, i64, i64)>, StoreError> {
        let rows = sqlx::query(
            "SELECT src_ip, COUNT(*) AS n, COALESCE(SUM(blocked), 0) AS b, MAX(risk_score) AS r FROM events
             WHERE occurred_at >= ? AND occurred_at < ? AND src_ip IS NOT NULL AND (blocked = 1 OR risk_score >= 40)
             GROUP BY src_ip ORDER BY n DESC LIMIT ?",
        )
        .bind(start)
        .bind(end)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| (r.get("src_ip"), r.get("n"), r.get("b"), r.get::<Option<i64>, _>("r").unwrap_or(0))).collect())
    }

    pub async fn report_alerts(&self, start: &str, end: &str, limit: i64) -> Result<Vec<AlertBrief>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, rule, title, COALESCE(soc_severity, severity) AS sev, COALESCE(soc_status, CASE status WHEN 'open' THEN 'new' ELSE status END) AS st,
                    service, ip, mitre_tactics, mitre_techniques, created_at, acknowledged_at, resolved_at, assignee
             FROM alerts WHERE created_at >= ? AND created_at < ? ORDER BY created_at DESC LIMIT ?",
        )
        .bind(start)
        .bind(end)
        .bind(limit.clamp(1, 100_000))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| AlertBrief {
                id: r.get("id"),
                rule: r.get("rule"),
                title: r.get("title"),
                severity: r.get("sev"),
                status: r.get("st"),
                service: r.get("service"),
                ip: r.get("ip"),
                tactics: r.get("mitre_tactics"),
                techniques: r.get("mitre_techniques"),
                created_at: r.get("created_at"),
                acknowledged_at: r.get("acknowledged_at"),
                resolved_at: r.get("resolved_at"),
                assignee: r.get("assignee"),
            })
            .collect())
    }

    pub async fn report_alert_timing(&self, start: &str, end: &str) -> Result<AlertTiming, StoreError> {
        let row = sqlx::query(
            "SELECT SUM(CASE WHEN acknowledged_at IS NOT NULL THEN 1 ELSE 0 END) AS acked,
                    AVG(CASE WHEN acknowledged_at IS NOT NULL THEN (julianday(acknowledged_at) - julianday(created_at)) * 86400.0 END) AS ack_avg,
                    SUM(CASE WHEN resolved_at IS NOT NULL THEN 1 ELSE 0 END) AS resolved,
                    AVG(CASE WHEN resolved_at IS NOT NULL THEN (julianday(resolved_at) - julianday(created_at)) * 86400.0 END) AS res_avg
             FROM alerts WHERE created_at >= ? AND created_at < ?",
        )
        .bind(start)
        .bind(end)
        .fetch_one(&self.pool)
        .await?;
        Ok(AlertTiming {
            acknowledged: row.get::<Option<i64>, _>("acked").unwrap_or(0),
            ack_avg_secs: opt_avg(row.get("ack_avg")),
            resolved: row.get::<Option<i64>, _>("resolved").unwrap_or(0),
            resolve_avg_secs: opt_avg(row.get("res_avg")),
        })
    }

    pub async fn report_incident_flow(&self, start: &str, end: &str) -> Result<(i64, i64, i64, Option<f64>), StoreError> {
        let opened: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM incidents WHERE created_at >= ? AND created_at < ?")
            .bind(start)
            .bind(end)
            .fetch_one(&self.pool)
            .await?;
        let row = sqlx::query(
            "SELECT COUNT(*) AS n, AVG((julianday(closed_at) - julianday(created_at)) * 86400.0) AS avg_secs FROM incidents
             WHERE closed_at IS NOT NULL AND closed_at >= ? AND closed_at < ?",
        )
        .bind(start)
        .bind(end)
        .fetch_one(&self.pool)
        .await?;
        let open_now: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM incidents WHERE status IN ('open', 'investigating', 'contained')")
            .fetch_one(&self.pool)
            .await?;
        Ok((opened, row.get("n"), open_now, opt_avg(row.get("avg_secs"))))
    }

    pub async fn report_incidents(&self, start: &str, end: &str, limit: i64) -> Result<Vec<(String, String, String, String, String, Option<String>, Option<String>)>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, title, severity, status, created_at, closed_at, assignee FROM incidents
             WHERE (created_at >= ?1 AND created_at < ?2) OR (closed_at IS NOT NULL AND closed_at >= ?1 AND closed_at < ?2)
             ORDER BY created_at DESC LIMIT ?3",
        )
        .bind(start)
        .bind(end)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| (r.get("id"), r.get("title"), r.get("severity"), r.get("status"), r.get("created_at"), r.get("closed_at"), r.get("assignee")))
            .collect())
    }

    pub async fn report_audit_actors(&self, start: &str, end: &str) -> Result<Vec<(String, i64, String)>, StoreError> {
        let rows = sqlx::query(
            "SELECT actor, COUNT(*) AS n, MAX(created_at) AS last FROM audit_logs
             WHERE created_at >= ? AND created_at < ? AND actor NOT IN ('system', 'symbiote-core') AND actor NOT LIKE 'schedule:%' GROUP BY actor ORDER BY n DESC LIMIT 50",
        )
        .bind(start)
        .bind(end)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| (r.get("actor"), r.get("n"), r.get("last"))).collect())
    }

    pub async fn report_audit_actions(&self, start: &str, end: &str, limit: i64) -> Result<Vec<(String, i64)>, StoreError> {
        let rows = sqlx::query(
            "SELECT action, COUNT(*) AS n FROM audit_logs WHERE created_at >= ? AND created_at < ? GROUP BY action ORDER BY n DESC LIMIT ?",
        )
        .bind(start)
        .bind(end)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|r| (r.get("action"), r.get("n"))).collect())
    }

    pub async fn report_audit_rows(&self, start: &str, end: &str, limit: i64) -> Result<Vec<Vec<String>>, StoreError> {
        let rows = sqlx::query(
            "SELECT created_at, actor, action, resource_type, resource_id, ip_address, metadata FROM audit_logs
             WHERE created_at >= ? AND created_at < ? ORDER BY created_at DESC LIMIT ?",
        )
        .bind(start)
        .bind(end)
        .bind(limit.clamp(1, 200_000))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| {
                let resource = match (r.get::<Option<String>, _>("resource_type"), r.get::<Option<String>, _>("resource_id")) {
                    (Some(kind), Some(id)) => format!("{kind}:{id}"),
                    (Some(kind), None) => kind,
                    (None, Some(id)) => id,
                    (None, None) => String::new(),
                };
                vec![
                    r.get("created_at"),
                    r.get("actor"),
                    r.get("action"),
                    resource,
                    r.get::<Option<String>, _>("ip_address").unwrap_or_default(),
                    r.get("metadata"),
                ]
            })
            .collect())
    }

    pub async fn report_access_review(&self) -> Result<Vec<AccessReviewRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT u.id, u.email, u.name, u.capabilities, u.active, u.last_login_at, u.created_at,
                    (SELECT COUNT(*) FROM mcp_tokens t WHERE t.user_id = u.id AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > ?1)) AS tokens,
                    (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > CAST(strftime('%s','now') AS INTEGER)) AS sessions,
                    COALESCE(u.auth_source, 'local') AS auth_source,
                    (SELECT name FROM custom_roles r WHERE r.id = u.custom_role) AS custom_role,
                    EXISTS (SELECT 1 FROM user_mfa m WHERE m.user_id = u.id) AS mfa,
                    (SELECT COUNT(*) FROM sso_identities i WHERE i.user_id = u.id) AS sso
             FROM users u ORDER BY u.created_at LIMIT 5000",
        )
        .bind(now())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|r| AccessReviewRow {
                id: r.get("id"),
                email: r.get("email"),
                name: r.get("name"),
                capabilities: r.get("capabilities"),
                active: r.get::<i64, _>("active") != 0,
                last_login_at: r.get("last_login_at"),
                created_at: r.get("created_at"),
                tokens: r.get("tokens"),
                sessions: r.get("sessions"),
                auth_source: r.get("auth_source"),
                custom_role: r.get("custom_role"),
                mfa: r.get::<i64, _>("mfa") != 0,
                sso_identities: r.get("sso"),
            })
            .collect())
    }

    pub async fn report_ai_usage(&self, start_day: &str, end_day: &str) -> Result<(i64, i64, i64, f64), StoreError> {
        let row = sqlx::query(
            "SELECT COALESCE(SUM(requests), 0) AS req, COALESCE(SUM(input), 0) AS inp, COALESCE(SUM(output), 0) AS outp, COALESCE(SUM(cost), 0.0) AS cost
             FROM ai_usage WHERE scope = 'config' AND day >= ? AND day < ?",
        )
        .bind(start_day)
        .bind(end_day)
        .fetch_one(&self.pool)
        .await?;
        Ok((row.get("req"), row.get("inp"), row.get("outp"), row.get("cost")))
    }

    pub async fn report_alert_count_rules(&self, start: &str, end: &str, rules: &[&str]) -> Result<i64, StoreError> {
        let mut total = 0;
        for rule in rules {
            let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alerts WHERE created_at >= ? AND created_at < ? AND rule = ?")
                .bind(start)
                .bind(end)
                .bind(*rule)
                .fetch_one(&self.pool)
                .await?;
            total += n;
        }
        Ok(total)
    }

    pub async fn report_event_count_rule(&self, start: &str, end: &str, rule: &str) -> Result<(i64, i64), StoreError> {
        let row = sqlx::query("SELECT COUNT(*) AS n, COUNT(DISTINCT src_ip) AS ips FROM events WHERE occurred_at >= ? AND occurred_at < ? AND rule = ?")
            .bind(start)
            .bind(end)
            .bind(rule)
            .fetch_one(&self.pool)
            .await?;
        Ok((row.get("n"), row.get("ips")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_reports_and_prunes_by_count() {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        runtime.block_on(roundtrip());
    }

    async fn roundtrip() {
        let dir = std::env::temp_dir().join(format!("symbiote-reports-{}", Uuid::new_v4()));
        let store = Store::open(&dir).await.unwrap();
        let file = NewReportFile { format: "html".into(), content_type: "text/html".into(), bytes: b"<p>x</p>".to_vec() };
        let mut ids = Vec::new();
        for n in 0..3 {
            let row = store
                .insert_report("executive", &format!("R{n}"), ("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z"), None, None, &serde_json::json!({"n": n}), &[file.clone()])
                .await
                .unwrap();
            assert_eq!(row.files.len(), 1);
            assert_eq!(row.files[0].size, 8);
            ids.push(row.id);
        }
        assert_eq!(store.list_reports(None, 10, 0).await.unwrap().1, 3);
        assert_eq!(store.prune_reports(30, 2).await.unwrap(), 1);
        assert!(store.report(&ids[0]).await.is_err());
        assert!(store.report_file(&ids[0], "html").await.unwrap().is_none());
        assert_eq!(store.report_file(&ids[2], "html").await.unwrap().unwrap().1, b"<p>x</p>");
        let schedule = store
            .save_report_schedule(&ReportSchedule {
                name: "Weekly".into(),
                kind: "executive".into(),
                frequency: "weekly".into(),
                timezone: "UTC".into(),
                formats: vec!["pdf".into()],
                enabled: true,
                next_run_at: Some("2026-01-01T00:00:00+00:00".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(store.due_report_schedules("2026-02-01T00:00:00+00:00").await.unwrap().len(), 1);
        store.mark_report_schedule(&schedule.id, Some("2026-03-01T00:00:00+00:00"), "ok", None).await.unwrap();
        assert!(store.due_report_schedules("2026-02-01T00:00:00+00:00").await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }
}
