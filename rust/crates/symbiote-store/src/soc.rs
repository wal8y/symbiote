use std::collections::BTreeMap;

use serde_json::Value;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::db::{now, Store, StoreError};
use crate::migrations;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  incident_key TEXT,
  kind TEXT,
  title TEXT NOT NULL,
  summary TEXT,
  severity TEXT NOT NULL,
  status TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 3,
  assignee TEXT,
  mitre_tactics TEXT NOT NULL DEFAULT '[]',
  tags TEXT NOT NULL DEFAULT '[]',
  timeline TEXT NOT NULL DEFAULT '[]',
  alert_count INTEGER NOT NULL DEFAULT 0,
  context TEXT NOT NULL DEFAULT '{}',
  created_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  closed_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_incidents_key ON incidents(incident_key) WHERE incident_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at);
CREATE TABLE IF NOT EXISTS alert_suppressions (
  id TEXT PRIMARY KEY,
  service TEXT NOT NULL,
  path TEXT NOT NULL,
  rule TEXT NOT NULL,
  note TEXT,
  alert_id TEXT,
  created_by TEXT,
  expires_at TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_preferences (
  user_id TEXT NOT NULL,
  pref_key TEXT NOT NULL,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (user_id, pref_key)
)
"#;

const ALERT_COLUMNS: &[(&str, &str)] = &[
    ("title", "TEXT"),
    ("description", "TEXT"),
    ("category", "TEXT"),
    ("soc_severity", "TEXT"),
    ("mitre_tactics", "TEXT"),
    ("mitre_techniques", "TEXT"),
    ("risk_score", "INTEGER"),
    ("soc_status", "TEXT"),
    ("soc_native", "TEXT"),
    ("assignee", "TEXT"),
    ("resolution_notes", "TEXT"),
    ("incident_id", "TEXT"),
    ("ip", "TEXT"),
    ("source", "TEXT"),
    ("tags", "TEXT"),
    ("details", "TEXT"),
    ("acknowledged_at", "TEXT"),
    ("resolved_at", "TEXT"),
    ("soc_rev", "INTEGER NOT NULL DEFAULT 1"),
    ("soc_done", "INTEGER NOT NULL DEFAULT 0"),
];

const ALERT_INDEXES: &str = r#"
CREATE INDEX IF NOT EXISTS idx_alerts_soc_pending ON alerts(created_at) WHERE soc_rev > soc_done;
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id);
CREATE INDEX IF NOT EXISTS idx_alerts_updated ON alerts(updated_at);
CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at)
"#;

const TOUCH_TRIGGER: &str = "CREATE TRIGGER IF NOT EXISTS alerts_soc_touch AFTER UPDATE OF status, message, updated_at, severity ON alerts
BEGIN
  UPDATE alerts SET soc_rev = soc_rev + 1 WHERE id = NEW.id;
END";

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    migrations::apply(pool, SCHEMA).await?;
    for (column, definition) in ALERT_COLUMNS {
        migrations::add_column(pool, "alerts", column, definition).await?;
    }
    migrations::apply(pool, ALERT_INDEXES).await?;
    sqlx::query(TOUCH_TRIGGER).execute(pool).await?;
    Ok(())
}

macro_rules! alert_select {
    () => {
        "SELECT id, service, path, rule, severity, message, status, repo_path, commit_sha, created_at, updated_at,
                title, description, category, soc_severity, mitre_tactics, mitre_techniques, risk_score, soc_status, soc_native,
                assignee, resolution_notes, incident_id, ip, source, tags, details, acknowledged_at, resolved_at, soc_rev, soc_done
         FROM alerts"
    };
}

macro_rules! status_expr {
    () => {
        "COALESCE(soc_status, CASE status WHEN 'open' THEN 'new' ELSE status END)"
    };
}

macro_rules! alert_filter {
    () => {
        concat!(
            " WHERE (?1 IS NULL OR ", status_expr!(), " = ?1)
               AND (?2 IS NULL OR COALESCE(soc_severity, severity) = ?2)
               AND (?3 IS NULL OR title LIKE ?3 ESCAPE '\\' OR description LIKE ?3 ESCAPE '\\' OR message LIKE ?3 ESCAPE '\\'
                    OR ip LIKE ?3 ESCAPE '\\' OR rule LIKE ?3 ESCAPE '\\' OR service LIKE ?3 ESCAPE '\\')
               AND (?4 IS NULL OR ip LIKE ?4 ESCAPE '\\')
               AND (?5 IS NULL OR incident_id = ?5)
               AND (?6 IS NULL OR created_at >= ?6)
               AND (?7 IS NULL OR created_at <= ?7)
               AND (?8 IS NULL OR mitre_tactics LIKE ?8 ESCAPE '\\')
               AND (?9 IS NULL OR mitre_techniques LIKE ?9 ESCAPE '\\')
               AND (?10 IS NULL OR service = ?10)
               AND (?11 IS NULL OR rule LIKE ?11 ESCAPE '\\')"
        )
    };
}

#[derive(Debug, Clone, Default)]
pub struct SocAlert {
    pub id: String,
    pub service: String,
    pub path: Option<String>,
    pub rule: String,
    pub severity: String,
    pub message: String,
    pub status: String,
    pub repo_path: Option<String>,
    pub commit_sha: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub category: Option<String>,
    pub soc_severity: Option<String>,
    pub tactics: Vec<String>,
    pub techniques: Vec<String>,
    pub risk_score: Option<i64>,
    pub soc_status: Option<String>,
    pub soc_native: Option<String>,
    pub assignee: Option<String>,
    pub resolution_notes: Option<String>,
    pub incident_id: Option<String>,
    pub ip: Option<String>,
    pub source: Option<String>,
    pub tags: Vec<String>,
    pub details: Value,
    pub acknowledged_at: Option<String>,
    pub resolved_at: Option<String>,
    pub rev: i64,
    pub done: i64,
}

#[derive(Debug, Clone, Default)]
pub struct SocAlertQuery {
    pub status: Option<String>,
    pub severity: Option<String>,
    pub q: Option<String>,
    pub ip: Option<String>,
    pub incident_id: Option<String>,
    pub since: Option<String>,
    pub until: Option<String>,
    pub tactic: Option<String>,
    pub technique: Option<String>,
    pub service: Option<String>,
    pub rule: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Default)]
pub struct IncidentRow {
    pub id: String,
    pub key: Option<String>,
    pub kind: Option<String>,
    pub title: String,
    pub summary: Option<String>,
    pub severity: String,
    pub status: String,
    pub priority: i64,
    pub assignee: Option<String>,
    pub tactics: Vec<String>,
    pub tags: Vec<String>,
    pub timeline: Vec<Value>,
    pub alert_count: i64,
    pub context: Value,
    pub created_by: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub closed_at: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SuppressionRow {
    pub id: String,
    pub service: String,
    pub path: String,
    pub rule: String,
    pub note: Option<String>,
    pub alert_id: Option<String>,
    pub created_by: Option<String>,
    pub expires_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct SocCounts {
    pub total: i64,
    pub by_status: BTreeMap<String, i64>,
    pub by_severity: BTreeMap<String, i64>,
}

fn list_of(text: Option<String>) -> Vec<String> {
    text.and_then(|t| serde_json::from_str::<Vec<String>>(&t).ok()).unwrap_or_default()
}

fn json_of(text: Option<String>, fallback: Value) -> Value {
    text.and_then(|t| serde_json::from_str::<Value>(&t).ok()).unwrap_or(fallback)
}

fn to_text<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".into())
}

pub fn like_pattern(text: &str) -> String {
    format!("%{}%", text.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"))
}

fn soc_alert_from_row(row: &sqlx::sqlite::SqliteRow) -> SocAlert {
    SocAlert {
        id: row.get("id"),
        service: row.get("service"),
        path: row.get("path"),
        rule: row.get("rule"),
        severity: row.get("severity"),
        message: row.get("message"),
        status: row.get("status"),
        repo_path: row.get("repo_path"),
        commit_sha: row.get("commit_sha"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        title: row.get("title"),
        description: row.get("description"),
        category: row.get("category"),
        soc_severity: row.get("soc_severity"),
        tactics: list_of(row.get("mitre_tactics")),
        techniques: list_of(row.get("mitre_techniques")),
        risk_score: row.get("risk_score"),
        soc_status: row.get("soc_status"),
        soc_native: row.get("soc_native"),
        assignee: row.get("assignee"),
        resolution_notes: row.get("resolution_notes"),
        incident_id: row.get("incident_id"),
        ip: row.get("ip"),
        source: row.get("source"),
        tags: list_of(row.get("tags")),
        details: json_of(row.get("details"), Value::Object(Default::default())),
        acknowledged_at: row.get("acknowledged_at"),
        resolved_at: row.get("resolved_at"),
        rev: row.get("soc_rev"),
        done: row.get("soc_done"),
    }
}

fn incident_from_row(row: &sqlx::sqlite::SqliteRow) -> IncidentRow {
    let timeline = json_of(row.get("timeline"), Value::Array(Vec::new()));
    IncidentRow {
        id: row.get("id"),
        key: row.get("incident_key"),
        kind: row.get("kind"),
        title: row.get("title"),
        summary: row.get("summary"),
        severity: row.get("severity"),
        status: row.get("status"),
        priority: row.get("priority"),
        assignee: row.get("assignee"),
        tactics: list_of(row.get("mitre_tactics")),
        tags: list_of(row.get("tags")),
        timeline: match timeline {
            Value::Array(items) => items,
            _ => Vec::new(),
        },
        alert_count: row.get("alert_count"),
        context: json_of(row.get("context"), Value::Object(Default::default())),
        created_by: row.get("created_by"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        closed_at: row.get("closed_at"),
    }
}

macro_rules! incident_select {
    () => {
        "SELECT id, incident_key, kind, title, summary, severity, status, priority, assignee, mitre_tactics, tags, timeline,
                alert_count, context, created_by, created_at, updated_at, closed_at FROM incidents"
    };
}

impl Store {
    pub async fn soc_pending_alerts(&self, limit: i64) -> Result<Vec<SocAlert>, StoreError> {
        let rows = sqlx::query(concat!(alert_select!(), " WHERE soc_rev > soc_done ORDER BY created_at LIMIT ?"))
            .bind(limit.clamp(1, 1000))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(soc_alert_from_row).collect())
    }

    pub async fn soc_alert(&self, id: &str) -> Result<SocAlert, StoreError> {
        let row = sqlx::query(concat!(alert_select!(), " WHERE id = ?"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::NotFound)?;
        Ok(soc_alert_from_row(&row))
    }

    pub async fn soc_alerts(&self, query: &SocAlertQuery) -> Result<(Vec<SocAlert>, i64), StoreError> {
        let text = |value: &Option<String>| value.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
        let like = |value: &Option<String>| text(value).map(|v| like_pattern(&v));
        let status = text(&query.status);
        let severity = text(&query.severity);
        let q = like(&query.q);
        let ip = like(&query.ip);
        let incident = text(&query.incident_id);
        let since = text(&query.since);
        let until = text(&query.until);
        let tactic = text(&query.tactic).map(|t| like_pattern(&format!("\"{t}\"")));
        let technique = like(&query.technique);
        let service = text(&query.service);
        let rule = text(&query.rule).map(|r| r.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
        let total: i64 = sqlx::query_scalar(concat!("SELECT COUNT(*) FROM alerts", alert_filter!()))
            .bind(&status)
            .bind(&severity)
            .bind(&q)
            .bind(&ip)
            .bind(&incident)
            .bind(&since)
            .bind(&until)
            .bind(&tactic)
            .bind(&technique)
            .bind(&service)
            .bind(&rule)
            .fetch_one(&self.pool)
            .await?;
        let rows = sqlx::query(concat!(alert_select!(), alert_filter!(), " ORDER BY updated_at DESC, created_at DESC LIMIT ?12 OFFSET ?13"))
            .bind(&status)
            .bind(&severity)
            .bind(&q)
            .bind(&ip)
            .bind(&incident)
            .bind(&since)
            .bind(&until)
            .bind(&tactic)
            .bind(&technique)
            .bind(&service)
            .bind(&rule)
            .bind(query.limit.clamp(1, 1000))
            .bind(query.offset.max(0))
            .fetch_all(&self.pool)
            .await?;
        Ok((rows.iter().map(soc_alert_from_row).collect(), total))
    }

    pub async fn soc_save_alert(&self, alert: &SocAlert) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE alerts SET title = ?, description = ?, category = ?, soc_severity = ?, mitre_tactics = ?, mitre_techniques = ?,
                    risk_score = ?, soc_status = ?, soc_native = ?, assignee = ?, resolution_notes = ?, incident_id = ?, ip = ?,
                    source = ?, tags = ?, details = ?, acknowledged_at = ?, resolved_at = ?
             WHERE id = ?",
        )
        .bind(&alert.title)
        .bind(&alert.description)
        .bind(&alert.category)
        .bind(&alert.soc_severity)
        .bind(to_text(&alert.tactics))
        .bind(to_text(&alert.techniques))
        .bind(alert.risk_score)
        .bind(&alert.soc_status)
        .bind(&alert.soc_native)
        .bind(&alert.assignee)
        .bind(&alert.resolution_notes)
        .bind(&alert.incident_id)
        .bind(&alert.ip)
        .bind(&alert.source)
        .bind(to_text(&alert.tags))
        .bind(to_text(&alert.details))
        .bind(&alert.acknowledged_at)
        .bind(&alert.resolved_at)
        .bind(&alert.id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn soc_mark_done(&self, id: &str, rev: i64) -> Result<(), StoreError> {
        sqlx::query("UPDATE alerts SET soc_done = MAX(soc_done, ?) WHERE id = ?")
            .bind(rev)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn soc_touch_alert(&self, id: &str, native_status: Option<&str>) -> Result<(), StoreError> {
        let changed = match native_status {
            Some(status) => sqlx::query("UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?")
                .bind(status)
                .bind(now())
                .bind(id)
                .execute(&self.pool)
                .await?,
            None => sqlx::query("UPDATE alerts SET updated_at = ? WHERE id = ?").bind(now()).bind(id).execute(&self.pool).await?,
        };
        if changed.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub async fn soc_event_ip(&self, rule: &str, path: &str) -> Result<Option<String>, StoreError> {
        let ip: Option<Option<String>> = sqlx::query_scalar(
            "SELECT src_ip FROM events WHERE rule = ? AND path = ? AND src_ip IS NOT NULL ORDER BY occurred_at DESC LIMIT 1",
        )
        .bind(rule)
        .bind(path)
        .fetch_optional(&self.pool)
        .await?;
        Ok(ip.flatten())
    }

    pub async fn soc_alert_counts(&self) -> Result<SocCounts, StoreError> {
        let by_status: Vec<(String, i64)> = sqlx::query_as(concat!("SELECT ", status_expr!(), " AS s, COUNT(*) FROM alerts GROUP BY s"))
            .fetch_all(&self.pool)
            .await?;
        let by_severity: Vec<(String, i64)> = sqlx::query_as("SELECT COALESCE(soc_severity, severity) AS v, COUNT(*) FROM alerts GROUP BY v")
            .fetch_all(&self.pool)
            .await?;
        let total = by_status.iter().map(|(_, n)| n).sum();
        Ok(SocCounts { total, by_status: by_status.into_iter().collect(), by_severity: by_severity.into_iter().collect() })
    }

    pub async fn soc_open_by_severity(&self) -> Result<Vec<(String, i64)>, StoreError> {
        Ok(sqlx::query_as(concat!(
            "SELECT COALESCE(soc_severity, severity) AS v, COUNT(*) FROM alerts WHERE ",
            status_expr!(),
            " IN ('new', 'acknowledged', 'investigating', 'escalated') GROUP BY v"
        ))
        .fetch_all(&self.pool)
        .await?)
    }

    pub async fn soc_alert_volume(&self, since: &str) -> Result<Vec<(String, String)>, StoreError> {
        Ok(sqlx::query_as("SELECT COALESCE(soc_severity, severity), created_at FROM alerts WHERE created_at >= ? LIMIT 8000")
            .bind(since)
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn soc_mitre_rows(&self, limit: i64) -> Result<Vec<(Vec<String>, Vec<String>)>, StoreError> {
        let rows: Vec<(Option<String>, Option<String>)> =
            sqlx::query_as("SELECT mitre_tactics, mitre_techniques FROM alerts ORDER BY created_at DESC LIMIT ?")
                .bind(limit.clamp(1, 5000))
                .fetch_all(&self.pool)
                .await?;
        Ok(rows.into_iter().map(|(t, q)| (list_of(t), list_of(q))).collect())
    }

    pub async fn soc_link_alert(&self, alert_id: &str, incident_id: &str) -> Result<(), StoreError> {
        sqlx::query(concat!(
            "UPDATE alerts SET incident_id = ?, soc_status = CASE WHEN ",
            status_expr!(),
            " = 'new' THEN 'escalated' ELSE ",
            status_expr!(),
            " END WHERE id = ?"
        ))
        .bind(incident_id)
        .bind(alert_id)
        .execute(&self.pool)
        .await?;
        self.soc_recount_incident(incident_id).await
    }

    pub async fn soc_recount_incident(&self, incident_id: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE incidents SET alert_count = (SELECT COUNT(*) FROM alerts WHERE incident_id = ?1) WHERE id = ?1")
            .bind(incident_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn soc_incident_alerts(&self, incident_id: &str, limit: i64) -> Result<Vec<SocAlert>, StoreError> {
        let rows = sqlx::query(concat!(alert_select!(), " WHERE incident_id = ? ORDER BY updated_at DESC LIMIT ?"))
            .bind(incident_id)
            .bind(limit.clamp(1, 1000))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(soc_alert_from_row).collect())
    }

    pub async fn create_incident(&self, incident: &IncidentRow) -> Result<IncidentRow, StoreError> {
        let id = if incident.id.is_empty() { Uuid::new_v4().to_string() } else { incident.id.clone() };
        let stamp = now();
        sqlx::query(
            "INSERT INTO incidents (id, incident_key, kind, title, summary, severity, status, priority, assignee, mitre_tactics, tags,
                                    timeline, alert_count, context, created_by, created_at, updated_at, closed_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&incident.key)
        .bind(&incident.kind)
        .bind(&incident.title)
        .bind(&incident.summary)
        .bind(&incident.severity)
        .bind(&incident.status)
        .bind(incident.priority)
        .bind(&incident.assignee)
        .bind(to_text(&incident.tactics))
        .bind(to_text(&incident.tags))
        .bind(to_text(&incident.timeline))
        .bind(to_text(&incident.context))
        .bind(&incident.created_by)
        .bind(&stamp)
        .bind(&stamp)
        .bind(&incident.closed_at)
        .execute(&self.pool)
        .await?;
        self.incident(&id).await
    }

    pub async fn incident(&self, id: &str) -> Result<IncidentRow, StoreError> {
        let row = sqlx::query(concat!(incident_select!(), " WHERE id = ?"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::NotFound)?;
        Ok(incident_from_row(&row))
    }

    pub async fn incident_by_key(&self, key: &str) -> Result<Option<IncidentRow>, StoreError> {
        let row = sqlx::query(concat!(incident_select!(), " WHERE incident_key = ?"))
        .bind(key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(incident_from_row))
    }

    pub async fn list_incidents(&self, status: Option<&str>, limit: i64, offset: i64) -> Result<(Vec<IncidentRow>, i64), StoreError> {
        let status = status.map(str::trim).filter(|s| !s.is_empty());
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM incidents WHERE (?1 IS NULL OR status = ?1)")
            .bind(status)
            .fetch_one(&self.pool)
            .await?;
        let rows = sqlx::query(concat!(incident_select!(), " WHERE (?1 IS NULL OR status = ?1) ORDER BY created_at DESC LIMIT ?2 OFFSET ?3"))
        .bind(status)
        .bind(limit.clamp(1, 500))
        .bind(offset.max(0))
        .fetch_all(&self.pool)
        .await?;
        Ok((rows.iter().map(incident_from_row).collect(), total))
    }

    pub async fn save_incident(&self, incident: &IncidentRow) -> Result<IncidentRow, StoreError> {
        let mut timeline = incident.timeline.clone();
        if timeline.len() > 100 {
            timeline.drain(..timeline.len() - 100);
        }
        let changed = sqlx::query(
            "UPDATE incidents SET title = ?, summary = ?, severity = ?, status = ?, priority = ?, assignee = ?, mitre_tactics = ?, tags = ?,
                    timeline = ?, context = ?, updated_at = ?, closed_at = ? WHERE id = ?",
        )
        .bind(&incident.title)
        .bind(&incident.summary)
        .bind(&incident.severity)
        .bind(&incident.status)
        .bind(incident.priority)
        .bind(&incident.assignee)
        .bind(to_text(&incident.tactics))
        .bind(to_text(&incident.tags))
        .bind(to_text(&timeline))
        .bind(to_text(&incident.context))
        .bind(now())
        .bind(&incident.closed_at)
        .bind(&incident.id)
        .execute(&self.pool)
        .await?;
        if changed.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        self.incident(&incident.id).await
    }

    pub async fn incident_counts(&self) -> Result<(i64, BTreeMap<String, i64>), StoreError> {
        let rows: Vec<(String, i64)> = sqlx::query_as("SELECT status, COUNT(*) FROM incidents GROUP BY status").fetch_all(&self.pool).await?;
        let total = rows.iter().map(|(_, n)| n).sum();
        Ok((total, rows.into_iter().collect()))
    }

    pub async fn add_suppression(&self, row: &SuppressionRow) -> Result<SuppressionRow, StoreError> {
        let mut out = row.clone();
        out.id = Uuid::new_v4().to_string();
        out.created_at = now();
        sqlx::query(
            "INSERT INTO alert_suppressions (id, service, path, rule, note, alert_id, created_by, expires_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&out.id)
        .bind(&out.service)
        .bind(&out.path)
        .bind(&out.rule)
        .bind(&out.note)
        .bind(&out.alert_id)
        .bind(&out.created_by)
        .bind(&out.expires_at)
        .bind(&out.created_at)
        .execute(&self.pool)
        .await?;
        Ok(out)
    }

    pub async fn active_suppressions(&self) -> Result<Vec<SuppressionRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, service, path, rule, note, alert_id, created_by, expires_at, created_at FROM alert_suppressions
             WHERE expires_at IS NULL OR expires_at > ? ORDER BY created_at DESC LIMIT 2000",
        )
        .bind(now())
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| SuppressionRow {
                id: row.get("id"),
                service: row.get("service"),
                path: row.get("path"),
                rule: row.get("rule"),
                note: row.get("note"),
                alert_id: row.get("alert_id"),
                created_by: row.get("created_by"),
                expires_at: row.get("expires_at"),
                created_at: row.get("created_at"),
            })
            .collect())
    }

    pub async fn delete_suppression(&self, id: &str) -> Result<bool, StoreError> {
        Ok(sqlx::query("DELETE FROM alert_suppressions WHERE id = ?").bind(id).execute(&self.pool).await?.rows_affected() > 0)
    }

    pub async fn user_pref(&self, user_id: &str, key: &str) -> Result<Option<(Value, String)>, StoreError> {
        let row: Option<(String, String)> = sqlx::query_as("SELECT value, updated_at FROM user_preferences WHERE user_id = ? AND pref_key = ?")
            .bind(user_id)
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|(value, at)| (serde_json::from_str(&value).unwrap_or(Value::Null), at)))
    }

    pub async fn set_user_pref(&self, user_id: &str, key: &str, value: Option<&Value>) -> Result<String, StoreError> {
        let stamp = now();
        match value {
            Some(value) => {
                sqlx::query(
                    "INSERT INTO user_preferences (user_id, pref_key, value, updated_at) VALUES (?, ?, ?, ?)
                     ON CONFLICT(user_id, pref_key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                )
                .bind(user_id)
                .bind(key)
                .bind(to_text(value))
                .bind(&stamp)
                .execute(&self.pool)
                .await?;
            }
            None => {
                sqlx::query("DELETE FROM user_preferences WHERE user_id = ? AND pref_key = ?")
                    .bind(user_id)
                    .bind(key)
                    .execute(&self.pool)
                    .await?;
            }
        }
        Ok(stamp)
    }
}
