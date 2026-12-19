use serde::Serialize;
use serde_json::Value;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::db::{now, Store, StoreError};
use crate::migrations;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS behavior_profiles (
  key TEXT PRIMARY KEY,
  data TEXT NOT NULL,
  risk_score INTEGER NOT NULL DEFAULT 0,
  threat_level TEXT NOT NULL DEFAULT 'low',
  request_count INTEGER NOT NULL DEFAULT 0,
  last_seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_behavior_profiles_seen ON behavior_profiles(last_seen);
CREATE TABLE IF NOT EXISTS behavior_events (
  id TEXT PRIMARY KEY,
  profile_key TEXT NOT NULL,
  source TEXT NOT NULL,
  service TEXT,
  ip TEXT,
  user_id TEXT,
  dna TEXT,
  method TEXT,
  endpoint TEXT,
  status INTEGER,
  user_agent TEXT,
  risk_score INTEGER NOT NULL,
  threat_level TEXT NOT NULL,
  severity TEXT NOT NULL,
  anomalies TEXT NOT NULL,
  device TEXT,
  alert_id TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_behavior_events_created ON behavior_events(created_at);
CREATE INDEX IF NOT EXISTS idx_behavior_events_key ON behavior_events(profile_key, created_at);
CREATE INDEX IF NOT EXISTS idx_behavior_events_alert ON behavior_events(alert_id)
"#;

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    migrations::apply(pool, SCHEMA).await
}

#[derive(Debug, Clone)]
pub struct SavedProfile {
    pub key: String,
    pub data: String,
    pub risk_score: i64,
    pub threat_level: String,
    pub request_count: i64,
    pub last_seen: String,
}

#[derive(Debug, Clone, Default)]
pub struct NewBehaviorEvent {
    pub profile_key: String,
    pub source: String,
    pub service: Option<String>,
    pub ip: Option<String>,
    pub user_id: Option<String>,
    pub dna: Option<String>,
    pub method: Option<String>,
    pub endpoint: Option<String>,
    pub status: Option<i64>,
    pub user_agent: Option<String>,
    pub risk_score: i64,
    pub threat_level: String,
    pub severity: String,
    pub anomalies: Value,
    pub device: Value,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BehaviorEventRow {
    pub id: String,
    pub profile_key: String,
    pub source: String,
    pub service: Option<String>,
    pub ip: Option<String>,
    pub user_id: Option<String>,
    pub dna: Option<String>,
    pub method: Option<String>,
    pub endpoint: Option<String>,
    pub status: Option<i64>,
    pub user_agent: Option<String>,
    pub risk_score: i64,
    pub threat_level: String,
    pub severity: String,
    pub anomalies: Value,
    pub device: Value,
    pub alert_id: Option<String>,
    pub created_at: String,
}

fn clip(value: Option<&str>, max: usize) -> Option<String> {
    value.map(|v| v.chars().take(max).collect())
}

fn json_text(value: &Value, max: usize) -> String {
    let text = if value.is_null() { "null".to_string() } else { value.to_string() };
    if text.len() > max {
        "null".into()
    } else {
        text
    }
}

fn event_from_row(row: &sqlx::sqlite::SqliteRow) -> BehaviorEventRow {
    let parse = |name: &str| row.try_get::<Option<String>, _>(name).ok().flatten().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null);
    BehaviorEventRow {
        id: row.get("id"),
        profile_key: row.get("profile_key"),
        source: row.get("source"),
        service: row.get("service"),
        ip: row.get("ip"),
        user_id: row.get("user_id"),
        dna: row.get("dna"),
        method: row.get("method"),
        endpoint: row.get("endpoint"),
        status: row.get("status"),
        user_agent: row.get("user_agent"),
        risk_score: row.get("risk_score"),
        threat_level: row.get("threat_level"),
        severity: row.get("severity"),
        anomalies: parse("anomalies"),
        device: parse("device"),
        alert_id: row.get("alert_id"),
        created_at: row.get("created_at"),
    }
}

impl Store {
    pub async fn save_behavior_profiles(&self, profiles: &[SavedProfile]) -> Result<(), StoreError> {
        if profiles.is_empty() {
            return Ok(());
        }
        let mut tx = self.pool.begin().await?;
        for p in profiles {
            sqlx::query(
                "INSERT INTO behavior_profiles (key, data, risk_score, threat_level, request_count, last_seen)
                 VALUES (?, ?, ?, ?, ?, ?)
                 ON CONFLICT(key) DO UPDATE SET data = excluded.data, risk_score = excluded.risk_score,
                 threat_level = excluded.threat_level, request_count = excluded.request_count, last_seen = excluded.last_seen",
            )
            .bind(&p.key)
            .bind(&p.data)
            .bind(p.risk_score)
            .bind(&p.threat_level)
            .bind(p.request_count)
            .bind(&p.last_seen)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn load_behavior_profiles(&self, limit: i64) -> Result<Vec<String>, StoreError> {
        let rows: Vec<String> = sqlx::query_scalar("SELECT data FROM behavior_profiles ORDER BY last_seen DESC LIMIT ?")
            .bind(limit.clamp(1, 100_000))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows)
    }

    pub async fn delete_behavior_profile(&self, key: &str) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM behavior_profiles WHERE key = ?").bind(key).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn prune_behavior(&self, profiles_before: &str, keep_profiles: i64, events_before: &str, keep_events: i64) -> Result<(u64, u64), StoreError> {
        let mut profiles = sqlx::query("DELETE FROM behavior_profiles WHERE last_seen < ?").bind(profiles_before).execute(&self.pool).await?.rows_affected();
        profiles += sqlx::query(
            "DELETE FROM behavior_profiles WHERE key IN (SELECT key FROM behavior_profiles ORDER BY last_seen DESC LIMIT -1 OFFSET ?)",
        )
        .bind(keep_profiles.max(0))
        .execute(&self.pool)
        .await?
        .rows_affected();
        let mut events = sqlx::query("DELETE FROM behavior_events WHERE created_at < ?").bind(events_before).execute(&self.pool).await?.rows_affected();
        events += sqlx::query("DELETE FROM behavior_events WHERE id IN (SELECT id FROM behavior_events ORDER BY created_at DESC LIMIT -1 OFFSET ?)")
            .bind(keep_events.max(0))
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok((profiles, events))
    }

    pub async fn insert_behavior_event(&self, event: &NewBehaviorEvent) -> Result<BehaviorEventRow, StoreError> {
        let id = Uuid::new_v4().to_string();
        let stamp = now();
        sqlx::query(
            "INSERT INTO behavior_events (id, profile_key, source, service, ip, user_id, dna, method, endpoint, status, user_agent, risk_score, threat_level, severity, anomalies, device, alert_id, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)",
        )
        .bind(&id)
        .bind(clip(Some(&event.profile_key), 160))
        .bind(clip(Some(&event.source), 32))
        .bind(clip(event.service.as_deref(), 128))
        .bind(clip(event.ip.as_deref(), 64))
        .bind(clip(event.user_id.as_deref(), 128))
        .bind(clip(event.dna.as_deref(), 96))
        .bind(clip(event.method.as_deref(), 16))
        .bind(clip(event.endpoint.as_deref(), 512))
        .bind(event.status)
        .bind(clip(event.user_agent.as_deref(), 300))
        .bind(event.risk_score.clamp(0, 100))
        .bind(clip(Some(&event.threat_level), 16))
        .bind(clip(Some(&event.severity), 16))
        .bind(json_text(&event.anomalies, 32_768))
        .bind(json_text(&event.device, 4096))
        .bind(&stamp)
        .execute(&self.pool)
        .await?;
        self.behavior_event(&id).await
    }

    pub async fn behavior_event(&self, id: &str) -> Result<BehaviorEventRow, StoreError> {
        let row = sqlx::query(concat!("SELECT ", "id, profile_key, source, service, ip, user_id, dna, method, endpoint, status, user_agent, risk_score, threat_level, severity, anomalies, device, alert_id, created_at", " FROM behavior_events WHERE id = ?"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::NotFound)?;
        Ok(event_from_row(&row))
    }

    pub async fn link_behavior_alert(&self, event_id: &str, alert_id: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE behavior_events SET alert_id = ? WHERE id = ?").bind(alert_id).bind(event_id).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn list_behavior_events(&self, profile_key: Option<&str>, limit: i64) -> Result<Vec<BehaviorEventRow>, StoreError> {
        let limit = limit.clamp(1, 500);
        let rows = match profile_key {
            Some(key) => {
                sqlx::query(concat!("SELECT ", "id, profile_key, source, service, ip, user_id, dna, method, endpoint, status, user_agent, risk_score, threat_level, severity, anomalies, device, alert_id, created_at", " FROM behavior_events WHERE profile_key = ? ORDER BY created_at DESC LIMIT ?"))
                    .bind(key)
                    .bind(limit)
                    .fetch_all(&self.pool)
                    .await?
            }
            None => {
                sqlx::query(concat!("SELECT ", "id, profile_key, source, service, ip, user_id, dna, method, endpoint, status, user_agent, risk_score, threat_level, severity, anomalies, device, alert_id, created_at", " FROM behavior_events ORDER BY created_at DESC LIMIT ?"))
                    .bind(limit)
                    .fetch_all(&self.pool)
                    .await?
            }
        };
        Ok(rows.iter().map(event_from_row).collect())
    }

    pub async fn behavior_events_for_alerts(&self, alert_ids: &[String]) -> Result<Vec<BehaviorEventRow>, StoreError> {
        if alert_ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids = serde_json::to_string(&alert_ids.iter().take(500).collect::<Vec<_>>()).unwrap_or_else(|_| "[]".into());
        let rows = sqlx::query(concat!(
            "SELECT ",
            "id, profile_key, source, service, ip, user_id, dna, method, endpoint, status, user_agent, risk_score, threat_level, severity, anomalies, device, alert_id, created_at",
            " FROM behavior_events WHERE alert_id IN (SELECT value FROM json_each(?)) ORDER BY created_at DESC"
        ))
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(event_from_row).collect())
    }

    pub async fn behavior_event_count(&self) -> Result<i64, StoreError> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM behavior_events").fetch_one(&self.pool).await?)
    }
}
