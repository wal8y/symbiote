use serde::Serialize;
use serde_json::Value;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::db::{now, Store, StoreError};
use crate::migrations;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  actor_id TEXT,
  resource_type TEXT,
  resource_id TEXT,
  metadata TEXT NOT NULL DEFAULT '{}',
  ip_address TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action)
"#;

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    migrations::apply(pool, SCHEMA).await
}

#[derive(Debug, Clone, Default)]
pub struct NewAudit {
    pub action: String,
    pub actor: String,
    pub actor_id: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub metadata: Value,
    pub ip_address: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRow {
    pub id: String,
    pub action: String,
    pub actor: String,
    pub actor_id: Option<String>,
    pub resource_type: Option<String>,
    pub resource_id: Option<String>,
    pub metadata: Value,
    pub ip_address: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct AuditFilter {
    pub action: Option<String>,
    pub actor: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

fn clip(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

impl Store {
    pub async fn record_audit(&self, entry: &NewAudit) -> Result<AuditRow, StoreError> {
        let metadata = if entry.metadata.is_null() { Value::Object(Default::default()) } else { entry.metadata.clone() };
        let mut text = metadata.to_string();
        if text.len() > 16_384 {
            text = "{\"truncated\":true}".into();
        }
        let row = AuditRow {
            id: Uuid::new_v4().to_string(),
            action: clip(&entry.action, 128),
            actor: clip(if entry.actor.is_empty() { "system" } else { &entry.actor }, 128),
            actor_id: entry.actor_id.clone(),
            resource_type: entry.resource_type.as_deref().map(|v| clip(v, 64)),
            resource_id: entry.resource_id.as_deref().map(|v| clip(v, 128)),
            metadata: serde_json::from_str(&text).unwrap_or(Value::Null),
            ip_address: entry.ip_address.as_deref().map(|v| clip(v, 64)),
            created_at: now(),
        };
        sqlx::query(
            "INSERT INTO audit_logs (id, action, actor, actor_id, resource_type, resource_id, metadata, ip_address, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&row.id)
        .bind(&row.action)
        .bind(&row.actor)
        .bind(&row.actor_id)
        .bind(&row.resource_type)
        .bind(&row.resource_id)
        .bind(&text)
        .bind(&row.ip_address)
        .bind(&row.created_at)
        .execute(&self.pool)
        .await?;
        Ok(row)
    }

    pub async fn list_audit(&self, filter: &AuditFilter) -> Result<(Vec<AuditRow>, i64), StoreError> {
        let action = filter.action.clone().unwrap_or_default();
        let actor = filter.actor.clone().unwrap_or_default();
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM audit_logs WHERE (? = '' OR action = ?) AND (? = '' OR actor = ?)",
        )
        .bind(&action)
        .bind(&action)
        .bind(&actor)
        .bind(&actor)
        .fetch_one(&self.pool)
        .await?;
        let rows = sqlx::query(
            "SELECT id, action, actor, actor_id, resource_type, resource_id, metadata, ip_address, created_at
             FROM audit_logs WHERE (? = '' OR action = ?) AND (? = '' OR actor = ?)
             ORDER BY created_at DESC LIMIT ? OFFSET ?",
        )
        .bind(&action)
        .bind(&action)
        .bind(&actor)
        .bind(&actor)
        .bind(filter.limit.clamp(1, 1000))
        .bind(filter.offset.max(0))
        .fetch_all(&self.pool)
        .await?;
        let items = rows
            .iter()
            .map(|row| {
                let metadata: String = row.get("metadata");
                AuditRow {
                    id: row.get("id"),
                    action: row.get("action"),
                    actor: row.get("actor"),
                    actor_id: row.get("actor_id"),
                    resource_type: row.get("resource_type"),
                    resource_id: row.get("resource_id"),
                    metadata: serde_json::from_str(&metadata).unwrap_or(Value::Null),
                    ip_address: row.get("ip_address"),
                    created_at: row.get("created_at"),
                }
            })
            .collect();
        Ok((items, total))
    }

    pub async fn prune_audit(&self, keep_days: i64) -> Result<u64, StoreError> {
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(keep_days.max(1))).to_rfc3339();
        Ok(sqlx::query("DELETE FROM audit_logs WHERE created_at < ?").bind(cutoff).execute(&self.pool).await?.rows_affected())
    }
}
