use serde::Serialize;
use serde_json::Value;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::db::{now, Store, StoreError};
use crate::migrations;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS destinations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  url TEXT NOT NULL DEFAULT '',
  config TEXT NOT NULL DEFAULT '{}',
  secret TEXT,
  signing_key TEXT,
  events TEXT NOT NULL DEFAULT '["alert.created"]',
  enabled INTEGER NOT NULL DEFAULT 1,
  allow_private INTEGER NOT NULL DEFAULT 0,
  last_status TEXT,
  last_error TEXT,
  last_delivery_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS destination_deliveries (
  id TEXT PRIMARY KEY,
  destination_id TEXT NOT NULL REFERENCES destinations(id) ON DELETE CASCADE,
  event TEXT NOT NULL,
  ok INTEGER NOT NULL,
  http_status INTEGER,
  attempts INTEGER NOT NULL,
  error TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_destination_deliveries ON destination_deliveries(destination_id, created_at)
"#;

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    migrations::apply(pool, SCHEMA).await?;
    migrations::add_column(pool, "destinations", "sealed_url", "TEXT").await?;
    migrations::add_column(pool, "destinations", "dead_letters", "INTEGER NOT NULL DEFAULT 0").await?;
    migrations::add_column(pool, "destinations", "delivered", "INTEGER NOT NULL DEFAULT 0").await?;
    migrations::add_column(pool, "destinations", "updated_by", "TEXT").await
}

macro_rules! destination_select {
    () => {
        "SELECT id, name, kind, url, sealed_url, config, secret, signing_key, events, enabled, allow_private, last_status, last_error, last_delivery_at, dead_letters, delivered, created_at, updated_at FROM destinations"
    };
}

#[derive(Debug, Clone)]
pub struct DestinationRow {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub url: String,
    pub config: Value,
    pub secret: Option<String>,
    pub signing_key: Option<String>,
    pub events: Vec<String>,
    pub enabled: bool,
    pub allow_private: bool,
    pub last_status: Option<String>,
    pub last_error: Option<String>,
    pub last_delivery_at: Option<String>,
    pub dead_letters: i64,
    pub delivered: i64,
    pub url_sealed: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct DestinationPatch {
    pub name: Option<String>,
    pub url: Option<String>,
    pub url_sealed: Option<bool>,
    pub config: Option<Value>,
    pub secret: Option<Option<String>>,
    pub events: Option<Vec<String>>,
    pub enabled: Option<bool>,
    pub allow_private: Option<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct NewDestination {
    pub name: String,
    pub kind: String,
    pub url: String,
    pub config: Value,
    pub secret: Option<String>,
    pub signing_key: Option<String>,
    pub events: Vec<String>,
    pub allow_private: bool,
    pub url_sealed: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeliveryRow {
    pub id: String,
    pub destination_id: String,
    pub event: String,
    pub ok: bool,
    pub http_status: Option<i64>,
    pub attempts: i64,
    pub error: Option<String>,
    pub created_at: String,
}

impl Store {
    fn seal_opt(&self, value: Option<&str>) -> Result<Option<String>, StoreError> {
        match value.filter(|v| !v.is_empty()) {
            Some(plain) => Ok(Some(self.seal_secret(plain)?)),
            None => Ok(None),
        }
    }

    pub async fn create_destination(&self, new: &NewDestination) -> Result<DestinationRow, StoreError> {
        let id = Uuid::new_v4().to_string();
        let stamp = now();
        let events = serde_json::to_string(&new.events).map_err(|err| StoreError::Bad(err.to_string()))?;
        sqlx::query(
            "INSERT INTO destinations (id, name, kind, url, sealed_url, config, secret, signing_key, events, enabled, allow_private, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&new.name)
        .bind(&new.kind)
        .bind(if new.url_sealed { mask_url(&new.url) } else { new.url.clone() })
        .bind(if new.url_sealed { self.seal_opt(Some(new.url.as_str()))? } else { None })
        .bind(new.config.to_string())
        .bind(self.seal_opt(new.secret.as_deref())?)
        .bind(self.seal_opt(new.signing_key.as_deref())?)
        .bind(events)
        .bind(i64::from(new.allow_private))
        .bind(&stamp)
        .bind(&stamp)
        .execute(&self.pool)
        .await?;
        self.get_destination(&id).await?.ok_or(StoreError::NotFound)
    }

    pub async fn list_destinations(&self) -> Result<Vec<DestinationRow>, StoreError> {
        let rows = sqlx::query(concat!(destination_select!(), " ORDER BY created_at"))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(|row| self.destination_from_row(row)).collect()
    }

    pub async fn get_destination(&self, id: &str) -> Result<Option<DestinationRow>, StoreError> {
        let row = sqlx::query(concat!(destination_select!(), " WHERE id = ?"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| self.destination_from_row(&row)).transpose()
    }

    pub async fn update_destination(&self, id: &str, patch: &DestinationPatch) -> Result<DestinationRow, StoreError> {
        let current = self.get_destination(id).await?.ok_or(StoreError::NotFound)?;
        let url = patch.url.clone().unwrap_or_else(|| current.url.clone());
        let sealed = patch.url_sealed.unwrap_or(current.url_sealed);
        let secret = match &patch.secret {
            Some(next) => self.seal_opt(next.as_deref())?,
            None => self.seal_opt(current.secret.as_deref())?,
        };
        let events = serde_json::to_string(patch.events.as_ref().unwrap_or(&current.events)).map_err(|err| StoreError::Bad(err.to_string()))?;
        sqlx::query(
            "UPDATE destinations SET name = ?, url = ?, sealed_url = ?, config = ?, secret = ?, events = ?, enabled = ?, allow_private = ?, updated_at = ? WHERE id = ?",
        )
        .bind(patch.name.as_ref().unwrap_or(&current.name))
        .bind(if sealed { mask_url(&url) } else { url.clone() })
        .bind(if sealed { self.seal_opt(Some(url.as_str()))? } else { None })
        .bind(patch.config.as_ref().unwrap_or(&current.config).to_string())
        .bind(secret)
        .bind(events)
        .bind(i64::from(patch.enabled.unwrap_or(current.enabled)))
        .bind(i64::from(patch.allow_private.unwrap_or(current.allow_private)))
        .bind(now())
        .bind(id)
        .execute(&self.pool)
        .await?;
        self.get_destination(id).await?.ok_or(StoreError::NotFound)
    }

    pub async fn add_destination_counts(&self, id: &str, delivered: i64, dead_letters: i64) -> Result<(), StoreError> {
        sqlx::query("UPDATE destinations SET delivered = delivered + ?, dead_letters = dead_letters + ? WHERE id = ?")
            .bind(delivered.max(0))
            .bind(dead_letters.max(0))
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn remove_destination(&self, id: &str) -> Result<bool, StoreError> {
        Ok(sqlx::query("DELETE FROM destinations WHERE id = ?").bind(id).execute(&self.pool).await?.rows_affected() > 0)
    }

    pub async fn record_delivery(&self, destination_id: &str, event: &str, ok: bool, http_status: Option<i64>, attempts: i64, error: Option<&str>) -> Result<(), StoreError> {
        let stamp = now();
        let error = error.map(|e| e.chars().take(500).collect::<String>());
        sqlx::query(
            "INSERT INTO destination_deliveries (id, destination_id, event, ok, http_status, attempts, error, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(destination_id)
        .bind(event)
        .bind(i64::from(ok))
        .bind(http_status)
        .bind(attempts)
        .bind(&error)
        .bind(&stamp)
        .execute(&self.pool)
        .await?;
        sqlx::query("UPDATE destinations SET last_status = ?, last_error = ?, last_delivery_at = ? WHERE id = ?")
            .bind(if ok { "ok" } else { "failed" })
            .bind(&error)
            .bind(&stamp)
            .bind(destination_id)
            .execute(&self.pool)
            .await?;
        sqlx::query(
            "DELETE FROM destination_deliveries WHERE destination_id = ?1 AND id NOT IN (
               SELECT id FROM destination_deliveries WHERE destination_id = ?1 ORDER BY created_at DESC LIMIT 200)",
        )
        .bind(destination_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn list_deliveries(&self, destination_id: &str, limit: i64) -> Result<Vec<DeliveryRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, destination_id, event, ok, http_status, attempts, error, created_at FROM destination_deliveries
             WHERE destination_id = ? ORDER BY created_at DESC LIMIT ?",
        )
        .bind(destination_id)
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| DeliveryRow {
                id: row.get("id"),
                destination_id: row.get("destination_id"),
                event: row.get("event"),
                ok: row.get::<i64, _>("ok") != 0,
                http_status: row.get("http_status"),
                attempts: row.get("attempts"),
                error: row.get("error"),
                created_at: row.get("created_at"),
            })
            .collect())
    }

    fn destination_from_row(&self, row: &sqlx::sqlite::SqliteRow) -> Result<DestinationRow, StoreError> {
        let open = |value: Option<String>| -> Result<Option<String>, StoreError> {
            match value {
                Some(sealed) => Ok(Some(self.open_secret(&sealed)?)),
                None => Ok(None),
            }
        };
        let config: String = row.get("config");
        let events: String = row.get("events");
        let sealed_url = open(row.get("sealed_url"))?;
        let url_sealed = sealed_url.is_some();
        Ok(DestinationRow {
            id: row.get("id"),
            name: row.get("name"),
            kind: row.get("kind"),
            url: sealed_url.unwrap_or_else(|| row.get("url")),
            config: serde_json::from_str(&config).unwrap_or(Value::Object(Default::default())),
            secret: open(row.get("secret"))?,
            signing_key: open(row.get("signing_key"))?,
            events: serde_json::from_str(&events).unwrap_or_default(),
            enabled: row.get::<i64, _>("enabled") != 0,
            allow_private: row.get::<i64, _>("allow_private") != 0,
            last_status: row.get("last_status"),
            last_error: row.get("last_error"),
            last_delivery_at: row.get("last_delivery_at"),
            dead_letters: row.get("dead_letters"),
            delivered: row.get("delivered"),
            url_sealed,
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        })
    }
}

pub fn mask_url(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit('@').next().unwrap_or("");
    format!("{scheme}://{host}/…")
}
