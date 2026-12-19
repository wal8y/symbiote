use serde::Serialize;
use serde_json::Value;
use sqlx::{Row, SqlitePool};

use crate::db::{now, Store, StoreError};
use crate::migrations;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS data_sources (
  id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  kind TEXT NOT NULL,
  config TEXT NOT NULL DEFAULT '{}',
  secret TEXT,
  scan TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS source_jobs (
  job_id TEXT PRIMARY KEY,
  source_id TEXT NOT NULL REFERENCES data_sources(id) ON DELETE CASCADE,
  table_name TEXT NOT NULL,
  mapping TEXT NOT NULL DEFAULT '{}',
  poll_ms INTEGER NOT NULL,
  batch_size INTEGER NOT NULL,
  paused INTEGER NOT NULL DEFAULT 0,
  cursor TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_source_jobs_source ON source_jobs(source_id)
"#;

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    migrations::apply(pool, SCHEMA).await
}

#[derive(Debug, Clone)]
pub struct DataSourceRow {
    pub id: String,
    pub label: String,
    pub kind: String,
    pub config: Value,
    pub secret: Option<String>,
    pub scan: Option<Value>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceJobRow {
    pub job_id: String,
    pub source_id: String,
    pub table_name: String,
    pub mapping: Value,
    pub poll_ms: i64,
    pub batch_size: i64,
    pub paused: bool,
    pub cursor: Option<String>,
    pub created_at: String,
}

fn parse(text: Option<String>) -> Option<Value> {
    text.and_then(|text| serde_json::from_str(&text).ok())
}

impl Store {
    pub async fn upsert_data_source(&self, id: &str, label: &str, kind: &str, config: &Value, secret: Option<&str>) -> Result<(), StoreError> {
        let sealed = match secret.filter(|s| !s.is_empty()) {
            Some(plain) => Some(self.seal_secret(plain)?),
            None => None,
        };
        let stamp = now();
        sqlx::query(
            "INSERT INTO data_sources (id, label, kind, config, secret, scan, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, NULL, ?, ?)
             ON CONFLICT(id) DO UPDATE SET label = excluded.label, kind = excluded.kind, config = excluded.config,
               secret = excluded.secret, updated_at = excluded.updated_at",
        )
        .bind(id)
        .bind(label)
        .bind(kind)
        .bind(config.to_string())
        .bind(sealed)
        .bind(&stamp)
        .bind(&stamp)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_data_source_scan(&self, id: &str, scan: &Value) -> Result<(), StoreError> {
        sqlx::query("UPDATE data_sources SET scan = ?, updated_at = ? WHERE id = ?")
            .bind(scan.to_string())
            .bind(now())
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn list_data_sources(&self) -> Result<Vec<DataSourceRow>, StoreError> {
        let rows = sqlx::query("SELECT id, label, kind, config, secret, scan, created_at, updated_at FROM data_sources ORDER BY created_at")
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(|row| self.source_from_row(row)).collect()
    }

    pub async fn get_data_source(&self, id: &str) -> Result<Option<DataSourceRow>, StoreError> {
        let row = sqlx::query("SELECT id, label, kind, config, secret, scan, created_at, updated_at FROM data_sources WHERE id = ?")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| self.source_from_row(&row)).transpose()
    }

    pub async fn remove_data_source(&self, id: &str) -> Result<bool, StoreError> {
        sqlx::query("DELETE FROM source_jobs WHERE source_id = ?").bind(id).execute(&self.pool).await?;
        Ok(sqlx::query("DELETE FROM data_sources WHERE id = ?").bind(id).execute(&self.pool).await?.rows_affected() > 0)
    }

    fn source_from_row(&self, row: &sqlx::sqlite::SqliteRow) -> Result<DataSourceRow, StoreError> {
        let sealed: Option<String> = row.get("secret");
        let secret = match sealed {
            Some(sealed) => Some(self.open_secret(&sealed)?),
            None => None,
        };
        Ok(DataSourceRow {
            id: row.get("id"),
            label: row.get("label"),
            kind: row.get("kind"),
            config: parse(row.get("config")).unwrap_or(Value::Null),
            secret,
            scan: parse(row.get("scan")),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        })
    }

    pub async fn upsert_source_job(&self, job: &SourceJobRow) -> Result<(), StoreError> {
        let stamp = now();
        sqlx::query(
            "INSERT INTO source_jobs (job_id, source_id, table_name, mapping, poll_ms, batch_size, paused, cursor, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(job_id) DO UPDATE SET mapping = excluded.mapping, poll_ms = excluded.poll_ms,
               batch_size = excluded.batch_size, paused = excluded.paused, cursor = excluded.cursor, updated_at = excluded.updated_at",
        )
        .bind(&job.job_id)
        .bind(&job.source_id)
        .bind(&job.table_name)
        .bind(job.mapping.to_string())
        .bind(job.poll_ms)
        .bind(job.batch_size)
        .bind(i64::from(job.paused))
        .bind(&job.cursor)
        .bind(&stamp)
        .bind(&stamp)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_source_job_state(&self, job_id: &str, paused: bool, cursor: Option<&str>) -> Result<(), StoreError> {
        sqlx::query("UPDATE source_jobs SET paused = ?, cursor = COALESCE(?, cursor), updated_at = ? WHERE job_id = ?")
            .bind(i64::from(paused))
            .bind(cursor)
            .bind(now())
            .bind(job_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_source_job_mapping(&self, job_id: &str, mapping: &Value) -> Result<bool, StoreError> {
        Ok(sqlx::query("UPDATE source_jobs SET mapping = ?, updated_at = ? WHERE job_id = ?")
            .bind(mapping.to_string())
            .bind(now())
            .bind(job_id)
            .execute(&self.pool)
            .await?
            .rows_affected()
            > 0)
    }

    pub async fn list_source_jobs(&self) -> Result<Vec<SourceJobRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT job_id, source_id, table_name, mapping, poll_ms, batch_size, paused, cursor, created_at FROM source_jobs ORDER BY created_at",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| SourceJobRow {
                job_id: row.get("job_id"),
                source_id: row.get("source_id"),
                table_name: row.get("table_name"),
                mapping: parse(row.get("mapping")).unwrap_or(Value::Null),
                poll_ms: row.get("poll_ms"),
                batch_size: row.get("batch_size"),
                paused: row.get::<i64, _>("paused") != 0,
                cursor: row.get("cursor"),
                created_at: row.get("created_at"),
            })
            .collect())
    }

    pub async fn remove_source_job(&self, job_id: &str) -> Result<bool, StoreError> {
        Ok(sqlx::query("DELETE FROM source_jobs WHERE job_id = ?").bind(job_id).execute(&self.pool).await?.rows_affected() > 0)
    }
}
