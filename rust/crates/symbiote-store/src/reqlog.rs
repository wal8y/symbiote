use serde::Serialize;
use serde_json::Value;
use sqlx::{Row, SqlitePool};

use crate::db::{now, EventRow, Store, StoreError};
use crate::migrations;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS log_analyses (
  event_id TEXT PRIMARY KEY,
  status TEXT NOT NULL,
  analysis TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_log_analyses_created ON log_analyses(created_at)
"#;

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    migrations::apply(pool, SCHEMA).await
}

#[derive(Debug, Clone, Default)]
pub struct LogFilter {
    pub after_seq: i64,
    pub method: Option<String>,
    pub path: Option<String>,
    pub ip: Option<String>,
    pub status: Option<i64>,
    pub blocked: Option<bool>,
    pub min_risk: Option<i64>,
    pub ai_only: bool,
    pub ai_risk: Option<String>,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoggedRequest {
    pub seq: i64,
    pub event: EventRow,
    pub ai_status: Option<String>,
    pub analysis: Option<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RouteCount {
    pub method: String,
    pub path: String,
    pub first_seen: String,
    pub last_seen: String,
    pub requests: i64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct RouteTotals {
    pub total: i64,
    pub blocked: i64,
    pub high_risk: i64,
    pub unique_ips: i64,
    pub unique_paths: i64,
    pub methods: Vec<(String, i64)>,
    pub routes: i64,
}

fn blank(value: &Option<String>) -> Option<String> {
    value.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(str::to_string)
}

fn logged_from_row(row: &sqlx::sqlite::SqliteRow) -> LoggedRequest {
    let analysis: Option<String> = row.get("analysis");
    LoggedRequest {
        seq: row.get("seq"),
        event: EventRow {
            id: row.get("id"),
            service: row.get("service"),
            method: row.get("method"),
            path: row.get("path"),
            query: row.get("query"),
            status: row.get("status"),
            src_ip: row.get("src_ip"),
            user_agent: row.get("user_agent"),
            body_hash: row.get("body_hash"),
            rule: row.get("rule"),
            risk_score: row.get("risk_score"),
            blocked: row.get::<i64, _>("blocked") != 0,
            failure: row.get::<i64, _>("failure") != 0,
            mark: row.get("mark"),
            occurred_at: row.get("occurred_at"),
        },
        ai_status: row.get("ai_status"),
        analysis: analysis.and_then(|text| serde_json::from_str(&text).ok()),
    }
}

impl Store {
    pub async fn request_log(&self, filter: &LogFilter) -> Result<(Vec<LoggedRequest>, i64), StoreError> {
        let method = blank(&filter.method).map(|m| m.to_ascii_uppercase());
        let path = blank(&filter.path);
        let ip = blank(&filter.ip);
        let risk = blank(&filter.ai_risk);
        let blocked = filter.blocked.map(i64::from);
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM events e LEFT JOIN log_analyses a ON a.event_id = e.id
             WHERE e.rowid > ?1
               AND (?2 IS NULL OR e.method = ?2)
               AND (?3 IS NULL OR instr(e.path, ?3) > 0)
               AND (?4 IS NULL OR e.src_ip = ?4)
               AND (?5 IS NULL OR e.status = ?5)
               AND (?6 IS NULL OR e.blocked = ?6)
               AND (?7 IS NULL OR e.risk_score >= ?7)
               AND (?8 = 0 OR a.status = 'complete')
               AND (?9 IS NULL OR json_extract(a.analysis, '$.riskLevel') = ?9)",
        )
        .bind(filter.after_seq)
        .bind(&method)
        .bind(&path)
        .bind(&ip)
        .bind(filter.status)
        .bind(blocked)
        .bind(filter.min_risk)
        .bind(i64::from(filter.ai_only))
        .bind(&risk)
        .fetch_one(&self.pool)
        .await?;
        let rows = sqlx::query(
            "SELECT e.rowid AS seq, e.id, e.service, e.method, e.path, e.query, e.status, e.src_ip, e.user_agent, e.body_hash, e.rule,
                    e.risk_score, e.blocked, e.failure, e.mark, e.occurred_at, a.status AS ai_status, a.analysis
             FROM events e LEFT JOIN log_analyses a ON a.event_id = e.id
             WHERE e.rowid > ?1
               AND (?2 IS NULL OR e.method = ?2)
               AND (?3 IS NULL OR instr(e.path, ?3) > 0)
               AND (?4 IS NULL OR e.src_ip = ?4)
               AND (?5 IS NULL OR e.status = ?5)
               AND (?6 IS NULL OR e.blocked = ?6)
               AND (?7 IS NULL OR e.risk_score >= ?7)
               AND (?8 = 0 OR a.status = 'complete')
               AND (?9 IS NULL OR json_extract(a.analysis, '$.riskLevel') = ?9)
             ORDER BY e.rowid DESC LIMIT ?10 OFFSET ?11",
        )
        .bind(filter.after_seq)
        .bind(&method)
        .bind(&path)
        .bind(&ip)
        .bind(filter.status)
        .bind(blocked)
        .bind(filter.min_risk)
        .bind(i64::from(filter.ai_only))
        .bind(&risk)
        .bind(filter.limit.clamp(1, 1000))
        .bind(filter.offset.clamp(0, 100_000))
        .fetch_all(&self.pool)
        .await?;
        Ok((rows.iter().map(logged_from_row).collect(), total))
    }

    pub async fn request_log_entry(&self, id: &str) -> Result<Option<LoggedRequest>, StoreError> {
        let row = sqlx::query(
            "SELECT e.rowid AS seq, e.id, e.service, e.method, e.path, e.query, e.status, e.src_ip, e.user_agent, e.body_hash, e.rule,
                    e.risk_score, e.blocked, e.failure, e.mark, e.occurred_at, a.status AS ai_status, a.analysis
             FROM events e LEFT JOIN log_analyses a ON a.event_id = e.id WHERE e.id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(logged_from_row))
    }

    pub async fn request_log_after(&self, after_seq: i64, limit: i64) -> Result<Vec<LoggedRequest>, StoreError> {
        let rows = sqlx::query(
            "SELECT e.rowid AS seq, e.id, e.service, e.method, e.path, e.query, e.status, e.src_ip, e.user_agent, e.body_hash, e.rule,
                    e.risk_score, e.blocked, e.failure, e.mark, e.occurred_at, a.status AS ai_status, a.analysis
             FROM events e LEFT JOIN log_analyses a ON a.event_id = e.id
             WHERE e.rowid > ? ORDER BY e.rowid ASC LIMIT ?",
        )
        .bind(after_seq)
        .bind(limit.clamp(1, 500))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(logged_from_row).collect())
    }

    pub async fn request_log_head(&self) -> Result<i64, StoreError> {
        Ok(sqlx::query_scalar::<_, Option<i64>>("SELECT MAX(rowid) FROM events").fetch_one(&self.pool).await?.unwrap_or(0))
    }

    pub async fn set_log_analysis(&self, event_id: &str, status: &str, analysis: &Value) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO log_analyses (event_id, status, analysis, created_at) VALUES (?, ?, ?, ?)
             ON CONFLICT(event_id) DO UPDATE SET status = excluded.status, analysis = excluded.analysis, created_at = excluded.created_at",
        )
        .bind(event_id)
        .bind(status)
        .bind(analysis.to_string())
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn clear_log_analyses(&self) -> Result<u64, StoreError> {
        Ok(sqlx::query("DELETE FROM log_analyses").execute(&self.pool).await?.rows_affected())
    }

    pub async fn prune_log_analyses(&self) -> Result<u64, StoreError> {
        Ok(sqlx::query("DELETE FROM log_analyses WHERE event_id NOT IN (SELECT id FROM events)")
            .execute(&self.pool)
            .await?
            .rows_affected())
    }

    pub async fn route_totals(&self, after_seq: i64) -> Result<RouteTotals, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS total, COALESCE(SUM(blocked), 0) AS blocked, COALESCE(SUM(risk_score >= 70), 0) AS high_risk,
                    COUNT(DISTINCT src_ip) AS ips, COUNT(DISTINCT path) AS paths, COUNT(DISTINCT method || ' ' || path) AS routes
             FROM events WHERE rowid > ?",
        )
        .bind(after_seq)
        .fetch_one(&self.pool)
        .await?;
        let methods = sqlx::query("SELECT method, COUNT(*) AS n FROM events WHERE rowid > ? GROUP BY method ORDER BY n DESC LIMIT 20")
            .bind(after_seq)
            .fetch_all(&self.pool)
            .await?;
        Ok(RouteTotals {
            total: row.get("total"),
            blocked: row.get("blocked"),
            high_risk: row.get("high_risk"),
            unique_ips: row.get("ips"),
            unique_paths: row.get("paths"),
            routes: row.get("routes"),
            methods: methods.iter().map(|m| (m.get("method"), m.get("n"))).collect(),
        })
    }

    pub async fn route_counts(&self, after_seq: i64, limit: i64) -> Result<Vec<RouteCount>, StoreError> {
        let rows = sqlx::query(
            "SELECT method, path, MIN(occurred_at) AS first_seen, MAX(occurred_at) AS last_seen, COUNT(*) AS requests
             FROM events WHERE rowid > ? GROUP BY method, path ORDER BY requests DESC, last_seen DESC LIMIT ?",
        )
        .bind(after_seq)
        .bind(limit.clamp(1, 2000))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| RouteCount {
                method: row.get("method"),
                path: row.get("path"),
                first_seen: row.get("first_seen"),
                last_seen: row.get("last_seen"),
                requests: row.get("requests"),
            })
            .collect())
    }
}
