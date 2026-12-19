use serde::Serialize;
use serde_json::Value;
use sqlx::{Row, SqlitePool};

use crate::db::{now, Store, StoreError};
use crate::migrations;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS sigma_rules (
  id TEXT PRIMARY KEY,
  sigma_id TEXT,
  title TEXT NOT NULL,
  level TEXT NOT NULL DEFAULT 'medium',
  status TEXT,
  origin TEXT NOT NULL,
  logsource TEXT NOT NULL DEFAULT '',
  yaml TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  action TEXT NOT NULL DEFAULT 'alert',
  tags TEXT NOT NULL DEFAULT '[]',
  problem TEXT,
  hits INTEGER NOT NULL DEFAULT 0,
  last_hit_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sigma_origin ON sigma_rules(origin);
CREATE TABLE IF NOT EXISTS ioc_feeds (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  name TEXT NOT NULL,
  url TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  action TEXT NOT NULL DEFAULT 'alert',
  interval_secs INTEGER NOT NULL DEFAULT 3600,
  config TEXT NOT NULL DEFAULT '{}',
  secret TEXT,
  allow_private INTEGER NOT NULL DEFAULT 0,
  etag TEXT,
  last_modified TEXT,
  cursor TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  last_run_at TEXT,
  last_ok_at TEXT,
  last_error TEXT,
  ioc_count INTEGER NOT NULL DEFAULT 0,
  fetched_bytes INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS iocs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  value TEXT NOT NULL,
  feed_id TEXT NOT NULL,
  source TEXT NOT NULL,
  confidence INTEGER NOT NULL DEFAULT 50,
  tags TEXT NOT NULL DEFAULT '',
  description TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  expires_at TEXT,
  UNIQUE(kind, value, feed_id)
);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs(value);
CREATE INDEX IF NOT EXISTS idx_iocs_feed ON iocs(feed_id);
CREATE INDEX IF NOT EXISTS idx_iocs_expires ON iocs(expires_at)
"#;

pub const MANUAL_FEED: &str = "manual";

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    migrations::apply(pool, SCHEMA).await?;
    let stamp = now();
    sqlx::query(
        "INSERT OR IGNORE INTO ioc_feeds (id, kind, name, url, enabled, action, interval_secs, status, created_at, updated_at)
         VALUES ('manual', 'manual', 'Manual indicators', '', 1, 'block', 0, 'ok', ?, ?)",
    )
    .bind(&stamp)
    .bind(&stamp)
    .execute(pool)
    .await?;
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SigmaRuleRow {
    pub id: String,
    pub sigma_id: Option<String>,
    pub title: String,
    pub level: String,
    pub status: Option<String>,
    pub origin: String,
    pub logsource: String,
    pub yaml: String,
    pub enabled: bool,
    pub action: String,
    pub tags: Vec<String>,
    pub problem: Option<String>,
    pub hits: i64,
    pub last_hit_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct SigmaRuleSave {
    pub id: String,
    pub sigma_id: Option<String>,
    pub title: String,
    pub level: String,
    pub status: Option<String>,
    pub origin: String,
    pub logsource: String,
    pub yaml: String,
    pub enabled: bool,
    pub action: String,
    pub tags: Vec<String>,
    pub problem: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FeedRow {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub action: String,
    pub interval_secs: i64,
    pub config: Value,
    #[serde(skip)]
    pub secret: Option<String>,
    pub has_secret: bool,
    pub allow_private: bool,
    #[serde(skip)]
    pub etag: Option<String>,
    #[serde(skip)]
    pub last_modified: Option<String>,
    pub cursor: Option<String>,
    pub status: String,
    pub last_run_at: Option<String>,
    pub last_ok_at: Option<String>,
    pub last_error: Option<String>,
    pub ioc_count: i64,
    pub fetched_bytes: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct FeedSave {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub action: String,
    pub interval_secs: i64,
    pub config: Value,
    pub secret: Option<Option<String>>,
    pub allow_private: bool,
}

#[derive(Debug, Clone, Default)]
pub struct FeedRun {
    pub status: String,
    pub error: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub cursor: Option<String>,
    pub fetched_bytes: i64,
    pub ok: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewIoc {
    pub kind: String,
    pub value: String,
    pub source: String,
    pub confidence: i64,
    pub tags: String,
    pub description: Option<String>,
    pub first_seen: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IocRow {
    pub id: i64,
    pub kind: String,
    pub value: String,
    pub feed_id: String,
    pub source: String,
    pub confidence: i64,
    pub tags: String,
    pub description: Option<String>,
    pub first_seen: String,
    pub last_seen: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct IocQuery {
    pub q: Option<String>,
    pub kind: Option<String>,
    pub feed_id: Option<String>,
    pub include_expired: bool,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplayEvent {
    pub id: String,
    pub service: String,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub status: Option<i64>,
    pub src_ip: Option<String>,
    pub user_agent: Option<String>,
    pub occurred_at: String,
    pub detail: Option<String>,
}

fn sigma_from_row(row: &sqlx::sqlite::SqliteRow) -> SigmaRuleRow {
    let tags: String = row.get("tags");
    SigmaRuleRow {
        id: row.get("id"),
        sigma_id: row.get("sigma_id"),
        title: row.get("title"),
        level: row.get("level"),
        status: row.get("status"),
        origin: row.get("origin"),
        logsource: row.get("logsource"),
        yaml: row.get("yaml"),
        enabled: row.get::<i64, _>("enabled") != 0,
        action: row.get("action"),
        tags: serde_json::from_str(&tags).unwrap_or_default(),
        problem: row.get("problem"),
        hits: row.get("hits"),
        last_hit_at: row.get("last_hit_at"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn feed_from_row(row: &sqlx::sqlite::SqliteRow) -> FeedRow {
    let config: String = row.get("config");
    let secret: Option<String> = row.get("secret");
    FeedRow {
        id: row.get("id"),
        kind: row.get("kind"),
        name: row.get("name"),
        url: row.get("url"),
        enabled: row.get::<i64, _>("enabled") != 0,
        action: row.get("action"),
        interval_secs: row.get("interval_secs"),
        config: serde_json::from_str(&config).unwrap_or(Value::Object(Default::default())),
        has_secret: secret.is_some(),
        secret,
        allow_private: row.get::<i64, _>("allow_private") != 0,
        etag: row.get("etag"),
        last_modified: row.get("last_modified"),
        cursor: row.get("cursor"),
        status: row.get("status"),
        last_run_at: row.get("last_run_at"),
        last_ok_at: row.get("last_ok_at"),
        last_error: row.get("last_error"),
        ioc_count: row.get("ioc_count"),
        fetched_bytes: row.get("fetched_bytes"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn ioc_from_row(row: &sqlx::sqlite::SqliteRow) -> IocRow {
    IocRow {
        id: row.get("id"),
        kind: row.get("kind"),
        value: row.get("value"),
        feed_id: row.get("feed_id"),
        source: row.get("source"),
        confidence: row.get("confidence"),
        tags: row.get("tags"),
        description: row.get("description"),
        first_seen: row.get("first_seen"),
        last_seen: row.get("last_seen"),
        expires_at: row.get("expires_at"),
    }
}

macro_rules! sigma_cols {
    () => {
        "id, sigma_id, title, level, status, origin, logsource, yaml, enabled, action, tags, problem, hits, last_hit_at, created_at, updated_at"
    };
}
macro_rules! feed_cols {
    () => {
        "id, kind, name, url, enabled, action, interval_secs, config, secret, allow_private, etag, last_modified, cursor, status, last_run_at, last_ok_at, last_error, ioc_count, fetched_bytes, created_at, updated_at"
    };
}
macro_rules! ioc_cols {
    () => {
        "id, kind, value, feed_id, source, confidence, tags, description, first_seen, last_seen, expires_at"
    };
}

macro_rules! ioc_filter {
    () => {
        " WHERE (?1 IS NULL OR value LIKE ?1 ESCAPE '\\' OR source LIKE ?1 ESCAPE '\\' OR tags LIKE ?1 ESCAPE '\\') AND (?2 IS NULL OR kind = ?2) AND (?3 IS NULL OR feed_id = ?3) AND (?4 OR expires_at IS NULL OR expires_at > ?5)"
    };
}

fn clip(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

impl Store {
    pub async fn list_sigma_rules(&self) -> Result<Vec<SigmaRuleRow>, StoreError> {
        let rows = sqlx::query(concat!("SELECT ", sigma_cols!(), " FROM sigma_rules ORDER BY origin, title"))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(sigma_from_row).collect())
    }

    pub async fn get_sigma_rule(&self, id: &str) -> Result<Option<SigmaRuleRow>, StoreError> {
        let row = sqlx::query(concat!("SELECT ", sigma_cols!(), " FROM sigma_rules WHERE id = ?"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(sigma_from_row))
    }

    pub async fn save_sigma_rule(&self, rule: &SigmaRuleSave, keep_state: bool) -> Result<SigmaRuleRow, StoreError> {
        let stamp = now();
        let tags = serde_json::to_string(&rule.tags).unwrap_or_else(|_| "[]".into());
        let sql = if keep_state {
            "INSERT INTO sigma_rules (id, sigma_id, title, level, status, origin, logsource, yaml, enabled, action, tags, problem, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET sigma_id = excluded.sigma_id, title = excluded.title, level = excluded.level, status = excluded.status,
               origin = excluded.origin, logsource = excluded.logsource, yaml = excluded.yaml, tags = excluded.tags, problem = excluded.problem,
               updated_at = CASE WHEN sigma_rules.yaml = excluded.yaml THEN sigma_rules.updated_at ELSE excluded.updated_at END"
        } else {
            "INSERT INTO sigma_rules (id, sigma_id, title, level, status, origin, logsource, yaml, enabled, action, tags, problem, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET sigma_id = excluded.sigma_id, title = excluded.title, level = excluded.level, status = excluded.status,
               origin = excluded.origin, logsource = excluded.logsource, yaml = excluded.yaml, enabled = excluded.enabled, action = excluded.action,
               tags = excluded.tags, problem = excluded.problem, updated_at = excluded.updated_at"
        };
        sqlx::query(sql)
            .bind(&rule.id)
            .bind(&rule.sigma_id)
            .bind(clip(&rule.title, 256))
            .bind(&rule.level)
            .bind(&rule.status)
            .bind(&rule.origin)
            .bind(clip(&rule.logsource, 200))
            .bind(&rule.yaml)
            .bind(i64::from(rule.enabled))
            .bind(&rule.action)
            .bind(tags)
            .bind(rule.problem.as_deref().map(|p| clip(p, 2000)))
            .bind(&stamp)
            .bind(&stamp)
            .execute(&self.pool)
            .await?;
        self.get_sigma_rule(&rule.id).await?.ok_or(StoreError::NotFound)
    }

    pub async fn set_sigma_rule_state(&self, id: &str, enabled: Option<bool>, action: Option<&str>) -> Result<SigmaRuleRow, StoreError> {
        let current = self.get_sigma_rule(id).await?.ok_or(StoreError::NotFound)?;
        sqlx::query("UPDATE sigma_rules SET enabled = ?, action = ?, updated_at = ? WHERE id = ?")
            .bind(i64::from(enabled.unwrap_or(current.enabled)))
            .bind(action.unwrap_or(&current.action))
            .bind(now())
            .bind(id)
            .execute(&self.pool)
            .await?;
        self.get_sigma_rule(id).await?.ok_or(StoreError::NotFound)
    }

    pub async fn delete_sigma_rule(&self, id: &str) -> Result<bool, StoreError> {
        let done = sqlx::query("DELETE FROM sigma_rules WHERE id = ?").bind(id).execute(&self.pool).await?;
        Ok(done.rows_affected() > 0)
    }

    pub async fn delete_sigma_origin(&self, origin: &str) -> Result<u64, StoreError> {
        let done = sqlx::query("DELETE FROM sigma_rules WHERE origin = ?").bind(origin).execute(&self.pool).await?;
        Ok(done.rows_affected())
    }

    pub async fn record_sigma_hit(&self, id: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE sigma_rules SET hits = hits + 1, last_hit_at = ? WHERE id = ?").bind(now()).bind(id).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn replay_events(&self, since: &str, limit: i64) -> Result<Vec<ReplayEvent>, StoreError> {
        let rows = sqlx::query(
            "SELECT e.id, e.service, e.method, e.path, e.query, e.status, e.src_ip, e.user_agent, e.occurred_at, d.detail
             FROM events e LEFT JOIN request_details d ON d.event_id = e.id
             WHERE e.occurred_at >= ? ORDER BY e.occurred_at DESC LIMIT ?",
        )
        .bind(since)
        .bind(limit.clamp(1, 50_000))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| ReplayEvent {
                id: row.get("id"),
                service: row.get("service"),
                method: row.get("method"),
                path: row.get("path"),
                query: row.get("query"),
                status: row.get("status"),
                src_ip: row.get("src_ip"),
                user_agent: row.get("user_agent"),
                occurred_at: row.get("occurred_at"),
                detail: row.get("detail"),
            })
            .collect())
    }

    pub async fn list_feeds(&self) -> Result<Vec<FeedRow>, StoreError> {
        let rows = sqlx::query(concat!("SELECT ", feed_cols!(), " FROM ioc_feeds ORDER BY CASE WHEN id = 'manual' THEN 0 ELSE 1 END, created_at"))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(feed_from_row).collect())
    }

    pub async fn get_feed(&self, id: &str) -> Result<Option<FeedRow>, StoreError> {
        let row = sqlx::query(concat!("SELECT ", feed_cols!(), " FROM ioc_feeds WHERE id = ?"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.as_ref().map(feed_from_row))
    }

    pub async fn save_feed(&self, feed: &FeedSave) -> Result<FeedRow, StoreError> {
        let stamp = now();
        let existing = self.get_feed(&feed.id).await?;
        let secret = match &feed.secret {
            None => existing.as_ref().and_then(|f| f.secret.clone()),
            Some(None) => None,
            Some(Some(plain)) => Some(self.seal_secret(plain)?),
        };
        let reset = existing.as_ref().is_some_and(|f| f.url != feed.url || f.kind != feed.kind || f.config != feed.config);
        sqlx::query(
            "INSERT INTO ioc_feeds (id, kind, name, url, enabled, action, interval_secs, config, secret, allow_private, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET kind = excluded.kind, name = excluded.name, url = excluded.url, enabled = excluded.enabled,
               action = excluded.action, interval_secs = excluded.interval_secs, config = excluded.config, secret = excluded.secret,
               allow_private = excluded.allow_private, updated_at = excluded.updated_at",
        )
        .bind(&feed.id)
        .bind(&feed.kind)
        .bind(clip(&feed.name, 120))
        .bind(clip(&feed.url, 2000))
        .bind(i64::from(feed.enabled))
        .bind(&feed.action)
        .bind(feed.interval_secs)
        .bind(feed.config.to_string())
        .bind(secret)
        .bind(i64::from(feed.allow_private))
        .bind(&stamp)
        .bind(&stamp)
        .execute(&self.pool)
        .await?;
        if reset {
            sqlx::query("UPDATE ioc_feeds SET etag = NULL, last_modified = NULL, cursor = NULL WHERE id = ?").bind(&feed.id).execute(&self.pool).await?;
        }
        self.get_feed(&feed.id).await?.ok_or(StoreError::NotFound)
    }

    pub fn feed_secret(&self, feed: &FeedRow) -> Option<String> {
        feed.secret.as_deref().and_then(|s| self.open_secret(s).ok())
    }

    pub async fn delete_feed(&self, id: &str) -> Result<bool, StoreError> {
        if id == MANUAL_FEED {
            return Err(StoreError::Bad("the manual feed cannot be removed".into()));
        }
        sqlx::query("DELETE FROM iocs WHERE feed_id = ?").bind(id).execute(&self.pool).await?;
        let done = sqlx::query("DELETE FROM ioc_feeds WHERE id = ?").bind(id).execute(&self.pool).await?;
        Ok(done.rows_affected() > 0)
    }

    pub async fn finish_feed_run(&self, id: &str, run: &FeedRun) -> Result<(), StoreError> {
        let stamp = now();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM iocs WHERE feed_id = ?").bind(id).fetch_one(&self.pool).await?;
        sqlx::query(
            "UPDATE ioc_feeds SET status = ?, last_error = ?, last_run_at = ?,
               last_ok_at = CASE WHEN ? THEN ? ELSE last_ok_at END,
               etag = CASE WHEN ? THEN ? ELSE etag END,
               last_modified = CASE WHEN ? THEN ? ELSE last_modified END,
               cursor = CASE WHEN ? THEN ? ELSE cursor END,
               fetched_bytes = ?, ioc_count = ? WHERE id = ?",
        )
        .bind(&run.status)
        .bind(run.error.as_deref().map(|e| clip(e, 1000)))
        .bind(&stamp)
        .bind(run.ok)
        .bind(&stamp)
        .bind(run.ok)
        .bind(&run.etag)
        .bind(run.ok)
        .bind(&run.last_modified)
        .bind(run.ok && run.cursor.is_some())
        .bind(&run.cursor)
        .bind(run.fetched_bytes)
        .bind(count)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_feed_status(&self, id: &str, status: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE ioc_feeds SET status = ? WHERE id = ?").bind(status).bind(id).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn upsert_iocs(&self, feed_id: &str, iocs: &[NewIoc], prune_before: Option<&str>) -> Result<u64, StoreError> {
        let stamp = now();
        let mut tx = self.pool.begin().await?;
        let mut written = 0u64;
        for ioc in iocs {
            let done = sqlx::query(
                "INSERT INTO iocs (kind, value, feed_id, source, confidence, tags, description, first_seen, last_seen, expires_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                 ON CONFLICT(kind, value, feed_id) DO UPDATE SET source = excluded.source, confidence = excluded.confidence,
                   tags = excluded.tags, description = COALESCE(excluded.description, iocs.description), last_seen = excluded.last_seen,
                   expires_at = excluded.expires_at",
            )
            .bind(&ioc.kind)
            .bind(clip(&ioc.value, 2048))
            .bind(feed_id)
            .bind(clip(&ioc.source, 120))
            .bind(ioc.confidence.clamp(0, 100))
            .bind(clip(&ioc.tags, 500))
            .bind(ioc.description.as_deref().map(|d| clip(d, 1000)))
            .bind(ioc.first_seen.as_deref().unwrap_or(&stamp))
            .bind(&stamp)
            .bind(&ioc.expires_at)
            .execute(&mut *tx)
            .await?;
            written += done.rows_affected();
        }
        if let Some(before) = prune_before {
            sqlx::query("DELETE FROM iocs WHERE feed_id = ? AND last_seen < ?").bind(feed_id).bind(before).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(written)
    }

    pub async fn active_iocs(&self, limit: i64) -> Result<Vec<IocRow>, StoreError> {
        let rows = sqlx::query(concat!("SELECT ", ioc_cols!(), " FROM iocs WHERE (expires_at IS NULL OR expires_at > ?) AND feed_id IN (SELECT id FROM ioc_feeds WHERE enabled = 1) LIMIT ?"))
        .bind(now())
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(ioc_from_row).collect())
    }

    pub async fn search_iocs(&self, query: &IocQuery) -> Result<(Vec<IocRow>, i64), StoreError> {
        let pattern = query.q.as_deref().filter(|q| !q.trim().is_empty()).map(|q| crate::soc::like_pattern(&q.trim().to_lowercase()));
        let stamp = now();
        let total: i64 = sqlx::query_scalar(concat!("SELECT COUNT(*) FROM iocs ", ioc_filter!()))
            .bind(&pattern)
            .bind(&query.kind)
            .bind(&query.feed_id)
            .bind(query.include_expired)
            .bind(&stamp)
            .fetch_one(&self.pool)
            .await?;
        let rows = sqlx::query(concat!("SELECT ", ioc_cols!(), " FROM iocs ", ioc_filter!(), " ORDER BY last_seen DESC, id DESC LIMIT ?6 OFFSET ?7"))
            .bind(&pattern)
            .bind(&query.kind)
            .bind(&query.feed_id)
            .bind(query.include_expired)
            .bind(&stamp)
            .bind(query.limit.clamp(1, 500))
            .bind(query.offset.max(0))
            .fetch_all(&self.pool)
            .await?;
        Ok((rows.iter().map(ioc_from_row).collect(), total))
    }

    pub async fn iocs_by_value(&self, values: &[String]) -> Result<Vec<IocRow>, StoreError> {
        let stamp = now();
        let mut out = Vec::new();
        for value in values.iter().take(64) {
            let rows = sqlx::query(concat!("SELECT ", ioc_cols!(), " FROM iocs WHERE value = ? AND (expires_at IS NULL OR expires_at > ?) LIMIT 50"))
                .bind(value)
                .bind(&stamp)
                .fetch_all(&self.pool)
                .await?;
            out.extend(rows.iter().map(ioc_from_row));
        }
        Ok(out)
    }

    pub async fn iocs_of_kind(&self, kind: &str, limit: i64) -> Result<Vec<IocRow>, StoreError> {
        let rows = sqlx::query(concat!("SELECT ", ioc_cols!(), " FROM iocs WHERE kind = ? AND (expires_at IS NULL OR expires_at > ?) LIMIT ?"))
            .bind(kind)
            .bind(now())
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(ioc_from_row).collect())
    }

    pub async fn expire_ioc(&self, id: i64) -> Result<bool, StoreError> {
        let done = sqlx::query("UPDATE iocs SET expires_at = ? WHERE id = ?").bind(now()).bind(id).execute(&self.pool).await?;
        Ok(done.rows_affected() > 0)
    }

    pub async fn purge_expired_iocs(&self, older_than: &str) -> Result<u64, StoreError> {
        let done = sqlx::query("DELETE FROM iocs WHERE expires_at IS NOT NULL AND expires_at < ?").bind(older_than).execute(&self.pool).await?;
        Ok(done.rows_affected())
    }

    pub async fn ioc_counts(&self) -> Result<Vec<(String, String, i64)>, StoreError> {
        let rows = sqlx::query("SELECT feed_id, kind, COUNT(*) AS n FROM iocs WHERE expires_at IS NULL OR expires_at > ? GROUP BY feed_id, kind")
            .bind(now())
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(|r| (r.get("feed_id"), r.get("kind"), r.get("n"))).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sigma_feeds_and_iocs_round_trip() {
        let dir = std::env::temp_dir().join(format!("symbiote-det-{}", uuid::Uuid::new_v4()));
        let store = Store::open(&dir).await.unwrap();
        let rule = SigmaRuleSave { id: "r1".into(), title: "T".into(), level: "high".into(), origin: "custom".into(), yaml: "x".into(), enabled: true, action: "alert".into(), ..Default::default() };
        store.save_sigma_rule(&rule, false).await.unwrap();
        let row = store.set_sigma_rule_state("r1", Some(false), Some("block")).await.unwrap();
        assert!(!row.enabled && row.action == "block");
        let kept = store.save_sigma_rule(&SigmaRuleSave { title: "T2".into(), ..rule.clone() }, true).await.unwrap();
        assert!(!kept.enabled && kept.action == "block" && kept.title == "T2");
        assert_eq!(store.list_feeds().await.unwrap()[0].id, "manual");
        let feed = FeedSave { id: "f1".into(), kind: "txt".into(), name: "F".into(), url: "http://x".into(), enabled: true, action: "block".into(), interval_secs: 60, config: serde_json::json!({}), secret: Some(Some("key".into())), allow_private: true };
        let saved = store.save_feed(&feed).await.unwrap();
        assert!(saved.has_secret);
        assert_eq!(store.feed_secret(&saved).as_deref(), Some("key"));
        let ioc = |v: &str| NewIoc { kind: "ip".into(), value: v.into(), source: "F".into(), confidence: 80, ..Default::default() };
        store.upsert_iocs("f1", &[ioc("1.2.3.4"), ioc("5.6.7.8")], None).await.unwrap();
        let cut = now();
        store.upsert_iocs("f1", &[ioc("1.2.3.4")], Some(&cut)).await.unwrap();
        let (rows, total) = store.search_iocs(&IocQuery { limit: 10, ..Default::default() }).await.unwrap();
        assert_eq!((rows.len(), total), (1, 1));
        assert_eq!(store.active_iocs(100).await.unwrap().len(), 1);
        store.expire_ioc(rows[0].id).await.unwrap();
        assert!(store.active_iocs(100).await.unwrap().is_empty());
        store.finish_feed_run("f1", &FeedRun { status: "ok".into(), ok: true, etag: Some("e1".into()), ..Default::default() }).await.unwrap();
        assert_eq!(store.get_feed("f1").await.unwrap().unwrap().etag.as_deref(), Some("e1"));
        assert!(store.delete_feed("f1").await.unwrap());
        assert!(store.delete_feed("manual").await.is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
