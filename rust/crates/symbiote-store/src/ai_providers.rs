use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::db::{now, AiSecret, Store, StoreError};
use crate::migrations;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS ai_providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  provider TEXT NOT NULL,
  api_key TEXT,
  base_url TEXT NOT NULL DEFAULT '',
  model TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  is_default INTEGER NOT NULL DEFAULT 0,
  priority INTEGER NOT NULL DEFAULT 0,
  options TEXT NOT NULL DEFAULT '{}',
  agent_token TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_usage (
  scope TEXT NOT NULL,
  key TEXT NOT NULL,
  day TEXT NOT NULL,
  input INTEGER NOT NULL DEFAULT 0,
  output INTEGER NOT NULL DEFAULT 0,
  requests INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0,
  cost REAL NOT NULL DEFAULT 0,
  estimated INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (scope, key, day)
);
CREATE INDEX IF NOT EXISTS idx_ai_usage_day ON ai_usage(day);
CREATE TABLE IF NOT EXISTS ai_usage_last (
  config_id TEXT PRIMARY KEY,
  data TEXT NOT NULL
)
"#;

const AGENT_PROVIDERS: [&str; 4] = ["claude-code", "codex", "gemini-cli", "mcp-sampling"];

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    migrations::apply(pool, SCHEMA).await?;
    let legacy = sqlx::query("SELECT provider, model, base_url, key_nonce, key_cipher FROM ai_config WHERE id = 1")
        .fetch_optional(pool)
        .await?;
    if let Some(row) = legacy {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ai_providers").fetch_one(pool).await?;
        if count == 0 {
            let provider: String = row.get("provider");
            let nonce: Option<String> = row.get("key_nonce");
            let cipher: Option<String> = row.get("key_cipher");
            let sealed = match (nonce, cipher) {
                (Some(n), Some(c)) if !n.is_empty() && !c.is_empty() => Some(format!("{n}:{c}")),
                _ => None,
            };
            let stamp = now();
            sqlx::query(
                "INSERT INTO ai_providers (id, name, provider, api_key, base_url, model, enabled, is_default, priority, options, created_at, updated_at)
                 VALUES (?, ?, ?, ?, ?, ?, 1, 1, 0, '{}', ?, ?)",
            )
            .bind(Uuid::new_v4().to_string())
            .bind(label(&provider))
            .bind(&provider)
            .bind(sealed)
            .bind(row.get::<Option<String>, _>("base_url").unwrap_or_default())
            .bind(row.get::<String, _>("model"))
            .bind(&stamp)
            .bind(&stamp)
            .execute(pool)
            .await?;
        }
        sqlx::query("DELETE FROM ai_config").execute(pool).await?;
    }
    Ok(())
}

fn label(provider: &str) -> String {
    match provider {
        "openai" => "OpenAI",
        "anthropic" => "Anthropic Claude",
        "gemini" => "Google Gemini",
        "grok" => "xAI Grok",
        "deepseek" => "DeepSeek",
        "ollama" => "Ollama (Local)",
        "custom" => "Custom Endpoint",
        other => other,
    }
    .to_string()
}

#[derive(Debug, Clone)]
pub struct AiProviderRow {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub api_key: String,
    pub base_url: String,
    pub model: String,
    pub enabled: bool,
    pub is_default: bool,
    pub priority: i64,
    pub options: Value,
    pub agent_token: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct AiProviderSave<'a> {
    pub id: Option<&'a str>,
    pub name: &'a str,
    pub provider: &'a str,
    pub api_key: Option<&'a str>,
    pub base_url: &'a str,
    pub model: &'a str,
    pub enabled: bool,
    pub is_default: bool,
    pub priority: i64,
    pub options: &'a Value,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct AiUsageBucket {
    pub input: u64,
    pub output: u64,
    pub requests: u64,
    pub errors: u64,
    pub cost: f64,
    pub estimated: u64,
}

macro_rules! columns {
    () => {
        "id, name, provider, api_key, base_url, model, enabled, is_default, priority, options, agent_token, created_at, updated_at"
    };
}

impl Store {
    fn ai_row(&self, row: &sqlx::sqlite::SqliteRow) -> Result<AiProviderRow, StoreError> {
        let open = |sealed: Option<String>| -> Result<Option<String>, StoreError> {
            match sealed.filter(|s| !s.is_empty()) {
                Some(s) => self.open_secret(&s).map(Some),
                None => Ok(None),
            }
        };
        let options: String = row.get("options");
        Ok(AiProviderRow {
            id: row.get("id"),
            name: row.get("name"),
            provider: row.get("provider"),
            api_key: open(row.get("api_key"))?.unwrap_or_default(),
            base_url: row.get("base_url"),
            model: row.get("model"),
            enabled: row.get::<i64, _>("enabled") != 0,
            is_default: row.get::<i64, _>("is_default") != 0,
            priority: row.get("priority"),
            options: serde_json::from_str(&options).unwrap_or(Value::Object(Default::default())),
            agent_token: open(row.get("agent_token"))?,
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        })
    }

    pub async fn list_ai_providers(&self) -> Result<Vec<AiProviderRow>, StoreError> {
        let rows = sqlx::query(concat!("SELECT ", columns!(), " FROM ai_providers ORDER BY priority ASC, name ASC"))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(|row| self.ai_row(row)).collect()
    }

    pub async fn get_ai_provider(&self, id: &str) -> Result<Option<AiProviderRow>, StoreError> {
        let row = sqlx::query(concat!("SELECT ", columns!(), " FROM ai_providers WHERE id = ?"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.map(|row| self.ai_row(&row)).transpose()
    }

    pub async fn count_ai_providers(&self) -> Result<i64, StoreError> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM ai_providers").fetch_one(&self.pool).await?)
    }

    pub async fn save_ai_provider(&self, input: &AiProviderSave<'_>) -> Result<AiProviderRow, StoreError> {
        let options = serde_json::to_string(input.options).map_err(|err| StoreError::Bad(err.to_string()))?;
        let sealed = match input.api_key {
            Some(key) if !key.is_empty() => Some(self.seal_secret(key)?),
            Some(_) => Some(String::new()),
            None => None,
        };
        let stamp = now();
        let mut tx = self.pool.begin().await?;
        if input.is_default {
            sqlx::query("UPDATE ai_providers SET is_default = 0").execute(&mut *tx).await?;
        }
        let existing = match input.id {
            Some(id) => sqlx::query_scalar::<_, String>("SELECT id FROM ai_providers WHERE id = ?")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?,
            None => None,
        };
        let id = match existing {
            Some(id) => {
                sqlx::query(
                    "UPDATE ai_providers SET name = ?, provider = ?, api_key = COALESCE(?, api_key), base_url = ?, model = ?,
                     enabled = ?, is_default = ?, priority = ?, options = ?, updated_at = ? WHERE id = ?",
                )
                .bind(input.name)
                .bind(input.provider)
                .bind(sealed)
                .bind(input.base_url)
                .bind(input.model)
                .bind(i64::from(input.enabled))
                .bind(i64::from(input.is_default))
                .bind(input.priority)
                .bind(&options)
                .bind(&stamp)
                .bind(&id)
                .execute(&mut *tx)
                .await?;
                id
            }
            None => {
                let id = Uuid::new_v4().to_string();
                sqlx::query(
                    "INSERT INTO ai_providers (id, name, provider, api_key, base_url, model, enabled, is_default, priority, options, created_at, updated_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                )
                .bind(&id)
                .bind(input.name)
                .bind(input.provider)
                .bind(sealed.filter(|s| !s.is_empty()))
                .bind(input.base_url)
                .bind(input.model)
                .bind(i64::from(input.enabled))
                .bind(i64::from(input.is_default))
                .bind(input.priority)
                .bind(&options)
                .bind(&stamp)
                .bind(&stamp)
                .execute(&mut *tx)
                .await?;
                id
            }
        };
        tx.commit().await?;
        self.get_ai_provider(&id).await?.ok_or(StoreError::NotFound)
    }

    pub async fn set_ai_provider_options(&self, id: &str, options: &Value) -> Result<(), StoreError> {
        let text = serde_json::to_string(options).map_err(|err| StoreError::Bad(err.to_string()))?;
        sqlx::query("UPDATE ai_providers SET options = ?, updated_at = ? WHERE id = ?")
            .bind(text)
            .bind(now())
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_ai_agent_token(&self, id: &str, token: Option<&str>) -> Result<(), StoreError> {
        let sealed = token.map(|t| self.seal_secret(t)).transpose()?;
        sqlx::query("UPDATE ai_providers SET agent_token = ? WHERE id = ?")
            .bind(sealed)
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_ai_provider(&self, id: &str) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let removed = sqlx::query("DELETE FROM ai_providers WHERE id = ?").bind(id).execute(&mut *tx).await?.rows_affected() > 0;
        sqlx::query("DELETE FROM ai_usage WHERE scope = 'config' AND key = ?").bind(id).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM ai_usage_last WHERE config_id = ?").bind(id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(removed)
    }

    pub async fn add_ai_usage(&self, scope: &str, key: &str, day: &str, bucket: &AiUsageBucket) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO ai_usage (scope, key, day, input, output, requests, errors, cost, estimated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(scope, key, day) DO UPDATE SET input = input + excluded.input, output = output + excluded.output,
             requests = requests + excluded.requests, errors = errors + excluded.errors, cost = cost + excluded.cost,
             estimated = estimated + excluded.estimated",
        )
        .bind(scope)
        .bind(key)
        .bind(day)
        .bind(clamp(bucket.input))
        .bind(clamp(bucket.output))
        .bind(clamp(bucket.requests))
        .bind(clamp(bucket.errors))
        .bind(if bucket.cost.is_finite() { bucket.cost.max(0.0) } else { 0.0 })
        .bind(clamp(bucket.estimated))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn ai_usage_since(&self, scope: &str, key: &str, since_day: &str) -> Result<Vec<(String, AiUsageBucket)>, StoreError> {
        let rows = sqlx::query(
            "SELECT day, input, output, requests, errors, cost, estimated FROM ai_usage WHERE scope = ? AND key = ? AND day >= ? ORDER BY day",
        )
        .bind(scope)
        .bind(key)
        .bind(since_day)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| {
                let n = |col: &str| row.get::<i64, _>(col).max(0) as u64;
                (
                    row.get("day"),
                    AiUsageBucket {
                        input: n("input"),
                        output: n("output"),
                        requests: n("requests"),
                        errors: n("errors"),
                        cost: row.get("cost"),
                        estimated: n("estimated"),
                    },
                )
            })
            .collect())
    }

    pub async fn set_ai_usage_last(&self, config_id: &str, data: &Value) -> Result<(), StoreError> {
        let text = serde_json::to_string(data).map_err(|err| StoreError::Bad(err.to_string()))?;
        sqlx::query("INSERT INTO ai_usage_last (config_id, data) VALUES (?, ?) ON CONFLICT(config_id) DO UPDATE SET data = excluded.data")
            .bind(config_id)
            .bind(text)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn ai_usage_last(&self, config_id: &str) -> Result<Option<Value>, StoreError> {
        let text: Option<String> = sqlx::query_scalar("SELECT data FROM ai_usage_last WHERE config_id = ?")
            .bind(config_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(text.and_then(|t| serde_json::from_str(&t).ok()))
    }

    pub async fn prune_ai_usage(&self, before_day: &str) -> Result<u64, StoreError> {
        Ok(sqlx::query("DELETE FROM ai_usage WHERE day < ?").bind(before_day).execute(&self.pool).await?.rows_affected())
    }

    pub async fn set_ai(&self, provider: &str, model: &str, base_url: &str, api_key: Option<&str>) -> Result<(), StoreError> {
        let rows = self.list_ai_providers().await?;
        let current = rows.iter().find(|row| row.is_default && !AGENT_PROVIDERS.contains(&row.provider.as_str()));
        let options = current.map(|row| row.options.clone()).unwrap_or_else(|| Value::Object(Default::default()));
        let name = match current {
            Some(row) if row.provider == provider => row.name.clone(),
            _ => label(provider),
        };
        self.save_ai_provider(&AiProviderSave {
            id: current.map(|row| row.id.as_str()),
            name: &name,
            provider,
            api_key: api_key.filter(|key| !key.is_empty()),
            base_url,
            model,
            enabled: true,
            is_default: true,
            priority: current.map(|row| row.priority).unwrap_or(0),
            options: &options,
        })
        .await?;
        Ok(())
    }

    pub async fn get_ai(&self) -> Result<Option<AiSecret>, StoreError> {
        let mut rows: Vec<AiProviderRow> = self
            .list_ai_providers()
            .await?
            .into_iter()
            .filter(|row| row.enabled && !AGENT_PROVIDERS.contains(&row.provider.as_str()))
            .collect();
        rows.sort_by_key(|row| (!row.is_default, row.priority));
        Ok(rows.into_iter().next().map(|row| AiSecret {
            provider: row.provider,
            model: row.model,
            base_url: row.base_url,
            api_key: row.api_key,
        }))
    }
}

fn clamp(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    async fn store() -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("symbiote-ai-store-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        (Store::open(&dir).await.unwrap(), dir)
    }

    fn block<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(f)
    }

    #[test]
    fn providers_keep_keys_sealed_and_one_default() {
        block(providers_keep_keys_sealed_and_one_default_async())
    }

    async fn providers_keep_keys_sealed_and_one_default_async() {
        let (store, dir) = store().await;
        let opts = json!({"limits": {"dailyTokens": 5}});
        let a = store
            .save_ai_provider(&AiProviderSave { id: None, name: "A", provider: "openai", api_key: Some("sk-aaaa"), base_url: "", model: "m", enabled: true, is_default: true, priority: 0, options: &opts })
            .await
            .unwrap();
        let raw: Option<String> = sqlx::query_scalar("SELECT api_key FROM ai_providers WHERE id = ?").bind(&a.id).fetch_one(&store.pool).await.unwrap();
        assert!(!raw.unwrap().contains("sk-aaaa"));
        assert_eq!(a.api_key, "sk-aaaa");
        let b = store
            .save_ai_provider(&AiProviderSave { id: None, name: "B", provider: "ollama", api_key: None, base_url: "", model: "x", enabled: true, is_default: true, priority: 3, options: &opts })
            .await
            .unwrap();
        assert!(b.is_default);
        assert!(!store.get_ai_provider(&a.id).await.unwrap().unwrap().is_default);
        let a2 = store
            .save_ai_provider(&AiProviderSave { id: Some(&a.id), name: "A2", provider: "openai", api_key: None, base_url: "", model: "m", enabled: true, is_default: false, priority: 0, options: &opts })
            .await
            .unwrap();
        assert_eq!(a2.api_key, "sk-aaaa");
        assert_eq!(store.get_ai().await.unwrap().unwrap().provider, "ollama");
        store.set_ai("anthropic", "claude", "", Some("sk-ant")).await.unwrap();
        let def = store.get_ai().await.unwrap().unwrap();
        assert_eq!((def.provider.as_str(), def.api_key.as_str()), ("anthropic", "sk-ant"));
        assert_eq!(store.count_ai_providers().await.unwrap(), 2);
        let day = AiUsageBucket { input: 3, output: 2, requests: 1, ..Default::default() };
        store.add_ai_usage("config", &a.id, "2026-12-01", &day).await.unwrap();
        store.add_ai_usage("config", &a.id, "2026-12-01", &day).await.unwrap();
        let rows = store.ai_usage_since("config", &a.id, "2026-11-01").await.unwrap();
        assert_eq!(rows[0].1.input, 6);
        assert!(store.delete_ai_provider(&a.id).await.unwrap());
        assert!(store.ai_usage_since("config", &a.id, "2026-11-01").await.unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_legacy_single_provider_is_imported_once() {
        block(legacy_import())
    }

    async fn legacy_import() {
        let (store, dir) = store().await;
        sqlx::query("INSERT INTO ai_config (id, provider, model, base_url, updated_at) VALUES (1, 'ollama', 'llama3', 'http://x', 'now')")
            .execute(&store.pool)
            .await
            .unwrap();
        migrate(&store.pool).await.unwrap();
        migrate(&store.pool).await.unwrap();
        let rows = store.list_ai_providers().await.unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].is_default);
        assert_eq!(rows[0].base_url, "http://x");
        let _ = std::fs::remove_dir_all(dir);
    }
}
