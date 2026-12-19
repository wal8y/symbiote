use chrono::Utc;
use rand::RngCore;
use serde::Serialize;
use sqlx::{Row, SqlitePool};

use crate::crypto;
use crate::db::{user_from_row, Store, StoreError, User};
use crate::migrations;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  csrf TEXT NOT NULL,
  ip TEXT,
  user_agent TEXT,
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at)
"#;

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    migrations::apply(pool, SCHEMA).await?;
    migrations::add_column(pool, "users", "updated_at", "TEXT").await
}

#[derive(Debug, Clone, Serialize)]
pub struct NewSession {
    pub token: String,
    pub csrf: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct SessionRow {
    pub id: String,
    pub user: User,
    pub csrf: String,
    pub created_at: i64,
    pub expires_at: i64,
}

pub fn random_secret(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes.clamp(8, 128)];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn epoch() -> i64 {
    Utc::now().timestamp()
}

impl Store {
    pub async fn create_session(&self, user_id: &str, ttl_secs: i64, ip: Option<&str>, user_agent: Option<&str>) -> Result<NewSession, StoreError> {
        let token = random_secret(32);
        let csrf = random_secret(24);
        let now = epoch();
        let expires_at = now + ttl_secs.max(60);
        sqlx::query(
            "INSERT INTO sessions (id, user_id, csrf, ip, user_agent, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(crypto::sha256_hex(token.as_bytes()))
        .bind(user_id)
        .bind(&csrf)
        .bind(ip.map(|v| v.chars().take(64).collect::<String>()))
        .bind(user_agent.map(|v| v.chars().take(256).collect::<String>()))
        .bind(now)
        .bind(now)
        .bind(expires_at)
        .execute(&self.pool)
        .await?;
        Ok(NewSession { token, csrf, expires_at })
    }

    pub async fn session(&self, token: &str) -> Result<Option<SessionRow>, StoreError> {
        if token.is_empty() || token.len() > 128 {
            return Ok(None);
        }
        let id = crypto::sha256_hex(token.as_bytes());
        let row = sqlx::query(
            "SELECT s.id AS sid, s.csrf, s.created_at AS s_created, s.expires_at, s.last_seen_at,
                    u.id, u.email, u.name, u.capabilities, u.active
             FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id = ?",
        )
        .bind(&id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else { return Ok(None) };
        let now = epoch();
        let expires_at: i64 = row.get("expires_at");
        if expires_at <= now {
            sqlx::query("DELETE FROM sessions WHERE id = ?").bind(&id).execute(&self.pool).await?;
            return Ok(None);
        }
        let user = user_from_row(&row)?;
        if !user.active {
            return Ok(None);
        }
        let last_seen: i64 = row.get("last_seen_at");
        if now - last_seen > 60 {
            sqlx::query("UPDATE sessions SET last_seen_at = ? WHERE id = ?").bind(now).bind(&id).execute(&self.pool).await?;
        }
        Ok(Some(SessionRow {
            id,
            user,
            csrf: row.get("csrf"),
            created_at: row.get("s_created"),
            expires_at,
        }))
    }

    pub async fn revoke_session(&self, token: &str) -> Result<bool, StoreError> {
        let id = crypto::sha256_hex(token.as_bytes());
        Ok(sqlx::query("DELETE FROM sessions WHERE id = ?").bind(id).execute(&self.pool).await?.rows_affected() > 0)
    }

    pub async fn revoke_user_sessions(&self, user_id: &str, keep_session_id: Option<&str>) -> Result<u64, StoreError> {
        let result = sqlx::query("DELETE FROM sessions WHERE user_id = ? AND id != ?")
            .bind(user_id)
            .bind(keep_session_id.unwrap_or(""))
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    pub async fn prune_sessions(&self) -> Result<u64, StoreError> {
        Ok(sqlx::query("DELETE FROM sessions WHERE expires_at <= ?").bind(epoch()).execute(&self.pool).await?.rows_affected())
    }
}
