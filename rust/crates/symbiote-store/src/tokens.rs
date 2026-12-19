use chrono::{DateTime, Utc};
use serde::Serialize;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::caps::{self, Capability};
use crate::crypto;
use crate::db::{now, Store, StoreError, User};
use crate::migrations;

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    for (column, definition) in [
        ("name", "TEXT"),
        ("scopes", "TEXT"),
        ("expires_at", "TEXT"),
        ("revoked_at", "TEXT"),
        ("last_used_at", "TEXT"),
        ("created_by", "TEXT"),
        ("prefix", "TEXT"),
    ] {
        migrations::add_column(pool, "mcp_tokens", column, definition).await?;
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiTokenRow {
    pub id: String,
    pub user_id: String,
    pub user_email: Option<String>,
    pub name: String,
    pub prefix: Option<String>,
    pub scopes: Option<Vec<Capability>>,
    pub created_at: String,
    pub created_by: Option<String>,
    pub expires_at: Option<String>,
    pub revoked_at: Option<String>,
    pub last_used_at: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Default)]
pub struct NewApiToken {
    pub name: String,
    pub scopes: Option<Vec<Capability>>,
    pub expires_at: Option<DateTime<Utc>>,
    pub created_by: Option<String>,
}

fn token_status(revoked: &Option<String>, expires: &Option<String>) -> &'static str {
    if revoked.is_some() {
        return "revoked";
    }
    let expired = expires
        .as_deref()
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .is_some_and(|at| at.with_timezone(&Utc) <= Utc::now());
    if expired {
        "expired"
    } else {
        "active"
    }
}

fn token_from_row(row: &sqlx::sqlite::SqliteRow) -> ApiTokenRow {
    let scopes: Option<String> = row.get("scopes");
    let revoked_at: Option<String> = row.get("revoked_at");
    let expires_at: Option<String> = row.get("expires_at");
    ApiTokenRow {
        id: row.get("id"),
        user_id: row.get("user_id"),
        user_email: row.get("email"),
        name: row.get::<Option<String>, _>("name").unwrap_or_else(|| "MCP token".into()),
        prefix: row.get("prefix"),
        scopes: scopes.map(|text| caps::parse_caps(&text)),
        created_at: row.get("created_at"),
        created_by: row.get("created_by"),
        status: token_status(&revoked_at, &expires_at).into(),
        expires_at,
        revoked_at,
        last_used_at: row.get("last_used_at"),
    }
}

macro_rules! token_select {
    ($tail:literal) => {
        concat!(
            "SELECT t.id, t.user_id, u.email, t.name, t.prefix, t.scopes, t.created_at, t.created_by, t.expires_at, t.revoked_at, t.last_used_at FROM mcp_tokens t LEFT JOIN users u ON u.id = t.user_id ",
            $tail
        )
    };
}

impl Store {
    pub async fn issue_api_token(&self, user_id: &str, spec: &NewApiToken) -> Result<(String, ApiTokenRow), StoreError> {
        let user = self.get_user(user_id).await?;
        let name: String = spec.name.trim().chars().filter(|c| !c.is_control()).take(80).collect();
        let name = if name.is_empty() { "API token".to_string() } else { name };
        let scopes = match &spec.scopes {
            Some(list) => {
                let kept: Vec<Capability> = list.iter().copied().filter(|cap| user.capabilities.contains(cap)).collect();
                if kept.is_empty() {
                    return Err(StoreError::Bad("pick at least one scope the user holds".into()));
                }
                Some(caps::caps_json(&kept))
            }
            None => None,
        };
        if spec.expires_at.is_some_and(|at| at <= Utc::now()) {
            return Err(StoreError::Bad("expiry must be in the future".into()));
        }
        let token = crypto::random_token();
        let id = Uuid::new_v4().to_string();
        sqlx::query("INSERT INTO mcp_tokens (id, user_id, token_hash, created_at, name, scopes, expires_at, created_by, prefix) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
            .bind(&id)
            .bind(user_id)
            .bind(crypto::sha256_hex(token.as_bytes()))
            .bind(now())
            .bind(&name)
            .bind(scopes)
            .bind(spec.expires_at.map(|at| at.to_rfc3339()))
            .bind(&spec.created_by)
            .bind(token.chars().take(6).collect::<String>())
            .execute(&self.pool)
            .await?;
        Ok((token, self.api_token(&id).await?))
    }

    pub async fn api_token(&self, id: &str) -> Result<ApiTokenRow, StoreError> {
        let row = sqlx::query(token_select!("WHERE t.id = ?")).bind(id).fetch_optional(&self.pool).await?.ok_or(StoreError::NotFound)?;
        Ok(token_from_row(&row))
    }

    pub async fn list_api_tokens(&self, user_id: Option<&str>) -> Result<Vec<ApiTokenRow>, StoreError> {
        let rows = sqlx::query(token_select!("WHERE (? IS NULL OR t.user_id = ?) ORDER BY t.created_at DESC LIMIT 500"))
            .bind(user_id)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(token_from_row).collect())
    }

    pub async fn revoke_api_token(&self, id: &str) -> Result<ApiTokenRow, StoreError> {
        sqlx::query("UPDATE mcp_tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL").bind(now()).bind(id).execute(&self.pool).await?;
        self.api_token(id).await
    }

    pub async fn revoke_user_tokens(&self, user_id: &str) -> Result<u64, StoreError> {
        Ok(sqlx::query("UPDATE mcp_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL")
            .bind(now())
            .bind(user_id)
            .execute(&self.pool)
            .await?
            .rows_affected())
    }

    pub async fn rotate_mcp_token(&self, user_id: &str) -> Result<String, StoreError> {
        self.revoke_user_tokens(user_id).await?;
        self.create_mcp_token(user_id).await
    }

    pub async fn resolve_api_token(&self, token: &str) -> Result<User, StoreError> {
        if token.is_empty() || token.len() > 256 {
            return Err(StoreError::NotFound);
        }
        let hash = crypto::sha256_hex(token.as_bytes());
        let row = sqlx::query("SELECT id, user_id, scopes, expires_at, revoked_at, last_used_at FROM mcp_tokens WHERE token_hash = ?")
            .bind(hash)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::NotFound)?;
        let revoked: Option<String> = row.get("revoked_at");
        let expires: Option<String> = row.get("expires_at");
        if token_status(&revoked, &expires) != "active" {
            return Err(StoreError::NotFound);
        }
        let id: String = row.get("id");
        let last_used: Option<String> = row.get("last_used_at");
        let stale = last_used
            .as_deref()
            .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
            .is_none_or(|at| Utc::now().signed_duration_since(at.with_timezone(&Utc)).num_seconds() >= 60);
        if stale {
            sqlx::query("UPDATE mcp_tokens SET last_used_at = ? WHERE id = ?").bind(now()).bind(&id).execute(&self.pool).await?;
        }
        let user_id: String = row.get("user_id");
        let mut user = self.get_user(&user_id).await?;
        let scopes: Option<String> = row.get("scopes");
        if let Some(scopes) = scopes {
            let allowed = caps::parse_caps(&scopes);
            user.capabilities.retain(|cap| allowed.contains(cap));
        }
        Ok(user)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    #[test]
    fn tokens_scope_expire_and_revoke() {
        run(async {
            let dir = std::env::temp_dir().join(format!("symbiote-tokens-{}", Uuid::new_v4()));
            let store = Store::open(&dir).await.unwrap();
            let admin = store.bootstrap("admin@example.com", "Admin", "correct-horse-battery").await.unwrap();
            let legacy = store.create_mcp_token(&admin.id).await.unwrap();
            assert_eq!(store.user_for_token(&legacy).await.unwrap().capabilities.len(), crate::caps::ALL_CAPS.len());
            let (scoped, row) = store
                .issue_api_token(&admin.id, &NewApiToken { name: "ci".into(), scopes: Some(vec![Capability::ReadMonitor, Capability::UseMcp]), ..Default::default() })
                .await
                .unwrap();
            assert_eq!(row.status, "active");
            assert_eq!(store.user_for_token(&scoped).await.unwrap().capabilities, vec![Capability::ReadMonitor, Capability::UseMcp]);
            store.revoke_api_token(&row.id).await.unwrap();
            assert!(store.user_for_token(&scoped).await.is_err());
            let (short, short_row) = store
                .issue_api_token(&admin.id, &NewApiToken { name: "short".into(), expires_at: Some(Utc::now() + chrono::Duration::seconds(1)), ..Default::default() })
                .await
                .unwrap();
            assert!(store.user_for_token(&short).await.is_ok());
            sqlx::query("UPDATE mcp_tokens SET expires_at = ? WHERE id = ?").bind((Utc::now() - chrono::Duration::seconds(5)).to_rfc3339()).bind(&short_row.id).execute(&store.pool).await.unwrap();
            assert!(store.user_for_token(&short).await.is_err());
            let rotated = store.rotate_mcp_token(&admin.id).await.unwrap();
            assert!(store.user_for_token(&legacy).await.is_err());
            assert!(store.user_for_token(&rotated).await.is_ok());
            let _ = std::fs::remove_dir_all(dir);
        });
    }
}
