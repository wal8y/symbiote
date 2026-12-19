use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::caps::{self, Capability};
use crate::db::{now, Store, StoreError, User};
use crate::migrations;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS sso_providers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  preset TEXT NOT NULL,
  issuer TEXT NOT NULL,
  client_id TEXT NOT NULL,
  client_secret TEXT,
  config TEXT NOT NULL DEFAULT '{}',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sso_identities (
  provider_id TEXT NOT NULL,
  subject TEXT NOT NULL,
  user_id TEXT NOT NULL,
  email TEXT,
  created_at TEXT NOT NULL,
  last_login_at TEXT,
  PRIMARY KEY (provider_id, subject)
);
CREATE INDEX IF NOT EXISTS idx_sso_identities_user ON sso_identities(user_id);
CREATE TABLE IF NOT EXISTS sso_logins (
  session_id TEXT PRIMARY KEY,
  provider_id TEXT NOT NULL,
  id_token TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS custom_roles (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  capabilities TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS user_mfa (
  user_id TEXT PRIMARY KEY,
  secret TEXT NOT NULL,
  recovery TEXT NOT NULL DEFAULT '[]',
  last_step INTEGER NOT NULL DEFAULT 0,
  enabled_at TEXT NOT NULL
)
"#;

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    migrations::apply(pool, SCHEMA).await?;
    migrations::add_column(pool, "users", "custom_role", "TEXT").await?;
    migrations::add_column(pool, "users", "auth_source", "TEXT").await
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SsoProviderRow {
    pub id: String,
    pub name: String,
    pub preset: String,
    pub issuer: String,
    pub client_id: String,
    pub has_secret: bool,
    pub config: Value,
    pub enabled: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct SsoProviderSave {
    pub name: String,
    pub preset: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub config: Value,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SsoIdentityRow {
    pub provider_id: String,
    pub provider_name: Option<String>,
    pub subject: String,
    pub user_id: String,
    pub email: Option<String>,
    pub created_at: String,
    pub last_login_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomRoleRow {
    pub id: String,
    pub name: String,
    pub description: String,
    pub capabilities: Vec<Capability>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MfaStatus {
    pub enabled: bool,
    pub enabled_at: Option<String>,
    pub recovery_left: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserExtra {
    pub user_id: String,
    pub custom_role: Option<String>,
    pub auth_source: String,
}

fn provider_from_row(row: &sqlx::sqlite::SqliteRow) -> SsoProviderRow {
    let config: String = row.get("config");
    let secret: Option<String> = row.get("client_secret");
    SsoProviderRow {
        id: row.get("id"),
        name: row.get("name"),
        preset: row.get("preset"),
        issuer: row.get("issuer"),
        client_id: row.get("client_id"),
        has_secret: secret.is_some_and(|s| !s.is_empty()),
        config: serde_json::from_str(&config).unwrap_or(Value::Object(Default::default())),
        enabled: row.get::<i64, _>("enabled") != 0,
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn role_from_row(row: &sqlx::sqlite::SqliteRow) -> CustomRoleRow {
    let text: String = row.get("capabilities");
    CustomRoleRow {
        id: row.get("id"),
        name: row.get("name"),
        description: row.get("description"),
        capabilities: caps::parse_caps(&text),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn clean_label(text: &str, max: usize) -> Result<String, StoreError> {
    let text: String = text.trim().chars().filter(|c| !c.is_control()).take(max).collect();
    if text.is_empty() {
        return Err(StoreError::Bad("name is required".into()));
    }
    Ok(text)
}

impl Store {
    pub async fn list_sso_providers(&self) -> Result<Vec<SsoProviderRow>, StoreError> {
        let rows = sqlx::query("SELECT * FROM sso_providers ORDER BY created_at").fetch_all(&self.pool).await?;
        Ok(rows.iter().map(provider_from_row).collect())
    }

    pub async fn sso_provider(&self, id: &str) -> Result<SsoProviderRow, StoreError> {
        let row = sqlx::query("SELECT * FROM sso_providers WHERE id = ?").bind(id).fetch_optional(&self.pool).await?.ok_or(StoreError::NotFound)?;
        Ok(provider_from_row(&row))
    }

    pub async fn sso_client_secret(&self, id: &str) -> Result<Option<String>, StoreError> {
        let sealed: Option<Option<String>> = sqlx::query_scalar("SELECT client_secret FROM sso_providers WHERE id = ?").bind(id).fetch_optional(&self.pool).await?;
        match sealed.ok_or(StoreError::NotFound)? {
            Some(sealed) if !sealed.is_empty() => self.open_secret(&sealed).map(Some),
            _ => Ok(None),
        }
    }

    pub async fn save_sso_provider(&self, id: Option<&str>, save: &SsoProviderSave) -> Result<SsoProviderRow, StoreError> {
        let name = clean_label(&save.name, 80)?;
        let config = serde_json::to_string(&save.config).map_err(|err| StoreError::Bad(err.to_string()))?;
        if config.len() > 64 * 1024 {
            return Err(StoreError::Bad("provider settings are too large".into()));
        }
        let sealed = match save.client_secret.as_deref() {
            Some("") => Some(String::new()),
            Some(secret) => Some(self.seal_secret(secret)?),
            None => None,
        };
        let stamp = now();
        match id {
            Some(id) => {
                let done = sqlx::query("UPDATE sso_providers SET name = ?, preset = ?, issuer = ?, client_id = ?, config = ?, enabled = ?, updated_at = ? WHERE id = ?")
                    .bind(&name)
                    .bind(&save.preset)
                    .bind(&save.issuer)
                    .bind(&save.client_id)
                    .bind(&config)
                    .bind(i64::from(save.enabled))
                    .bind(&stamp)
                    .bind(id)
                    .execute(&self.pool)
                    .await?;
                if done.rows_affected() == 0 {
                    return Err(StoreError::NotFound);
                }
                if let Some(sealed) = sealed {
                    sqlx::query("UPDATE sso_providers SET client_secret = ? WHERE id = ?").bind(sealed).bind(id).execute(&self.pool).await?;
                }
                self.sso_provider(id).await
            }
            None => {
                let id = Uuid::new_v4().to_string();
                sqlx::query("INSERT INTO sso_providers (id, name, preset, issuer, client_id, client_secret, config, enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
                    .bind(&id)
                    .bind(&name)
                    .bind(&save.preset)
                    .bind(&save.issuer)
                    .bind(&save.client_id)
                    .bind(sealed.filter(|s| !s.is_empty()))
                    .bind(&config)
                    .bind(i64::from(save.enabled))
                    .bind(&stamp)
                    .bind(&stamp)
                    .execute(&self.pool)
                    .await?;
                self.sso_provider(&id).await
            }
        }
    }

    pub async fn delete_sso_provider(&self, id: &str) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let done = sqlx::query("DELETE FROM sso_providers WHERE id = ?").bind(id).execute(tx.as_mut()).await?;
        if done.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        sqlx::query("DELETE FROM sso_identities WHERE provider_id = ?").bind(id).execute(tx.as_mut()).await?;
        sqlx::query("DELETE FROM sso_logins WHERE provider_id = ?").bind(id).execute(tx.as_mut()).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn sso_identity_user(&self, provider_id: &str, subject: &str) -> Result<Option<String>, StoreError> {
        Ok(sqlx::query_scalar("SELECT user_id FROM sso_identities WHERE provider_id = ? AND subject = ?")
            .bind(provider_id)
            .bind(subject)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn link_sso_identity(&self, provider_id: &str, subject: &str, user_id: &str, email: Option<&str>) -> Result<(), StoreError> {
        let stamp = now();
        sqlx::query(
            "INSERT INTO sso_identities (provider_id, subject, user_id, email, created_at, last_login_at) VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT(provider_id, subject) DO UPDATE SET user_id = excluded.user_id, email = excluded.email, last_login_at = excluded.last_login_at",
        )
        .bind(provider_id)
        .bind(subject)
        .bind(user_id)
        .bind(email)
        .bind(&stamp)
        .bind(&stamp)
        .execute(&self.pool)
        .await?;
        sqlx::query("UPDATE users SET last_login_at = ? WHERE id = ?").bind(&stamp).bind(user_id).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn sso_identities(&self, user_id: Option<&str>) -> Result<Vec<SsoIdentityRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT i.provider_id, p.name AS provider_name, i.subject, i.user_id, i.email, i.created_at, i.last_login_at
             FROM sso_identities i LEFT JOIN sso_providers p ON p.id = i.provider_id
             WHERE (? IS NULL OR i.user_id = ?) ORDER BY i.created_at",
        )
        .bind(user_id)
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| SsoIdentityRow {
                provider_id: row.get("provider_id"),
                provider_name: row.get("provider_name"),
                subject: row.get("subject"),
                user_id: row.get("user_id"),
                email: row.get("email"),
                created_at: row.get("created_at"),
                last_login_at: row.get("last_login_at"),
            })
            .collect())
    }

    pub async fn unlink_sso_identities(&self, user_id: &str) -> Result<u64, StoreError> {
        Ok(sqlx::query("DELETE FROM sso_identities WHERE user_id = ?").bind(user_id).execute(&self.pool).await?.rows_affected())
    }

    pub async fn remember_sso_login(&self, session_id: &str, provider_id: &str, id_token: &str) -> Result<(), StoreError> {
        let sealed = self.seal_secret(id_token)?;
        sqlx::query("DELETE FROM sso_logins WHERE session_id NOT IN (SELECT id FROM sessions)").execute(&self.pool).await?;
        sqlx::query("INSERT OR REPLACE INTO sso_logins (session_id, provider_id, id_token, created_at) VALUES (?, ?, ?, ?)")
            .bind(session_id)
            .bind(provider_id)
            .bind(sealed)
            .bind(now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn take_sso_login(&self, session_id: &str) -> Result<Option<(String, String)>, StoreError> {
        let row = sqlx::query("SELECT provider_id, id_token FROM sso_logins WHERE session_id = ?").bind(session_id).fetch_optional(&self.pool).await?;
        let Some(row) = row else { return Ok(None) };
        sqlx::query("DELETE FROM sso_logins WHERE session_id = ?").bind(session_id).execute(&self.pool).await?;
        let sealed: String = row.get("id_token");
        Ok(Some((row.get("provider_id"), self.open_secret(&sealed)?)))
    }

    pub async fn create_sso_user(&self, email: &str, name: &str, capabilities: &[Capability], custom_role: Option<&str>) -> Result<User, StoreError> {
        let password = crate::sessions::random_secret(32);
        let user = self.create_user(email, name, &password, capabilities).await?;
        sqlx::query("UPDATE users SET auth_source = 'sso', custom_role = ? WHERE id = ?").bind(custom_role).bind(&user.id).execute(&self.pool).await?;
        Ok(user)
    }

    pub async fn user_extras(&self) -> Result<Vec<UserExtra>, StoreError> {
        let rows = sqlx::query("SELECT id, custom_role, auth_source FROM users").fetch_all(&self.pool).await?;
        Ok(rows
            .iter()
            .map(|row| UserExtra {
                user_id: row.get("id"),
                custom_role: row.get("custom_role"),
                auth_source: row.get::<Option<String>, _>("auth_source").unwrap_or_else(|| "local".into()),
            })
            .collect())
    }

    pub async fn user_auth_source(&self, user_id: &str) -> Result<String, StoreError> {
        let source: Option<Option<String>> = sqlx::query_scalar("SELECT auth_source FROM users WHERE id = ?").bind(user_id).fetch_optional(&self.pool).await?;
        Ok(source.ok_or(StoreError::NotFound)?.unwrap_or_else(|| "local".into()))
    }

    pub async fn set_user_custom_role(&self, user_id: &str, role_id: Option<&str>) -> Result<(), StoreError> {
        sqlx::query("UPDATE users SET custom_role = ? WHERE id = ?").bind(role_id).bind(user_id).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn list_custom_roles(&self) -> Result<Vec<CustomRoleRow>, StoreError> {
        let rows = sqlx::query("SELECT * FROM custom_roles ORDER BY name").fetch_all(&self.pool).await?;
        Ok(rows.iter().map(role_from_row).collect())
    }

    pub async fn custom_role(&self, id: &str) -> Result<CustomRoleRow, StoreError> {
        let row = sqlx::query("SELECT * FROM custom_roles WHERE id = ? OR lower(name) = lower(?)")
            .bind(id)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::NotFound)?;
        Ok(role_from_row(&row))
    }

    pub async fn save_custom_role(&self, id: Option<&str>, name: &str, description: &str, capabilities: &[Capability]) -> Result<(CustomRoleRow, u64), StoreError> {
        let name = clean_label(name, 48)?;
        if matches!(name.to_ascii_lowercase().as_str(), "admin" | "analyst" | "viewer" | "operator") {
            return Err(StoreError::Bad("that name is reserved for a built-in role".into()));
        }
        if capabilities.is_empty() {
            return Err(StoreError::Bad("a role needs at least one capability".into()));
        }
        let mut list: Vec<Capability> = Vec::new();
        for cap in capabilities {
            if !list.contains(cap) {
                list.push(*cap);
            }
        }
        let description: String = description.trim().chars().filter(|c| !c.is_control()).take(240).collect();
        let stamp = now();
        let mut tx = self.pool.begin().await?;
        let taken: Option<String> = sqlx::query_scalar("SELECT id FROM custom_roles WHERE lower(name) = lower(?)").bind(&name).fetch_optional(tx.as_mut()).await?;
        if taken.is_some_and(|other| Some(other.as_str()) != id) {
            return Err(StoreError::Bad("a role with that name already exists".into()));
        }
        let id = match id {
            Some(id) => {
                let done = sqlx::query("UPDATE custom_roles SET name = ?, description = ?, capabilities = ?, updated_at = ? WHERE id = ?")
                    .bind(&name)
                    .bind(&description)
                    .bind(caps::caps_json(&list))
                    .bind(&stamp)
                    .bind(id)
                    .execute(tx.as_mut())
                    .await?;
                if done.rows_affected() == 0 {
                    return Err(StoreError::NotFound);
                }
                id.to_string()
            }
            None => {
                let id = Uuid::new_v4().to_string();
                sqlx::query("INSERT INTO custom_roles (id, name, description, capabilities, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)")
                    .bind(&id)
                    .bind(&name)
                    .bind(&description)
                    .bind(caps::caps_json(&list))
                    .bind(&stamp)
                    .bind(&stamp)
                    .execute(tx.as_mut())
                    .await?;
                id
            }
        };
        if !list.contains(&Capability::ManageUsers) {
            let remaining: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM users WHERE active = 1 AND capabilities LIKE '%manage_users%' AND (custom_role IS NULL OR custom_role != ?)",
            )
            .bind(&id)
            .fetch_one(tx.as_mut())
            .await?;
            if remaining == 0 {
                return Err(StoreError::Bad("this change would leave no active admin".into()));
            }
        }
        let updated = sqlx::query("UPDATE users SET capabilities = ?, updated_at = ? WHERE custom_role = ?")
            .bind(caps::caps_json(&list))
            .bind(&stamp)
            .bind(&id)
            .execute(tx.as_mut())
            .await?
            .rows_affected();
        tx.commit().await?;
        Ok((self.custom_role(&id).await?, updated))
    }

    pub async fn delete_custom_role(&self, id: &str) -> Result<u64, StoreError> {
        let mut tx = self.pool.begin().await?;
        let done = sqlx::query("DELETE FROM custom_roles WHERE id = ?").bind(id).execute(tx.as_mut()).await?;
        if done.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        let detached = sqlx::query("UPDATE users SET custom_role = NULL WHERE custom_role = ?").bind(id).execute(tx.as_mut()).await?.rows_affected();
        tx.commit().await?;
        Ok(detached)
    }

    fn recovery_hash(&self, code: &str) -> String {
        let normalized: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect();
        let mut hasher = Sha256::new();
        hasher.update(self.key);
        hasher.update([0u8]);
        hasher.update(normalized.as_bytes());
        hex::encode(hasher.finalize())
    }

    pub async fn mfa_status(&self, user_id: &str) -> Result<MfaStatus, StoreError> {
        let row = sqlx::query("SELECT recovery, enabled_at FROM user_mfa WHERE user_id = ?").bind(user_id).fetch_optional(&self.pool).await?;
        Ok(match row {
            Some(row) => {
                let recovery: String = row.get("recovery");
                MfaStatus {
                    enabled: true,
                    enabled_at: row.get("enabled_at"),
                    recovery_left: serde_json::from_str::<Vec<String>>(&recovery).map(|v| v.len()).unwrap_or(0),
                }
            }
            None => MfaStatus { enabled: false, enabled_at: None, recovery_left: 0 },
        })
    }

    pub async fn mfa_enabled_users(&self) -> Result<Vec<String>, StoreError> {
        Ok(sqlx::query_scalar("SELECT user_id FROM user_mfa").fetch_all(&self.pool).await?)
    }

    pub async fn mfa_secret(&self, user_id: &str) -> Result<Option<(String, i64)>, StoreError> {
        let row = sqlx::query("SELECT secret, last_step FROM user_mfa WHERE user_id = ?").bind(user_id).fetch_optional(&self.pool).await?;
        match row {
            Some(row) => {
                let sealed: String = row.get("secret");
                Ok(Some((self.open_secret(&sealed)?, row.get("last_step"))))
            }
            None => Ok(None),
        }
    }

    pub async fn enable_mfa(&self, user_id: &str, secret: &str, recovery_codes: &[String], step: i64) -> Result<(), StoreError> {
        let sealed = self.seal_secret(secret)?;
        let hashes: Vec<String> = recovery_codes.iter().map(|code| self.recovery_hash(code)).collect();
        sqlx::query("INSERT OR REPLACE INTO user_mfa (user_id, secret, recovery, last_step, enabled_at) VALUES (?, ?, ?, ?, ?)")
            .bind(user_id)
            .bind(sealed)
            .bind(serde_json::to_string(&hashes).unwrap_or_else(|_| "[]".into()))
            .bind(step)
            .bind(now())
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn replace_recovery_codes(&self, user_id: &str, recovery_codes: &[String]) -> Result<(), StoreError> {
        let hashes: Vec<String> = recovery_codes.iter().map(|code| self.recovery_hash(code)).collect();
        let done = sqlx::query("UPDATE user_mfa SET recovery = ? WHERE user_id = ?")
            .bind(serde_json::to_string(&hashes).unwrap_or_else(|_| "[]".into()))
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        if done.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub async fn claim_mfa_step(&self, user_id: &str, step: i64) -> Result<bool, StoreError> {
        Ok(sqlx::query("UPDATE user_mfa SET last_step = ? WHERE user_id = ? AND last_step < ?")
            .bind(step)
            .bind(user_id)
            .bind(step)
            .execute(&self.pool)
            .await?
            .rows_affected()
            == 1)
    }

    pub async fn use_recovery_code(&self, user_id: &str, code: &str) -> Result<bool, StoreError> {
        let wanted = self.recovery_hash(code);
        let mut tx = self.pool.begin().await?;
        let text: Option<String> = sqlx::query_scalar("SELECT recovery FROM user_mfa WHERE user_id = ?").bind(user_id).fetch_optional(tx.as_mut()).await?;
        let Some(text) = text else { return Ok(false) };
        let hashes: Vec<String> = serde_json::from_str(&text).unwrap_or_default();
        let mut found = false;
        let mut kept = Vec::with_capacity(hashes.len());
        for hash in hashes {
            let mut diff = hash.len() ^ wanted.len();
            for (a, b) in hash.bytes().zip(wanted.bytes()) {
                diff |= usize::from(a ^ b);
            }
            if diff == 0 && !found {
                found = true;
            } else {
                kept.push(hash);
            }
        }
        if found {
            sqlx::query("UPDATE user_mfa SET recovery = ? WHERE user_id = ?")
                .bind(serde_json::to_string(&kept).unwrap_or_else(|_| "[]".into()))
                .bind(user_id)
                .execute(tx.as_mut())
                .await?;
            tx.commit().await?;
        }
        Ok(found)
    }

    pub async fn disable_mfa(&self, user_id: &str) -> Result<bool, StoreError> {
        Ok(sqlx::query("DELETE FROM user_mfa WHERE user_id = ?").bind(user_id).execute(&self.pool).await?.rows_affected() > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(future)
    }

    async fn store() -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("symbiote-identity-{}", Uuid::new_v4()));
        (Store::open(&dir).await.unwrap(), dir)
    }

    #[test]
    fn recovery_codes_are_hashed_and_single_use() {
        run(recovery_codes_case());
    }

    async fn recovery_codes_case() {
        let (store, dir) = store().await;
        let user = store.bootstrap("admin@example.com", "Admin", "correct-horse-battery").await.unwrap();
        let codes = vec!["ABCD-EFGH-JKLM".to_string(), "NPQR-STUV-WXYZ".to_string()];
        store.enable_mfa(&user.id, "JBSWY3DPEHPK3PXP", &codes, 0).await.unwrap();
        let raw: String = sqlx::query_scalar("SELECT recovery FROM user_mfa").fetch_one(&store.pool).await.unwrap();
        assert!(!raw.contains("ABCD"));
        let secret: String = sqlx::query_scalar("SELECT secret FROM user_mfa").fetch_one(&store.pool).await.unwrap();
        assert!(!secret.contains("JBSWY3DP"));
        assert_eq!(store.mfa_secret(&user.id).await.unwrap().unwrap().0, "JBSWY3DPEHPK3PXP");
        assert!(store.use_recovery_code(&user.id, "abcd efgh jklm").await.unwrap());
        assert!(!store.use_recovery_code(&user.id, "ABCD-EFGH-JKLM").await.unwrap());
        assert!(!store.use_recovery_code(&user.id, "WRONG-CODE").await.unwrap());
        assert_eq!(store.mfa_status(&user.id).await.unwrap().recovery_left, 1);
        assert!(store.claim_mfa_step(&user.id, 5).await.unwrap());
        assert!(!store.claim_mfa_step(&user.id, 5).await.unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn custom_role_updates_members_and_protects_last_admin() {
        run(custom_role_case());
    }

    async fn custom_role_case() {
        let (store, dir) = store().await;
        let admin = store.bootstrap("admin@example.com", "Admin", "correct-horse-battery").await.unwrap();
        let (role, _) = store.save_custom_role(None, "Responder", "", &[Capability::ReadMonitor, Capability::Investigate]).await.unwrap();
        let user = store.create_user("r@example.com", "R", "correct-horse-battery", &role.capabilities).await.unwrap();
        store.set_user_custom_role(&user.id, Some(&role.id)).await.unwrap();
        let (_, changed) = store.save_custom_role(Some(&role.id), "Responder", "x", &[Capability::ReadMonitor, Capability::Scan]).await.unwrap();
        assert_eq!(changed, 1);
        assert_eq!(store.get_user(&user.id).await.unwrap().capabilities, vec![Capability::ReadMonitor, Capability::Scan]);
        let (boss, _) = store.save_custom_role(None, "Boss", "", &crate::caps::ALL_CAPS).await.unwrap();
        store.set_user_custom_role(&admin.id, Some(&boss.id)).await.unwrap();
        assert!(store.save_custom_role(Some(&boss.id), "Boss", "", &[Capability::ReadMonitor]).await.is_err());
        assert!(store.save_custom_role(None, "admin", "", &[Capability::ReadMonitor]).await.is_err());
        let _ = std::fs::remove_dir_all(dir);
    }
}
