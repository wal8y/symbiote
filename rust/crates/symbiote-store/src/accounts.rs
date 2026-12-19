use serde::Serialize;
use sqlx::Row;

use crate::caps::{self, Capability};
use crate::crypto;
use crate::db::{check_password, clean_name, now, user_from_row, Store, StoreError, User};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountRow {
    pub id: String,
    pub email: String,
    pub name: String,
    pub capabilities: Vec<Capability>,
    pub active: bool,
    pub last_login_at: Option<String>,
    pub created_at: String,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct AccountPatch {
    pub name: Option<String>,
    pub capabilities: Option<Vec<Capability>>,
    pub active: Option<bool>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchOutcome {
    pub revoked_sessions: bool,
}

macro_rules! account_select {
    ($tail:literal) => {
        concat!("SELECT id, email, password_hash, name, capabilities, active, last_login_at, created_at, updated_at FROM users ", $tail)
    };
}

fn account_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<AccountRow, StoreError> {
    let user = user_from_row(row)?;
    Ok(AccountRow {
        id: user.id,
        email: user.email,
        name: user.name,
        capabilities: user.capabilities,
        active: user.active,
        last_login_at: row.get("last_login_at"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    })
}

impl Store {
    pub async fn list_accounts(&self) -> Result<Vec<AccountRow>, StoreError> {
        let rows = sqlx::query(account_select!("ORDER BY created_at"))
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(account_from_row).collect()
    }

    pub async fn account(&self, id: &str) -> Result<AccountRow, StoreError> {
        let row = sqlx::query(account_select!("WHERE id = ?"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::NotFound)?;
        account_from_row(&row)
    }

    async fn active_managers(&self) -> Result<i64, StoreError> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE active = 1 AND capabilities LIKE '%manage_users%'")
            .fetch_one(&self.pool)
            .await?)
    }

    pub async fn update_account(&self, id: &str, patch: AccountPatch) -> Result<(AccountRow, PatchOutcome), StoreError> {
        let current = self.get_user(id).await?;
        let is_manager = current.active && current.capabilities.contains(&Capability::ManageUsers);
        let loses_manager = patch.capabilities.as_ref().is_some_and(|caps| !caps.contains(&Capability::ManageUsers))
            || patch.active == Some(false);
        if is_manager && loses_manager && self.active_managers().await? <= 1 {
            return Err(StoreError::Bad("the last active admin must stay an active admin".into()));
        }
        if let Some(caps) = &patch.capabilities {
            if caps.is_empty() {
                return Err(StoreError::Bad("a user needs at least one capability".into()));
            }
        }
        let name = match &patch.name {
            Some(name) => Some(clean_name(name)?),
            None => None,
        };
        let hash = match &patch.password {
            Some(password) => {
                check_password(password)?;
                Some(crypto::hash_password(password)?)
            }
            None => None,
        };
        let mut tx = self.pool.begin().await?;
        if let Some(name) = &name {
            sqlx::query("UPDATE users SET name = ? WHERE id = ?").bind(name).bind(id).execute(tx.as_mut()).await?;
        }
        if let Some(caps) = &patch.capabilities {
            sqlx::query("UPDATE users SET capabilities = ? WHERE id = ?").bind(caps::caps_json(caps)).bind(id).execute(tx.as_mut()).await?;
        }
        if let Some(active) = patch.active {
            sqlx::query("UPDATE users SET active = ? WHERE id = ?").bind(i64::from(active)).bind(id).execute(tx.as_mut()).await?;
        }
        if let Some(hash) = &hash {
            sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?").bind(hash).bind(id).execute(tx.as_mut()).await?;
        }
        sqlx::query("UPDATE users SET updated_at = ? WHERE id = ?").bind(now()).bind(id).execute(tx.as_mut()).await?;
        let revoke = hash.is_some() || patch.active == Some(false);
        if revoke {
            sqlx::query("DELETE FROM sessions WHERE user_id = ?").bind(id).execute(tx.as_mut()).await?;
        }
        tx.commit().await?;
        Ok((self.account(id).await?, PatchOutcome { revoked_sessions: revoke }))
    }

    pub async fn change_password(&self, user_id: &str, current: &str, next: &str, keep_session_id: Option<&str>) -> Result<(), StoreError> {
        let hash: String = sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::NotFound)?;
        if !crypto::verify_password(current, &hash) {
            return Err(StoreError::InvalidCredentials);
        }
        check_password(next)?;
        let next_hash = crypto::hash_password(next)?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?")
            .bind(next_hash)
            .bind(now())
            .bind(user_id)
            .execute(tx.as_mut())
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = ? AND id != ?")
            .bind(user_id)
            .bind(keep_session_id.unwrap_or(""))
            .execute(tx.as_mut())
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn delete_account(&self, id: &str) -> Result<User, StoreError> {
        let user = self.get_user(id).await?;
        if user.active && user.capabilities.contains(&Capability::ManageUsers) && self.active_managers().await? <= 1 {
            return Err(StoreError::Bad("cannot delete the last active admin".into()));
        }
        let mut tx = self.pool.begin().await?;
        for statement in ["DELETE FROM sessions WHERE user_id = ?", "DELETE FROM mcp_tokens WHERE user_id = ?", "DELETE FROM users WHERE id = ?"] {
            sqlx::query(statement).bind(id).execute(tx.as_mut()).await?;
        }
        tx.commit().await?;
        Ok(user)
    }

    pub async fn active_admin_by_email(&self, email: &str) -> Result<Option<User>, StoreError> {
        match self.get_user_by_email(email).await {
            Ok(user) if user.active && user.capabilities.contains(&Capability::ManageUsers) => Ok(Some(user)),
            Ok(_) | Err(StoreError::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    pub async fn first_admin(&self) -> Result<Option<User>, StoreError> {
        let rows = sqlx::query(account_select!(
            "WHERE active = 1 AND capabilities LIKE '%manage_users%' ORDER BY created_at LIMIT 1"
        ))
        .fetch_all(&self.pool)
        .await?;
        rows.first().map(user_from_row).transpose()
    }
}
