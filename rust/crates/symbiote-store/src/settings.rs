use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::crypto;
use crate::db::{Store, StoreError};

impl Store {
    pub async fn setting_json<T: DeserializeOwned>(&self, key: &str) -> Result<Option<T>, StoreError> {
        match self.setting(key).await? {
            Some(text) => serde_json::from_str(&text)
                .map(Some)
                .map_err(|err| StoreError::Bad(format!("setting {key} is not valid: {err}"))),
            None => Ok(None),
        }
    }

    pub async fn setting_or<T: DeserializeOwned>(&self, key: &str, fallback: T) -> Result<T, StoreError> {
        Ok(self.setting_json(key).await?.unwrap_or(fallback))
    }

    pub async fn set_setting_json<T: Serialize>(&self, key: &str, value: &T) -> Result<(), StoreError> {
        let text = serde_json::to_string(value).map_err(|err| StoreError::Bad(err.to_string()))?;
        self.set_setting(key, &text).await
    }

    pub async fn delete_setting(&self, key: &str) -> Result<bool, StoreError> {
        Ok(sqlx::query("DELETE FROM settings WHERE key = ?").bind(key).execute(&self.pool).await?.rows_affected() > 0)
    }

    pub async fn settings_with_prefix(&self, prefix: &str) -> Result<Vec<(String, String)>, StoreError> {
        let pattern = format!("{}%", prefix.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
        Ok(sqlx::query_as("SELECT key, value FROM settings WHERE key LIKE ? ESCAPE '\\' ORDER BY key")
            .bind(pattern)
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn set_secret_setting(&self, key: &str, secret: &str) -> Result<(), StoreError> {
        let (nonce, cipher) = crypto::seal(&self.key, secret.as_bytes())?;
        self.set_setting(&format!("secret:{key}"), &format!("{nonce}:{cipher}")).await
    }

    pub async fn secret_setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        let Some(stored) = self.setting(&format!("secret:{key}")).await? else {
            return Ok(None);
        };
        let (nonce, cipher) = stored.split_once(':').ok_or_else(|| StoreError::Bad("secret is malformed".into()))?;
        let plain = crypto::open(&self.key, nonce, cipher)?;
        String::from_utf8(plain).map(Some).map_err(|_| StoreError::Bad("secret is not text".into()))
    }

    pub async fn delete_secret_setting(&self, key: &str) -> Result<bool, StoreError> {
        self.delete_setting(&format!("secret:{key}")).await
    }

    pub fn seal_secret(&self, plain: &str) -> Result<String, StoreError> {
        let (nonce, cipher) = crypto::seal(&self.key, plain.as_bytes())?;
        Ok(format!("{nonce}:{cipher}"))
    }

    pub fn open_secret(&self, sealed: &str) -> Result<String, StoreError> {
        let (nonce, cipher) = sealed.split_once(':').ok_or_else(|| StoreError::Bad("secret is malformed".into()))?;
        let plain = crypto::open(&self.key, nonce, cipher)?;
        String::from_utf8(plain).map_err(|_| StoreError::Bad("secret is not text".into()))
    }
}
