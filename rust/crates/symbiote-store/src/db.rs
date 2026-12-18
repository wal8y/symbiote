use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use thiserror::Error;
use uuid::Uuid;

use crate::caps::{self, Capability};
use crate::crypto;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("setup already completed")]
    AlreadySetup,
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    Bad(String),
    #[error("storage error")]
    Db(#[source] sqlx::Error),
    #[error("storage error")]
    Io(#[source] std::io::Error),
}

impl From<sqlx::Error> for StoreError {
    fn from(err: sqlx::Error) -> Self {
        StoreError::Db(err)
    }
}

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        StoreError::Io(err)
    }
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub email: String,
    pub name: String,
    pub capabilities: Vec<Capability>,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct UserOut {
    pub id: String,
    pub email: String,
    pub name: String,
    pub capabilities: Vec<Capability>,
    pub active: bool,
}

impl From<&User> for UserOut {
    fn from(user: &User) -> Self {
        Self {
            id: user.id.clone(),
            email: user.email.clone(),
            name: user.name.clone(),
            capabilities: user.capabilities.clone(),
            active: user.active,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServiceRow {
    pub name: String,
    pub upstream: String,
    pub repo_path: Option<String>,
    pub auto_apply: bool,
    pub proxied: bool,
    pub last_check_at: Option<String>,
    pub last_ok: Option<bool>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventRow {
    pub id: String,
    pub service: String,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub status: Option<i64>,
    pub src_ip: Option<String>,
    pub user_agent: Option<String>,
    pub body_hash: Option<String>,
    pub rule: Option<String>,
    pub risk_score: i64,
    pub blocked: bool,
    pub failure: bool,
    pub mark: String,
    pub occurred_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RequestSummary {
    #[serde(flatten)]
    pub event: EventRow,
    pub rules: Vec<String>,
    pub hit_count: i64,
    pub has_detail: bool,
}

#[derive(Debug, Clone, Default)]
pub struct HuntFilter {
    pub flagged: bool,
    pub rule: Option<String>,
    pub ip: Option<String>,
    pub method: Option<String>,
    pub text: Option<String>,
    pub service: Option<String>,
    pub before: Option<String>,
    pub limit: i64,
}

#[derive(Debug, Clone)]
pub struct NewEvent {
    pub service: String,
    pub method: String,
    pub path: String,
    pub query: Option<String>,
    pub status: Option<i64>,
    pub src_ip: Option<String>,
    pub user_agent: Option<String>,
    pub body_hash: Option<String>,
    pub rule: Option<String>,
    pub risk_score: i64,
    pub blocked: bool,
    pub failure: bool,
    pub mark: String,
    pub occurred_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AlertRow {
    pub id: String,
    pub service: String,
    pub path: Option<String>,
    pub rule: String,
    pub severity: String,
    pub message: String,
    pub status: String,
    pub repo_path: Option<String>,
    pub commit_sha: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingRow {
    pub id: String,
    pub repo_path: String,
    pub service: Option<String>,
    pub osv_id: String,
    pub severity: String,
    pub package: String,
    pub ecosystem: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub lockfile: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProposalRow {
    pub id: String,
    pub finding_id: String,
    pub repo_path: String,
    pub lockfile: String,
    pub package: String,
    pub ecosystem: String,
    pub from_version: String,
    pub to_version: String,
    pub status: String,
    pub note: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct InvestigationRow {
    pub id: String,
    pub event_id: String,
    pub summary: String,
    pub reply: String,
    pub provider: String,
    pub model: String,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct AiSecret {
    pub provider: String,
    pub model: String,
    pub base_url: String,
    pub api_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObserveHead {
    First,
    Unchanged,
    Changed,
}

#[derive(Clone)]
pub struct Store {
    pool: SqlitePool,
    key: [u8; 32],
}

impl std::fmt::Debug for Store {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Store")
    }
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  name TEXT NOT NULL,
  capabilities TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  last_login_at TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  base_url TEXT,
  key_nonce TEXT,
  key_cipher TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS services (
  name TEXT PRIMARY KEY,
  upstream TEXT NOT NULL,
  repo_path TEXT,
  auto_apply INTEGER NOT NULL DEFAULT 0,
  proxied INTEGER NOT NULL DEFAULT 0,
  last_check_at TEXT,
  last_ok INTEGER,
  last_error TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS repo_heads (
  repo_path TEXT PRIMARY KEY,
  sha TEXT,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY,
  service TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  query TEXT,
  status INTEGER,
  src_ip TEXT,
  user_agent TEXT,
  body_hash TEXT,
  rule TEXT,
  risk_score INTEGER NOT NULL DEFAULT 0,
  blocked INTEGER NOT NULL DEFAULT 0,
  failure INTEGER NOT NULL DEFAULT 0,
  mark TEXT NOT NULL,
  occurred_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(occurred_at);
CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  service TEXT NOT NULL,
  path TEXT,
  rule TEXT NOT NULL,
  severity TEXT NOT NULL,
  message TEXT NOT NULL,
  status TEXT NOT NULL,
  repo_path TEXT,
  commit_sha TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS investigations (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL,
  summary TEXT NOT NULL,
  reply TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  repo_path TEXT NOT NULL,
  service TEXT,
  osv_id TEXT NOT NULL,
  severity TEXT NOT NULL,
  package TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  installed_version TEXT NOT NULL,
  fixed_version TEXT,
  lockfile TEXT,
  created_at TEXT NOT NULL,
  UNIQUE(repo_path, osv_id, package)
);
CREATE TABLE IF NOT EXISTS patch_proposals (
  id TEXT PRIMARY KEY,
  finding_id TEXT NOT NULL,
  repo_path TEXT NOT NULL,
  lockfile TEXT NOT NULL,
  package TEXT NOT NULL,
  ecosystem TEXT NOT NULL,
  from_version TEXT NOT NULL,
  to_version TEXT NOT NULL,
  status TEXT NOT NULL,
  note TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS endpoints (
  service TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  PRIMARY KEY (service, method, path)
);
CREATE TABLE IF NOT EXISTS mcp_tokens (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS db_targets (
  name TEXT PRIMARY KEY,
  engine TEXT NOT NULL,
  display TEXT NOT NULL,
  dsn_nonce TEXT NOT NULL,
  dsn_cipher TEXT NOT NULL,
  terminate_threats INTEGER NOT NULL DEFAULT 0,
  version TEXT,
  db_user TEXT,
  last_scan_at TEXT,
  last_error TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS db_findings (
  id TEXT PRIMARY KEY,
  target TEXT NOT NULL,
  key TEXT NOT NULL,
  category TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT NOT NULL,
  fix_sql TEXT,
  rollback_sql TEXT,
  transactional INTEGER NOT NULL DEFAULT 1,
  status TEXT NOT NULL,
  result TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE (target, key)
);
CREATE TABLE IF NOT EXISTS db_threats (
  target TEXT NOT NULL,
  key TEXT NOT NULL,
  rule TEXT NOT NULL,
  severity TEXT NOT NULL,
  query TEXT NOT NULL,
  db_user TEXT,
  client TEXT,
  action TEXT,
  seen_at TEXT NOT NULL,
  PRIMARY KEY (target, key)
);
CREATE TABLE IF NOT EXISTS request_details (
  event_id TEXT PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE,
  flagged INTEGER NOT NULL DEFAULT 0,
  detail TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_request_details_flagged ON request_details(flagged, created_at);
CREATE TABLE IF NOT EXISTS ip_policy (
  service TEXT PRIMARY KEY,
  block_datacenter INTEGER NOT NULL DEFAULT 0,
  block_tor INTEGER NOT NULL DEFAULT 0,
  block_listed INTEGER NOT NULL DEFAULT 0,
  allow TEXT NOT NULL DEFAULT '',
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_findings (
  id TEXT PRIMARY KEY,
  source TEXT NOT NULL,
  target TEXT NOT NULL,
  key TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  UNIQUE (source, target, key)
);
CREATE INDEX IF NOT EXISTS idx_scan_findings_seen ON scan_findings(last_seen);
"#;

#[derive(Debug, Clone, Serialize)]
pub struct DbTarget {
    pub name: String,
    pub engine: String,
    pub display: String,
    pub terminate_threats: bool,
    pub version: Option<String>,
    pub db_user: Option<String>,
    pub last_scan_at: Option<String>,
    pub last_error: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DbFindingRow {
    pub id: String,
    pub target: String,
    pub key: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub fix_sql: Option<String>,
    pub rollback_sql: Option<String>,
    pub transactional: bool,
    pub status: String,
    pub result: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct NewDbFinding {
    pub key: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub detail: String,
    pub fix_sql: Option<String>,
    pub rollback_sql: Option<String>,
    pub transactional: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DbThreatRow {
    pub target: String,
    pub key: String,
    pub rule: String,
    pub severity: String,
    pub query: String,
    pub db_user: Option<String>,
    pub client: Option<String>,
    pub action: Option<String>,
    pub seen_at: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScanFindingRow {
    pub id: String,
    pub source: String,
    pub target: String,
    pub key: String,
    pub severity: String,
    pub title: String,
    pub detail: serde_json::Value,
    pub status: String,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone)]
pub struct NewScanFinding {
    pub key: String,
    pub severity: String,
    pub title: String,
    pub detail: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct IpPolicy {
    pub service: String,
    pub block_datacenter: bool,
    pub block_tor: bool,
    pub block_listed: bool,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
}

impl Store {
    pub async fn open(data_dir: &Path) -> Result<Self, StoreError> {
        std::fs::create_dir_all(data_dir)?;
        let key = crypto::load_or_create_key(&data_dir.join(".master-key"))?;
        let db_path = data_dir.join("symbiote.db");
        let options = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true)
            .foreign_keys(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await?;
        sqlx::query("PRAGMA journal_mode=WAL").execute(&pool).await?;
        for statement in SCHEMA.split(';') {
            let statement = statement.trim();
            if statement.is_empty() {
                continue;
            }
            sqlx::query(statement).execute(&pool).await?;
        }
        let columns: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info('ip_policy')")
            .fetch_all(&pool)
            .await?;
        if !columns.iter().any(|column| column == "deny") {
            sqlx::query("ALTER TABLE ip_policy ADD COLUMN deny TEXT NOT NULL DEFAULT ''")
                .execute(&pool)
                .await?;
        }
        Ok(Self { pool, key })
    }

    pub async fn user_count(&self) -> Result<i64, StoreError> {
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&self.pool)
            .await?;
        Ok(count)
    }

    pub async fn bootstrap(
        &self,
        email: &str,
        name: &str,
        password: &str,
    ) -> Result<User, StoreError> {
        let email = normalize_email(email)?;
        let name = clean_name(name)?;
        check_password(password)?;
        let hash = crypto::hash_password(password)?;
        let mut tx = self.pool.begin().await?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(tx.as_mut())
            .await?;
        if count > 0 {
            return Err(StoreError::AlreadySetup);
        }
        let user = insert_user(&mut tx, &email, &name, &hash, &caps::ALL_CAPS).await?;
        tx.commit().await?;
        Ok(user)
    }

    pub async fn create_user(
        &self,
        email: &str,
        name: &str,
        password: &str,
        capabilities: &[Capability],
    ) -> Result<User, StoreError> {
        let email = normalize_email(email)?;
        let name = clean_name(name)?;
        check_password(password)?;
        if capabilities.is_empty() {
            return Err(StoreError::Bad("a user needs at least one capability".into()));
        }
        let hash = crypto::hash_password(password)?;
        let mut tx = self.pool.begin().await?;
        let exists: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE email = ?")
            .bind(&email)
            .fetch_one(tx.as_mut())
            .await?;
        if exists > 0 {
            return Err(StoreError::Bad("email already exists".into()));
        }
        let user = insert_user(&mut tx, &email, &name, &hash, capabilities).await?;
        tx.commit().await?;
        Ok(user)
    }

    pub async fn verify_login(&self, email: &str, password: &str) -> Result<User, StoreError> {
        let email = email.trim().to_lowercase();
        let row = sqlx::query(
            "SELECT id, email, password_hash, name, capabilities, active FROM users WHERE email = ?",
        )
        .bind(&email)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Err(StoreError::InvalidCredentials);
        };
        let hash: String = row.get("password_hash");
        if !crypto::verify_password(password, &hash) {
            return Err(StoreError::InvalidCredentials);
        }
        let user = user_from_row(&row)?;
        if !user.active {
            return Err(StoreError::Bad("account disabled".into()));
        }
        sqlx::query("UPDATE users SET last_login_at = ? WHERE id = ?")
            .bind(now())
            .bind(&user.id)
            .execute(&self.pool)
            .await?;
        Ok(user)
    }

    pub async fn get_user(&self, id: &str) -> Result<User, StoreError> {
        let row = sqlx::query(
            "SELECT id, email, password_hash, name, capabilities, active FROM users WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        user_from_row(&row)
    }

    pub async fn get_user_by_email(&self, email: &str) -> Result<User, StoreError> {
        let email = email.trim().to_lowercase();
        let row = sqlx::query(
            "SELECT id, email, password_hash, name, capabilities, active FROM users WHERE email = ?",
        )
        .bind(&email)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        user_from_row(&row)
    }

    pub async fn list_users(&self) -> Result<Vec<User>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, email, password_hash, name, capabilities, active FROM users ORDER BY email",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(user_from_row).collect()
    }

    pub async fn set_capabilities(
        &self,
        email: &str,
        capabilities: &[Capability],
    ) -> Result<User, StoreError> {
        if capabilities.is_empty() {
            return Err(StoreError::Bad("a user needs at least one capability".into()));
        }
        let user = self.get_user_by_email(email).await?;
        let dropping_admin = user.capabilities.contains(&Capability::ManageUsers)
            && !capabilities.contains(&Capability::ManageUsers);
        if dropping_admin {
            let managers: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM users WHERE active = 1 AND capabilities LIKE '%manage_users%'",
            )
            .fetch_one(&self.pool)
            .await?;
            if managers <= 1 {
                return Err(StoreError::Bad(
                    "the last admin must keep manage_users".into(),
                ));
            }
        }
        sqlx::query("UPDATE users SET capabilities = ? WHERE id = ?")
            .bind(caps::caps_json(capabilities))
            .bind(&user.id)
            .execute(&self.pool)
            .await?;
        self.get_user(&user.id).await
    }

    pub async fn set_active(&self, email: &str, active: bool) -> Result<User, StoreError> {
        let user = self.get_user_by_email(email).await?;
        if !active && user.capabilities.contains(&Capability::ManageUsers) {
            let managers: i64 = sqlx::query_scalar(
                "SELECT COUNT(*) FROM users WHERE active = 1 AND capabilities LIKE '%manage_users%'",
            )
            .fetch_one(&self.pool)
            .await?;
            if managers <= 1 {
                return Err(StoreError::Bad("cannot disable the last admin".into()));
            }
        }
        sqlx::query("UPDATE users SET active = ? WHERE id = ?")
            .bind(i64::from(active))
            .bind(&user.id)
            .execute(&self.pool)
            .await?;
        self.get_user(&user.id).await
    }

    pub async fn set_ai(
        &self,
        provider: &str,
        model: &str,
        base_url: &str,
        api_key: Option<&str>,
    ) -> Result<(), StoreError> {
        let (nonce, cipher) = match api_key {
            Some(key) if !key.is_empty() => {
                let (nonce, cipher) = crypto::seal(&self.key, key.as_bytes())?;
                (Some(nonce), Some(cipher))
            }
            _ => (None, None),
        };
        let existing = self.get_ai_raw().await?;
        let (nonce, cipher) = if nonce.is_none() {
            if let Some(row) = existing {
                (row.0, row.1)
            } else {
                (None, None)
            }
        } else {
            (nonce, cipher)
        };
        sqlx::query(
            "INSERT INTO ai_config (id, provider, model, base_url, key_nonce, key_cipher, updated_at)
             VALUES (1, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(id) DO UPDATE SET
               provider = excluded.provider,
               model = excluded.model,
               base_url = excluded.base_url,
               key_nonce = excluded.key_nonce,
               key_cipher = excluded.key_cipher,
               updated_at = excluded.updated_at",
        )
        .bind(provider)
        .bind(model)
        .bind(base_url)
        .bind(nonce)
        .bind(cipher)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_ai_raw(&self) -> Result<Option<(Option<String>, Option<String>)>, StoreError> {
        let row = sqlx::query("SELECT key_nonce, key_cipher FROM ai_config WHERE id = 1")
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.map(|row| (row.get("key_nonce"), row.get("key_cipher"))))
    }

    pub async fn get_ai(&self) -> Result<Option<AiSecret>, StoreError> {
        let row = sqlx::query(
            "SELECT provider, model, base_url, key_nonce, key_cipher FROM ai_config WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let nonce: Option<String> = row.get("key_nonce");
        let cipher: Option<String> = row.get("key_cipher");
        let api_key = match (nonce, cipher) {
            (Some(nonce), Some(cipher)) if !nonce.is_empty() && !cipher.is_empty() => {
                let plain = crypto::open(&self.key, &nonce, &cipher)?;
                String::from_utf8(plain).map_err(|_| StoreError::Bad("key encoding".into()))?
            }
            _ => String::new(),
        };
        Ok(Some(AiSecret {
            provider: row.get("provider"),
            model: row.get("model"),
            base_url: row.get::<Option<String>, _>("base_url").unwrap_or_default(),
            api_key,
        }))
    }

    pub async fn sync_service(
        &self,
        name: &str,
        upstream: &str,
        repo_path: Option<&str>,
        auto_apply_on_create: bool,
        make_proxied: bool,
    ) -> Result<(), StoreError> {
        let stamp = now();
        let existing = self.get_service(name).await?;
        if existing.is_none() {
            sqlx::query(
                "INSERT INTO services (name, upstream, repo_path, auto_apply, proxied, created_at)
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(name)
            .bind(upstream)
            .bind(repo_path)
            .bind(i64::from(auto_apply_on_create))
            .bind(i64::from(make_proxied))
            .bind(&stamp)
            .execute(&self.pool)
            .await?;
        } else {
            sqlx::query("UPDATE services SET upstream = ?, repo_path = COALESCE(?, repo_path) WHERE name = ?")
                .bind(upstream)
                .bind(repo_path)
                .bind(name)
                .execute(&self.pool)
                .await?;
        }
        if make_proxied {
            self.mark_proxied(name).await?;
        }
        if let Some(repo) = repo_path {
            self.ensure_watch(repo).await?;
        }
        Ok(())
    }

    pub async fn attach_service(
        &self,
        name: &str,
        upstream: &str,
        repo_path: Option<&str>,
    ) -> Result<ServiceRow, StoreError> {
        self.sync_service(name, upstream, repo_path, false, true).await?;
        self.get_service(name).await?.ok_or(StoreError::NotFound)
    }

    async fn mark_proxied(&self, name: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE services SET proxied = 0").execute(&self.pool).await?;
        sqlx::query("UPDATE services SET proxied = 1 WHERE name = ?")
            .bind(name)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn get_service(&self, name: &str) -> Result<Option<ServiceRow>, StoreError> {
        let row = sqlx::query(
            "SELECT name, upstream, repo_path, auto_apply, proxied, last_check_at, last_ok, last_error
             FROM services WHERE name = ?",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(service_from_row))
    }

    pub async fn list_services(&self) -> Result<Vec<ServiceRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT name, upstream, repo_path, auto_apply, proxied, last_check_at, last_ok, last_error
             FROM services ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(service_from_row).collect())
    }

    pub async fn proxied_service(&self) -> Result<Option<ServiceRow>, StoreError> {
        let row = sqlx::query(
            "SELECT name, upstream, repo_path, auto_apply, proxied, last_check_at, last_ok, last_error
             FROM services WHERE proxied = 1 LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(service_from_row))
    }

    pub async fn set_auto_apply(&self, name: &str, enabled: bool) -> Result<ServiceRow, StoreError> {
        let changed = sqlx::query("UPDATE services SET auto_apply = ? WHERE name = ?")
            .bind(i64::from(enabled))
            .bind(name)
            .execute(&self.pool)
            .await?;
        if changed.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_service(name).await?.ok_or(StoreError::NotFound)
    }

    pub async fn add_db_target(&self, name: &str, engine: &str, display: &str, dsn: &str, terminate: bool) -> Result<DbTarget, StoreError> {
        let (nonce, cipher) = crypto::seal(&self.key, dsn.as_bytes())?;
        sqlx::query(
            "INSERT INTO db_targets (name, engine, display, dsn_nonce, dsn_cipher, terminate_threats, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(name) DO UPDATE SET engine = excluded.engine, display = excluded.display,
               dsn_nonce = excluded.dsn_nonce, dsn_cipher = excluded.dsn_cipher,
               terminate_threats = excluded.terminate_threats, last_error = NULL",
        )
        .bind(name)
        .bind(engine)
        .bind(display)
        .bind(nonce)
        .bind(cipher)
        .bind(i64::from(terminate))
        .bind(now())
        .execute(&self.pool)
        .await?;
        self.get_db_target(name).await?.ok_or(StoreError::NotFound)
    }

    pub async fn get_db_target(&self, name: &str) -> Result<Option<DbTarget>, StoreError> {
        let row = sqlx::query(
            "SELECT name, engine, display, terminate_threats, version, db_user, last_scan_at, last_error, created_at FROM db_targets WHERE name = ?",
        )
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(db_target_from_row))
    }

    pub async fn list_db_targets(&self) -> Result<Vec<DbTarget>, StoreError> {
        let rows = sqlx::query(
            "SELECT name, engine, display, terminate_threats, version, db_user, last_scan_at, last_error, created_at FROM db_targets ORDER BY name",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(db_target_from_row).collect())
    }

    pub async fn db_target_dsn(&self, name: &str) -> Result<String, StoreError> {
        let row = sqlx::query("SELECT dsn_nonce, dsn_cipher FROM db_targets WHERE name = ?")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::NotFound)?;
        let plain = crypto::open(&self.key, &row.get::<String, _>("dsn_nonce"), &row.get::<String, _>("dsn_cipher"))?;
        String::from_utf8(plain).map_err(|_| StoreError::Bad("connection string encoding".into()))
    }

    pub async fn remove_db_target(&self, name: &str) -> Result<(), StoreError> {
        let changed = sqlx::query("DELETE FROM db_targets WHERE name = ?").bind(name).execute(&self.pool).await?;
        if changed.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        sqlx::query("DELETE FROM db_findings WHERE target = ?").bind(name).execute(&self.pool).await?;
        sqlx::query("DELETE FROM db_threats WHERE target = ?").bind(name).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn set_db_protection(&self, name: &str, terminate: bool) -> Result<DbTarget, StoreError> {
        let changed = sqlx::query("UPDATE db_targets SET terminate_threats = ? WHERE name = ?")
            .bind(i64::from(terminate))
            .bind(name)
            .execute(&self.pool)
            .await?;
        if changed.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_db_target(name).await?.ok_or(StoreError::NotFound)
    }

    pub async fn record_db_scan(&self, name: &str, version: Option<&str>, user: Option<&str>, error: Option<&str>) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE db_targets SET last_scan_at = ?, last_error = ?, version = COALESCE(?, version), db_user = COALESCE(?, db_user) WHERE name = ?",
        )
        .bind(now())
        .bind(error)
        .bind(version)
        .bind(user)
        .bind(name)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn sync_db_findings(&self, target: &str, findings: &[NewDbFinding]) -> Result<Vec<DbFindingRow>, StoreError> {
        let stamp = now();
        let mut raised = Vec::new();
        let mut tx = self.pool.begin().await?;
        for f in findings {
            let existing = sqlx::query("SELECT id, status FROM db_findings WHERE target = ? AND key = ?")
                .bind(target)
                .bind(&f.key)
                .fetch_optional(&mut *tx)
                .await?;
            let (id, reopen) = match existing {
                Some(row) => {
                    let status: String = row.get("status");
                    let reopen = matches!(status.as_str(), "resolved" | "applied" | "rolled_back");
                    let next = if reopen { "open".to_string() } else { status };
                    let id: String = row.get("id");
                    sqlx::query(
                        "UPDATE db_findings SET category = ?, severity = ?, title = ?, detail = ?, fix_sql = ?, rollback_sql = ?,
                           transactional = ?, status = ?, updated_at = ? WHERE id = ?",
                    )
                    .bind(&f.category)
                    .bind(&f.severity)
                    .bind(&f.title)
                    .bind(&f.detail)
                    .bind(&f.fix_sql)
                    .bind(&f.rollback_sql)
                    .bind(i64::from(f.transactional))
                    .bind(&next)
                    .bind(&stamp)
                    .bind(&id)
                    .execute(&mut *tx)
                    .await?;
                    (id, reopen)
                }
                None => {
                    let id = Uuid::new_v4().to_string();
                    sqlx::query(
                        "INSERT INTO db_findings (id, target, key, category, severity, title, detail, fix_sql, rollback_sql, transactional, status, created_at, updated_at)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)",
                    )
                    .bind(&id)
                    .bind(target)
                    .bind(&f.key)
                    .bind(&f.category)
                    .bind(&f.severity)
                    .bind(&f.title)
                    .bind(&f.detail)
                    .bind(&f.fix_sql)
                    .bind(&f.rollback_sql)
                    .bind(i64::from(f.transactional))
                    .bind(&stamp)
                    .bind(&stamp)
                    .execute(&mut *tx)
                    .await?;
                    (id, true)
                }
            };
            if reopen {
                raised.push(id);
            }
        }
        let keys: Vec<&str> = findings.iter().map(|f| f.key.as_str()).collect();
        let open = sqlx::query("SELECT id, key FROM db_findings WHERE target = ? AND status IN ('open', 'failed')")
            .bind(target)
            .fetch_all(&mut *tx)
            .await?;
        for row in open {
            let key: String = row.get("key");
            if !keys.contains(&key.as_str()) {
                sqlx::query("UPDATE db_findings SET status = 'resolved', updated_at = ? WHERE id = ?")
                    .bind(&stamp)
                    .bind(row.get::<String, _>("id"))
                    .execute(&mut *tx)
                    .await?;
            }
        }
        tx.commit().await?;
        let mut rows = Vec::new();
        for id in raised {
            if let Some(row) = self.get_db_finding(&id).await? {
                rows.push(row);
            }
        }
        Ok(rows)
    }

    pub async fn get_db_finding(&self, id: &str) -> Result<Option<DbFindingRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id, target, key, category, severity, title, detail, fix_sql, rollback_sql, transactional, status, result, created_at, updated_at
             FROM db_findings WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(db_finding_from_row))
    }

    pub async fn list_db_findings(&self, target: Option<&str>, include_closed: bool) -> Result<Vec<DbFindingRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, target, key, category, severity, title, detail, fix_sql, rollback_sql, transactional, status, result, created_at, updated_at
             FROM db_findings
             WHERE (? IS NULL OR target = ?) AND (? = 1 OR status IN ('open', 'failed'))
             ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, category, title",
        )
        .bind(target)
        .bind(target)
        .bind(i64::from(include_closed))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(db_finding_from_row).collect())
    }

    pub async fn set_db_finding_status(&self, id: &str, status: &str, result: Option<&str>) -> Result<DbFindingRow, StoreError> {
        let changed = sqlx::query("UPDATE db_findings SET status = ?, result = ?, updated_at = ? WHERE id = ?")
            .bind(status)
            .bind(result)
            .bind(now())
            .bind(id)
            .execute(&self.pool)
            .await?;
        if changed.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_db_finding(id).await?.ok_or(StoreError::NotFound)
    }

    pub async fn resolve_stale_db_alerts(&self, target: &str) -> Result<u64, StoreError> {
        let done = sqlx::query(
            "UPDATE alerts SET status = 'resolved', updated_at = ?
             WHERE service = ? AND rule = 'db_vulnerability' AND status IN ('open', 'acknowledged')
               AND NOT EXISTS (SELECT 1 FROM db_findings f WHERE f.target = ? AND f.key = alerts.path AND f.status IN ('open', 'failed'))",
        )
        .bind(now())
        .bind(format!("db:{target}"))
        .bind(target)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected())
    }

    pub async fn record_db_threat(&self, threat: &DbThreatRow) -> Result<bool, StoreError> {
        let inserted = sqlx::query(
            "INSERT OR IGNORE INTO db_threats (target, key, rule, severity, query, db_user, client, action, seen_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&threat.target)
        .bind(&threat.key)
        .bind(&threat.rule)
        .bind(&threat.severity)
        .bind(&threat.query)
        .bind(&threat.db_user)
        .bind(&threat.client)
        .bind(&threat.action)
        .bind(&threat.seen_at)
        .execute(&self.pool)
        .await?;
        Ok(inserted.rows_affected() == 1)
    }

    pub async fn set_db_threat_action(&self, target: &str, key: &str, action: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE db_threats SET action = ? WHERE target = ? AND key = ?")
            .bind(action)
            .bind(target)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn list_db_threats(&self, target: Option<&str>, limit: i64) -> Result<Vec<DbThreatRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT target, key, rule, severity, query, db_user, client, action, seen_at FROM db_threats
             WHERE (? IS NULL OR target = ?) ORDER BY seen_at DESC LIMIT ?",
        )
        .bind(target)
        .bind(target)
        .bind(limit.clamp(1, 500))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| DbThreatRow {
                target: row.get("target"),
                key: row.get("key"),
                rule: row.get("rule"),
                severity: row.get("severity"),
                query: row.get("query"),
                db_user: row.get("db_user"),
                client: row.get("client"),
                action: row.get("action"),
                seen_at: row.get("seen_at"),
            })
            .collect())
    }

    pub async fn ip_policy(&self, service: &str) -> Result<IpPolicy, StoreError> {
        for key in [service, "*"] {
            let row = sqlx::query(
                "SELECT service, block_datacenter, block_tor, block_listed, allow, deny, updated_at FROM ip_policy WHERE service = ?",
            )
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
            if let Some(row) = row {
                let allow: String = row.get("allow");
                let deny: String = row.get("deny");
                return Ok(IpPolicy {
                    service: row.get("service"),
                    block_datacenter: row.get::<i64, _>("block_datacenter") != 0,
                    block_tor: row.get::<i64, _>("block_tor") != 0,
                    block_listed: row.get::<i64, _>("block_listed") != 0,
                    allow: allow.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect(),
                    deny: deny.lines().map(str::trim).filter(|l| !l.is_empty()).map(str::to_string).collect(),
                    updated_at: row.get("updated_at"),
                });
            }
        }
        Ok(IpPolicy { service: "*".into(), ..IpPolicy::default() })
    }

    pub async fn set_ip_policy(&self, policy: &IpPolicy) -> Result<IpPolicy, StoreError> {
        let service = if policy.service.trim().is_empty() { "*" } else { policy.service.trim() };
        sqlx::query(
            "INSERT INTO ip_policy (service, block_datacenter, block_tor, block_listed, allow, deny, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(service) DO UPDATE SET block_datacenter = excluded.block_datacenter,
               block_tor = excluded.block_tor, block_listed = excluded.block_listed,
               allow = excluded.allow, deny = excluded.deny, updated_at = excluded.updated_at",
        )
        .bind(service)
        .bind(i64::from(policy.block_datacenter))
        .bind(i64::from(policy.block_tor))
        .bind(i64::from(policy.block_listed))
        .bind(policy.allow.join("\n"))
        .bind(policy.deny.join("\n"))
        .bind(chrono::Utc::now().to_rfc3339())
        .execute(&self.pool)
        .await?;
        self.ip_policy(service).await
    }

    pub async fn deny_ip(&self, ip: &str) -> Result<bool, StoreError> {
        let mut policy = self.ip_policy("*").await?;
        if policy.deny.iter().any(|entry| entry == ip) || policy.allow.iter().any(|entry| entry == ip) {
            return Ok(false);
        }
        if policy.deny.len() >= 10_000 {
            policy.deny.remove(0);
        }
        policy.service = "*".into();
        policy.deny.push(ip.to_string());
        self.set_ip_policy(&policy).await?;
        Ok(true)
    }

    pub async fn setting(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?)
    }

    pub async fn set_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        )
        .bind(key)
        .bind(value)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn sync_scan_findings(&self, source: &str, target: &str, found: &[NewScanFinding], resolve_missing: bool) -> Result<Vec<ScanFindingRow>, StoreError> {
        let stamp = now();
        let mut fresh = Vec::new();
        let mut tx = self.pool.begin().await?;
        for item in found {
            let id = Uuid::new_v4().to_string();
            let inserted: Option<String> = sqlx::query_scalar(
                "INSERT INTO scan_findings (id, source, target, key, severity, title, detail, status, first_seen, last_seen)
                 VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)
                 ON CONFLICT(source, target, key) DO UPDATE SET last_seen = excluded.last_seen, severity = excluded.severity,
                   title = excluded.title, detail = excluded.detail,
                   status = CASE WHEN scan_findings.status = 'resolved' THEN 'open' ELSE scan_findings.status END
                 RETURNING CASE WHEN first_seen = last_seen THEN id END",
            )
            .bind(&id)
            .bind(source)
            .bind(target)
            .bind(&item.key)
            .bind(&item.severity)
            .bind(&item.title)
            .bind(item.detail.to_string())
            .bind(&stamp)
            .bind(&stamp)
            .fetch_one(&mut *tx)
            .await?;
            if inserted.is_some() {
                fresh.push(ScanFindingRow {
                    id,
                    source: source.into(),
                    target: target.into(),
                    key: item.key.clone(),
                    severity: item.severity.clone(),
                    title: item.title.clone(),
                    detail: item.detail.clone(),
                    status: "open".into(),
                    first_seen: stamp.clone(),
                    last_seen: stamp.clone(),
                });
            }
        }
        if resolve_missing {
            sqlx::query("UPDATE scan_findings SET status = 'resolved' WHERE source = ? AND target = ? AND last_seen <> ? AND status = 'open'")
                .bind(source)
                .bind(target)
                .bind(&stamp)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(fresh)
    }

    pub async fn list_scan_findings(&self, source: Option<&str>, include_resolved: bool, limit: i64) -> Result<Vec<ScanFindingRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, source, target, key, severity, title, detail, status, first_seen, last_seen FROM scan_findings
             WHERE (?1 IS NULL OR source = ?1) AND (?2 OR status = 'open')
             ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, last_seen DESC
             LIMIT ?3",
        )
        .bind(source)
        .bind(include_resolved)
        .bind(limit.clamp(1, 500))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| ScanFindingRow {
                id: row.get("id"),
                source: row.get("source"),
                target: row.get("target"),
                key: row.get("key"),
                severity: row.get("severity"),
                title: row.get("title"),
                detail: serde_json::from_str(&row.get::<String, _>("detail")).unwrap_or(serde_json::Value::Null),
                status: row.get("status"),
                first_seen: row.get("first_seen"),
                last_seen: row.get("last_seen"),
            })
            .collect())
    }

    pub async fn set_scan_finding_status(&self, id: &str, status: &str) -> Result<(), StoreError> {
        if !matches!(status, "open" | "resolved" | "ignored") {
            return Err(StoreError::Bad("status must be open, resolved or ignored".into()));
        }
        let done = sqlx::query("UPDATE scan_findings SET status = ? WHERE id = ?").bind(status).bind(id).execute(&self.pool).await?;
        if done.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    pub async fn ensure_watch(&self, repo_path: &str) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO repo_heads (repo_path, sha, updated_at) VALUES (?, NULL, ?)
             ON CONFLICT(repo_path) DO NOTHING",
        )
        .bind(repo_path)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn watch_paths(&self) -> Result<Vec<String>, StoreError> {
        let mut paths = Vec::new();
        let heads = sqlx::query("SELECT repo_path FROM repo_heads")
            .fetch_all(&self.pool)
            .await?;
        for row in heads {
            paths.push(row.get("repo_path"));
        }
        let services = sqlx::query("SELECT repo_path FROM services WHERE repo_path IS NOT NULL")
            .fetch_all(&self.pool)
            .await?;
        for row in services {
            let path: String = row.get("repo_path");
            if !paths.iter().any(|item| item == &path) {
                paths.push(path);
            }
        }
        Ok(paths)
    }

    pub async fn is_configured_repo(&self, repo_path: &Path) -> Result<bool, StoreError> {
        let needle = repo_path.to_string_lossy().to_string();
        let paths = self.watch_paths().await?;
        Ok(paths.iter().any(|path| paths_match(path, &needle)))
    }

    pub async fn observe_head(&self, repo_path: &str, sha: &str) -> Result<ObserveHead, StoreError> {
        let row = sqlx::query("SELECT sha FROM repo_heads WHERE repo_path = ?")
            .bind(repo_path)
            .fetch_optional(&self.pool)
            .await?;
        let stamp = now();
        let Some(row) = row else {
            sqlx::query("INSERT INTO repo_heads (repo_path, sha, updated_at) VALUES (?, ?, ?)")
                .bind(repo_path)
                .bind(sha)
                .bind(&stamp)
                .execute(&self.pool)
                .await?;
            return Ok(ObserveHead::First);
        };
        let previous: Option<String> = row.get("sha");
        sqlx::query("UPDATE repo_heads SET sha = ?, updated_at = ? WHERE repo_path = ?")
            .bind(sha)
            .bind(&stamp)
            .bind(repo_path)
            .execute(&self.pool)
            .await?;
        match previous {
            None => Ok(ObserveHead::First),
            Some(old) if old == sha => Ok(ObserveHead::Unchanged),
            Some(_) => Ok(ObserveHead::Changed),
        }
    }

    pub async fn record_event(
        &self,
        event: NewEvent,
        alert_threshold: i64,
    ) -> Result<EventRow, StoreError> {
        let id = Uuid::new_v4().to_string();
        let occurred = event.occurred_at.unwrap_or_else(now);
        sqlx::query(
            "INSERT INTO events
             (id, service, method, path, query, status, src_ip, user_agent, body_hash, rule, risk_score, blocked, failure, mark, occurred_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(&event.service)
        .bind(&event.method)
        .bind(&event.path)
        .bind(&event.query)
        .bind(event.status)
        .bind(&event.src_ip)
        .bind(&event.user_agent)
        .bind(&event.body_hash)
        .bind(&event.rule)
        .bind(event.risk_score)
        .bind(i64::from(event.blocked))
        .bind(i64::from(event.failure))
        .bind(&event.mark)
        .bind(&occurred)
        .execute(&self.pool)
        .await?;

        sqlx::query(
            "INSERT INTO endpoints (service, method, path, last_seen) VALUES (?, ?, ?, ?)
             ON CONFLICT(service, method, path) DO UPDATE SET last_seen = excluded.last_seen",
        )
        .bind(&event.service)
        .bind(&event.method)
        .bind(&event.path)
        .bind(&occurred)
        .execute(&self.pool)
        .await?;

        let should_alert = event.blocked || event.failure || event.risk_score >= alert_threshold;
        if should_alert {
            let rule = event.rule.clone().unwrap_or_else(|| {
                if event.failure {
                    "upstream_failure".into()
                } else {
                    "risk".into()
                }
            });
            let severity = if event.risk_score >= 60 || event.failure {
                "critical"
            } else {
                "high"
            };
            let message = if event.blocked {
                format!("blocked {rule} on {}", event.path)
            } else if event.failure {
                format!("failure {} on {}", event.status.unwrap_or(0), event.path)
            } else {
                format!("risk {} on {}", event.risk_score, event.path)
            };
            self.open_alert(&event.service, Some(&event.path), &rule, severity, &message, None, None)
                .await?;
        }

        self.get_event(&id).await
    }

    pub async fn get_event(&self, id: &str) -> Result<EventRow, StoreError> {
        let row = sqlx::query(
            "SELECT id, service, method, path, query, status, src_ip, user_agent, body_hash, rule, risk_score, blocked, failure, mark, occurred_at
             FROM events WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        Ok(event_from_row(&row))
    }

    pub async fn save_request_detail(&self, event_id: &str, flagged: bool, detail: &str) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT OR REPLACE INTO request_details (event_id, flagged, detail, created_at) VALUES (?, ?, ?, ?)",
        )
        .bind(event_id)
        .bind(i64::from(flagged))
        .bind(detail)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn request_detail(&self, event_id: &str) -> Result<Option<serde_json::Value>, StoreError> {
        let detail: Option<String> = sqlx::query_scalar("SELECT detail FROM request_details WHERE event_id = ?")
            .bind(event_id)
            .fetch_optional(&self.pool)
            .await?;
        Ok(detail.and_then(|text| serde_json::from_str(&text).ok()))
    }

    pub async fn hunt_requests(&self, filter: &HuntFilter) -> Result<Vec<RequestSummary>, StoreError> {
        let blank = |value: &Option<String>| value.as_deref().map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
        let rows = sqlx::query(
            "SELECT e.id, e.service, e.method, e.path, e.query, e.status, e.src_ip, e.user_agent, e.body_hash, e.rule,
                    e.risk_score, e.blocked, e.failure, e.mark, e.occurred_at,
                    d.detail IS NOT NULL AS has_detail,
                    json_extract(d.detail, '$.rules') AS rules,
                    coalesce(json_extract(d.detail, '$.hit_count'), 0) AS hit_count
             FROM events e LEFT JOIN request_details d ON d.event_id = e.id
             WHERE (?1 = 0 OR e.blocked = 1 OR e.risk_score > 0 OR d.flagged = 1)
               AND (?2 IS NULL OR e.rule = ?2 OR EXISTS (SELECT 1 FROM json_each(d.detail, '$.rules') j WHERE j.value = ?2))
               AND (?3 IS NULL OR e.src_ip = ?3)
               AND (?4 IS NULL OR e.method = ?4)
               AND (?5 IS NULL OR instr(lower(e.path || ' ' || coalesce(e.query, '') || ' ' || coalesce(e.user_agent, '') || ' '
                    || coalesce(e.src_ip, '') || ' ' || coalesce(d.detail, '')), lower(?5)) > 0)
               AND (?6 IS NULL OR e.service = ?6)
               AND (?7 IS NULL OR e.occurred_at < ?7)
             ORDER BY e.occurred_at DESC LIMIT ?8",
        )
        .bind(i64::from(filter.flagged))
        .bind(blank(&filter.rule))
        .bind(blank(&filter.ip))
        .bind(blank(&filter.method).map(|m| m.to_ascii_uppercase()))
        .bind(blank(&filter.text))
        .bind(blank(&filter.service))
        .bind(blank(&filter.before))
        .bind(filter.limit.clamp(1, 500))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| {
                let rules: Option<String> = row.get("rules");
                RequestSummary {
                    event: event_from_row(row),
                    rules: rules.and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default(),
                    hit_count: row.get("hit_count"),
                    has_detail: row.get::<i64, _>("has_detail") != 0,
                }
            })
            .collect())
    }

    pub async fn request_rule_counts(&self, since: &str) -> Result<Vec<(String, i64)>, StoreError> {
        let rows = sqlx::query(
            "SELECT rule, COUNT(*) AS hits FROM (
                SELECT e.id AS id, e.rule AS rule FROM events e WHERE e.rule IS NOT NULL AND e.occurred_at >= ?1
                UNION
                SELECT d.event_id AS id, j.value AS rule FROM request_details d, json_each(d.detail, '$.rules') j
                WHERE d.created_at >= ?1
             ) GROUP BY rule ORDER BY hits DESC, rule LIMIT 40",
        )
        .bind(since)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(|row| (row.get("rule"), row.get("hits"))).collect())
    }

    pub async fn prune_request_details(&self, keep_clean: i64) -> Result<u64, StoreError> {
        let result = sqlx::query(
            "DELETE FROM request_details WHERE flagged = 0 AND event_id NOT IN (
                SELECT event_id FROM request_details WHERE flagged = 0 ORDER BY created_at DESC LIMIT ?
             )",
        )
        .bind(keep_clean.max(0))
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected())
    }

    pub async fn list_events(&self, limit: i64) -> Result<Vec<EventRow>, StoreError> {
        let limit = limit.clamp(1, 200);
        let rows = sqlx::query(
            "SELECT id, service, method, path, query, status, src_ip, user_agent, body_hash, rule, risk_score, blocked, failure, mark, occurred_at
             FROM events ORDER BY occurred_at DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(event_from_row).collect())
    }

    pub async fn open_alert(
        &self,
        service: &str,
        path: Option<&str>,
        rule: &str,
        severity: &str,
        message: &str,
        repo_path: Option<&str>,
        commit_sha: Option<&str>,
    ) -> Result<AlertRow, StoreError> {
        if let Some(sha) = commit_sha {
            if let Some(existing) = sqlx::query(
                "SELECT id, service, path, rule, severity, message, status, repo_path, commit_sha, created_at, updated_at
                 FROM alerts WHERE commit_sha = ? LIMIT 1",
            )
            .bind(sha)
            .fetch_optional(&self.pool)
            .await?
            {
                return Ok(alert_from_row(&existing));
            }
        }
        let existing = sqlx::query(
            "SELECT id, service, path, rule, severity, message, status, repo_path, commit_sha, created_at, updated_at
             FROM alerts
             WHERE service = ? AND rule = ? AND status = 'open' AND IFNULL(path, '') = IFNULL(?, '')
             LIMIT 1",
        )
        .bind(service)
        .bind(rule)
        .bind(path)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(row) = existing {
            let id: String = row.get("id");
            sqlx::query("UPDATE alerts SET updated_at = ?, message = ? WHERE id = ?")
                .bind(now())
                .bind(message)
                .bind(&id)
                .execute(&self.pool)
                .await?;
            return self.get_alert(&id).await;
        }
        let id = Uuid::new_v4().to_string();
        let stamp = now();
        sqlx::query(
            "INSERT INTO alerts
             (id, service, path, rule, severity, message, status, repo_path, commit_sha, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(service)
        .bind(path)
        .bind(rule)
        .bind(severity)
        .bind(message)
        .bind(repo_path)
        .bind(commit_sha)
        .bind(&stamp)
        .bind(&stamp)
        .execute(&self.pool)
        .await?;
        self.get_alert(&id).await
    }

    pub async fn get_alert(&self, id: &str) -> Result<AlertRow, StoreError> {
        let row = sqlx::query(
            "SELECT id, service, path, rule, severity, message, status, repo_path, commit_sha, created_at, updated_at
             FROM alerts WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        Ok(alert_from_row(&row))
    }

    pub async fn list_alerts(&self, limit: i64) -> Result<Vec<AlertRow>, StoreError> {
        let limit = limit.clamp(1, 200);
        let rows = sqlx::query(
            "SELECT id, service, path, rule, severity, message, status, repo_path, commit_sha, created_at, updated_at
             FROM alerts ORDER BY updated_at DESC LIMIT ?",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(alert_from_row).collect())
    }

    pub async fn set_alert_status(&self, id: &str, status: &str) -> Result<AlertRow, StoreError> {
        if !matches!(status, "open" | "acknowledged" | "resolved") {
            return Err(StoreError::Bad("unknown alert status".into()));
        }
        let changed = sqlx::query("UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?")
            .bind(status)
            .bind(now())
            .bind(id)
            .execute(&self.pool)
            .await?;
        if changed.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_alert(id).await
    }

    pub async fn resolve_open_rule(&self, service: &str, rule: &str) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE alerts SET status = 'resolved', updated_at = ? WHERE service = ? AND rule = ? AND status = 'open'",
        )
        .bind(now())
        .bind(service)
        .bind(rule)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn mark_health(
        &self,
        name: &str,
        ok: bool,
        detail: Option<&str>,
    ) -> Result<(), StoreError> {
        let current = self.get_service(name).await?.ok_or(StoreError::NotFound)?;
        let was_ok = current.last_ok;
        sqlx::query(
            "UPDATE services SET last_check_at = ?, last_ok = ?, last_error = ? WHERE name = ?",
        )
        .bind(now())
        .bind(i64::from(ok))
        .bind(if ok { None } else { detail })
        .bind(name)
        .execute(&self.pool)
        .await?;
        match (was_ok, ok) {
            (Some(true) | None, false) | (Some(false), false) if was_ok != Some(false) => {
                self.record_event(
                    NewEvent {
                        service: name.into(),
                        method: "GET".into(),
                        path: "/".into(),
                        query: None,
                        status: None,
                        src_ip: None,
                        user_agent: None,
                        body_hash: None,
                        rule: Some("upstream_failure".into()),
                        risk_score: 60,
                        blocked: false,
                        failure: true,
                        mark: "failure".into(),
                        occurred_at: None,
                    },
                    40,
                )
                .await?;
            }
            (Some(false), true) => {
                self.resolve_open_rule(name, "upstream_failure").await?;
                self.record_event(
                    NewEvent {
                        service: name.into(),
                        method: "GET".into(),
                        path: "/".into(),
                        query: None,
                        status: Some(200),
                        src_ip: None,
                        user_agent: None,
                        body_hash: None,
                        rule: Some("upstream_recovered".into()),
                        risk_score: 0,
                        blocked: false,
                        failure: false,
                        mark: "recovery".into(),
                        occurred_at: None,
                    },
                    40,
                )
                .await?;
            }
            _ => {}
        }
        Ok(())
    }

    pub async fn insert_finding(
        &self,
        repo_path: &str,
        service: Option<&str>,
        osv_id: &str,
        severity: &str,
        package: &str,
        ecosystem: &str,
        installed_version: &str,
        fixed_version: Option<&str>,
        lockfile: Option<&str>,
    ) -> Result<Option<String>, StoreError> {
        let id = Uuid::new_v4().to_string();
        let row = sqlx::query(
            "INSERT INTO findings
             (id, repo_path, service, osv_id, severity, package, ecosystem, installed_version, fixed_version, lockfile, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(repo_path, osv_id, package) DO NOTHING
             RETURNING id",
        )
        .bind(&id)
        .bind(repo_path)
        .bind(service)
        .bind(osv_id)
        .bind(severity)
        .bind(package)
        .bind(ecosystem)
        .bind(installed_version)
        .bind(fixed_version)
        .bind(lockfile)
        .bind(now())
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| row.get("id")))
    }

    pub async fn list_findings(&self, limit: i64) -> Result<Vec<FindingRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, repo_path, service, osv_id, severity, package, ecosystem, installed_version, fixed_version, lockfile, created_at
             FROM findings ORDER BY created_at DESC LIMIT ?",
        )
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| FindingRow {
                id: row.get("id"),
                repo_path: row.get("repo_path"),
                service: row.get("service"),
                osv_id: row.get("osv_id"),
                severity: row.get("severity"),
                package: row.get("package"),
                ecosystem: row.get("ecosystem"),
                installed_version: row.get("installed_version"),
                fixed_version: row.get("fixed_version"),
                lockfile: row.get("lockfile"),
                created_at: row.get("created_at"),
            })
            .collect())
    }

    pub async fn insert_proposal(
        &self,
        finding_id: &str,
        repo_path: &str,
        lockfile: &str,
        package: &str,
        ecosystem: &str,
        from_version: &str,
        to_version: &str,
    ) -> Result<ProposalRow, StoreError> {
        let existing = sqlx::query(
            "SELECT id FROM patch_proposals WHERE finding_id = ? AND status IN ('proposed', 'applied') LIMIT 1",
        )
        .bind(finding_id)
        .fetch_optional(&self.pool)
        .await?;
        if let Some(row) = existing {
            return self.get_proposal(&row.get::<String, _>("id")).await;
        }
        let id = Uuid::new_v4().to_string();
        let stamp = now();
        sqlx::query(
            "INSERT INTO patch_proposals
             (id, finding_id, repo_path, lockfile, package, ecosystem, from_version, to_version, status, note, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'proposed', NULL, ?, ?)",
        )
        .bind(&id)
        .bind(finding_id)
        .bind(repo_path)
        .bind(lockfile)
        .bind(package)
        .bind(ecosystem)
        .bind(from_version)
        .bind(to_version)
        .bind(&stamp)
        .bind(&stamp)
        .execute(&self.pool)
        .await?;
        self.get_proposal(&id).await
    }

    pub async fn get_proposal(&self, id: &str) -> Result<ProposalRow, StoreError> {
        let row = sqlx::query(
            "SELECT id, finding_id, repo_path, lockfile, package, ecosystem, from_version, to_version, status, note, created_at, updated_at
             FROM patch_proposals WHERE id = ?",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(StoreError::NotFound)?;
        Ok(proposal_from_row(&row))
    }

    pub async fn list_proposals(&self, limit: i64) -> Result<Vec<ProposalRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, finding_id, repo_path, lockfile, package, ecosystem, from_version, to_version, status, note, created_at, updated_at
             FROM patch_proposals ORDER BY updated_at DESC LIMIT ?",
        )
        .bind(limit.clamp(1, 200))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(proposal_from_row).collect())
    }

    pub async fn set_proposal(
        &self,
        id: &str,
        status: &str,
        note: Option<&str>,
    ) -> Result<ProposalRow, StoreError> {
        if !matches!(status, "proposed" | "applied" | "rejected") {
            return Err(StoreError::Bad("unknown proposal status".into()));
        }
        let changed = sqlx::query(
            "UPDATE patch_proposals SET status = ?, note = ?, updated_at = ? WHERE id = ?",
        )
        .bind(status)
        .bind(note)
        .bind(now())
        .bind(id)
        .execute(&self.pool)
        .await?;
        if changed.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        self.get_proposal(id).await
    }

    pub async fn record_investigation(
        &self,
        event_id: &str,
        summary: &str,
        reply: &str,
        provider: &str,
        model: &str,
        created_by: &str,
    ) -> Result<InvestigationRow, StoreError> {
        let id = Uuid::new_v4().to_string();
        let stamp = now();
        let reply = reply.chars().take(16_000).collect::<String>();
        sqlx::query(
            "INSERT INTO investigations
             (id, event_id, summary, reply, provider, model, created_by, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(event_id)
        .bind(summary)
        .bind(&reply)
        .bind(provider)
        .bind(model)
        .bind(created_by)
        .bind(&stamp)
        .execute(&self.pool)
        .await?;
        Ok(InvestigationRow {
            id,
            event_id: event_id.into(),
            summary: summary.into(),
            reply,
            provider: provider.into(),
            model: model.into(),
            created_by: created_by.into(),
            created_at: stamp,
        })
    }

    pub async fn list_investigations(&self, limit: i64) -> Result<Vec<InvestigationRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, event_id, summary, reply, provider, model, created_by, created_at
             FROM investigations ORDER BY created_at DESC LIMIT ?",
        )
        .bind(limit.clamp(1, 100))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| InvestigationRow {
                id: row.get("id"),
                event_id: row.get("event_id"),
                summary: row.get("summary"),
                reply: row.get("reply"),
                provider: row.get("provider"),
                model: row.get("model"),
                created_by: row.get("created_by"),
                created_at: row.get("created_at"),
            })
            .collect())
    }

    pub async fn create_mcp_token(&self, user_id: &str) -> Result<String, StoreError> {
        let token = crypto::random_token();
        let hash = crypto::sha256_hex(token.as_bytes());
        sqlx::query("INSERT INTO mcp_tokens (id, user_id, token_hash, created_at) VALUES (?, ?, ?, ?)")
            .bind(Uuid::new_v4().to_string())
            .bind(user_id)
            .bind(hash)
            .bind(now())
            .execute(&self.pool)
            .await?;
        Ok(token)
    }

    pub async fn user_for_token(&self, token: &str) -> Result<User, StoreError> {
        let hash = crypto::sha256_hex(token.as_bytes());
        let row = sqlx::query("SELECT user_id FROM mcp_tokens WHERE token_hash = ?")
            .bind(hash)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::NotFound)?;
        let user_id: String = row.get("user_id");
        self.get_user(&user_id).await
    }

    pub async fn purge_events(&self, retention_days: i64) -> Result<u64, StoreError> {
        let cutoff = Utc::now() - chrono::Duration::days(retention_days.max(1));
        let result = sqlx::query("DELETE FROM events WHERE occurred_at < ?")
            .bind(cutoff.to_rfc3339())
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }

    pub async fn service_for_repo(&self, repo_path: &str) -> Result<Option<ServiceRow>, StoreError> {
        let rows = self.list_services().await?;
        Ok(rows.into_iter().find(|service| {
            service
                .repo_path
                .as_deref()
                .is_some_and(|path| paths_match(path, repo_path))
        }))
    }
}

fn now() -> String {
    Utc::now().to_rfc3339()
}

fn normalize_email(email: &str) -> Result<String, StoreError> {
    let email = email.trim().to_lowercase();
    let Some((name, domain)) = email.split_once('@') else {
        return Err(StoreError::Bad("email is not valid".into()));
    };
    if name.is_empty() || !domain.contains('.') || email.len() > 255 {
        return Err(StoreError::Bad("email is not valid".into()));
    }
    Ok(email)
}

fn clean_name(name: &str) -> Result<String, StoreError> {
    let name = name.trim();
    if name.is_empty() || name.len() > 128 {
        return Err(StoreError::Bad("name is required".into()));
    }
    Ok(name.to_string())
}

fn check_password(password: &str) -> Result<(), StoreError> {
    if password.len() < 8 || password.len() > 200 {
        return Err(StoreError::Bad("password must be 8 to 200 characters".into()));
    }
    Ok(())
}

async fn insert_user(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    email: &str,
    name: &str,
    hash: &str,
    capabilities: &[Capability],
) -> Result<User, StoreError> {
    let id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO users (id, email, password_hash, name, capabilities, active, created_at)
         VALUES (?, ?, ?, ?, ?, 1, ?)",
    )
    .bind(&id)
    .bind(email)
    .bind(hash)
    .bind(name)
    .bind(caps::caps_json(capabilities))
    .bind(now())
    .execute(tx.as_mut())
    .await?;
    Ok(User {
        id,
        email: email.into(),
        name: name.into(),
        capabilities: capabilities.to_vec(),
        active: true,
    })
}

fn user_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<User, StoreError> {
    let caps_text: String = row.get("capabilities");
    Ok(User {
        id: row.get("id"),
        email: row.get("email"),
        name: row.get("name"),
        capabilities: caps::parse_caps(&caps_text),
        active: row.get::<i64, _>("active") != 0,
    })
}

fn service_from_row(row: &sqlx::sqlite::SqliteRow) -> ServiceRow {
    let last_ok: Option<i64> = row.get("last_ok");
    ServiceRow {
        name: row.get("name"),
        upstream: row.get("upstream"),
        repo_path: row.get("repo_path"),
        auto_apply: row.get::<i64, _>("auto_apply") != 0,
        proxied: row.get::<i64, _>("proxied") != 0,
        last_check_at: row.get("last_check_at"),
        last_ok: last_ok.map(|value| value != 0),
        last_error: row.get("last_error"),
    }
}

fn event_from_row(row: &sqlx::sqlite::SqliteRow) -> EventRow {
    EventRow {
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
    }
}

fn alert_from_row(row: &sqlx::sqlite::SqliteRow) -> AlertRow {
    AlertRow {
        id: row.get("id"),
        service: row.get("service"),
        path: row.get("path"),
        rule: row.get("rule"),
        severity: row.get("severity"),
        message: row.get("message"),
        status: row.get("status"),
        repo_path: row.get("repo_path"),
        commit_sha: row.get("commit_sha"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn proposal_from_row(row: &sqlx::sqlite::SqliteRow) -> ProposalRow {
    ProposalRow {
        id: row.get("id"),
        finding_id: row.get("finding_id"),
        repo_path: row.get("repo_path"),
        lockfile: row.get("lockfile"),
        package: row.get("package"),
        ecosystem: row.get("ecosystem"),
        from_version: row.get("from_version"),
        to_version: row.get("to_version"),
        status: row.get("status"),
        note: row.get("note"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

fn paths_match(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    match (PathBuf::from(left).canonicalize(), PathBuf::from(right).canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

fn db_target_from_row(row: &sqlx::sqlite::SqliteRow) -> DbTarget {
    DbTarget {
        name: row.get("name"),
        engine: row.get("engine"),
        display: row.get("display"),
        terminate_threats: row.get::<i64, _>("terminate_threats") != 0,
        version: row.get("version"),
        db_user: row.get("db_user"),
        last_scan_at: row.get("last_scan_at"),
        last_error: row.get("last_error"),
        created_at: row.get("created_at"),
    }
}

fn db_finding_from_row(row: &sqlx::sqlite::SqliteRow) -> DbFindingRow {
    DbFindingRow {
        id: row.get("id"),
        target: row.get("target"),
        key: row.get("key"),
        category: row.get("category"),
        severity: row.get("severity"),
        title: row.get("title"),
        detail: row.get("detail"),
        fix_sql: row.get("fix_sql"),
        rollback_sql: row.get("rollback_sql"),
        transactional: row.get::<i64, _>("transactional") != 0,
        status: row.get("status"),
        result: row.get("result"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
    }
}

impl Store {
    pub async fn list_alerts_with_rule_prefix(&self, prefix: &str, service: Option<&str>, include_closed: bool, limit: i64) -> Result<Vec<AlertRow>, StoreError> {
        let pattern = format!("{}%", prefix.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_"));
        let rows = sqlx::query(
            "SELECT id, service, path, rule, severity, message, status, repo_path, commit_sha, created_at, updated_at
             FROM alerts
             WHERE rule LIKE ? ESCAPE '\\' AND (? IS NULL OR service = ?) AND (? = 1 OR status != 'resolved')
             ORDER BY updated_at DESC LIMIT ?",
        )
        .bind(pattern)
        .bind(service)
        .bind(service)
        .bind(include_closed as i64)
        .bind(limit.clamp(1, 500))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.iter().map(alert_from_row).collect())
    }
}

pub type TrafficBucket = (String, i64, i64, i64);
pub type TrafficSource = (String, i64, i64, i64, i64, Option<String>, String);

impl Store {
    pub async fn traffic_buckets(&self, since: &str, width: i64) -> Result<Vec<TrafficBucket>, StoreError> {
        let rows = sqlx::query(
            "SELECT substr(occurred_at, 1, ?2) AS bucket, COUNT(*) AS total,
                    SUM(blocked) AS blocked,
                    SUM(CASE WHEN blocked = 0 AND risk_score > 0 THEN 1 ELSE 0 END) AS flagged
             FROM events WHERE occurred_at >= ?1 AND src_ip IS NOT NULL
             GROUP BY bucket ORDER BY bucket",
        )
        .bind(since)
        .bind(width.clamp(10, 19))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| (row.get("bucket"), row.get("total"), row.get::<Option<i64>, _>("blocked").unwrap_or(0), row.get::<Option<i64>, _>("flagged").unwrap_or(0)))
            .collect())
    }

    pub async fn traffic_totals(&self, since: &str, until: &str) -> Result<(i64, i64, i64, i64), StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS total, SUM(blocked) AS blocked,
                    SUM(CASE WHEN blocked = 0 AND risk_score > 0 THEN 1 ELSE 0 END) AS flagged,
                    COUNT(DISTINCT src_ip) AS ips
             FROM events WHERE occurred_at >= ?1 AND occurred_at < ?2 AND src_ip IS NOT NULL",
        )
        .bind(since)
        .bind(until)
        .fetch_one(&self.pool)
        .await?;
        Ok((
            row.get("total"),
            row.get::<Option<i64>, _>("blocked").unwrap_or(0),
            row.get::<Option<i64>, _>("flagged").unwrap_or(0),
            row.get("ips"),
        ))
    }

    pub async fn traffic_sources(&self, since: &str, limit: i64) -> Result<Vec<TrafficSource>, StoreError> {
        let rows = sqlx::query(
            "SELECT src_ip, COUNT(*) AS total, SUM(blocked) AS blocked,
                    SUM(CASE WHEN blocked = 0 AND risk_score > 0 THEN 1 ELSE 0 END) AS flagged,
                    MAX(risk_score) AS risk,
                    MAX(CASE WHEN rule IS NOT NULL THEN occurred_at || '|' || rule END) AS last_rule,
                    MAX(occurred_at) AS last_seen
             FROM events WHERE occurred_at >= ?1 AND src_ip IS NOT NULL
             GROUP BY src_ip ORDER BY SUM(blocked) + COUNT(*) DESC, last_seen DESC LIMIT ?2",
        )
        .bind(since)
        .bind(limit.clamp(1, 1000))
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .iter()
            .map(|row| {
                let last_rule: Option<String> = row.get("last_rule");
                (
                    row.get("src_ip"),
                    row.get("total"),
                    row.get::<Option<i64>, _>("blocked").unwrap_or(0),
                    row.get::<Option<i64>, _>("flagged").unwrap_or(0),
                    row.get::<Option<i64>, _>("risk").unwrap_or(0),
                    last_rule.and_then(|text| text.split_once('|').map(|(_, rule)| rule.to_string())),
                    row.get("last_seen"),
                )
            })
            .collect())
    }
}
