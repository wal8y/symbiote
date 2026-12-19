use serde::Serialize;
use serde_json::Value;
use sqlx::{Row, SqlitePool};
use uuid::Uuid;

use crate::db::{now, Store, StoreError};
use crate::migrations;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS playbooks (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  owner TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 0,
  version INTEGER NOT NULL DEFAULT 1,
  trigger_kind TEXT NOT NULL,
  definition TEXT NOT NULL,
  template_key TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_run_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_playbooks_trigger ON playbooks(trigger_kind, enabled);
CREATE TABLE IF NOT EXISTS playbook_versions (
  playbook_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  definition TEXT NOT NULL,
  author TEXT NOT NULL,
  note TEXT,
  created_at TEXT NOT NULL,
  PRIMARY KEY (playbook_id, version)
);
CREATE TABLE IF NOT EXISTS playbook_runs (
  id TEXT PRIMARY KEY,
  playbook_id TEXT NOT NULL,
  playbook_name TEXT NOT NULL,
  version INTEGER NOT NULL,
  status TEXT NOT NULL,
  dry_run INTEGER NOT NULL DEFAULT 0,
  trigger_kind TEXT NOT NULL,
  trigger_event TEXT,
  subject_type TEXT,
  subject_id TEXT,
  dedupe_key TEXT,
  started_by TEXT NOT NULL,
  context TEXT NOT NULL DEFAULT '{}',
  steps TEXT NOT NULL DEFAULT '[]',
  pc INTEGER NOT NULL DEFAULT 0,
  chain TEXT NOT NULL DEFAULT '[]',
  error TEXT,
  resume_at TEXT,
  created_at TEXT NOT NULL,
  started_at TEXT,
  finished_at TEXT,
  duration_ms INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_playbook_runs_dedupe ON playbook_runs(dedupe_key) WHERE dedupe_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_playbook_runs_playbook ON playbook_runs(playbook_id, created_at);
CREATE INDEX IF NOT EXISTS idx_playbook_runs_status ON playbook_runs(status);
CREATE INDEX IF NOT EXISTS idx_playbook_runs_created ON playbook_runs(created_at);
CREATE TABLE IF NOT EXISTS playbook_approvals (
  id TEXT PRIMARY KEY,
  run_id TEXT NOT NULL,
  playbook_id TEXT NOT NULL,
  playbook_name TEXT NOT NULL,
  step_id TEXT NOT NULL,
  message TEXT NOT NULL,
  status TEXT NOT NULL,
  on_timeout TEXT NOT NULL DEFAULT 'reject',
  requested_at TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  decided_by TEXT,
  decided_at TEXT,
  comment TEXT
);
CREATE INDEX IF NOT EXISTS idx_playbook_approvals_status ON playbook_approvals(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_playbook_approvals_run ON playbook_approvals(run_id);
CREATE TABLE IF NOT EXISTS playbook_blocks (
  ip TEXT PRIMARY KEY,
  playbook_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  expires_at TEXT,
  created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS subject_notes (
  id TEXT PRIMARY KEY,
  subject_type TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  author TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_subject_notes_subject ON subject_notes(subject_type, subject_id, created_at)
"#;

pub(crate) async fn migrate(pool: &SqlitePool) -> Result<(), StoreError> {
    migrations::apply(pool, SCHEMA).await
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybookRow {
    pub id: String,
    pub name: String,
    pub description: String,
    pub owner: String,
    pub enabled: bool,
    pub version: i64,
    pub trigger_kind: String,
    pub definition: Value,
    pub template_key: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub last_run_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybookVersionRow {
    pub playbook_id: String,
    pub version: i64,
    pub definition: Value,
    pub author: String,
    pub note: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybookRunRow {
    pub id: String,
    pub playbook_id: String,
    pub playbook_name: String,
    pub version: i64,
    pub status: String,
    pub dry_run: bool,
    pub trigger_kind: String,
    pub trigger_event: Option<String>,
    pub subject_type: Option<String>,
    pub subject_id: Option<String>,
    #[serde(skip)]
    pub dedupe_key: Option<String>,
    pub started_by: String,
    pub context: Value,
    pub steps: Value,
    pub pc: i64,
    pub chain: Vec<String>,
    pub error: Option<String>,
    pub resume_at: Option<String>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub duration_ms: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlaybookApprovalRow {
    pub id: String,
    pub run_id: String,
    pub playbook_id: String,
    pub playbook_name: String,
    pub step_id: String,
    pub message: String,
    pub status: String,
    pub on_timeout: String,
    pub requested_at: String,
    pub expires_at: String,
    pub decided_by: Option<String>,
    pub decided_at: Option<String>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubjectNote {
    pub id: String,
    pub kind: String,
    pub author: String,
    pub body: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default)]
pub struct RunFilter {
    pub playbook_id: Option<String>,
    pub status: Option<String>,
    pub subject_id: Option<String>,
    pub include_dry: bool,
    pub limit: i64,
    pub offset: i64,
}

fn json_of(text: Option<String>, fallback: Value) -> Value {
    text.and_then(|t| serde_json::from_str::<Value>(&t).ok()).unwrap_or(fallback)
}

fn playbook_from(row: &sqlx::sqlite::SqliteRow) -> PlaybookRow {
    PlaybookRow {
        id: row.get("id"),
        name: row.get("name"),
        description: row.get("description"),
        owner: row.get("owner"),
        enabled: row.get::<i64, _>("enabled") != 0,
        version: row.get("version"),
        trigger_kind: row.get("trigger_kind"),
        definition: json_of(row.get("definition"), Value::Null),
        template_key: row.get("template_key"),
        created_at: row.get("created_at"),
        updated_at: row.get("updated_at"),
        last_run_at: row.get("last_run_at"),
    }
}

fn run_from(row: &sqlx::sqlite::SqliteRow) -> PlaybookRunRow {
    PlaybookRunRow {
        id: row.get("id"),
        playbook_id: row.get("playbook_id"),
        playbook_name: row.get("playbook_name"),
        version: row.get("version"),
        status: row.get("status"),
        dry_run: row.get::<i64, _>("dry_run") != 0,
        trigger_kind: row.get("trigger_kind"),
        trigger_event: row.get("trigger_event"),
        subject_type: row.get("subject_type"),
        subject_id: row.get("subject_id"),
        dedupe_key: row.get("dedupe_key"),
        started_by: row.get("started_by"),
        context: json_of(row.get("context"), Value::Object(Default::default())),
        steps: json_of(row.get("steps"), Value::Array(Vec::new())),
        pc: row.get("pc"),
        chain: row
            .get::<Option<String>, _>("chain")
            .and_then(|t| serde_json::from_str::<Vec<String>>(&t).ok())
            .unwrap_or_default(),
        error: row.get("error"),
        resume_at: row.get("resume_at"),
        created_at: row.get("created_at"),
        started_at: row.get("started_at"),
        finished_at: row.get("finished_at"),
        duration_ms: row.get("duration_ms"),
    }
}

fn approval_from(row: &sqlx::sqlite::SqliteRow) -> PlaybookApprovalRow {
    PlaybookApprovalRow {
        id: row.get("id"),
        run_id: row.get("run_id"),
        playbook_id: row.get("playbook_id"),
        playbook_name: row.get("playbook_name"),
        step_id: row.get("step_id"),
        message: row.get("message"),
        status: row.get("status"),
        on_timeout: row.get("on_timeout"),
        requested_at: row.get("requested_at"),
        expires_at: row.get("expires_at"),
        decided_by: row.get("decided_by"),
        decided_at: row.get("decided_at"),
        comment: row.get("comment"),
    }
}

macro_rules! run_columns {
    () => {
        "SELECT id, playbook_id, playbook_name, version, status, dry_run, trigger_kind, trigger_event, subject_type, subject_id, dedupe_key,
                started_by, context, steps, pc, chain, error, resume_at, created_at, started_at, finished_at, duration_ms FROM playbook_runs"
    };
}

macro_rules! approval_columns {
    () => {
        "SELECT id, run_id, playbook_id, playbook_name, step_id, message, status, on_timeout, requested_at, expires_at, decided_by, decided_at, comment FROM playbook_approvals"
    };
}

const MAX_DEFINITION: usize = 256 * 1024;

fn definition_text(value: &Value) -> Result<String, StoreError> {
    let text = value.to_string();
    if text.len() > MAX_DEFINITION {
        return Err(StoreError::Bad("playbook is too large".into()));
    }
    Ok(text)
}

fn clip(value: &str, max: usize) -> String {
    value.chars().take(max).collect()
}

impl Store {
    pub async fn list_playbooks(&self) -> Result<Vec<PlaybookRow>, StoreError> {
        let rows = sqlx::query(concat!("SELECT id, name, description, owner, enabled, version, trigger_kind, definition, template_key, created_at, updated_at, last_run_at FROM playbooks", " ORDER BY name COLLATE NOCASE"))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(playbook_from).collect())
    }

    pub async fn enabled_playbooks(&self) -> Result<Vec<PlaybookRow>, StoreError> {
        let rows = sqlx::query(concat!("SELECT id, name, description, owner, enabled, version, trigger_kind, definition, template_key, created_at, updated_at, last_run_at FROM playbooks", " WHERE enabled = 1"))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(playbook_from).collect())
    }

    pub async fn playbook(&self, id: &str) -> Result<PlaybookRow, StoreError> {
        let row = sqlx::query(concat!("SELECT id, name, description, owner, enabled, version, trigger_kind, definition, template_key, created_at, updated_at, last_run_at FROM playbooks", " WHERE id = ?"))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::NotFound)?;
        Ok(playbook_from(&row))
    }

    pub async fn create_playbook(&self, name: &str, description: &str, owner: &str, trigger_kind: &str, definition: &Value, template_key: Option<&str>) -> Result<PlaybookRow, StoreError> {
        let id = Uuid::new_v4().to_string();
        let stamp = now();
        let text = definition_text(definition)?;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM playbooks").fetch_one(&self.pool).await?;
        if count >= 500 {
            return Err(StoreError::Bad("too many playbooks (500 maximum)".into()));
        }
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO playbooks (id, name, description, owner, enabled, version, trigger_kind, definition, template_key, created_at, updated_at)
             VALUES (?, ?, ?, ?, 0, 1, ?, ?, ?, ?, ?)",
        )
        .bind(&id)
        .bind(clip(name, 120))
        .bind(clip(description, 2000))
        .bind(clip(owner, 128))
        .bind(trigger_kind)
        .bind(&text)
        .bind(template_key)
        .bind(&stamp)
        .bind(&stamp)
        .execute(&mut *tx)
        .await?;
        sqlx::query("INSERT INTO playbook_versions (playbook_id, version, definition, author, note, created_at) VALUES (?, 1, ?, ?, ?, ?)")
            .bind(&id)
            .bind(&text)
            .bind(clip(owner, 128))
            .bind("Created")
            .bind(&stamp)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        self.playbook(&id).await
    }

    pub async fn save_playbook_version(&self, id: &str, name: &str, description: &str, trigger_kind: &str, definition: &Value, author: &str, note: Option<&str>) -> Result<PlaybookRow, StoreError> {
        let text = definition_text(definition)?;
        let stamp = now();
        let mut tx = self.pool.begin().await?;
        let current: Option<i64> = sqlx::query_scalar("SELECT version FROM playbooks WHERE id = ?").bind(id).fetch_optional(&mut *tx).await?;
        let version = current.ok_or(StoreError::NotFound)? + 1;
        sqlx::query("UPDATE playbooks SET name = ?, description = ?, trigger_kind = ?, definition = ?, version = ?, updated_at = ? WHERE id = ?")
            .bind(clip(name, 120))
            .bind(clip(description, 2000))
            .bind(trigger_kind)
            .bind(&text)
            .bind(version)
            .bind(&stamp)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO playbook_versions (playbook_id, version, definition, author, note, created_at) VALUES (?, ?, ?, ?, ?, ?)")
            .bind(id)
            .bind(version)
            .bind(&text)
            .bind(clip(author, 128))
            .bind(note.map(|n| clip(n, 500)))
            .bind(&stamp)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM playbook_versions WHERE playbook_id = ? AND version <= ? AND version NOT IN (SELECT DISTINCT version FROM playbook_runs WHERE playbook_id = ?)",
        )
        .bind(id)
        .bind(version - 200)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        self.playbook(id).await
    }

    pub async fn set_playbook_enabled(&self, id: &str, enabled: bool) -> Result<PlaybookRow, StoreError> {
        let changed = sqlx::query("UPDATE playbooks SET enabled = ?, updated_at = ? WHERE id = ?")
            .bind(i64::from(enabled))
            .bind(now())
            .bind(id)
            .execute(&self.pool)
            .await?;
        if changed.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        self.playbook(id).await
    }

    pub async fn delete_playbook(&self, id: &str) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        let gone = sqlx::query("DELETE FROM playbooks WHERE id = ?").bind(id).execute(&mut *tx).await?.rows_affected() > 0;
        sqlx::query("DELETE FROM playbook_versions WHERE playbook_id = ?").bind(id).execute(&mut *tx).await?;
        sqlx::query("UPDATE playbook_approvals SET status = 'cancelled', decided_at = ? WHERE playbook_id = ? AND status = 'pending'")
            .bind(now())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE playbook_runs SET status = 'cancelled', error = 'Playbook deleted', finished_at = ? WHERE playbook_id = ? AND status IN ('queued', 'running', 'waiting', 'waiting_approval')")
            .bind(now())
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(gone)
    }

    pub async fn playbook_versions(&self, id: &str) -> Result<Vec<PlaybookVersionRow>, StoreError> {
        let rows = sqlx::query("SELECT playbook_id, version, definition, author, note, created_at FROM playbook_versions WHERE playbook_id = ? ORDER BY version DESC LIMIT 200")
            .bind(id)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .iter()
            .map(|row| PlaybookVersionRow {
                playbook_id: row.get("playbook_id"),
                version: row.get("version"),
                definition: json_of(row.get("definition"), Value::Null),
                author: row.get("author"),
                note: row.get("note"),
                created_at: row.get("created_at"),
            })
            .collect())
    }

    pub async fn playbook_version(&self, id: &str, version: i64) -> Result<PlaybookVersionRow, StoreError> {
        let row = sqlx::query("SELECT playbook_id, version, definition, author, note, created_at FROM playbook_versions WHERE playbook_id = ? AND version = ?")
            .bind(id)
            .bind(version)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(StoreError::NotFound)?;
        Ok(PlaybookVersionRow {
            playbook_id: row.get("playbook_id"),
            version: row.get("version"),
            definition: json_of(row.get("definition"), Value::Null),
            author: row.get("author"),
            note: row.get("note"),
            created_at: row.get("created_at"),
        })
    }

    pub async fn insert_playbook_run(&self, run: &PlaybookRunRow) -> Result<Option<PlaybookRunRow>, StoreError> {
        let inserted = sqlx::query(
            "INSERT INTO playbook_runs (id, playbook_id, playbook_name, version, status, dry_run, trigger_kind, trigger_event, subject_type, subject_id,
                dedupe_key, started_by, context, steps, pc, chain, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
             ON CONFLICT DO NOTHING",
        )
        .bind(&run.id)
        .bind(&run.playbook_id)
        .bind(clip(&run.playbook_name, 120))
        .bind(run.version)
        .bind(&run.status)
        .bind(i64::from(run.dry_run))
        .bind(&run.trigger_kind)
        .bind(&run.trigger_event)
        .bind(&run.subject_type)
        .bind(&run.subject_id)
        .bind(&run.dedupe_key)
        .bind(clip(&run.started_by, 128))
        .bind(run.context.to_string())
        .bind(run.steps.to_string())
        .bind(serde_json::to_string(&run.chain).unwrap_or_else(|_| "[]".into()))
        .bind(&run.created_at)
        .execute(&self.pool)
        .await?;
        if inserted.rows_affected() == 0 {
            return Ok(None);
        }
        if !run.dry_run {
            sqlx::query("UPDATE playbooks SET last_run_at = ? WHERE id = ?").bind(&run.created_at).bind(&run.playbook_id).execute(&self.pool).await?;
        }
        Ok(Some(run.clone()))
    }

    pub async fn save_playbook_run(&self, run: &PlaybookRunRow) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE playbook_runs SET status = ?, context = ?, steps = ?, pc = ?, error = ?, resume_at = ?, started_at = ?, finished_at = ?, duration_ms = ?
             WHERE id = ? AND status <> 'cancelled'",
        )
        .bind(&run.status)
        .bind(run.context.to_string())
        .bind(run.steps.to_string())
        .bind(run.pc)
        .bind(run.error.as_deref().map(|e| clip(e, 2000)))
        .bind(&run.resume_at)
        .bind(&run.started_at)
        .bind(&run.finished_at)
        .bind(run.duration_ms)
        .bind(&run.id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn claim_playbook_run(&self, id: &str, from: &str) -> Result<bool, StoreError> {
        let changed = sqlx::query("UPDATE playbook_runs SET status = 'running', resume_at = NULL WHERE id = ? AND status = ?")
            .bind(id)
            .bind(from)
            .execute(&self.pool)
            .await?;
        Ok(changed.rows_affected() > 0)
    }

    pub async fn playbook_run(&self, id: &str) -> Result<PlaybookRunRow, StoreError> {
        let row = sqlx::query(concat!(run_columns!(), " WHERE id = ?")).bind(id).fetch_optional(&self.pool).await?.ok_or(StoreError::NotFound)?;
        Ok(run_from(&row))
    }

    pub async fn playbook_runs(&self, filter: &RunFilter) -> Result<(Vec<PlaybookRunRow>, i64), StoreError> {
        let rows = sqlx::query(concat!(
            run_columns!(),
            " WHERE (?1 IS NULL OR playbook_id = ?1) AND (?2 IS NULL OR status = ?2) AND (?3 IS NULL OR subject_id = ?3) AND (?4 = 1 OR dry_run = 0)
              ORDER BY created_at DESC LIMIT ?5 OFFSET ?6"
        ))
        .bind(&filter.playbook_id)
        .bind(&filter.status)
        .bind(&filter.subject_id)
        .bind(i64::from(filter.include_dry))
        .bind(filter.limit.clamp(1, 500))
        .bind(filter.offset.max(0))
        .fetch_all(&self.pool)
        .await?;
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM playbook_runs WHERE (?1 IS NULL OR playbook_id = ?1) AND (?2 IS NULL OR status = ?2) AND (?3 IS NULL OR subject_id = ?3) AND (?4 = 1 OR dry_run = 0)",
        )
        .bind(&filter.playbook_id)
        .bind(&filter.status)
        .bind(&filter.subject_id)
        .bind(i64::from(filter.include_dry))
        .fetch_one(&self.pool)
        .await?;
        Ok((rows.iter().map(run_from).collect(), total))
    }

    pub async fn due_playbook_runs(&self, at: &str, limit: i64) -> Result<Vec<PlaybookRunRow>, StoreError> {
        let rows = sqlx::query(concat!(run_columns!(), " WHERE status = 'waiting' AND resume_at IS NOT NULL AND resume_at <= ? ORDER BY resume_at LIMIT ?"))
            .bind(at)
            .bind(limit)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(run_from).collect())
    }

    pub async fn interrupted_playbook_runs(&self) -> Result<Vec<PlaybookRunRow>, StoreError> {
        let rows = sqlx::query(concat!(run_columns!(), " WHERE status IN ('queued', 'running') ORDER BY created_at LIMIT 1000"))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(run_from).collect())
    }

    pub async fn playbook_run_stats(&self, playbook_id: &str, since: &str) -> Result<Vec<(String, i64)>, StoreError> {
        Ok(sqlx::query_as("SELECT status, COUNT(*) FROM playbook_runs WHERE playbook_id = ? AND created_at >= ? AND dry_run = 0 GROUP BY status")
            .bind(playbook_id)
            .bind(since)
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn prune_playbook_runs(&self, before: &str) -> Result<u64, StoreError> {
        let done = sqlx::query("DELETE FROM playbook_runs WHERE created_at < ? AND status NOT IN ('queued', 'running', 'waiting', 'waiting_approval')")
            .bind(before)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM playbook_approvals WHERE requested_at < ? AND status <> 'pending'").bind(before).execute(&self.pool).await?;
        Ok(done.rows_affected())
    }

    pub async fn create_playbook_approval(&self, row: &PlaybookApprovalRow) -> Result<PlaybookApprovalRow, StoreError> {
        let mut made = row.clone();
        if made.id.is_empty() {
            made.id = Uuid::new_v4().to_string();
        }
        made.requested_at = now();
        made.status = "pending".into();
        sqlx::query(
            "INSERT INTO playbook_approvals (id, run_id, playbook_id, playbook_name, step_id, message, status, on_timeout, requested_at, expires_at)
             VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)",
        )
        .bind(&made.id)
        .bind(&made.run_id)
        .bind(&made.playbook_id)
        .bind(clip(&made.playbook_name, 120))
        .bind(clip(&made.step_id, 64))
        .bind(clip(&made.message, 4000))
        .bind(&made.on_timeout)
        .bind(&made.requested_at)
        .bind(&made.expires_at)
        .execute(&self.pool)
        .await?;
        Ok(made)
    }

    pub async fn playbook_approval(&self, id: &str) -> Result<PlaybookApprovalRow, StoreError> {
        let row = sqlx::query(concat!(approval_columns!(), " WHERE id = ?")).bind(id).fetch_optional(&self.pool).await?.ok_or(StoreError::NotFound)?;
        Ok(approval_from(&row))
    }

    pub async fn playbook_approvals(&self, status: Option<&str>, limit: i64) -> Result<Vec<PlaybookApprovalRow>, StoreError> {
        let rows = sqlx::query(concat!(approval_columns!(), " WHERE (?1 IS NULL OR status = ?1) ORDER BY requested_at DESC LIMIT ?2"))
            .bind(status)
            .bind(limit.clamp(1, 500))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(approval_from).collect())
    }

    pub async fn pending_approval_count(&self) -> Result<i64, StoreError> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM playbook_approvals WHERE status = 'pending'").fetch_one(&self.pool).await?)
    }

    pub async fn expired_playbook_approvals(&self, at: &str) -> Result<Vec<PlaybookApprovalRow>, StoreError> {
        let rows = sqlx::query(concat!(approval_columns!(), " WHERE status = 'pending' AND expires_at <= ? LIMIT 200"))
            .bind(at)
            .fetch_all(&self.pool)
            .await?;
        Ok(rows.iter().map(approval_from).collect())
    }

    pub async fn decide_playbook_approval(&self, id: &str, status: &str, by: &str, comment: Option<&str>) -> Result<Option<PlaybookApprovalRow>, StoreError> {
        let changed = sqlx::query("UPDATE playbook_approvals SET status = ?, decided_by = ?, decided_at = ?, comment = ? WHERE id = ? AND status = 'pending'")
            .bind(status)
            .bind(clip(by, 128))
            .bind(now())
            .bind(comment.map(|c| clip(c, 2000)))
            .bind(id)
            .execute(&self.pool)
            .await?;
        if changed.rows_affected() == 0 {
            return Ok(None);
        }
        self.playbook_approval(id).await.map(Some)
    }

    pub async fn cancel_run_approvals(&self, run_id: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE playbook_approvals SET status = 'cancelled', decided_at = ? WHERE run_id = ? AND status = 'pending'")
            .bind(now())
            .bind(run_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn record_playbook_block(&self, ip: &str, playbook_id: &str, run_id: &str, expires_at: Option<&str>) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO playbook_blocks (ip, playbook_id, run_id, expires_at, created_at) VALUES (?, ?, ?, ?, ?)
             ON CONFLICT(ip) DO UPDATE SET playbook_id = excluded.playbook_id, run_id = excluded.run_id, expires_at = excluded.expires_at",
        )
        .bind(ip)
        .bind(playbook_id)
        .bind(run_id)
        .bind(expires_at)
        .bind(now())
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn forget_playbook_block(&self, ip: &str) -> Result<bool, StoreError> {
        Ok(sqlx::query("DELETE FROM playbook_blocks WHERE ip = ?").bind(ip).execute(&self.pool).await?.rows_affected() > 0)
    }

    pub async fn expired_playbook_blocks(&self, at: &str) -> Result<Vec<String>, StoreError> {
        Ok(sqlx::query_scalar("SELECT ip FROM playbook_blocks WHERE expires_at IS NOT NULL AND expires_at <= ? LIMIT 500")
            .bind(at)
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn playbook_blocks(&self) -> Result<Vec<(String, String, Option<String>, String)>, StoreError> {
        Ok(sqlx::query_as("SELECT ip, playbook_id, expires_at, created_at FROM playbook_blocks ORDER BY created_at DESC LIMIT 1000")
            .fetch_all(&self.pool)
            .await?)
    }

    pub async fn set_ip_denied_entry(&self, ip: &str, denied: bool) -> Result<bool, StoreError> {
        let mut policy = self.ip_policy("*").await?;
        policy.service = "*".into();
        let present = policy.deny.iter().any(|entry| entry == ip);
        if denied == present {
            return Ok(false);
        }
        if denied {
            if policy.deny.len() >= 10_000 {
                policy.deny.remove(0);
            }
            policy.deny.push(ip.to_string());
        } else {
            policy.deny.retain(|entry| entry != ip);
        }
        self.set_ip_policy(&policy).await?;
        Ok(true)
    }

    pub async fn set_ip_allowed_entry(&self, ip: &str, allowed: bool) -> Result<bool, StoreError> {
        let mut policy = self.ip_policy("*").await?;
        policy.service = "*".into();
        let present = policy.allow.iter().any(|entry| entry == ip);
        if allowed == present {
            return Ok(false);
        }
        if allowed {
            if policy.allow.len() >= 10_000 {
                return Err(StoreError::Bad("allowlist is full".into()));
            }
            policy.allow.push(ip.to_string());
        } else {
            policy.allow.retain(|entry| entry != ip);
        }
        self.set_ip_policy(&policy).await?;
        Ok(true)
    }

    pub async fn add_subject_note(&self, subject_type: &str, subject_id: &str, kind: &str, author: &str, body: &str) -> Result<SubjectNote, StoreError> {
        let note = SubjectNote { id: Uuid::new_v4().to_string(), kind: clip(kind, 32), author: clip(author, 128), body: clip(body, 20_000), created_at: now() };
        sqlx::query("INSERT INTO subject_notes (id, subject_type, subject_id, kind, author, body, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)")
            .bind(&note.id)
            .bind(subject_type)
            .bind(subject_id)
            .bind(&note.kind)
            .bind(&note.author)
            .bind(&note.body)
            .bind(&note.created_at)
            .execute(&self.pool)
            .await?;
        Ok(note)
    }

    pub async fn subject_notes(&self, subject_type: &str, subject_id: &str, limit: i64) -> Result<Vec<SubjectNote>, StoreError> {
        let rows = sqlx::query("SELECT id, kind, author, body, created_at FROM subject_notes WHERE subject_type = ? AND subject_id = ? ORDER BY created_at DESC LIMIT ?")
            .bind(subject_type)
            .bind(subject_id)
            .bind(limit.clamp(1, 200))
            .fetch_all(&self.pool)
            .await?;
        Ok(rows
            .iter()
            .map(|row| SubjectNote { id: row.get("id"), kind: row.get("kind"), author: row.get("author"), body: row.get("body"), created_at: row.get("created_at") })
            .collect())
    }
}
