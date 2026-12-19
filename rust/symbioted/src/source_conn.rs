use std::str::FromStr;
use std::time::Duration;

use chrono::Utc;
use futures_util::TryStreamExt;
use mongodb::bson::{doc, Bson, Document};
use mongodb::options::ClientOptions;
use serde_json::{json, Map, Value};
use sqlx::mysql::{MySqlConnectOptions, MySqlPool, MySqlPoolOptions, MySqlRow, MySqlSslMode};
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgRow, PgSslMode};
use sqlx::{AssertSqlSafe, Row};

use crate::connparse::{build_uri, valid_ident, SourceConfig};
use crate::redact::redact_str;
use crate::source_detect::{build_scan_result, map_columns, score_table};

const MAX_TABLES: usize = 100;
const MAX_POLL_COLUMNS: usize = 80;

#[derive(Clone)]
pub enum Conn {
    Pg { pool: PgPool, schema: String },
    My { pool: MySqlPool },
    Mongo { client: mongodb::Client, db: String },
}

#[derive(Debug, Clone)]
pub struct PollSpec {
    pub table: String,
    pub ts_column: Option<String>,
    pub ts_type: String,
    pub columns: Vec<String>,
    pub batch: i64,
}

pub struct Polled {
    pub rows: Vec<Map<String, Value>>,
    pub cursor: Option<String>,
}

fn clean(err: impl std::fmt::Display) -> String {
    let text = redact_str(&err.to_string());
    text.chars().take(400).collect()
}

fn qpg(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn qmy(name: &str) -> String {
    format!("`{}`", name.replace('`', "``"))
}

fn my_text(row: &MySqlRow, idx: usize) -> Option<String> {
    row.try_get::<Option<String>, _>(idx)
        .ok()
        .flatten()
        .or_else(|| row.try_get::<Option<Vec<u8>>, _>(idx).ok().flatten().map(|b| String::from_utf8_lossy(&b).into_owned()))
}

fn my_int(row: &MySqlRow, idx: usize) -> i64 {
    row.try_get::<Option<i64>, _>(idx)
        .ok()
        .flatten()
        .or_else(|| row.try_get::<Option<u64>, _>(idx).ok().flatten().map(|v| v as i64))
        .or_else(|| row.try_get::<Option<i32>, _>(idx).ok().flatten().map(i64::from))
        .unwrap_or(0)
}

fn timeout(cfg: &SourceConfig) -> Duration {
    Duration::from_millis(cfg.connect_timeout_ms.clamp(500, 60_000))
}

pub async fn connect(cfg: &SourceConfig) -> Result<Conn, String> {
    let wait = timeout(cfg) + Duration::from_secs(2);
    match tokio::time::timeout(wait, connect_inner(cfg)).await {
        Ok(result) => result,
        Err(_) => Err("connection timed out".into()),
    }
}

async fn connect_inner(cfg: &SourceConfig) -> Result<Conn, String> {
    match cfg.kind.as_str() {
        "postgres" => {
            let mut options = if cfg.connection_mode == "uri" {
                PgConnectOptions::from_str(&build_uri(cfg)).map_err(clean)?
            } else {
                let mut o = PgConnectOptions::new()
                    .host(cfg.host.as_deref().unwrap_or("localhost"))
                    .port(cfg.port.unwrap_or(5432))
                    .database(cfg.database.as_deref().unwrap_or("postgres"));
                if let Some(user) = &cfg.username {
                    o = o.username(user);
                }
                if let Some(pass) = &cfg.password {
                    o = o.password(pass);
                }
                o.ssl_mode(PgSslMode::Disable)
            };
            if cfg.ssl {
                options = options.ssl_mode(if cfg.reject_unauthorized { PgSslMode::VerifyFull } else { PgSslMode::Require });
            }
            options = options.application_name("symbiote");
            let pool = PgPoolOptions::new()
                .max_connections(cfg.pool_max.clamp(1, 10))
                .acquire_timeout(timeout(cfg))
                .idle_timeout(Duration::from_secs(300))
                .connect_with(options)
                .await
                .map_err(clean)?;
            sqlx::query("SELECT 1").execute(&pool).await.map_err(clean)?;
            Ok(Conn::Pg { pool, schema: cfg.schema.clone().unwrap_or_else(|| "public".into()) })
        }
        "mysql" => {
            let mut options = if cfg.connection_mode == "uri" {
                MySqlConnectOptions::from_str(&build_uri(cfg)).map_err(clean)?
            } else {
                let mut o = MySqlConnectOptions::new()
                    .host(cfg.host.as_deref().unwrap_or("localhost"))
                    .port(cfg.port.unwrap_or(3306))
                    .database(cfg.database.as_deref().unwrap_or("mysql"));
                if let Some(user) = &cfg.username {
                    o = o.username(user);
                }
                if let Some(pass) = &cfg.password {
                    o = o.password(pass);
                }
                o.ssl_mode(MySqlSslMode::Preferred)
            };
            if cfg.ssl {
                options = options.ssl_mode(if cfg.reject_unauthorized { MySqlSslMode::VerifyIdentity } else { MySqlSslMode::Required });
            }
            let pool = MySqlPoolOptions::new()
                .max_connections(cfg.pool_max.clamp(1, 10))
                .acquire_timeout(timeout(cfg))
                .idle_timeout(Duration::from_secs(300))
                .connect_with(options)
                .await
                .map_err(clean)?;
            sqlx::query("SELECT 1").execute(&pool).await.map_err(clean)?;
            Ok(Conn::My { pool })
        }
        "mongodb" => {
            let mut options = ClientOptions::parse(build_uri(cfg)).await.map_err(clean)?;
            options.server_selection_timeout = Some(timeout(cfg));
            options.connect_timeout = Some(timeout(cfg));
            options.max_pool_size = Some(cfg.pool_max.clamp(1, 10));
            options.app_name = Some("symbiote".into());
            let db = cfg
                .database
                .clone()
                .or_else(|| options.default_database.clone())
                .unwrap_or_else(|| "test".into());
            if cfg.ssl && !cfg.reject_unauthorized {
                if let Some(mongodb::options::Tls::Enabled(tls)) = options.tls.as_mut() {
                    tls.allow_invalid_certificates = Some(true);
                }
            }
            let client = mongodb::Client::with_options(options).map_err(clean)?;
            client.database(&db).run_command(doc! {"ping": 1}).await.map_err(clean)?;
            Ok(Conn::Mongo { client, db })
        }
        other => Err(format!("Unsupported type: {other}")),
    }
}

pub async fn close(conn: Conn) {
    match conn {
        Conn::Pg { pool, .. } => pool.close().await,
        Conn::My { pool } => pool.close().await,
        Conn::Mongo { client, .. } => client.shutdown().await,
    }
}

pub async fn scan(conn: &Conn) -> Result<Value, String> {
    match conn {
        Conn::Pg { pool, schema } => scan_pg(pool, schema).await,
        Conn::My { pool } => scan_my(pool).await,
        Conn::Mongo { client, db } => scan_mongo(client, db).await,
    }
}

fn table_entry(name: &str, columns: Vec<(String, String)>, row_count: i64, latest: Option<String>, size: i64) -> Option<Value> {
    let names: Vec<String> = columns.iter().map(|(n, _)| n.clone()).collect();
    let mapping = map_columns(&names);
    let relevance = score_table(name, &mapping);
    if relevance == "none" {
        return None;
    }
    Some(json!({
        "table": name,
        "columns": columns.iter().map(|(n, t)| json!({"name": n, "type": t})).collect::<Vec<_>>(),
        "mapping": mapping,
        "relevance": relevance,
        "rowCount": row_count.max(0),
        "latestTs": latest,
        "sizeBytes": size.max(0),
    }))
}

async fn scan_pg(pool: &PgPool, schema: &str) -> Result<Value, String> {
    let tables: Vec<PgRow> = sqlx::query(
        "SELECT t.table_name::text AS table_name,
                COALESCE(pg_total_relation_size(format('%I.%I', t.table_schema, t.table_name)::regclass), 0)::bigint AS size_bytes
         FROM information_schema.tables t
         WHERE t.table_schema = $1 AND t.table_type = 'BASE TABLE'
         ORDER BY size_bytes DESC NULLS LAST LIMIT 100",
    )
    .bind(schema)
    .fetch_all(pool)
    .await
    .map_err(clean)?;
    let mut out = Vec::new();
    for row in tables.iter().take(MAX_TABLES) {
        let name: String = row.try_get("table_name").map_err(clean)?;
        let size: i64 = row.try_get("size_bytes").unwrap_or(0);
        let cols: Vec<PgRow> = sqlx::query(
            "SELECT column_name::text AS name, data_type::text AS kind FROM information_schema.columns
             WHERE table_schema = $1 AND table_name = $2 ORDER BY ordinal_position",
        )
        .bind(schema)
        .bind(&name)
        .fetch_all(pool)
        .await
        .map_err(clean)?;
        let columns: Vec<(String, String)> = cols.iter().map(|c| (c.try_get("name").unwrap_or_default(), c.try_get("kind").unwrap_or_default())).collect();
        let names: Vec<String> = columns.iter().map(|(n, _)| n.clone()).collect();
        let mapping = map_columns(&names);
        if score_table(&name, &mapping) == "none" {
            continue;
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT GREATEST(c.reltuples, 0)::bigint FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = $1 AND c.relname = $2",
        )
        .bind(schema)
        .bind(&name)
        .fetch_optional(pool)
        .await
        .ok()
        .flatten()
        .unwrap_or(0);
        let count = if count == 0 {
            let sql = format!("SELECT COUNT(*)::bigint FROM (SELECT 1 FROM {}.{} LIMIT 100000) s", qpg(schema), qpg(&name));
            sqlx::query_scalar::<_, i64>(AssertSqlSafe(sql)).fetch_one(pool).await.unwrap_or(0)
        } else {
            count
        };
        let latest = match mapping.get("timestamp").and_then(Value::as_str) {
            Some(col) => {
                let sql = format!("SELECT MAX({})::text FROM {}.{}", qpg(col), qpg(schema), qpg(&name));
                sqlx::query_scalar::<_, Option<String>>(AssertSqlSafe(sql)).fetch_one(pool).await.ok().flatten()
            }
            None => None,
        };
        if let Some(entry) = table_entry(&name, columns, count, latest, size) {
            out.push(entry);
        }
    }
    Ok(build_scan_result("postgres", out))
}

async fn scan_my(pool: &MySqlPool) -> Result<Value, String> {
    let tables: Vec<MySqlRow> = sqlx::query(
        "SELECT TABLE_NAME AS table_name,
                CAST(COALESCE(DATA_LENGTH, 0) + COALESCE(INDEX_LENGTH, 0) AS SIGNED) AS size_bytes,
                CAST(COALESCE(TABLE_ROWS, 0) AS SIGNED) AS row_estimate
         FROM information_schema.TABLES
         WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE'
         ORDER BY size_bytes DESC LIMIT 100",
    )
    .fetch_all(pool)
    .await
    .map_err(clean)?;
    let mut out = Vec::new();
    for row in tables.iter().take(MAX_TABLES) {
        let Some(name) = my_text(row, 0) else { continue };
        let size = my_int(row, 1);
        let estimate = my_int(row, 2);
        let cols: Vec<MySqlRow> = sqlx::query(
            "SELECT COLUMN_NAME AS column_name, DATA_TYPE AS data_type FROM information_schema.COLUMNS
             WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION",
        )
        .bind(&name)
        .fetch_all(pool)
        .await
        .map_err(clean)?;
        let columns: Vec<(String, String)> = cols.iter().map(|c| (my_text(c, 0).unwrap_or_default(), my_text(c, 1).unwrap_or_default())).collect();
        let names: Vec<String> = columns.iter().map(|(n, _)| n.clone()).collect();
        let mapping = map_columns(&names);
        if score_table(&name, &mapping) == "none" {
            continue;
        }
        let latest = match mapping.get("timestamp").and_then(Value::as_str) {
            Some(col) => {
                let sql = format!("SELECT CAST(MAX({}) AS CHAR) FROM {}", qmy(col), qmy(&name));
                sqlx::query(AssertSqlSafe(sql)).fetch_one(pool).await.ok().and_then(|r| my_text(&r, 0))
            }
            None => None,
        };
        if let Some(entry) = table_entry(&name, columns, estimate, latest, size) {
            out.push(entry);
        }
    }
    Ok(build_scan_result("mysql", out))
}

fn bson_json(doc: Document) -> Map<String, Value> {
    match Bson::Document(doc).into_relaxed_extjson() {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn bson_kind(value: &Bson) -> &'static str {
    match value {
        Bson::DateTime(_) => "date",
        Bson::String(_) => "string",
        Bson::Int32(_) | Bson::Int64(_) | Bson::Double(_) | Bson::Decimal128(_) => "number",
        Bson::ObjectId(_) => "objectId",
        Bson::Boolean(_) => "bool",
        Bson::Document(_) => "object",
        Bson::Array(_) => "array",
        _ => "mixed",
    }
}

async fn latest_mongo(coll: &mongodb::Collection<Document>, col: &str) -> Option<String> {
    let cursor = coll.find(doc! {}).sort(doc! {col: -1}).limit(1).await.ok()?;
    let docs: Vec<Document> = cursor.try_collect().await.ok()?;
    let value = docs.first()?.get(col)?.clone();
    Some(match value.into_relaxed_extjson() {
        Value::Object(m) => m.get("$date").map(|d| d.as_str().map(str::to_string).unwrap_or_else(|| d.to_string())).unwrap_or_default(),
        Value::String(s) => s,
        other => other.to_string(),
    })
}

async fn scan_mongo(client: &mongodb::Client, db_name: &str) -> Result<Value, String> {
    let db = client.database(db_name);
    let mut names = db.list_collection_names().await.map_err(clean)?;
    names.sort();
    let mut out = Vec::new();
    for name in names.into_iter().filter(|n| !n.starts_with("system.")).take(MAX_TABLES) {
        let coll = db.collection::<Document>(&name);
        let docs: Vec<Document> = coll.find(doc! {}).limit(20).await.map_err(clean)?.try_collect().await.map_err(clean)?;
        if docs.is_empty() {
            continue;
        }
        let mut columns: Vec<(String, String)> = Vec::new();
        for d in &docs {
            for (key, value) in d {
                if !columns.iter().any(|(n, _)| n == key) && columns.len() < 200 {
                    columns.push((key.clone(), bson_kind(value).to_string()));
                }
            }
        }
        let names: Vec<String> = columns.iter().map(|(n, _)| n.clone()).collect();
        let mapping = map_columns(&names);
        if score_table(&name, &mapping) == "none" {
            continue;
        }
        let count = coll.estimated_document_count().await.map(|n| n as i64).unwrap_or(0);
        let latest = match mapping.get("timestamp").and_then(Value::as_str) {
            Some(col) => latest_mongo(&coll, col).await,
            None => None,
        };
        if let Some(entry) = table_entry(&name, columns, count, latest, 0) {
            out.push(entry);
        }
    }
    Ok(build_scan_result("mongodb", out))
}

pub fn cast_for(kind: &str, ts_type: &str) -> Option<&'static str> {
    let t = ts_type.to_ascii_lowercase();
    match kind {
        "postgres" => match t.as_str() {
            "timestamp with time zone" => Some("timestamptz"),
            "timestamp without time zone" => Some("timestamp"),
            "date" => Some("date"),
            "smallint" | "integer" | "bigint" | "numeric" | "real" | "double precision" => Some("numeric"),
            "text" | "character varying" | "character" | "uuid" => Some("text"),
            _ => None,
        },
        "mysql" => match t.as_str() {
            "datetime" | "timestamp" | "date" => Some("time"),
            "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint" | "decimal" | "float" | "double" => Some("number"),
            "varchar" | "char" | "text" | "tinytext" | "mediumtext" | "longtext" => Some("text"),
            _ => None,
        },
        _ => Some("any"),
    }
}

fn is_time(cast: &str) -> bool {
    matches!(cast, "timestamptz" | "timestamp" | "date" | "time")
}

pub async fn initial_cursor(conn: &Conn, spec: &PollSpec) -> Result<Option<String>, String> {
    let Some(col) = spec.ts_column.as_deref() else { return Ok(None) };
    let since = Utc::now() - chrono::Duration::minutes(5);
    match conn {
        Conn::Pg { pool, schema } => {
            let cast = cast_for("postgres", &spec.ts_type).ok_or_else(|| format!("cannot follow {col}: column type {} is not supported", spec.ts_type))?;
            if is_time(cast) {
                return Ok(Some(since.to_rfc3339()));
            }
            let sql = format!("SELECT MAX({})::text FROM {}.{}", qpg(col), qpg(schema), qpg(&spec.table));
            sqlx::query_scalar::<_, Option<String>>(AssertSqlSafe(sql)).fetch_one(pool).await.map_err(clean)
        }
        Conn::My { pool } => {
            let cast = cast_for("mysql", &spec.ts_type).ok_or_else(|| format!("cannot follow {col}: column type {} is not supported", spec.ts_type))?;
            if is_time(cast) {
                return Ok(Some(since.format("%Y-%m-%d %H:%M:%S%.6f").to_string()));
            }
            let sql = format!("SELECT CAST(MAX({}) AS CHAR) FROM {}", qmy(col), qmy(&spec.table));
            Ok(sqlx::query(AssertSqlSafe(sql)).fetch_one(pool).await.map_err(clean).map(|r| my_text(&r, 0))?)
        }
        Conn::Mongo { client, db } => {
            let coll = client.database(db).collection::<Document>(&spec.table);
            let latest: Vec<Document> = coll.find(doc! {}).sort(doc! {col: -1}).limit(1).await.map_err(clean)?.try_collect().await.map_err(clean)?;
            let value = latest.first().and_then(|d| d.get(col)).cloned();
            let start = match value {
                Some(Bson::DateTime(_)) | None => Bson::DateTime(mongodb::bson::DateTime::from_millis(since.timestamp_millis())),
                Some(Bson::String(_)) => Bson::String(since.to_rfc3339()),
                Some(other) => other,
            };
            Ok(Some(start.into_canonical_extjson().to_string()))
        }
    }
}

pub async fn poll(conn: &Conn, spec: &PollSpec, cursor: Option<&str>) -> Result<Polled, String> {
    let batch = spec.batch.clamp(1, 1000);
    let Some(col) = spec.ts_column.as_deref() else {
        return Err(format!("{} has no timestamp column mapped; set mapping.timestamp", spec.table));
    };
    match conn {
        Conn::Pg { pool, schema } => {
            if !valid_ident(&spec.table) || !valid_ident(col) {
                return Err("table and timestamp column must be plain identifiers to be monitored".into());
            }
            let cast = cast_for("postgres", &spec.ts_type).ok_or_else(|| format!("column type {} is not supported", spec.ts_type))?;
            let base = format!("SELECT {c}::text AS cur, row_to_json(t)::text AS doc FROM {s}.{tb} t", c = qpg(col), s = qpg(schema), tb = qpg(&spec.table));
            let rows: Vec<PgRow> = match cursor {
                Some(value) => {
                    let sql = format!("{base} WHERE {c} > CAST($1 AS {cast}) ORDER BY {c} ASC LIMIT $2", c = qpg(col));
                    sqlx::query(AssertSqlSafe(sql)).bind(value).bind(batch).fetch_all(pool).await.map_err(clean)?
                }
                None => {
                    let sql = format!("{base} WHERE {c} IS NOT NULL ORDER BY {c} ASC LIMIT $1", c = qpg(col));
                    sqlx::query(AssertSqlSafe(sql)).bind(batch).fetch_all(pool).await.map_err(clean)?
                }
            };
            let mut out = Polled { rows: Vec::new(), cursor: cursor.map(str::to_string) };
            for row in rows {
                let cur: Option<String> = row.try_get("cur").ok().flatten();
                let doc: Option<String> = row.try_get("doc").ok().flatten();
                if let Some(Value::Object(map)) = doc.and_then(|d| serde_json::from_str(&d).ok()) {
                    out.rows.push(map);
                }
                if cur.is_some() {
                    out.cursor = cur;
                }
            }
            Ok(out)
        }
        Conn::My { pool } => {
            if !valid_ident(&spec.table) || !valid_ident(col) {
                return Err("table and timestamp column must be plain identifiers to be monitored".into());
            }
            cast_for("mysql", &spec.ts_type).ok_or_else(|| format!("column type {} is not supported", spec.ts_type))?;
            let cols: Vec<&String> = spec.columns.iter().filter(|c| valid_ident(c)).take(MAX_POLL_COLUMNS).collect();
            if cols.is_empty() {
                return Err("no columns to read".into());
            }
            let pairs = cols.iter().map(|c| format!("'{}', {}", c, qmy(c))).collect::<Vec<_>>().join(", ");
            let base = format!("SELECT CAST({c} AS CHAR) AS cur, CAST(JSON_OBJECT({pairs}) AS CHAR) AS doc FROM {tb}", c = qmy(col), tb = qmy(&spec.table));
            let rows: Vec<MySqlRow> = match cursor {
                Some(value) => {
                    let sql = format!("{base} WHERE {c} > ? ORDER BY {c} ASC LIMIT ?", c = qmy(col));
                    sqlx::query(AssertSqlSafe(sql)).bind(value).bind(batch).fetch_all(pool).await.map_err(clean)?
                }
                None => {
                    let sql = format!("{base} WHERE {c} IS NOT NULL ORDER BY {c} ASC LIMIT ?", c = qmy(col));
                    sqlx::query(AssertSqlSafe(sql)).bind(batch).fetch_all(pool).await.map_err(clean)?
                }
            };
            let mut out = Polled { rows: Vec::new(), cursor: cursor.map(str::to_string) };
            for row in rows {
                if let Some(Value::Object(map)) = my_text(&row, 1).and_then(|d| serde_json::from_str(&d).ok()) {
                    out.rows.push(map);
                }
                if let Some(cur) = my_text(&row, 0) {
                    out.cursor = Some(cur);
                }
            }
            Ok(out)
        }
        Conn::Mongo { client, db } => {
            let coll = client.database(db).collection::<Document>(&spec.table);
            let filter = match cursor.and_then(|c| serde_json::from_str::<Value>(c).ok()).and_then(|v| Bson::try_from(v).ok()) {
                Some(value) => doc! {col: {"$gt": value}},
                None => doc! {col: {"$exists": true}},
            };
            let docs: Vec<Document> = coll.find(filter).sort(doc! {col: 1}).limit(batch).await.map_err(clean)?.try_collect().await.map_err(clean)?;
            let mut out = Polled { rows: Vec::with_capacity(docs.len()), cursor: cursor.map(str::to_string) };
            for d in docs {
                if let Some(value) = d.get(col) {
                    out.cursor = Some(value.clone().into_canonical_extjson().to_string());
                }
                out.rows.push(bson_json(d));
            }
            Ok(out)
        }
    }
}
