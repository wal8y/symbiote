use std::str::FromStr;

use sqlx::mysql::{MySqlConnectOptions, MySqlConnection, MySqlRow};
use sqlx::{AssertSqlSafe, ConnectOptions, Connection, Row};

use crate::{index_candidate, index_name, is_local_host, match_signature, min_stats_days, qi_my, ql, statements, versions, Finding, Report, Threat, CONNECT_TIMEOUT, MIN_INDEX_ROWS};

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

async fn connect(dsn: &str) -> Result<MySqlConnection, String> {
    let options = MySqlConnectOptions::from_str(dsn).map_err(err)?;
    tokio::time::timeout(CONNECT_TIMEOUT, options.connect())
        .await
        .map_err(|_| "connection timed out".to_string())?
        .map_err(err)
}

fn text(row: &MySqlRow, idx: usize) -> String {
    row.try_get::<Option<String>, _>(idx)
        .ok()
        .flatten()
        .or_else(|| row.try_get::<Option<Vec<u8>>, _>(idx).ok().flatten().map(|b| String::from_utf8_lossy(&b).into_owned()))
        .unwrap_or_default()
}

fn int(row: &MySqlRow, idx: usize) -> i64 {
    row.try_get::<Option<i64>, _>(idx)
        .ok()
        .flatten()
        .or_else(|| row.try_get::<Option<u64>, _>(idx).ok().flatten().map(|v| v as i64))
        .unwrap_or(0)
}

async fn rows(c: &mut MySqlConnection, sql: &'static str) -> Result<Vec<MySqlRow>, String> {
    sqlx::query(sql).fetch_all(&mut *c).await.map_err(err)
}

pub async fn audit(dsn: &str) -> Result<Report, String> {
    let mut c = connect(dsn).await?;
    sqlx::raw_sql("SET SESSION TRANSACTION READ ONLY").execute(&mut c).await.map_err(err)?;
    let _ = sqlx::raw_sql("SET SESSION max_execution_time = 15000").execute(&mut c).await;
    let meta = sqlx::query("SELECT CAST(VERSION() AS CHAR), CAST(CURRENT_USER() AS CHAR), CAST(DATABASE() AS CHAR)")
        .fetch_one(&mut c)
        .await
        .map_err(err)?;
    let version = text(&meta, 0);
    let grants: Vec<String> = rows(&mut c, "SHOW GRANTS").await?.iter().map(|r| text(r, 0)).collect();
    let superuser = grants.iter().any(|g| {
        let g = g.to_ascii_uppercase();
        (g.contains("ALL PRIVILEGES ON *.*") || g.contains(" SUPER") || g.contains("SUPER,")) && !g.contains("PROXY ON")
    });
    let mut report = Report {
        engine: if version.to_ascii_lowercase().contains("mariadb") { "mariadb".into() } else { "mysql".into() },
        version: version.clone(),
        user: text(&meta, 1),
        database: text(&meta, 2),
        superuser,
        ..Report::default()
    };
    let product = report.engine.clone();
    match versions::check(&product, &version).await {
        Ok(Some(finding)) => report.push(finding),
        Ok(None) => {}
        Err(e) => report.skip("version", e),
    }
    if superuser {
        report.push(Finding::new(
            "mysql.superuser_login",
            "security",
            "high",
            format!("Connected as {} with global administrative privileges", report.user),
            "Any SQL injection through an application using this account can read every schema, write files with INTO OUTFILE, and change other accounts. Create an account limited to the application's schema.",
        ));
    }
    macro_rules! run {
        ($name:literal, $check:expr) => {
            if let Err(e) = $check {
                report.skip($name, e);
            }
        };
    }
    let mariadb = product == "mariadb";
    run!("local_infile", local_infile(&mut c, &mut report, mariadb).await);
    run!("secure_transport", secure_transport(&mut c, &mut report, dsn, mariadb).await);
    run!("secure_file_priv", secure_file_priv(&mut c, &mut report).await);
    run!("accounts", accounts(&mut c, &mut report).await);
    run!("primary_keys", primary_keys(&mut c, &mut report).await);
    run!("query_indexes", query_indexes(&mut c, &mut report).await);
    run!("redundant_indexes", redundant_indexes(&mut c, &mut report).await);
    run!("unused_indexes", unused_indexes(&mut c, &mut report).await);
    let _ = c.close().await;
    Ok(report)
}

fn set_global(mariadb: bool) -> &'static str {
    if mariadb {
        "SET GLOBAL"
    } else {
        "SET PERSIST"
    }
}

async fn local_infile(c: &mut MySqlConnection, r: &mut Report, mariadb: bool) -> Result<(), String> {
    let row = sqlx::query("SELECT CAST(@@GLOBAL.local_infile AS SIGNED)").fetch_one(&mut *c).await.map_err(err)?;
    if int(&row, 0) == 1 {
        let set = set_global(mariadb);
        r.push(
            Finding::new(
                "mysql.local_infile",
                "security",
                "medium",
                "LOAD DATA LOCAL INFILE is enabled",
                "A malicious or compromised server can use LOAD DATA LOCAL to read files from client machines, and injected queries can use it to load attacker data. Disable it unless an import job needs it.",
            )
            .fix(format!("{set} local_infile = 0"), Some(format!("{set} local_infile = 1")), false),
        );
    }
    Ok(())
}

async fn secure_transport(c: &mut MySqlConnection, r: &mut Report, dsn: &str, mariadb: bool) -> Result<(), String> {
    let row = sqlx::query("SELECT CAST(@@GLOBAL.require_secure_transport AS SIGNED)").fetch_one(&mut *c).await.map_err(err)?;
    if int(&row, 0) == 0 {
        let local = is_local_host(dsn);
        let set = set_global(mariadb);
        r.push(
            Finding::new(
                "mysql.insecure_transport",
                "security",
                if local { "low" } else { "medium" },
                "Unencrypted client connections are accepted",
                "Clients may connect without TLS, sending passwords and data in clear text. Requiring secure transport rejects every client that does not use TLS, so confirm all applications connect with TLS before applying.",
            )
            .fix(format!("{set} require_secure_transport = ON"), Some(format!("{set} require_secure_transport = OFF")), false),
        );
    }
    Ok(())
}

async fn secure_file_priv(c: &mut MySqlConnection, r: &mut Report) -> Result<(), String> {
    let row = sqlx::query("SELECT CAST(@@GLOBAL.secure_file_priv AS CHAR)").fetch_one(&mut *c).await.map_err(err)?;
    let value: Option<String> = row.try_get(0).ok().flatten();
    if value.as_deref() == Some("") {
        r.push(Finding::new(
            "mysql.secure_file_priv",
            "security",
            "high",
            "File import and export are allowed in any directory",
            "secure_file_priv is empty, so SELECT ... INTO OUTFILE and LOAD_FILE() can touch any path the server can reach. An injected query can write a web shell or read secrets. Set secure_file_priv to a dedicated directory or NULL in the server configuration and restart.",
        ));
    }
    Ok(())
}

async fn accounts(c: &mut MySqlConnection, r: &mut Report) -> Result<(), String> {
    let found = rows(
        c,
        "SELECT CAST(User AS CHAR), CAST(Host AS CHAR), CAST(authentication_string = '' AS SIGNED) FROM mysql.user",
    )
    .await?;
    for row in found {
        let (user, host, empty) = (text(&row, 0), text(&row, 1), int(&row, 2) == 1);
        if user.is_empty() {
            r.push(
                Finding::new(
                    format!("mysql.anonymous:{host}"),
                    "security",
                    "critical",
                    format!("Anonymous account ''@'{host}' exists"),
                    format!("Anyone connecting from {host} can log in without a user name. Drop the anonymous account."),
                )
                .fix(format!("DROP USER ''@{}", ql(&host)), Some(format!("CREATE USER ''@{}", ql(&host))), false),
            );
        } else if empty {
            r.push(Finding::new(
                format!("mysql.empty_password:{user}@{host}"),
                "security",
                "critical",
                format!("Account '{user}'@'{host}' has no password"),
                format!("Set a strong password for '{user}'@'{host}' or lock the account with ALTER USER ... ACCOUNT LOCK."),
            ));
        } else if user == "root" && host == "%" {
            r.push(Finding::new(
                "mysql.remote_root",
                "security",
                "high",
                "root can log in from any host",
                "'root'@'%' exposes the most powerful account to the network and to password guessing. Restrict root to localhost and use named administrative accounts.",
            ));
        }
    }
    Ok(())
}

async fn primary_keys(c: &mut MySqlConnection, r: &mut Report) -> Result<(), String> {
    let found = rows(
        c,
        "SELECT CAST(t.TABLE_SCHEMA AS CHAR), CAST(t.TABLE_NAME AS CHAR) FROM information_schema.TABLES t
         WHERE t.TABLE_TYPE = 'BASE TABLE' AND t.TABLE_SCHEMA = DATABASE()
           AND NOT EXISTS (SELECT 1 FROM information_schema.TABLE_CONSTRAINTS k
                           WHERE k.TABLE_SCHEMA = t.TABLE_SCHEMA AND k.TABLE_NAME = t.TABLE_NAME AND k.CONSTRAINT_TYPE = 'PRIMARY KEY')",
    )
    .await?;
    for row in found {
        let (s, t) = (text(&row, 0), text(&row, 1));
        r.push(Finding::new(
            format!("mysql.no_primary_key:{s}.{t}"),
            "index",
            "low",
            format!("Table {t} has no primary key"),
            format!("InnoDB clusters {t} on a hidden row id, so lookups and row-based replication fall back to full scans. Add a primary key on a unique, non-null column."),
        ));
    }
    Ok(())
}

async fn query_indexes(c: &mut MySqlConnection, r: &mut Report) -> Result<(), String> {
    let digests = rows(
        c,
        "SELECT CAST(DIGEST_TEXT AS CHAR), CAST(COUNT_STAR AS SIGNED), CAST(AVG_TIMER_WAIT / 1000000000 AS DECIMAL(20,3)) + 0.0
         FROM performance_schema.events_statements_summary_by_digest
         WHERE SCHEMA_NAME = DATABASE() AND SUM_NO_INDEX_USED > 0 AND COUNT_STAR >= 5 AND DIGEST_TEXT IS NOT NULL
         ORDER BY SUM_TIMER_WAIT DESC LIMIT 100",
    )
    .await?;
    for row in digests {
        let query = text(&row, 0);
        let Some(candidate) = index_candidate(&query) else { continue };
        let schema = match &candidate.schema {
            Some(s) => s.clone(),
            None => r.database.clone(),
        };
        let table = sqlx::query(
            "SELECT CAST(TABLE_NAME AS CHAR), CAST(COALESCE(TABLE_ROWS, 0) AS SIGNED) FROM information_schema.TABLES
             WHERE TABLE_SCHEMA = ? AND LOWER(TABLE_NAME) = ? AND TABLE_TYPE = 'BASE TABLE'",
        )
        .bind(&schema)
        .bind(&candidate.table)
        .fetch_optional(&mut *c)
        .await
        .map_err(err)?;
        let Some(table) = table else { continue };
        let (t, n_rows) = (text(&table, 0), int(&table, 1));
        if n_rows < MIN_INDEX_ROWS {
            continue;
        }
        let cols = sqlx::query(
            "SELECT LOWER(CAST(COLUMN_NAME AS CHAR)), CAST(COLUMN_NAME AS CHAR), CAST(DATA_TYPE AS CHAR) FROM information_schema.COLUMNS
             WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?",
        )
        .bind(&schema)
        .bind(&t)
        .fetch_all(&mut *c)
        .await
        .map_err(err)?;
        let mut real = Vec::new();
        let mut usable = true;
        for wanted in &candidate.columns {
            match cols.iter().find(|row| text(row, 0) == *wanted) {
                Some(row) if !matches!(text(row, 2).as_str(), "text" | "mediumtext" | "longtext" | "tinytext" | "blob" | "mediumblob" | "longblob" | "json") => {
                    real.push(text(row, 1))
                }
                _ => usable = false,
            }
        }
        if !usable || real.is_empty() {
            continue;
        }
        let leads: Vec<String> = sqlx::query(
            "SELECT LOWER(CAST(COLUMN_NAME AS CHAR)) FROM information_schema.STATISTICS WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND SEQ_IN_INDEX = 1",
        )
        .bind(&schema)
        .bind(&t)
        .fetch_all(&mut *c)
        .await
        .map_err(err)?
        .iter()
        .map(|row| text(row, 0))
        .collect();
        if leads.contains(&candidate.columns[0]) {
            continue;
        }
        let calls = int(&row, 1);
        let mean: f64 = row.try_get::<f64, _>(2).unwrap_or(0.0);
        let name = index_name(&t, &real, "idx");
        let list = real.iter().map(|c| qi_my(c)).collect::<Vec<_>>().join(", ");
        let target = format!("{}.{}", qi_my(&schema), qi_my(&t));
        r.push(
            Finding::new(
                format!("mysql.index.query:{schema}.{t}({})", real.join(",")),
                "index",
                if n_rows >= 50_000 || mean >= 50.0 { "medium" } else { "low" },
                format!("Add an index on {t}({})", real.join(", ")),
                format!(
                    "This statement ran {calls} times, {mean:.1} ms on average, scanning {t} (about {n_rows} rows) without an index:\n{}",
                    query.chars().take(240).collect::<String>()
                ),
            )
            .fix(
                format!("ALTER TABLE {target} ADD INDEX {} ({list}), ALGORITHM=INPLACE, LOCK=NONE", qi_my(&name)),
                Some(format!("ALTER TABLE {target} DROP INDEX {}", qi_my(&name))),
                false,
            ),
        );
    }
    Ok(())
}

async fn redundant_indexes(c: &mut MySqlConnection, r: &mut Report) -> Result<(), String> {
    let found = rows(
        c,
        "SELECT CAST(table_schema AS CHAR), CAST(table_name AS CHAR), CAST(redundant_index_name AS CHAR),
                CAST(redundant_index_columns AS CHAR), CAST(redundant_index_non_unique AS SIGNED), CAST(dominant_index_name AS CHAR)
         FROM sys.schema_redundant_indexes WHERE table_schema = DATABASE()",
    )
    .await?;
    for row in found {
        let (s, t, idx, cols, non_unique, dominant) = (text(&row, 0), text(&row, 1), text(&row, 2), text(&row, 3), int(&row, 4) == 1, text(&row, 5));
        let target = format!("{}.{}", qi_my(&s), qi_my(&t));
        let list = cols.split(',').map(|c| qi_my(c.trim())).collect::<Vec<_>>().join(", ");
        let kind = if non_unique { "INDEX" } else { "UNIQUE INDEX" };
        r.push(
            Finding::new(
                format!("mysql.index.redundant:{s}.{t}.{idx}"),
                "index",
                "low",
                format!("Index {idx} on {t} is redundant with {dominant}"),
                format!("Every query {idx} can serve is also served by {dominant}, but every write maintains both."),
            )
            .fix(
                format!("ALTER TABLE {target} DROP INDEX {}", qi_my(&idx)),
                Some(format!("ALTER TABLE {target} ADD {kind} {} ({list})", qi_my(&idx))),
                false,
            ),
        );
    }
    Ok(())
}

async fn unused_indexes(c: &mut MySqlConnection, r: &mut Report) -> Result<(), String> {
    let uptime = sqlx::query("SELECT CAST(VARIABLE_VALUE AS SIGNED) FROM performance_schema.global_status WHERE VARIABLE_NAME = 'Uptime'")
        .fetch_one(&mut *c)
        .await
        .map_err(err)?;
    let days = int(&uptime, 0) / 86400;
    if days < min_stats_days() {
        r.skip("unused_indexes", format!("server statistics cover {days} days; waiting for {} before calling indexes unused", min_stats_days()));
        return Ok(());
    }
    let found = rows(
        c,
        "SELECT CAST(u.object_schema AS CHAR), CAST(u.object_name AS CHAR), CAST(u.index_name AS CHAR),
                CAST(GROUP_CONCAT(s.COLUMN_NAME ORDER BY s.SEQ_IN_INDEX) AS CHAR), CAST(MIN(s.NON_UNIQUE) AS SIGNED)
         FROM sys.schema_unused_indexes u
         JOIN information_schema.STATISTICS s ON s.TABLE_SCHEMA = u.object_schema AND s.TABLE_NAME = u.object_name AND s.INDEX_NAME = u.index_name
         WHERE u.object_schema = DATABASE()
           AND NOT EXISTS (SELECT 1 FROM sys.schema_redundant_indexes ri WHERE ri.table_schema = u.object_schema
                           AND ri.table_name = u.object_name AND ri.dominant_index_name = u.index_name)
         GROUP BY u.object_schema, u.object_name, u.index_name",
    )
    .await?;
    for row in found {
        let (s, t, idx, cols, non_unique) = (text(&row, 0), text(&row, 1), text(&row, 2), text(&row, 3), int(&row, 4) == 1);
        if !non_unique {
            continue;
        }
        let target = format!("{}.{}", qi_my(&s), qi_my(&t));
        let list = cols.split(',').map(|c| qi_my(c.trim())).collect::<Vec<_>>().join(", ");
        r.push(
            Finding::new(
                format!("mysql.index.unused:{s}.{t}.{idx}"),
                "index",
                "low",
                format!("Index {idx} on {t} has not been used in {days} days"),
                format!("No statement has read {idx} since the server started {days} days ago. Check replicas before dropping it."),
            )
            .fix(
                format!("ALTER TABLE {target} DROP INDEX {}", qi_my(&idx)),
                Some(format!("ALTER TABLE {target} ADD INDEX {} ({list})", qi_my(&idx))),
                false,
            ),
        );
    }
    Ok(())
}

pub async fn watch(dsn: &str) -> Result<Vec<Threat>, String> {
    let mut c = connect(dsn).await?;
    let mut threats = Vec::new();
    let active = match rows(
        &mut c,
        "SELECT CAST(ID AS SIGNED), CAST(USER AS CHAR), CAST(HOST AS CHAR), CAST(INFO AS CHAR)
         FROM performance_schema.processlist WHERE ID <> CONNECTION_ID() AND INFO IS NOT NULL",
    )
    .await
    {
        Ok(found) => found,
        Err(_) => rows(
            &mut c,
            "SELECT CAST(ID AS SIGNED), CAST(USER AS CHAR), CAST(HOST AS CHAR), CAST(INFO AS CHAR)
             FROM information_schema.PROCESSLIST WHERE ID <> CONNECTION_ID() AND INFO IS NOT NULL",
        )
        .await?,
    };
    for row in active {
        let query = text(&row, 3);
        if let Some((rule, severity, title)) = match_signature(&query) {
            let id = int(&row, 0);
            threats.push(Threat {
                key: format!("mysql.session:{id}"),
                rule: rule.into(),
                severity: severity.into(),
                title: title.into(),
                query: query.chars().take(500).collect(),
                user: text(&row, 1),
                client: Some(text(&row, 2)),
                session: Some(id),
            });
        }
    }
    let history = rows(
        &mut c,
        "SELECT CAST(DIGEST AS CHAR), CAST(DIGEST_TEXT AS CHAR) FROM performance_schema.events_statements_summary_by_digest
         WHERE DIGEST_TEXT IS NOT NULL AND (SCHEMA_NAME = DATABASE() OR SCHEMA_NAME IS NULL)",
    )
    .await?;
    for row in history {
        let query = text(&row, 1);
        if let Some((rule, severity, title)) = match_signature(&query) {
            threats.push(Threat {
                key: format!("mysql.statement:{}", text(&row, 0)),
                rule: rule.into(),
                severity: severity.into(),
                title: title.into(),
                query: query.chars().take(500).collect(),
                user: String::new(),
                client: None,
                session: None,
            });
        }
    }
    let _ = c.close().await;
    Ok(threats)
}

pub async fn apply(dsn: &str, sql: &str) -> Result<(), String> {
    let mut c = connect(dsn).await?;
    let _ = sqlx::raw_sql("SET SESSION lock_wait_timeout = 5").execute(&mut c).await;
    for statement in statements(sql) {
        sqlx::raw_sql(AssertSqlSafe(statement)).execute(&mut c).await.map_err(err)?;
    }
    let _ = c.close().await;
    Ok(())
}

pub async fn terminate(dsn: &str, id: i64) -> Result<(), String> {
    let mut c = connect(dsn).await?;
    sqlx::raw_sql(AssertSqlSafe(format!("KILL CONNECTION {id}"))).execute(&mut c).await.map_err(err)?;
    let _ = c.close().await;
    Ok(())
}
