use std::str::FromStr;

use sqlx::postgres::{PgConnectOptions, PgConnection, PgRow};
use sqlx::{AssertSqlSafe, ConnectOptions, Connection, Row};

use crate::{index_candidate, index_name, is_local_host, match_signature, min_stats_days, qi_pg, statements, versions, Finding, Report, Threat, CONNECT_TIMEOUT, MIN_INDEX_ROWS};

macro_rules! q {
    ($sql:expr) => {
        concat!("/* symbiote_audit */ ", $sql)
    };
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

async fn connect(dsn: &str) -> Result<PgConnection, String> {
    let options = PgConnectOptions::from_str(dsn).map_err(err)?.application_name("symbiote");
    tokio::time::timeout(CONNECT_TIMEOUT, options.connect())
        .await
        .map_err(|_| "connection timed out".to_string())?
        .map_err(err)
}

async fn rows(c: &mut PgConnection, sql: &'static str) -> Result<Vec<PgRow>, String> {
    sqlx::query(sql).fetch_all(&mut *c).await.map_err(err)
}

pub async fn audit(dsn: &str) -> Result<Report, String> {
    let mut c = connect(dsn).await?;
    sqlx::raw_sql(q!("SET statement_timeout = '15s'; SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"))
        .execute(&mut c)
        .await
        .map_err(err)?;
    let meta = sqlx::query(q!(
        "SELECT current_setting('server_version') AS v, current_user::text AS u, current_database()::text AS db,
                coalesce((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false) AS su"
    ))
    .fetch_one(&mut c)
    .await
    .map_err(err)?;
    let mut report = Report {
        engine: "postgres".into(),
        version: meta.get::<String, _>("v"),
        user: meta.get("u"),
        database: meta.get("db"),
        superuser: meta.get("su"),
        ..Report::default()
    };

    match versions::check("postgresql", &report.version).await {
        Ok(Some(finding)) => report.push(finding),
        Ok(None) => {}
        Err(e) => report.skip("version", e),
    }
    if report.superuser {
        report.push(Finding::new(
            "pg.superuser_login",
            "security",
            "high",
            format!("Connected as superuser \"{}\"", report.user),
            "Any SQL injection in an application using this account can read every database, run server programs, and read server files. Give the application its own role with only the privileges it needs, and keep superuser for administration.",
        ));
    }

    macro_rules! run {
        ($name:literal, $check:expr) => {
            if let Err(e) = $check {
                report.skip($name, e);
            }
        };
    }
    run!("ssl", ssl(&mut c, &mut report, dsn).await);
    run!("password_encryption", password_encryption(&mut c, &mut report).await);
    run!("hba", hba(&mut c, &mut report).await);
    run!("public_schema", public_schema(&mut c, &mut report).await);
    run!("security_definer", security_definer(&mut c, &mut report).await);
    run!("server_roles", server_roles(&mut c, &mut report).await);
    run!("extensions", extensions(&mut c, &mut report).await);
    run!("logging", logging(&mut c, &mut report).await);
    run!("md5_passwords", md5_passwords(&mut c, &mut report).await);
    run!("fk_indexes", fk_indexes(&mut c, &mut report).await);
    run!("query_indexes", query_indexes(&mut c, &mut report).await);
    run!("duplicate_indexes", duplicate_indexes(&mut c, &mut report).await);
    run!("invalid_indexes", invalid_indexes(&mut c, &mut report).await);
    run!("unused_indexes", unused_indexes(&mut c, &mut report).await);
    let _ = c.close().await;
    Ok(report)
}

async fn ssl(c: &mut PgConnection, r: &mut Report, dsn: &str) -> Result<(), String> {
    let row = sqlx::query(q!("SELECT current_setting('ssl') AS ssl")).fetch_one(&mut *c).await.map_err(err)?;
    if row.get::<String, _>("ssl") == "off" {
        let local = is_local_host(dsn);
        r.push(Finding::new(
            "pg.ssl_off",
            "security",
            if local { "low" } else { "high" },
            "TLS is disabled on the server",
            "Connections, including passwords and query results, travel in clear text. Set ssl = on with a certificate in postgresql.conf and require hostssl in pg_hba.conf for remote clients.",
        ));
    }
    Ok(())
}

async fn password_encryption(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    let row = sqlx::query(q!("SELECT current_setting('password_encryption') AS v")).fetch_one(&mut *c).await.map_err(err)?;
    if row.get::<String, _>("v") == "md5" {
        r.push(
            Finding::new(
                "pg.password_encryption_md5",
                "security",
                "medium",
                "New passwords are hashed with MD5",
                "MD5 password hashes can be replayed and brute-forced. Switch to SCRAM-SHA-256; existing roles keep MD5 hashes until their passwords are set again.",
            )
            .fix(
                "ALTER SYSTEM SET password_encryption = 'scram-sha-256';\nSELECT pg_reload_conf()",
                Some("ALTER SYSTEM RESET password_encryption;\nSELECT pg_reload_conf()".into()),
                false,
            ),
        );
    }
    Ok(())
}

async fn hba(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    let found = rows(
        c,
        q!("SELECT line_number::int4 AS line, type::text AS kind, coalesce(address, 'any') AS addr, coalesce(array_to_string(database, ','), '') AS dbs
            FROM pg_hba_file_rules WHERE auth_method = 'trust' AND type <> 'local' AND error IS NULL"),
    )
    .await?;
    for row in found {
        let addr: String = row.get("addr");
        let loopback = addr == "127.0.0.1" || addr == "::1";
        let line: i32 = row.get("line");
        r.push(Finding::new(
            format!("pg.hba_trust:{line}"),
            "security",
            if loopback { "medium" } else { "critical" },
            format!("pg_hba.conf line {line} trusts {addr} without a password"),
            format!(
                "Any client from {addr} can connect to {} as any role, including superusers, without a password. Change the method on line {line} to scram-sha-256 and reload.",
                row.get::<String, _>("dbs")
            ),
        ));
    }
    Ok(())
}

async fn public_schema(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    let row = sqlx::query(q!(
        "SELECT EXISTS (SELECT 1 FROM pg_namespace n, aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
                        WHERE n.nspname = 'public' AND a.grantee = 0 AND a.privilege_type = 'CREATE') AS open"
    ))
    .fetch_one(&mut *c)
    .await
    .map_err(err)?;
    if row.get::<bool, _>("open") {
        r.push(
            Finding::new(
                "pg.public_schema_create",
                "security",
                "medium",
                "Every role can create objects in schema public",
                "A low-privileged role can plant functions or operators in public that shadow ones other users call (CVE-2018-1058) and run code as them. Revoke CREATE from PUBLIC; grant it only to the roles that own the schema objects.",
            )
            .fix("REVOKE CREATE ON SCHEMA public FROM PUBLIC", Some("GRANT CREATE ON SCHEMA public TO PUBLIC".into()), true),
        );
    }
    Ok(())
}

async fn security_definer(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    let found = rows(
        c,
        q!("SELECT n.nspname::text AS s, p.proname::text AS f, pg_get_function_identity_arguments(p.oid) AS args,
                   pg_get_userbyid(p.proowner)::text AS owner, coalesce(o.rolsuper, false) AS su,
                   CASE p.prokind WHEN 'p' THEN 'PROCEDURE' ELSE 'FUNCTION' END AS kind
            FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace LEFT JOIN pg_roles o ON o.oid = p.proowner
            WHERE p.prosecdef AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_%'
              AND NOT EXISTS (SELECT 1 FROM unnest(coalesce(p.proconfig, '{}')) cfg WHERE cfg LIKE 'search\\_path=%')"),
    )
    .await?;
    for row in found {
        let (s, f, args, owner, kind): (String, String, String, String, String) =
            (row.get("s"), row.get("f"), row.get("args"), row.get("owner"), row.get("kind"));
        let su: bool = row.get("su");
        let target = format!("{kind} {}.{}({args})", qi_pg(&s), qi_pg(&f));
        r.push(
            Finding::new(
                format!("pg.secdef_search_path:{s}.{f}({args})"),
                "security",
                if su { "critical" } else { "high" },
                format!("SECURITY DEFINER {s}.{f} has no fixed search_path"),
                format!(
                    "{s}.{f}({args}) runs with the privileges of {owner}{}. Without a fixed search_path, a caller can create a same-named table or function in a schema they control and make it run as {owner}. Pin search_path to the function's own schema and pg_temp.",
                    if su { " (a superuser)" } else { "" }
                ),
            )
            .fix(
                format!("ALTER {target} SET search_path = {}, pg_temp", qi_pg(&s)),
                Some(format!("ALTER {target} RESET search_path")),
                true,
            ),
        );
    }
    Ok(())
}

async fn server_roles(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    let found = rows(
        c,
        q!("SELECT m.rolname::text AS member, g.rolname::text AS granted
            FROM pg_auth_members a JOIN pg_roles m ON m.oid = a.member JOIN pg_roles g ON g.oid = a.roleid
            WHERE g.rolname IN ('pg_execute_server_program', 'pg_read_server_files', 'pg_write_server_files') AND NOT m.rolsuper"),
    )
    .await?;
    for row in found {
        let (member, granted): (String, String) = (row.get("member"), row.get("granted"));
        let what = match granted.as_str() {
            "pg_execute_server_program" => "run any program on the database server as the postgres OS user",
            "pg_read_server_files" => "read any file the postgres OS user can read",
            _ => "write any file the postgres OS user can write",
        };
        r.push(
            Finding::new(
                format!("pg.server_role:{member}:{granted}"),
                "security",
                if granted == "pg_execute_server_program" { "critical" } else { "high" },
                format!("Role {member} is a member of {granted}"),
                format!("{member} can {what}. If this role is used by an application, SQL injection becomes server compromise. Revoke the membership unless an administrator needs it."),
            )
            .fix(
                format!("REVOKE {} FROM {}", qi_pg(&granted), qi_pg(&member)),
                Some(format!("GRANT {} TO {}", qi_pg(&granted), qi_pg(&member))),
                true,
            ),
        );
    }
    Ok(())
}

async fn extensions(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    let found = rows(
        c,
        q!("SELECT extname::text AS e FROM pg_extension
            WHERE extname IN ('dblink', 'adminpack', 'file_fdw', 'plperlu', 'plpython3u', 'plpythonu', 'pltclu', 'postgres_fdw')"),
    )
    .await?;
    for row in found {
        let ext: String = row.get("e");
        r.push(
            Finding::new(
                format!("pg.extension:{ext}"),
                "security",
                "medium",
                format!("Extension {ext} is installed"),
                format!("{ext} lets SQL reach the network, the file system, or run untrusted code. It widens what an injected query can do. Drop it if nothing uses it."),
            )
            .fix(format!("DROP EXTENSION IF EXISTS {}", qi_pg(&ext)), Some(format!("CREATE EXTENSION IF NOT EXISTS {}", qi_pg(&ext))), true),
        );
    }
    Ok(())
}

async fn logging(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    let row = sqlx::query(q!("SELECT current_setting('log_connections') AS v")).fetch_one(&mut *c).await.map_err(err)?;
    if row.get::<String, _>("v") == "off" {
        r.push(
            Finding::new(
                "pg.log_connections_off",
                "security",
                "low",
                "Connections are not logged",
                "Without connection logs you cannot tell who connected, from where, or reconstruct a breach. Enable log_connections.",
            )
            .fix(
                "ALTER SYSTEM SET log_connections = 'on';\nSELECT pg_reload_conf()",
                Some("ALTER SYSTEM RESET log_connections;\nSELECT pg_reload_conf()".into()),
                false,
            ),
        );
    }
    Ok(())
}

async fn md5_passwords(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    if !r.superuser {
        r.skip("md5_passwords", "needs superuser to read pg_authid");
        return Ok(());
    }
    let found = rows(
        c,
        q!("SELECT rolname::text AS n, rolpassword IS NULL AS nopass FROM pg_authid
            WHERE rolcanlogin AND (rolpassword IS NULL OR rolpassword LIKE 'md5%')"),
    )
    .await?;
    for row in found {
        let (name, nopass): (String, bool) = (row.get("n"), row.get("nopass"));
        if nopass {
            r.push(Finding::new(
                format!("pg.no_password:{name}"),
                "security",
                "low",
                format!("Login role {name} has no password"),
                format!("{name} can only log in through trust, peer or certificate rules. Check that pg_hba.conf never lets it in over the network with trust."),
            ));
        } else {
            r.push(Finding::new(
                format!("pg.md5_password:{name}"),
                "security",
                "medium",
                format!("Role {name} has an MD5 password hash"),
                format!("Set the password for {name} again after switching password_encryption to scram-sha-256."),
            ));
        }
    }
    Ok(())
}

async fn fk_indexes(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    let found = rows(
        c,
        q!("SELECT n.nspname::text AS s, cl.relname::text AS t, c.conname::text AS con,
                   array_agg(a.attname::text ORDER BY k.ord) AS cols, greatest(cl.reltuples, 0)::int8 AS n_rows
            FROM pg_constraint c
            JOIN pg_class cl ON cl.oid = c.conrelid JOIN pg_namespace n ON n.oid = cl.relnamespace
            CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum, ord)
            JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
            WHERE c.contype = 'f' AND n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND NOT EXISTS (SELECT 1 FROM pg_index i WHERE i.indrelid = c.conrelid AND i.indpred IS NULL
                              AND (i.indkey::int2[])[0:cardinality(c.conkey) - 1] @> c.conkey)
            GROUP BY n.nspname, cl.relname, c.conname, cl.reltuples"),
    )
    .await?;
    for row in found {
        let (s, t, con, cols, n_rows): (String, String, String, Vec<String>, i64) =
            (row.get("s"), row.get("t"), row.get("con"), row.get("cols"), row.get("n_rows"));
        let name = index_name(&t, &cols, "idx");
        let list = cols.iter().map(|c| qi_pg(c)).collect::<Vec<_>>().join(", ");
        r.push(
            Finding::new(
                format!("pg.index.fk:{s}.{t}({})", cols.join(",")),
                "index",
                if n_rows >= 10_000 { "medium" } else { "low" },
                format!("Foreign key {con} on {t}({}) has no index", cols.join(", ")),
                format!(
                    "{t} has about {n_rows} rows. Joins on {} and every delete or key update on the referenced table scan {t} in full and hold locks while they do.",
                    cols.join(", ")
                ),
            )
            .fix(
                format!("CREATE INDEX CONCURRENTLY IF NOT EXISTS {} ON {}.{} ({list})", qi_pg(&name), qi_pg(&s), qi_pg(&t)),
                Some(format!("DROP INDEX CONCURRENTLY IF EXISTS {}.{}", qi_pg(&s), qi_pg(&name))),
                false,
            ),
        );
    }
    Ok(())
}

async fn query_indexes(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    let has = sqlx::query(q!("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_stat_statements') AS has"))
        .fetch_one(&mut *c)
        .await
        .map_err(err)?;
    if !has.get::<bool, _>("has") {
        r.skip("query_indexes", "pg_stat_statements is not installed in this database, so slow-query index advice is unavailable");
        return Ok(());
    }
    let queries = rows(
        c,
        q!("SELECT query, calls::int8 AS calls, mean_exec_time::float8 AS mean FROM pg_stat_statements
            WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) AND calls >= 5
              AND query NOT LIKE '%symbiote_audit%'
            ORDER BY total_exec_time DESC LIMIT 200"),
    )
    .await?;
    for row in queries {
        let query: String = row.get("query");
        let Some(candidate) = index_candidate(&query) else { continue };
        let table = sqlx::query(q!(
            "SELECT c.oid::int8 AS oid, n.nspname::text AS s, c.relname::text AS t, greatest(c.reltuples, 0)::int8 AS n_rows
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE c.relkind IN ('r', 'p') AND c.relname = $1
               AND (($2::text IS NULL AND n.nspname = ANY (current_schemas(false))) OR n.nspname = $2)
             LIMIT 1"
        ))
        .bind(&candidate.table)
        .bind(&candidate.schema)
        .fetch_optional(&mut *c)
        .await
        .map_err(err)?;
        let Some(table) = table else { continue };
        let (oid, s, t, n_rows): (i64, String, String, i64) = (table.get("oid"), table.get("s"), table.get("t"), table.get("n_rows"));
        if n_rows < MIN_INDEX_ROWS {
            continue;
        }
        let columns: Vec<String> = sqlx::query(q!("SELECT attname::text AS a FROM pg_attribute WHERE attrelid = $1::int8::oid AND attnum > 0 AND NOT attisdropped"))
            .bind(oid)
            .fetch_all(&mut *c)
            .await
            .map_err(err)?
            .iter()
            .map(|row| row.get::<String, _>("a"))
            .collect();
        if !candidate.columns.iter().all(|col| columns.contains(col)) {
            continue;
        }
        let leads: Vec<String> = sqlx::query(q!(
            "SELECT a.attname::text AS lead FROM pg_index i JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
             WHERE i.indrelid = $1::int8::oid AND i.indisvalid AND i.indpred IS NULL"
        ))
        .bind(oid)
        .fetch_all(&mut *c)
        .await
        .map_err(err)?
        .iter()
        .map(|row| row.get::<String, _>("lead"))
        .collect();
        if leads.contains(&candidate.columns[0]) {
            continue;
        }
        let calls: i64 = row.get("calls");
        let mean: f64 = row.get("mean");
        let name = index_name(&t, &candidate.columns, "idx");
        let list = candidate.columns.iter().map(|c| qi_pg(c)).collect::<Vec<_>>().join(", ");
        let shown: String = query.chars().take(240).collect();
        r.push(
            Finding::new(
                format!("pg.index.query:{s}.{t}({})", candidate.columns.join(",")),
                "index",
                if n_rows >= 50_000 || mean >= 50.0 { "medium" } else { "low" },
                format!("Add an index on {t}({})", candidate.columns.join(", ")),
                format!(
                    "This query ran {calls} times, {mean:.1} ms on average, filtering {t} (about {n_rows} rows) on columns no index starts with:\n{shown}"
                ),
            )
            .fix(
                format!("CREATE INDEX CONCURRENTLY IF NOT EXISTS {} ON {}.{} ({list})", qi_pg(&name), qi_pg(&s), qi_pg(&t)),
                Some(format!("DROP INDEX CONCURRENTLY IF EXISTS {}.{}", qi_pg(&s), qi_pg(&name))),
                false,
            ),
        );
    }
    Ok(())
}

async fn duplicate_indexes(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    let found = rows(
        c,
        q!("SELECT n.nspname::text AS s, ct.relname::text AS t,
                   array_agg(ci.relname::text ORDER BY x.indisprimary DESC, x.indisunique DESC, x.indexrelid) AS names,
                   array_agg(NOT (x.indisprimary OR x.indisunique OR EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = x.indexrelid))
                             ORDER BY x.indisprimary DESC, x.indisunique DESC, x.indexrelid) AS droppable,
                   array_agg(pg_get_indexdef(x.indexrelid) ORDER BY x.indisprimary DESC, x.indisunique DESC, x.indexrelid) AS defs
            FROM pg_index x
            JOIN pg_class ci ON ci.oid = x.indexrelid JOIN pg_class ct ON ct.oid = x.indrelid
            JOIN pg_namespace n ON n.oid = ct.relnamespace
            WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg\\_%'
            GROUP BY n.nspname, ct.relname, x.indrelid, x.indkey::text, x.indclass::text,
                     coalesce(pg_get_expr(x.indexprs, x.indrelid), ''), coalesce(pg_get_expr(x.indpred, x.indrelid), '')
            HAVING count(*) > 1"),
    )
    .await?;
    for row in found {
        let (s, t, names, droppable, defs): (String, String, Vec<String>, Vec<bool>, Vec<String>) =
            (row.get("s"), row.get("t"), row.get("names"), row.get("droppable"), row.get("defs"));
        for i in 1..names.len() {
            if !droppable[i] {
                continue;
            }
            r.push(
                Finding::new(
                    format!("pg.index.duplicate:{s}.{}", names[i]),
                    "index",
                    "low",
                    format!("Index {} duplicates {}", names[i], names[0]),
                    format!("{} on {t} has the same columns, operator classes and predicate as {}. Every write to {t} maintains both for no benefit.", names[i], names[0]),
                )
                .fix(
                    format!("DROP INDEX CONCURRENTLY IF EXISTS {}.{}", qi_pg(&s), qi_pg(&names[i])),
                    Some(concurrent_create(&defs[i])),
                    false,
                ),
            );
        }
    }
    Ok(())
}

fn concurrent_create(def: &str) -> String {
    def.replacen("CREATE UNIQUE INDEX ", "CREATE UNIQUE INDEX CONCURRENTLY ", 1)
        .replacen("CREATE INDEX ", "CREATE INDEX CONCURRENTLY ", 1)
}

async fn invalid_indexes(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    let found = rows(
        c,
        q!("SELECT n.nspname::text AS s, ci.relname::text AS i, ct.relname::text AS t
            FROM pg_index x JOIN pg_class ci ON ci.oid = x.indexrelid JOIN pg_class ct ON ct.oid = x.indrelid
            JOIN pg_namespace n ON n.oid = ci.relnamespace
            WHERE NOT x.indisvalid AND n.nspname NOT IN ('pg_catalog', 'information_schema')"),
    )
    .await?;
    for row in found {
        let (s, i, t): (String, String, String) = (row.get("s"), row.get("i"), row.get("t"));
        r.push(
            Finding::new(
                format!("pg.index.invalid:{s}.{i}"),
                "index",
                "medium",
                format!("Index {i} on {t} is invalid"),
                format!("{i} is still updated on every write but the planner never uses it, usually after a failed CREATE INDEX CONCURRENTLY. Rebuild it."),
            )
            .fix(format!("REINDEX INDEX CONCURRENTLY {}.{}", qi_pg(&s), qi_pg(&i)), None, false),
        );
    }
    Ok(())
}

async fn unused_indexes(c: &mut PgConnection, r: &mut Report) -> Result<(), String> {
    let age = sqlx::query(q!(
        "SELECT (extract(epoch FROM now() - coalesce(d.stats_reset, pg_postmaster_start_time())) / 86400)::int8 AS days
         FROM pg_stat_database d WHERE d.datname = current_database()"
    ))
    .fetch_one(&mut *c)
    .await
    .map_err(err)?
    .get::<i64, _>("days");
    if age < min_stats_days() {
        r.skip("unused_indexes", format!("usage statistics cover {age} days; waiting for {} before calling indexes unused", min_stats_days()));
        return Ok(());
    }
    let found = rows(
        c,
        q!("SELECT s.schemaname::text AS s, s.relname::text AS t, s.indexrelname::text AS i,
                   pg_relation_size(s.indexrelid)::int8 AS size, pg_get_indexdef(s.indexrelid) AS def
            FROM pg_stat_user_indexes s JOIN pg_index x ON x.indexrelid = s.indexrelid
            WHERE s.idx_scan = 0 AND NOT x.indisunique AND NOT x.indisprimary AND x.indisvalid
              AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.conindid = s.indexrelid)
              AND NOT EXISTS (SELECT 1 FROM pg_constraint f WHERE f.contype = 'f' AND f.conrelid = x.indrelid
                              AND (x.indkey::int2[])[0:cardinality(f.conkey) - 1] @> f.conkey)
              AND NOT EXISTS (SELECT 1 FROM pg_index y WHERE y.indrelid = x.indrelid AND y.indexrelid <> x.indexrelid
                              AND y.indkey::text = x.indkey::text)
              AND pg_relation_size(s.indexrelid) > 1048576"),
    )
    .await?;
    for row in found {
        let (s, t, i, size, def): (String, String, String, i64, String) = (row.get("s"), row.get("t"), row.get("i"), row.get("size"), row.get("def"));
        r.push(
            Finding::new(
                format!("pg.index.unused:{s}.{i}"),
                "index",
                "low",
                format!("Index {i} has not been used in {age} days"),
                format!(
                    "{i} on {t} takes {:.1} MB and slows every write, but no query has read it since statistics were reset. Check replicas before dropping: usage there is not counted here.",
                    size as f64 / 1_048_576.0
                ),
            )
            .fix(format!("DROP INDEX CONCURRENTLY IF EXISTS {}.{}", qi_pg(&s), qi_pg(&i)), Some(concurrent_create(&def)), false),
        );
    }
    Ok(())
}

pub async fn watch(dsn: &str) -> Result<Vec<Threat>, String> {
    let mut c = connect(dsn).await?;
    sqlx::raw_sql(q!("SET statement_timeout = '10s'; SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"))
        .execute(&mut c)
        .await
        .map_err(err)?;
    let mut threats = Vec::new();
    let active = rows(
        &mut c,
        q!("SELECT pid::int8 AS pid, coalesce(usename::text, '') AS u, coalesce(host(client_addr), 'local') AS client, query,
                   extract(epoch FROM backend_start)::int8 AS started
            FROM pg_stat_activity
            WHERE pid <> pg_backend_pid() AND datname = current_database() AND state = 'active' AND query NOT LIKE '%symbiote_audit%'"),
    )
    .await?;
    for row in active {
        let query: String = row.get("query");
        if let Some((rule, severity, title)) = match_signature(&query) {
            let pid: i64 = row.get("pid");
            threats.push(Threat {
                key: format!("pg.session:{pid}:{}", row.get::<i64, _>("started")),
                rule: rule.into(),
                severity: severity.into(),
                title: title.into(),
                query: query.chars().take(500).collect(),
                user: row.get("u"),
                client: Some(row.get("client")),
                session: Some(pid),
            });
        }
    }
    let has = sqlx::query(q!("SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_stat_statements') AS has"))
        .fetch_one(&mut c)
        .await
        .map_err(err)?;
    if has.get::<bool, _>("has") {
        let history = rows(
            &mut c,
            q!("SELECT queryid::text AS id, query, coalesce((SELECT rolname::text FROM pg_roles WHERE oid = userid), '') AS u
                FROM pg_stat_statements
                WHERE dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) AND queryid IS NOT NULL
                  AND query NOT LIKE '%symbiote_audit%'"),
        )
        .await?;
        for row in history {
            let query: String = row.get("query");
            if let Some((rule, severity, title)) = match_signature(&query) {
                threats.push(Threat {
                    key: format!("pg.statement:{}", row.get::<String, _>("id")),
                    rule: rule.into(),
                    severity: severity.into(),
                    title: title.into(),
                    query: query.chars().take(500).collect(),
                    user: row.get("u"),
                    client: None,
                    session: None,
                });
            }
        }
    }
    let _ = c.close().await;
    Ok(threats)
}

pub async fn apply(dsn: &str, sql: &str, transactional: bool) -> Result<(), String> {
    let mut c = connect(dsn).await?;
    sqlx::raw_sql(q!("SET lock_timeout = '5s'; SET statement_timeout = '30min'")).execute(&mut c).await.map_err(err)?;
    if transactional {
        let mut tx = c.begin().await.map_err(err)?;
        for statement in statements(sql) {
            sqlx::raw_sql(AssertSqlSafe(statement)).execute(&mut *tx).await.map_err(err)?;
        }
        tx.commit().await.map_err(err)?;
    } else {
        for statement in statements(sql) {
            sqlx::raw_sql(AssertSqlSafe(statement)).execute(&mut c).await.map_err(err)?;
        }
    }
    let _ = c.close().await;
    Ok(())
}

pub async fn terminate(dsn: &str, pid: i64) -> Result<(), String> {
    let mut c = connect(dsn).await?;
    let row = sqlx::query(q!("SELECT pg_terminate_backend($1::int4) AS ok"))
        .bind(pid as i32)
        .fetch_one(&mut c)
        .await
        .map_err(err)?;
    let _ = c.close().await;
    if row.get::<bool, _>("ok") {
        Ok(())
    } else {
        Err(format!("session {pid} was not terminated"))
    }
}
