use sqlx::SqlitePool;

use crate::db::StoreError;

pub(crate) async fn run(pool: &SqlitePool) -> Result<(), StoreError> {
    crate::sessions::migrate(pool).await?;
    crate::audit::migrate(pool).await?;
    crate::behavior::migrate(pool).await?;
    crate::ai_providers::migrate(pool).await?;
    crate::soc::migrate(pool).await?;
    crate::sources::migrate(pool).await?;
    crate::destinations::migrate(pool).await?;
    crate::reqlog::migrate(pool).await?;
    crate::identity::migrate(pool).await?;
    crate::tokens::migrate(pool).await?;
    crate::reports::migrate(pool).await?;
    crate::playbooks::migrate(pool).await?;
    crate::detections::migrate(pool).await?;
    Ok(())
}

pub(crate) async fn apply(pool: &SqlitePool, schema: &'static str) -> Result<(), StoreError> {
    for statement in schema.split(';') {
        let statement = statement.trim();
        if !statement.is_empty() {
            sqlx::query(statement).execute(pool).await?;
        }
    }
    Ok(())
}

pub(crate) async fn add_column(pool: &SqlitePool, table: &'static str, column: &'static str, definition: &'static str) -> Result<(), StoreError> {
    let columns: Vec<String> = sqlx::query_scalar("SELECT name FROM pragma_table_info(?)")
        .bind(table)
        .fetch_all(pool)
        .await?;
    if !columns.iter().any(|existing| existing == column) {
        let ident = |text: &str| !text.is_empty() && text.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        if !ident(table) || !ident(column) {
            return Err(StoreError::Bad("invalid identifier in migration".into()));
        }
        sqlx::query(sqlx::AssertSqlSafe(format!("ALTER TABLE {table} ADD COLUMN {column} {definition}")))
            .execute(pool)
            .await?;
    }
    Ok(())
}
