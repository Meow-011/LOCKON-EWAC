//! Statements that must succeed or fail together.
//!
//! `tauri-plugin-sql` exposes `execute` and `select` only, and every call can be
//! served by a different connection of its pool, so a `BEGIN` sent through it
//! does not bracket the statements that follow. Deleting a mission was nine
//! separate statements; a failure part-way left half a mission behind with
//! nothing reporting it. This runs a list of statements on one connection inside
//! one transaction, against the same pool the plugin opened.
//!
//! It confers nothing the renderer did not already have: it holds
//! `sql:allow-execute`, which runs arbitrary SQL one statement at a time. These
//! statements run on the same pool, so the same guard applies to them
//! (src/sql_guard.rs: no ATTACH, no VACUUM INTO).

use serde::Deserialize;
use serde_json::Value as JsonValue;
use tauri::State;
use tauri_plugin_sql::{DbInstances, DbPool};

/// More than any caller in this application sends; a bound on what one IPC
/// message can make the host do.
const MAX_STEPS: usize = 5_000;

#[derive(Deserialize)]
pub struct TxStep {
    sql: String,
    #[serde(default)]
    values: Vec<JsonValue>,
}

fn bind<'q>(
    mut query: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments>,
    values: Vec<JsonValue>,
) -> sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments> {
    for value in values {
        query = match value {
            JsonValue::Null => query.bind(None::<String>),
            JsonValue::String(s) => query.bind(s),
            JsonValue::Bool(b) => query.bind(b),
            // Integers stay integers. The plugin binds every number as f64, which
            // is harmless for INTEGER columns but stores `3.0` in an untyped one.
            JsonValue::Number(n) => match n.as_i64() {
                Some(i) => query.bind(i),
                None => query.bind(n.as_f64().unwrap_or_default()),
            },
            other => query.bind(other.to_string()),
        };
    }
    query
}

/// Run `steps` in one transaction; returns rows affected per step.
#[tauri::command]
pub async fn db_transaction(
    db: String,
    steps: Vec<TxStep>,
    instances: State<'_, DbInstances>,
) -> Result<Vec<u64>, String> {
    if steps.len() > MAX_STEPS {
        return Err(format!("{} statements in one transaction exceeds the limit of {MAX_STEPS}", steps.len()));
    }
    let pools = instances.0.read().await;
    let pool = pools
        .get(&db)
        .ok_or_else(|| format!("database {db} is not loaded"))?;
    let DbPool::Sqlite(pool) = pool;

    let mut tx = pool.begin().await.map_err(|e| e.to_string())?;
    let mut affected = Vec::with_capacity(steps.len());
    for (index, step) in steps.into_iter().enumerate() {
        // The renderer already runs arbitrary SQL through `sql:allow-execute`;
        // this asserts nothing beyond what it holds (see the module comment).
        let result = bind(sqlx::query(sqlx::AssertSqlSafe(step.sql)), step.values)
            .execute(&mut *tx)
            .await
            // Dropping `tx` on this early return rolls the whole batch back.
            .map_err(|e| format!("statement {} failed, nothing was applied: {e}", index + 1))?;
        affected.push(result.rows_affected());
    }
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(affected)
}
