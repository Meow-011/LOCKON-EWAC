//! Keep the renderer's SQL inside `ewac.db`.
//!
//! The renderer holds `sql:allow-execute`: it sends SQL text and the plugin runs
//! it. It needs that -- every write the app makes goes through it -- but SQLite
//! has statements that write files other than the open database:
//!
//!   * `ATTACH DATABASE 'C:\…\anything' AS x` creates (or opens) a file at any
//!     path the process can write, and `CREATE TABLE x.t …` / `INSERT` then put
//!     chosen bytes in it.
//!   * `VACUUM INTO 'C:\…\anything'` writes a copy of the database to any path.
//!
//! The page displays SSIDs, hostnames and service banners chosen by whoever owns
//! the equipment being assessed. A script injection that got past the CSP could
//! use either to drop a file in the Startup folder. Withholding
//! `sql:allow-load` stops the page opening a *different* database (the plugin
//! appends the name it is given to the config directory, and an absolute path
//! replaces that directory outright); it does nothing about these two, which run
//! on the database that is already open.
//!
//! Hence an authorizer on every SQLite connection in the process.
//! `sqlite3_auto_extension` runs [`install`] for each connection as it is
//! opened, which covers the plugin's pool -- created by the plugin, out of our
//! reach -- as well as anything else that opens one later. The authorizer is
//! consulted while a statement is prepared, so a refused statement never runs.
//!
//! What it refuses:
//!
//!   * `ATTACH` of anything but `''`. A plain `VACUUM` attaches `''` -- a
//!     temporary database SQLite deletes itself -- and the app runs one after
//!     migration 020 (`src/lib/database.ts`), so that one spelling has to stay.
//!     `VACUUM INTO` is the same internal `ATTACH` with its target's name, so it
//!     is refused here too. A filename given as an expression or a bound
//!     parameter reaches the authorizer as NULL and is refused, since it could
//!     be anything.
//!   * `load_extension()`. Off by default in SQLite and nothing here turns it
//!     on; refused anyway, because loading a DLL is the one thing worse than
//!     writing a file.
//!   * The deprecated `temp_store_directory` / `data_store_directory` pragmas,
//!     which point SQLite's own file creation at another directory.
//!
//! Everything else is allowed. Nothing in this application, the host's own
//! queries (`db.rs`) and the migrations included, attaches a database.

use libsqlite3_sys as ffi;
use std::ffi::{c_char, c_int, c_void, CStr};

fn text<'a>(p: *const c_char) -> Option<&'a [u8]> {
    if p.is_null() {
        None
    } else {
        // SAFETY: SQLite passes NUL-terminated strings that outlive the call.
        Some(unsafe { CStr::from_ptr(p) }.to_bytes())
    }
}

/// The decision, separate from the FFI so it reads as a table.
fn allowed(action: c_int, arg1: Option<&[u8]>, arg2: Option<&[u8]>) -> bool {
    match action {
        ffi::SQLITE_ATTACH => arg1 == Some(b"".as_slice()),
        ffi::SQLITE_FUNCTION => !arg2.is_some_and(|f| f.eq_ignore_ascii_case(b"load_extension")),
        ffi::SQLITE_PRAGMA => !arg1.is_some_and(|p| {
            p.eq_ignore_ascii_case(b"temp_store_directory")
                || p.eq_ignore_ascii_case(b"data_store_directory")
        }),
        _ => true,
    }
}

unsafe extern "C" fn authorize(
    _user: *mut c_void,
    action: c_int,
    arg1: *const c_char,
    arg2: *const c_char,
    _schema: *const c_char,
    _trigger: *const c_char,
) -> c_int {
    if allowed(action, text(arg1), text(arg2)) {
        ffi::SQLITE_OK
    } else {
        ffi::SQLITE_DENY
    }
}

unsafe extern "C" fn install(
    db: *mut ffi::sqlite3,
    _err: *mut *mut c_char,
    _api: *const ffi::sqlite3_api_routines,
) -> c_int {
    // A non-zero return makes the open itself fail, which is the right outcome
    // if the guard could not be put in place.
    ffi::sqlite3_set_authorizer(db, Some(authorize), std::ptr::null_mut())
}

/// Install the guard for every SQLite connection this process opens from now
/// on. Must run before the SQL plugin is built: its `preload` opens the pool
/// during setup. Idempotent.
pub fn guard_every_connection() -> Result<(), String> {
    // SAFETY: registers a function pointer with the correct signature; SQLite
    // ignores a second registration of the same pointer.
    let rc = unsafe { ffi::sqlite3_auto_extension(Some(install)) };
    if rc == ffi::SQLITE_OK {
        Ok(())
    } else {
        Err(format!("could not install the SQLite guard (error {rc})"))
    }
}

#[cfg(test)]
mod tests {
    use super::guard_every_connection;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sqlx::AssertSqlSafe;
    use std::path::{Path, PathBuf};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ewac-sql-guard-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// SQL quoting for a path inside a string literal.
    fn lit(p: &Path) -> String {
        format!("'{}'", p.to_string_lossy().replace('\'', "''"))
    }

    /// The renderer's SQL, against a pool opened the way the plugin opens its
    /// own (`sqlx` `Pool::connect`), so this is the code path the page reaches.
    #[test]
    fn renderer_sql_cannot_write_outside_the_database() {
        guard_every_connection().unwrap();
        let dir = scratch("writes");
        let outside = dir.join("outside");
        std::fs::create_dir_all(&outside).unwrap();

        tauri::async_runtime::block_on(async {
            let pool = SqlitePoolOptions::new()
                .max_connections(2)
                .connect_with(
                    SqliteConnectOptions::new()
                        .filename(dir.join("ewac.db"))
                        .create_if_missing(true),
                )
                .await
                .unwrap();
            // `sqlx::query`, as the plugin's `execute` and `select` use.
            let run = |sql: String| {
                let pool = pool.clone();
                async move { sqlx::query(AssertSqlSafe(sql)).execute(&pool).await.map(|_| ()) }
            };

            // What the application does still works.
            run("CREATE TABLE t (x)".into()).await.unwrap();
            run("INSERT INTO t VALUES (1)".into()).await.unwrap();
            run("PRAGMA journal_mode = WAL".into()).await.unwrap();
            run("PRAGMA secure_delete = ON".into()).await.unwrap();
            run("VACUUM".into()).await.expect("plain VACUUM must still run (migration 020's reclaim)");
            run("PRAGMA wal_checkpoint(TRUNCATE)".into()).await.unwrap();

            // ATTACH, as a literal, an expression and a bound parameter.
            let a = outside.join("attached.db");
            let b = outside.join("expr.db");
            let c = outside.join("param.db");
            assert!(run(format!("ATTACH DATABASE {} AS x", lit(&a))).await.is_err());
            assert!(run(format!("ATTACH ({} || '') AS x", lit(&b))).await.is_err());
            assert!(
                sqlx::query("ATTACH ? AS x")
                    .bind(c.to_string_lossy().to_string())
                    .execute(&pool)
                    .await
                    .is_err()
            );
            assert!(run(format!("ATTACH 'file:{}?mode=rwc' AS x", a.to_string_lossy())).await.is_err());

            // VACUUM INTO, the same way.
            let v = outside.join("copy.db");
            assert!(run(format!("VACUUM INTO {}", lit(&v))).await.is_err());
            assert!(run(format!("VACUUM INTO ({} || '')", lit(&v))).await.is_err());

            // Loading code, and moving SQLite's own temporary files.
            assert!(run("SELECT load_extension('evil')".into()).await.is_err());
            assert!(run(format!("PRAGMA temp_store_directory = {}", lit(&outside))).await.is_err());

            pool.close().await;
        });

        let left: Vec<_> = std::fs::read_dir(&outside).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert!(left.is_empty(), "files were written outside the database: {left:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The other half: the page cannot open a database of its choosing, and the
    /// one it uses is preloaded by the host.
    #[test]
    fn renderer_cannot_load_another_database() {
        let caps: serde_json::Value =
            serde_json::from_str(include_str!("../capabilities/default.json")).unwrap();
        let granted: Vec<&str> = caps["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|p| p.as_str().or_else(|| p["identifier"].as_str()))
            .filter(|p| p.starts_with("sql:"))
            .collect();
        let mut sorted = granted.clone();
        sorted.sort_unstable();
        // Exactly these two. `sql:default` would bring back `allow-load`.
        assert_eq!(sorted, ["sql:allow-execute", "sql:allow-select"], "renderer SQL grant changed: {granted:?}");

        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(
            conf["plugins"]["sql"]["preload"],
            serde_json::json!(["sqlite:ewac.db"]),
            "the page uses Database.get on the preloaded database; without the preload it has none"
        );
    }
}
