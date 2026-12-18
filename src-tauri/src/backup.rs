//! BACK UP NOW: a copy of `ewac.db` in the operator's Downloads folder.
//!
//! Keeping a copy of the surveys meant finding `ewac.db` under AppData and
//! copying it by hand, with its `-wal` file, or with the app closed, or the copy
//! could miss the latest writes. And an uninstall answered Yes deletes that
//! folder. This is one button in Settings → Local Data.
//!
//! Where. The Downloads folder, where every export already lands. Not
//! Documents, which is often synced to OneDrive, and this app promises the data
//! stays on the machine. Not under `%APPDATA%\com.lockon.ewac` or
//! `%LOCALAPPDATA%\LOCKON-EWAC`, which the uninstaller can delete.
//!
//! How. `VACUUM INTO`, on a connection from the SQL plugin's own pool. It copies
//! from one read transaction, so the copy is consistent and a survey can keep
//! writing meanwhile (the database is in WAL mode). Freed pages are not copied,
//! so neither is anything a purge left in them. The page sends nothing: the
//! folder, the name and the database are the host's.
//!
//! The guard (`sql_guard.rs`) refuses `VACUUM INTO` on every connection, as it
//! must for the page. The backup takes its connection out of the pool for good,
//! gives only that connection the one file name, and closes it afterwards.
//!
//! It never overwrites. The copy is written into a new `….db.partial` file,
//! created with `create_new`, and renamed when it is complete, by a rename that
//! refuses to replace a file. A name that is taken gets `-2`, `-3` and so on. A
//! backup cut short, because the app was closed during it, is left as
//! `.partial`: an incomplete copy never carries a finished backup's name.
//!
//! Restoring stays manual (docs/TROUBLESHOOTING.md).

use std::fs::OpenOptions;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use serde::Serialize;
use sqlx::{Connection, SqlitePool};
use tauri::{Manager, State};
use tauri_plugin_sql::{DbInstances, DbPool};

use crate::sql_guard::OneFilePermit;

/// The database the host preloads (tauri.conf.json) and the page uses.
const DB: &str = "sqlite:ewac.db";

/// How many backups one second may name before the next is refused.
const MAX_NAMES: u32 = 99;

/// Added to the name while the copy is being written.
const PARTIAL: &str = ".partial";

/// The local time a backup is named for, to the second.
#[derive(Clone, Copy, Debug)]
pub struct Stamp {
    pub year: u16,
    pub month: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
}

/// A backup that was written.
#[derive(Debug, Serialize)]
pub struct Backup {
    pub path: PathBuf,
    pub size_bytes: u64,
}

/// `LOCKON-EWAC-backup-YYYY-MM-DD-HHMMSS.db`, with `-n` before `.db` after the first.
fn file_name(when: &Stamp, n: u32) -> String {
    let base = format!(
        "LOCKON-EWAC-backup-{:04}-{:02}-{:02}-{:02}{:02}{:02}",
        when.year, when.month, when.day, when.hour, when.minute, when.second
    );
    if n == 1 {
        format!("{base}.db")
    } else {
        format!("{base}-{n}.db")
    }
}

fn all_taken(folder: &Path) -> String {
    format!(
        "{} already has {MAX_NAMES} backups named for this second. Try again in a moment.",
        folder.display()
    )
}

/// Create the first free `….db.partial`, empty, so nothing already there is
/// touched and nothing else can take the name meanwhile.
fn reserve(folder: &Path, when: &Stamp) -> Result<PathBuf, String> {
    for n in 1..=MAX_NAMES {
        let path = folder.join(file_name(when, n) + PARTIAL);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(_) => return Ok(path),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "A file could not be created in {}: {e}.",
                    folder.display()
                ))
            }
        }
    }
    Err(all_taken(folder))
}

/// Give the finished copy the first free name. Never replaces a file.
fn publish(partial: &Path, folder: &Path, when: &Stamp) -> Result<PathBuf, String> {
    for n in 1..=MAX_NAMES {
        let path = folder.join(file_name(when, n));
        match rename_no_replace(partial, &path) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(format!(
                    "The copy was written but could not be given its name: {e}."
                ))
            }
        }
    }
    Err(all_taken(folder))
}

/// Rename `from` to `to`, refused if `to` exists. `std::fs::rename` would replace it.
#[cfg(windows)]
fn rename_no_replace(from: &Path, to: &Path) -> std::io::Result<()> {
    use windows::core::{HRESULT, HSTRING};
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS};
    use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVE_FILE_FLAGS};
    // Without MOVEFILE_REPLACE_EXISTING, Windows refuses when `to` exists.
    // SAFETY: two NUL-terminated wide strings that outlive the call.
    unsafe { MoveFileExW(&HSTRING::from(from), &HSTRING::from(to), MOVE_FILE_FLAGS(0)) }.map_err(
        |e| {
            let taken = [ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS]
                .iter()
                .any(|c| e.code() == HRESULT::from_win32(c.0));
            if taken {
                std::io::Error::from(ErrorKind::AlreadyExists)
            } else {
                std::io::Error::other(e.to_string())
            }
        },
    )
}

#[cfg(not(windows))]
fn rename_no_replace(from: &Path, to: &Path) -> std::io::Result<()> {
    // A hard link is refused when `to` exists.
    std::fs::hard_link(from, to)?;
    std::fs::remove_file(from)
}

/// An error in words an operator can act on.
fn plain(e: sqlx::Error, folder: &Path) -> String {
    match e {
        sqlx::Error::PoolTimedOut => {
            "The database stayed busy, so no backup was made. Try again in a moment.".to_string()
        }
        sqlx::Error::Database(d) => {
            let primary = d
                .code()
                .and_then(|c| c.parse::<i32>().ok())
                .map(|c| c & 0xff);
            if primary == Some(libsqlite3_sys::SQLITE_FULL) {
                format!(
                    "There is not enough free space in {} for the backup.",
                    folder.display()
                )
            } else {
                format!("SQLite could not write the copy: {}.", d.message())
            }
        }
        other => format!("The copy could not be written: {other}."),
    }
}

/// Write a copy of the database behind `pool` into `folder`, named for `when`.
///
/// Never overwrites: see [`reserve`] and [`publish`]. On failure the
/// `.partial` file this created is removed, and nothing else in `folder` is
/// touched.
pub async fn back_up(pool: &SqlitePool, folder: &Path, when: Stamp) -> Result<Backup, String> {
    std::fs::create_dir_all(folder)
        .map_err(|e| format!("{} could not be created: {e}.", folder.display()))?;
    // Refused before the copy rather than after it. `publish` is what decides.
    if (1..=MAX_NAMES).all(|n| folder.join(file_name(&when, n)).exists()) {
        return Err(all_taken(folder));
    }
    let partial = reserve(folder, &when)?;
    let written = match write_copy(pool, &partial, folder).await {
        Ok(size_bytes) => publish(&partial, folder, &when).map(|path| Backup { path, size_bytes }),
        Err(e) => Err(e),
    };
    if written.is_err() {
        // Only the file this backup created, whatever it holds by now.
        let _ = std::fs::remove_file(&partial);
    }
    written
}

/// `VACUUM INTO` the reserved file, flush it to disk, and return its size.
async fn write_copy(pool: &SqlitePool, path: &Path, folder: &Path) -> Result<u64, String> {
    let name = path
        .to_str()
        .ok_or_else(|| format!("{} cannot be passed to SQLite.", path.display()))?;
    let permit = OneFilePermit::new(name)?;

    // Out of the pool for good: the page is never handed this connection, and it
    // is closed below rather than given back.
    let mut conn = pool.acquire().await.map_err(|e| plain(e, folder))?.detach();
    let copied = async {
        let mut handle = conn.lock_handle().await.map_err(|e| plain(e, folder))?;
        // SAFETY: the handle is locked away from sqlx's worker thread, this
        // connection never returns to the pool, and the permit is released only
        // after the connection is closed.
        unsafe { permit.apply_to(handle.as_raw_handle())? };
        drop(handle);
        sqlx::query("VACUUM INTO ?")
            .bind(name)
            .execute(&mut conn)
            .await
            .map_err(|e| plain(e, folder))?;
        Ok::<(), String>(())
    }
    .await;
    match conn.close().await {
        // SAFETY: the only connection the permit was applied to is closed.
        Ok(()) => unsafe { permit.release() },
        // A connection that did not confirm it closed may still read the name,
        // so it is left allocated.
        Err(e) => eprintln!("[backup] the backup's connection did not close cleanly: {e}"),
    }
    copied?;

    // SQLite flushes a VACUUM INTO's output only when the connection's
    // `synchronous` is NORMAL or FULL, a per-connection setting, and a backup
    // that is still only in memory is not one yet. So it is flushed here.
    let path = path.to_path_buf();
    tauri::async_runtime::spawn_blocking(move || {
        let file = OpenOptions::new().write(true).open(&path)?;
        file.sync_all()?;
        Ok::<u64, std::io::Error>(file.metadata()?.len())
    })
    .await
    .map_err(|e| format!("The copy could not be checked: {e}."))?
    .map_err(|e| format!("The copy was written but could not be saved to disk: {e}."))
}

/// The last backup this session wrote, for SHOW IN FOLDER. Never persisted.
#[derive(Default)]
pub struct LastBackup(Mutex<Option<PathBuf>>);

/// BACK UP NOW. Takes nothing from the page.
#[tauri::command]
pub async fn backup_database(
    app: tauri::AppHandle,
    instances: State<'_, DbInstances>,
    last: State<'_, LastBackup>,
) -> Result<Backup, String> {
    // The pool is a handle; cloning it lets go of the plugin's map rather than
    // holding it for the seconds a large copy takes.
    let pool = {
        let pools = instances.0.read().await;
        let DbPool::Sqlite(pool) = pools
            .get(DB)
            .ok_or("The database is not open yet. Try again in a moment.")?;
        pool.clone()
    };
    let folder = app.path().download_dir().map_err(|_| {
        "Your Downloads folder could not be found, so no backup was made.".to_string()
    })?;
    let backup = back_up(&pool, &folder, local_now()?).await?;
    *last.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(backup.path.clone());
    Ok(backup)
}

/// SHOW IN FOLDER: Explorer on the last backup. Takes nothing from the page; the
/// host remembers which file it wrote. The page shows an error as "The folder
/// could not be opened: …", so these are lower case.
#[tauri::command(async)]
pub fn show_backup_in_folder(last: State<'_, LastBackup>) -> Result<(), String> {
    let path = last
        .0
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .ok_or_else(|| "no backup has been made since LOCKON EWAC started".to_string())?;
    let dir = path
        .parent()
        .ok_or_else(|| "the backup's folder could not be found".to_string())?;
    crate::explorer::reveal(&path, dir)
}

/// The local time, which the standard library does not give.
#[cfg(windows)]
fn local_now() -> Result<Stamp, String> {
    // SAFETY: takes nothing, returns a SYSTEMTIME by value.
    let t = unsafe { windows::Win32::System::SystemInformation::GetLocalTime() };
    Ok(Stamp {
        year: t.wYear,
        month: t.wMonth,
        day: t.wDay,
        hour: t.wHour,
        minute: t.wMinute,
        second: t.wSecond,
    })
}

#[cfg(not(windows))]
fn local_now() -> Result<Stamp, String> {
    Err("Backing up is only supported on Windows.".to_string())
}

#[cfg(test)]
mod tests {
    use super::{back_up, Stamp};
    use crate::sql_guard::guard_every_connection;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sqlx::{AssertSqlSafe, Connection, SqliteConnection, SqlitePool};
    use std::path::{Path, PathBuf};

    const WHEN: Stamp = Stamp {
        year: 2026,
        month: 12,
        day: 18,
        hour: 14,
        minute: 30,
        second: 5,
    };
    const FIRST: &str = "LOCKON-EWAC-backup-2026-12-18-143005.db";

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ewac-backup-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A small `ewac.db` the way the app runs it: the guard on, WAL, and the
    /// latest rows still in the WAL rather than the main file.
    async fn source(dir: &Path) -> SqlitePool {
        guard_every_connection().unwrap();
        let pool = SqlitePoolOptions::new()
            .max_connections(3)
            .connect_with(
                SqliteConnectOptions::new()
                    .filename(dir.join("ewac.db"))
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        for sql in [
            "PRAGMA journal_mode = WAL",
            "CREATE TABLE missions (id TEXT PRIMARY KEY, name TEXT)",
            "CREATE TABLE scan_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, mission_id TEXT, rssi INTEGER)",
            "CREATE INDEX idx_scan_logs_mission ON scan_logs (mission_id)",
            "INSERT INTO missions VALUES ('m1', 'Port Kestrel'), ('m2', 'Harbour')",
            "INSERT INTO scan_logs (mission_id, rssi)
               WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 500)
               SELECT 'm1', -40 - i % 50 FROM n",
        ] {
            sqlx::query(AssertSqlSafe(sql)).execute(&pool).await.unwrap();
        }
        pool
    }

    /// Every table and its row count.
    async fn inventory(conn: &mut SqliteConnection) -> Vec<(String, i64)> {
        let tables: Vec<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
                .fetch_all(&mut *conn)
                .await
                .unwrap();
        let mut counts = Vec::new();
        for table in tables {
            let n: i64 =
                sqlx::query_scalar(AssertSqlSafe(format!("SELECT COUNT(*) FROM \"{table}\"")))
                    .fetch_one(&mut *conn)
                    .await
                    .unwrap();
            counts.push((table, n));
        }
        counts
    }

    #[test]
    fn copies_every_table_and_row_into_a_file_named_for_the_time() {
        let dir = scratch("copy");
        let downloads = dir.join("Downloads");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            let wal = std::fs::metadata(dir.join("ewac.db-wal"))
                .map(|m| m.len())
                .unwrap_or(0);
            assert!(wal > 0, "the test meant some rows to be in the WAL only");

            let backup = back_up(&pool, &downloads, WHEN)
                .await
                .expect("the backup failed");
            assert_eq!(backup.path, downloads.join(FIRST));
            assert_eq!(
                backup.size_bytes,
                std::fs::metadata(&backup.path).unwrap().len()
            );

            let mut original = pool.acquire().await.unwrap();
            let want = inventory(&mut original).await;
            assert!(
                want.contains(&("scan_logs".to_string(), 500)),
                "unexpected source: {want:?}"
            );

            let mut copy =
                SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&backup.path))
                    .await
                    .expect("the backup does not open as SQLite");
            assert_eq!(inventory(&mut copy).await, want);
            let check: String = sqlx::query_scalar("PRAGMA integrity_check")
                .fetch_one(&mut copy)
                .await
                .unwrap();
            assert_eq!(check, "ok");
            copy.close().await.unwrap();
            drop(original);
            pool.close().await;
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn never_overwrites_a_file_that_is_already_there() {
        let dir = scratch("taken");
        let downloads = dir.join("Downloads");
        std::fs::create_dir_all(&downloads).unwrap();
        let theirs = downloads.join(FIRST);
        std::fs::write(&theirs, b"somebody else's file").unwrap();
        // What a backup cut short by closing the app leaves behind.
        let cut_short = downloads.join(format!("{FIRST}.partial"));
        std::fs::write(&cut_short, b"half a copy").unwrap();

        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            let second = back_up(&pool, &downloads, WHEN).await.unwrap();
            assert_eq!(
                second.path,
                downloads.join("LOCKON-EWAC-backup-2026-12-18-143005-2.db")
            );
            let third = back_up(&pool, &downloads, WHEN).await.unwrap();
            assert_eq!(
                third.path,
                downloads.join("LOCKON-EWAC-backup-2026-12-18-143005-3.db")
            );
            let sizes = (second.size_bytes, third.size_bytes);

            // Every name for that second taken: refused, and nothing touched.
            for n in 4..=99 {
                std::fs::write(
                    downloads.join(format!("LOCKON-EWAC-backup-2026-12-18-143005-{n}.db")),
                    b"",
                )
                .unwrap();
            }
            let refused = back_up(&pool, &downloads, WHEN).await;
            assert!(
                refused.is_err(),
                "a backup was written with every name taken: {refused:?}"
            );
            // The 99 names and the old .partial: no new file, finished or not.
            assert_eq!(std::fs::read_dir(&downloads).unwrap().count(), 100);
            assert_eq!(std::fs::metadata(&second.path).unwrap().len(), sizes.0);
            assert_eq!(std::fs::metadata(&third.path).unwrap().len(), sizes.1);
            pool.close().await;
        });
        assert_eq!(std::fs::read(&theirs).unwrap(), b"somebody else's file");
        assert_eq!(std::fs::read(&cut_short).unwrap(), b"half a copy");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A survey writes while BACK UP NOW runs. The copy only reads, so a write
    /// in progress does not stop it, and what is not committed is not in it.
    #[test]
    fn a_write_in_progress_neither_stops_the_copy_nor_gets_into_it() {
        let dir = scratch("busy");
        let downloads = dir.join("Downloads");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            // A survey's batch, half written: it holds the write lock.
            let mut writer = pool.acquire().await.unwrap();
            sqlx::query("BEGIN IMMEDIATE")
                .execute(&mut *writer)
                .await
                .unwrap();
            sqlx::query("INSERT INTO scan_logs (mission_id, rssi) VALUES ('m2', -60)")
                .execute(&mut *writer)
                .await
                .unwrap();

            let backup = back_up(&pool, &downloads, WHEN)
                .await
                .expect("a write in progress stopped the backup");

            sqlx::query("COMMIT").execute(&mut *writer).await.unwrap();
            drop(writer);
            let mut copy =
                SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&backup.path))
                    .await
                    .unwrap();
            let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scan_logs")
                .fetch_one(&mut copy)
                .await
                .unwrap();
            assert_eq!(
                rows, 500,
                "the copy holds a row that was not committed when it was made"
            );
            copy.close().await.unwrap();
            pool.close().await;
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The permit leaves with the backup's connection. Had that connection gone
    /// back to the pool, the page could write the file it named.
    #[test]
    fn the_pool_cannot_write_the_backup_path_afterwards() {
        let dir = scratch("after");
        let downloads = dir.join("Downloads");
        // The name the permit carried: the copy is written here, then renamed.
        let permitted = downloads.join(format!("{FIRST}.partial"));
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            let backup = back_up(&pool, &downloads, WHEN).await.unwrap();
            std::fs::remove_file(&backup.path).unwrap();
            assert!(!permitted.exists());

            // Every connection the pool can give, so each one is tried.
            let mut held = Vec::new();
            for _ in 0..3 {
                held.push(pool.acquire().await.unwrap());
            }
            for conn in &mut held {
                let tried = sqlx::query("VACUUM INTO ?")
                    .bind(permitted.to_str().unwrap())
                    .execute(&mut **conn)
                    .await;
                let refused = tried.expect_err("a pooled connection kept the backup's permit");
                // SQLITE_AUTH: the guard said no, not a missing folder or a file in the way.
                let code = refused
                    .as_database_error()
                    .and_then(|d| d.code())
                    .map(|c| c.into_owned());
                assert_eq!(
                    code.as_deref(),
                    Some("23"),
                    "refused for another reason: {refused}"
                );
            }
            drop(held);
            pool.close().await;
        });
        assert!(!permitted.exists());
        assert!(!downloads.join(FIRST).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
