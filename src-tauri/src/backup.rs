//! Copies of `ewac.db` in the operator's Downloads folder: BACK UP NOW, and the
//! copy made before an update changes the database.
//!
//! Keeping a copy of the surveys meant finding `ewac.db` under AppData and
//! copying it by hand, with its `-wal` file, or with the app closed, or the copy
//! could miss the latest writes. And an uninstall answered Yes deletes that
//! folder. BACK UP NOW is one button in Settings → Local Data.
//!
//! An update changes the database too. When a new version brings a migration,
//! the SQL plugin applies it to `ewac.db` in place as the app starts, and no copy
//! of the old file existed. So the host makes one first, the same way, whenever
//! the database it is about to open has a migration still to run
//! ([`before_migrations`]). There is nothing to set and no button.
//!
//! Where. The Downloads folder, where every export already lands. Not
//! Documents, which is often synced to OneDrive, and this app promises the data
//! stays on the machine. Not under `%APPDATA%\com.lockon.ewac` or
//! `%LOCALAPPDATA%\LOCKON-EWAC`, which the uninstaller can delete. The copy goes
//! wherever Windows says Downloads is: a Downloads folder that is redirected or
//! synced elsewhere takes the copy with it, and Storage Sense, if it is turned
//! on, can delete old files there.
//!
//! How. `VACUUM INTO`. BACK UP NOW runs it on a connection from the SQL
//! plugin's own pool; the copy before an update, on a read-only connection of
//! its own, before that pool exists. It copies from one read transaction, so
//! the copy is consistent and a survey can keep writing meanwhile (the database
//! is in WAL mode). Freed pages are not copied, so neither is anything a purge
//! left in them. The page sends nothing: the folder, the name and the database
//! are the host's.
//!
//! The guard (`sql_guard.rs`) refuses `VACUUM INTO` on every connection, as it
//! must for the page. A copy runs on a connection the page is never given,
//! tells only that connection's guard the one file name, and closes it
//! afterwards.
//!
//! It never overwrites. The copy is written into a new `….db.partial` file,
//! created with `create_new`, and renamed when it is complete, by a rename that
//! refuses to replace a file. A name that is taken gets `-2`, `-3` and so on. A
//! copy cut short, because the app was closed during it, is left as `.partial`,
//! with SQLite's `.partial-journal` beside it: an incomplete copy never carries
//! a finished backup's name.
//!
//! Nothing deletes a BACK UP NOW copy: not the uninstaller, not PURGE. Copies
//! made before an update are kept three at a time: each new one deletes the
//! oldest beyond that, and only files named exactly as those copies are named.
//!
//! Restoring stays manual (docs/TROUBLESHOOTING.md, and the Local Data row).

use std::fs::OpenOptions;
use std::future::Future;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use serde::Serialize;
use sqlx::sqlite::SqliteConnectOptions;
use sqlx::{Connection, SqliteConnection, SqlitePool};
use tauri::plugin::{Builder as PluginBuilder, TauriPlugin};
use tauri::{AppHandle, Manager, Runtime, State};
use tauri_plugin_sql::{DbInstances, DbPool};

use crate::sql_guard::OneFilePermit;

/// The database the host preloads (tauri.conf.json) and the page uses.
const DB: &str = "sqlite:ewac.db";

/// Every copy's name starts with this. The uninstaller and PURGE tell the
/// operator these files are not deleted, by this name (`npm run
/// check:installer` reads it here).
pub const PREFIX: &str = "LOCKON-EWAC-backup-";

/// What follows the time in the name of a copy made before an update.
const BEFORE: &str = "-before-v";

/// How many copies made before an update are kept. Older ones are deleted.
pub const KEEP_BEFORE_UPDATE: usize = 3;

/// How many backups one second may name before the next is refused.
const MAX_NAMES: u32 = 99;

/// Added to the name while the copy is being written.
const PARTIAL: &str = ".partial";

/// How long to wait before each new try of the final rename, in milliseconds.
const RENAME_RETRIES_MS: [u64; 5] = [50, 100, 200, 400, 800];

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

/// Which copy a name is for.
#[derive(Clone, Copy, Debug)]
enum Kind<'a> {
    /// BACK UP NOW.
    Now,
    /// Before the migrations of this version run.
    BeforeUpdate(&'a str),
}

/// `LOCKON-EWAC-backup-YYYY-MM-DD-HHMMSS.db` for BACK UP NOW and
/// `LOCKON-EWAC-backup-YYYY-MM-DD-HHMMSS-before-v2.0.18.db` before an update,
/// with `-n` before `.db` after the first.
fn file_name(when: &Stamp, kind: Kind<'_>, n: u32) -> String {
    let mut name = format!(
        "{PREFIX}{:04}-{:02}-{:02}-{:02}{:02}{:02}",
        when.year, when.month, when.day, when.hour, when.minute, when.second
    );
    if let Kind::BeforeUpdate(version) = kind {
        name.push_str(BEFORE);
        name.push_str(&version_tag(version));
    }
    if n > 1 {
        name.push_str(&format!("-{n}"));
    }
    name + ".db"
}

/// A version as it may stand in a file name: ASCII letters, digits, `.`, `+`
/// and `-` as they are, anything else `_`.
fn version_tag(version: &str) -> String {
    let tag: String = version
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if tag.is_empty() {
        "unknown".to_string()
    } else {
        tag
    }
}

/// The time a copy made before an update is named for, and its `-n`, or None
/// for every other name: BACK UP NOW's copies, a `.partial`, a copy someone
/// renamed, and anything else in Downloads. Only a name this reads is ever
/// deleted ([`prune_before_update`]).
fn before_update_copy(name: &str) -> Option<(&str, u32)> {
    let rest = name.strip_prefix(PREFIX)?.strip_suffix(".db")?;
    let stamp = rest.get(..17)?;
    let shaped = stamp.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 | 10 => b == b'-',
        _ => b.is_ascii_digit(),
    });
    if !shaped {
        return None;
    }
    let version = rest[17..].strip_prefix(BEFORE)?;
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-' | '_');
    if !version.starts_with(|c: char| c.is_ascii_alphanumeric()) || !version.chars().all(allowed) {
        return None;
    }
    // A pre-release version may end in `-<number>` too; either way the copy is
    // one of these, and `n` only orders two made in the same second.
    let n = version
        .rsplit_once('-')
        .and_then(|(_, n)| n.parse::<u32>().ok())
        .filter(|n| (2..=MAX_NAMES).contains(n))
        .unwrap_or(1);
    Some((stamp, n))
}

fn all_taken(folder: &Path) -> String {
    format!(
        "{} already has {MAX_NAMES} backups named for this second. Try again in a moment.",
        folder.display()
    )
}

/// Create the first free `….db.partial`, empty, so nothing already there is
/// touched and nothing else can take the name meanwhile.
fn reserve(folder: &Path, when: &Stamp, kind: Kind<'_>) -> Result<PathBuf, String> {
    for n in 1..=MAX_NAMES {
        let path = folder.join(file_name(when, kind, n) + PARTIAL);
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

/// The journal SQLite keeps beside a file it is writing: `….db.partial-journal`.
fn journal_of(partial: &Path) -> PathBuf {
    let mut name = partial.as_os_str().to_owned();
    name.push("-journal");
    PathBuf::from(name)
}

/// Another program holds the file for a moment: antivirus, the search indexer
/// or a sync client opening a new file. `ERROR_ACCESS_DENIED`,
/// `ERROR_SHARING_VIOLATION` and `ERROR_LOCK_VIOLATION`.
fn held_open(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(5 | 32 | 33))
}

/// Give the finished copy the first free name. Never replaces a file.
///
/// A rename refused because another program has the new file open is tried
/// again, a few times over about a second and a half. It used to be given up at
/// once, and the complete copy deleted with it.
async fn publish(
    partial: &Path,
    folder: &Path,
    when: &Stamp,
    kind: Kind<'_>,
) -> Result<PathBuf, String> {
    for n in 1..=MAX_NAMES {
        let path = folder.join(file_name(when, kind, n));
        let mut waits = RENAME_RETRIES_MS.iter();
        loop {
            match rename_no_replace(partial, &path) {
                Ok(()) => return Ok(path),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => break,
                Err(e) if held_open(&e) => match waits.next() {
                    Some(ms) => tokio::time::sleep(Duration::from_millis(*ms)).await,
                    None => {
                        return Err(format!(
                            "The copy was written but another program kept it open, so it could not be given its name: {e}."
                        ))
                    }
                },
                Err(e) => {
                    return Err(format!(
                        "The copy was written but could not be given its name: {e}."
                    ))
                }
            }
        }
    }
    Err(all_taken(folder))
}

/// Rename `from` to `to`, refused if `to` exists. `std::fs::rename` would replace it.
#[cfg(windows)]
fn rename_no_replace(from: &Path, to: &Path) -> std::io::Result<()> {
    use windows::core::HSTRING;
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS};
    use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVE_FILE_FLAGS};
    // Without MOVEFILE_REPLACE_EXISTING, Windows refuses when `to` exists.
    // SAFETY: two NUL-terminated wide strings that outlive the call.
    unsafe { MoveFileExW(&HSTRING::from(from), &HSTRING::from(to), MOVE_FILE_FLAGS(0)) }.map_err(
        |e| {
            // A Win32 error code, carried in an HRESULT as 0x8007xxxx.
            let hr = e.code().0 as u32;
            if hr & 0xFFFF_0000 != 0x8007_0000 {
                return std::io::Error::other(e.to_string());
            }
            let code = hr & 0xFFFF;
            if code == ERROR_ALREADY_EXISTS.0 || code == ERROR_FILE_EXISTS.0 {
                std::io::Error::from(ErrorKind::AlreadyExists)
            } else {
                std::io::Error::from_raw_os_error(code as i32)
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

/// SQLite's primary result code, for a database error.
fn primary_code(e: &sqlx::Error) -> Option<i32> {
    e.as_database_error()
        .and_then(|d| d.code())
        .and_then(|c| c.parse::<i32>().ok())
        .map(|c| c & 0xff)
}

/// SQLITE_CORRUPT or SQLITE_NOTADB. The copy is a new, empty file, so what
/// SQLite found damaged is the database being copied.
fn is_damaged(code: Option<i32>) -> bool {
    matches!(
        code,
        Some(libsqlite3_sys::SQLITE_CORRUPT | libsqlite3_sys::SQLITE_NOTADB)
    )
}

/// Said that way round: "SQLite could not write the copy" sent the operator to
/// Downloads, at the moment a copy of ewac.db mattered most.
fn damaged(detail: &str) -> String {
    format!(
        "ewac.db itself is damaged ({detail}), so no backup was made. Close LOCKON EWAC and \
         copy ewac.db, ewac.db-wal and ewac.db-shm out of %APPDATA%\\com.lockon.ewac by hand."
    )
}

/// An error in words an operator can act on.
fn plain(e: sqlx::Error, folder: &Path) -> String {
    let code = primary_code(&e);
    match e {
        sqlx::Error::PoolTimedOut => {
            "The database stayed busy, so no backup was made. Try again in a moment.".to_string()
        }
        sqlx::Error::Database(_) if code == Some(libsqlite3_sys::SQLITE_FULL) => format!(
            "There is not enough free space in {} for the backup.",
            folder.display()
        ),
        sqlx::Error::Database(d) if is_damaged(code) => damaged(d.message()),
        sqlx::Error::Database(d) => format!("SQLite could not write the copy: {}.", d.message()),
        other => format!("The copy could not be written: {other}."),
    }
}

/// An error reading ewac.db before an update, in words.
fn unreadable(e: sqlx::Error) -> String {
    let code = primary_code(&e);
    match e {
        sqlx::Error::Database(d) if is_damaged(code) => damaged(d.message()),
        sqlx::Error::Database(d) => format!("ewac.db could not be read: {}.", d.message()),
        other => format!("ewac.db could not be read: {other}."),
    }
}

/// Write a copy of the database behind `pool` into `folder`, named for `when`.
///
/// Never overwrites: see [`reserve`] and [`publish`]. On failure the files this
/// created are removed, and nothing else in `folder` is touched.
pub async fn back_up(pool: &SqlitePool, folder: &Path, when: Stamp) -> Result<Backup, String> {
    copy_into(folder, when, Kind::Now, async {
        // Out of the pool for good: the page is never handed this connection, and
        // it is closed rather than given back.
        Ok(pool.acquire().await.map_err(|e| plain(e, folder))?.detach())
    })
    .await
}

/// Write a copy of the database `connect` opens into `folder`, named for `when`
/// and `kind`.
///
/// The connection is asked for only once a name is reserved, and it is closed
/// afterwards, never handed back. On failure the `.partial` this reserved is
/// removed, with the journal SQLite keeps beside it, and nothing else in
/// `folder` is touched.
async fn copy_into(
    folder: &Path,
    when: Stamp,
    kind: Kind<'_>,
    connect: impl Future<Output = Result<SqliteConnection, String>>,
) -> Result<Backup, String> {
    std::fs::create_dir_all(folder)
        .map_err(|e| format!("{} could not be created: {e}.", folder.display()))?;
    // Refused before the copy rather than after it. `publish` is what decides.
    if (1..=MAX_NAMES).all(|n| folder.join(file_name(&when, kind, n)).exists()) {
        return Err(all_taken(folder));
    }
    let partial = reserve(folder, &when, kind)?;
    let written = async {
        let size_bytes = write_copy(connect.await?, &partial, folder).await?;
        let path = publish(&partial, folder, &when, kind).await?;
        Ok(Backup { path, size_bytes })
    }
    .await;
    if written.is_err() {
        // Only the files this copy created, whatever they hold by now.
        let _ = std::fs::remove_file(&partial);
        let _ = std::fs::remove_file(journal_of(&partial));
    }
    written
}

/// `VACUUM INTO` the reserved file from `conn`, flush it to disk, and return its
/// size. `conn` is closed here: it carries the permit, so it is never handed back.
async fn write_copy(mut conn: SqliteConnection, path: &Path, folder: &Path) -> Result<u64, String> {
    let name = path
        .to_str()
        .ok_or_else(|| format!("{} cannot be passed to SQLite.", path.display()))?;
    let permit = OneFilePermit::new(name)?;

    let copied = async {
        let mut handle = conn.lock_handle().await.map_err(|e| plain(e, folder))?;
        // SAFETY: the handle is locked away from sqlx's worker thread, this
        // connection is never handed to the page or a pool, and the permit is
        // released only after the connection is closed.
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

// ── The copy before an update ────────────────────────────────────────────────

/// What the copy before this version's migrations did. Shown in Settings →
/// Local Data, and in the startup error if a migration then fails.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BeforeUpdate {
    /// No database yet (a fresh install), or no migration waiting to change it.
    NotNeeded,
    /// The copy, in Downloads.
    Saved { path: PathBuf, size_bytes: u64 },
    /// Why there is none. The update went ahead regardless.
    Failed { error: String },
}

/// This run's [`BeforeUpdate`], set once by the plugin's setup.
static BEFORE_UPDATE: Mutex<Option<BeforeUpdate>> = Mutex::new(None);

/// Whether the database `conn` reads has a migration still to run: one of
/// `versions`, the migrations this build carries, that sqlx has not recorded.
///
/// sqlx applies exactly those (`Migrator::run`: a version with no row in
/// `_sqlx_migrations` is applied; one with a row is only checked). A database
/// with tables and no `_sqlx_migrations` at all predates that record, and every
/// migration would run against it, so it counts as pending. One with no tables
/// has nothing in it to lose.
async fn migrations_pending(conn: &mut SqliteConnection, versions: &[i64]) -> Result<bool, sqlx::Error> {
    let recorded: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name = '_sqlx_migrations'",
    )
    .fetch_one(&mut *conn)
    .await?;
    if recorded == 0 {
        let tables: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
        )
        .fetch_one(&mut *conn)
        .await?;
        return Ok(tables > 0);
    }
    let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM _sqlx_migrations")
        .fetch_all(&mut *conn)
        .await?;
    Ok(versions.iter().any(|v| !applied.contains(v)))
}

/// Copy `db` into `downloads` if this build's migrations are about to change it.
///
/// Only when there is something to lose and something about to change it: no
/// file is a fresh install, and a database with every migration applied is left
/// alone. It is read through a read-only connection of its own. Never fails: a
/// copy that cannot be made is reported, and the update goes ahead. After a
/// copy is made, older copies made before an update are pruned to
/// [`KEEP_BEFORE_UPDATE`]; after a failure nothing is deleted.
pub async fn copy_before_migrations(
    db: &Path,
    downloads: Option<&Path>,
    versions: &[i64],
    version: &str,
    when: Stamp,
) -> BeforeUpdate {
    let failed = |error: String| BeforeUpdate::Failed { error };
    match std::fs::metadata(db) {
        Err(e) if e.kind() == ErrorKind::NotFound => return BeforeUpdate::NotNeeded,
        // Created and never migrated: nothing in it to lose.
        Ok(m) if m.len() == 0 => return BeforeUpdate::NotNeeded,
        Ok(_) => {}
        Err(e) => return failed(format!("ewac.db could not be read: {e}.")),
    }
    // Read-only, so nothing done on this connection can change the database.
    // Reading a WAL database, SQLite may still create the `-wal` and `-shm`
    // files beside it, as any reader does.
    let options = SqliteConnectOptions::new().filename(db).read_only(true);
    let mut conn = match SqliteConnection::connect_with(&options).await {
        Ok(conn) => conn,
        Err(e) => return failed(unreadable(e)),
    };
    let pending = migrations_pending(&mut conn, versions).await;
    let folder = match (pending, downloads) {
        (Ok(true), Some(folder)) => folder,
        (pending, _) => {
            let _ = conn.close().await;
            return match pending {
                Ok(false) => BeforeUpdate::NotNeeded,
                Ok(true) => failed("Your Downloads folder could not be found.".to_string()),
                Err(e) => failed(unreadable(e)),
            };
        }
    };
    // The connection goes to the copy once a name is reserved. When none can
    // be, it is closed here instead: shut before the SQL plugin opens the file.
    let mut unused = Some(conn);
    let copied = copy_into(folder, when, Kind::BeforeUpdate(version), async {
        unused
            .take()
            .ok_or_else(|| "ewac.db was closed too soon.".to_string())
    })
    .await;
    if let Some(conn) = unused {
        let _ = conn.close().await;
    }
    match copied {
        Ok(copy) => {
            prune_before_update(folder, &copy.path);
            BeforeUpdate::Saved {
                path: copy.path,
                size_bytes: copy.size_bytes,
            }
        }
        Err(error) => failed(error),
    }
}

/// Delete the copies made before an update beyond the newest
/// [`KEEP_BEFORE_UPDATE`], counting `keep`, which is never deleted. Only files
/// whose names [`before_update_copy`] reads are considered: BACK UP NOW's copies
/// and every other file are left alone. Newest is by the time in the name.
fn prune_before_update(folder: &Path, keep: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut older: Vec<(String, u32, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| Some(e.file_name().as_os_str()) != keep.file_name())
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let (stamp, n) = before_update_copy(&name)?;
            Some((stamp.to_string(), n, e.path()))
        })
        .collect();
    older.sort_by(|a, b| (&b.0, b.1).cmp(&(&a.0, a.1)));
    let mut deleted = Vec::new();
    for (_, _, path) in older.into_iter().skip(KEEP_BEFORE_UPDATE.saturating_sub(1)) {
        match std::fs::remove_file(&path) {
            Ok(()) => {
                eprintln!("[backup] deleted an older copy made before an update: {}", path.display());
                deleted.push(path);
            }
            Err(e) => eprintln!("[backup] {} could not be deleted: {e}", path.display()),
        }
    }
    deleted
}

/// [`copy_before_migrations`] for the app: its database, its Downloads folder,
/// its version and the local time.
async fn before_update<R: Runtime>(app: &AppHandle<R>, versions: &[i64]) -> BeforeUpdate {
    // The plugin's own resolution: the config directory, and the connection
    // string after `sqlite:` (tauri-plugin-sql's `path_mapper`).
    let file = DB.split_once(':').map_or(DB, |(_, file)| file);
    let db = match app.path().app_config_dir() {
        Ok(dir) => dir.join(file),
        Err(e) => {
            return BeforeUpdate::Failed {
                error: format!("The database's folder could not be found: {e}."),
            }
        }
    };
    let when = match local_now() {
        Ok(when) => when,
        Err(error) => return BeforeUpdate::Failed { error },
    };
    let downloads = app.path().download_dir().ok();
    let version = app.package_info().version.to_string();
    copy_before_migrations(&db, downloads.as_deref(), versions, &version, when).await
}

/// The copy before this version's migrations, made in a plugin's setup.
///
/// `versions` are the migrations this build carries. Register it after
/// single-instance and before the SQL plugin: `lib.rs` says why, and a test
/// below holds it there. The setup returns only once the copy is written or has
/// failed, and never fails itself: no copy is a reason to say so, not a reason
/// to stop the update.
pub fn before_migrations<R: Runtime>(versions: Vec<i64>) -> TauriPlugin<R> {
    PluginBuilder::new("backup-before-update")
        .setup(move |app, _api| {
            let outcome = tauri::async_runtime::block_on(before_update(app, &versions));
            match &outcome {
                BeforeUpdate::NotNeeded => {}
                BeforeUpdate::Saved { path, .. } => {
                    eprintln!("[backup] before the update: copied to {}", path.display());
                    // So SHOW IN FOLDER finds it.
                    if let Some(last) = app.try_state::<LastBackup>() {
                        *last.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(path.clone());
                    }
                }
                BeforeUpdate::Failed { error } => {
                    eprintln!("[backup] before the update: no copy was made: {error}")
                }
            }
            *BEFORE_UPDATE.lock().unwrap_or_else(PoisonError::into_inner) = Some(outcome);
            Ok(())
        })
        .build()
}

/// What the copy before this version's migrations did, for Settings → Local
/// Data. Takes nothing from the page.
#[tauri::command(async)]
pub fn automatic_backup() -> BeforeUpdate {
    BEFORE_UPDATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .unwrap_or(BeforeUpdate::NotNeeded)
}

/// For the startup error: where the copy made before this update is, if one was.
pub fn before_update_note() -> Option<String> {
    match &*BEFORE_UPDATE.lock().unwrap_or_else(PoisonError::into_inner) {
        Some(BeforeUpdate::Saved { path, .. }) => Some(format!(
            "A copy of the database as it was before this update was saved as {}.",
            path.display()
        )),
        _ => None,
    }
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
    use super::{
        back_up, before_update_copy, copy_before_migrations, file_name, plain, publish, BeforeUpdate,
        Kind, Stamp, DB, PREFIX,
    };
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
    const BEFORE_FIRST: &str = "LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.18.db";

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ewac-backup-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Every file in `dir`, by name, sorted.
    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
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

    /// `pool`'s database brought up to `versions` by sqlx's own migrator, as the
    /// SQL plugin brings it up on start, so `_sqlx_migrations` is the table sqlx
    /// writes and not this test's idea of it.
    async fn migrate(dir: &Path, pool: &SqlitePool, versions: &[i64]) {
        let folder = dir.join(format!("migrations-{}", versions.len()));
        std::fs::create_dir_all(&folder).unwrap();
        for v in versions {
            std::fs::write(
                folder.join(format!("{v}_step_{v}.sql")),
                format!("CREATE TABLE step_{v} (id INTEGER PRIMARY KEY, note TEXT);\nINSERT INTO step_{v} (note) VALUES ('Port Kestrel');\n"),
            )
            .unwrap();
        }
        let migrator = sqlx::migrate::Migrator::new(folder.as_path()).await.unwrap();
        migrator.run(pool).await.unwrap();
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

    async fn open(path: &Path) -> SqliteConnection {
        SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(path).read_only(true))
            .await
            .expect("the copy does not open as SQLite")
    }

    async fn integrity(conn: &mut SqliteConnection) -> String {
        sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(conn)
            .await
            .unwrap()
    }

    fn sha(path: &Path) -> Vec<u8> {
        // Not a digest: the bytes themselves, which is all a comparison needs.
        std::fs::read(path).unwrap()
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
            assert_eq!(integrity(&mut copy).await, "ok");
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

    /// A Downloads folder with a space, an apostrophe, a comma and Thai letters
    /// in its path. The guard allows the one file by an exact byte match against
    /// the name SQLite passes it, so a name changed on the way would be refused.
    #[test]
    fn copies_into_a_folder_named_the_way_people_name_folders() {
        let dir = scratch("names");
        let downloads = dir.join("O'Brien ณัฐ, x").join("Downloads");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            let backup = back_up(&pool, &downloads, WHEN)
                .await
                .expect("a folder name stopped the backup");
            assert_eq!(backup.path, downloads.join(FIRST));
            let mut copy = open(&backup.path).await;
            let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scan_logs")
                .fetch_one(&mut copy)
                .await
                .unwrap();
            assert_eq!(rows, 500);
            copy.close().await.unwrap();
            pool.close().await;
        });
        assert_eq!(names(&downloads), [FIRST]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every page after the first overwritten: the schema still reads, and every
    /// table is garbage, as a failing disk or a bad copy leaves a file.
    fn damage(db: &Path) {
        let mut bytes = std::fs::read(db).unwrap();
        assert!(bytes.len() > 2 * 4096, "too small to damage past page 1");
        for b in &mut bytes[4096..] {
            *b = 0xA5;
        }
        std::fs::write(db, bytes).unwrap();
    }

    /// A damaged ewac.db is what the message names, not the copy or Downloads,
    /// and the failed `VACUUM INTO` leaves no `.partial` or journal behind.
    #[test]
    fn a_damaged_database_is_named_as_the_problem_and_leaves_nothing_behind() {
        let dir = scratch("damaged");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&pool).await.unwrap();
            pool.close().await;
            let _ = std::fs::remove_file(dir.join("ewac.db-wal"));
            let _ = std::fs::remove_file(dir.join("ewac.db-shm"));
            damage(&db);

            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(SqliteConnectOptions::new().filename(&db))
                .await
                .unwrap();
            let refused = back_up(&pool, &downloads, WHEN)
                .await
                .expect_err("a damaged database was copied");
            assert!(
                refused.starts_with("ewac.db itself is damaged (database disk image is malformed), so no backup was made."),
                "{refused}"
            );
            pool.close().await;
        });
        assert_eq!(names(&downloads), Vec::<String>::new(), "a failed copy left a file");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file that is not a database at all is named the same way.
    #[test]
    fn a_file_that_is_not_a_database_is_named_as_the_problem() {
        let dir = scratch("notadb");
        let db = dir.join("ewac.db");
        std::fs::write(&db, vec![0x5Au8; 8192]).unwrap();
        tauri::async_runtime::block_on(async {
            guard_every_connection().unwrap();
            let err = async {
                let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db)).await?;
                sqlx::query("SELECT COUNT(*) FROM sqlite_schema").execute(&mut conn).await?;
                Ok::<(), sqlx::Error>(())
            }
            .await
            .expect_err("a file of noise opened as a database");
            let text = plain(err, &dir);
            assert!(text.starts_with("ewac.db itself is damaged (file is not a database)"), "{text}");
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Antivirus, the indexer or a sync client opening the new file for a
    /// moment. The rename is tried again rather than the finished copy deleted.
    #[cfg(windows)]
    #[test]
    fn a_copy_another_program_holds_for_a_moment_is_still_named() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = scratch("held");
        let partial = dir.join(format!("{FIRST}.partial"));
        std::fs::write(&partial, b"a finished copy").unwrap();
        // Shares nothing, so a rename is refused while it is open.
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&partial)
            .unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(holder);
        });
        let named = tauri::async_runtime::block_on(publish(&partial, &dir, &WHEN, Kind::Now));
        release.join().unwrap();
        assert_eq!(named.expect("the copy was given up"), dir.join(FIRST));
        assert_eq!(std::fs::read(dir.join(FIRST)).unwrap(), b"a finished copy");
        assert!(!partial.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ── The copy before an update ────────────────────────────────────────────

    #[test]
    fn the_name_says_which_update_the_copy_was_made_before() {
        let before = |n| file_name(&WHEN, Kind::BeforeUpdate("2.0.18"), n);
        assert_eq!(before(1), BEFORE_FIRST);
        assert_eq!(before(2), "LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.18-2.db");
        assert_eq!(file_name(&WHEN, Kind::Now, 1), FIRST);
        // Nothing from the version that a file name could not hold.
        assert_eq!(
            file_name(&WHEN, Kind::BeforeUpdate("2.1.0 beta/1"), 1),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-v2.1.0_beta_1.db"
        );
        // The pattern the uninstaller and PURGE name: LOCKON-EWAC-backup-*.db.
        for name in [before(1), before(2), file_name(&WHEN, Kind::Now, 2)] {
            assert!(name.starts_with(PREFIX) && name.ends_with(".db"), "{name}");
        }

        // What pruning reads as a copy made before an update, and nothing else.
        assert_eq!(before_update_copy(BEFORE_FIRST), Some(("2026-12-18-143005", 1)));
        assert_eq!(before_update_copy(&before(2)), Some(("2026-12-18-143005", 2)));
        assert_eq!(
            before_update_copy("LOCKON-EWAC-backup-2026-12-18-143005-before-v2.1.0-rc.1.db"),
            Some(("2026-12-18-143005", 1))
        );
        for other in [
            FIRST.to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-2.db".to_string(),
            format!("{BEFORE_FIRST}.partial"),
            format!("{BEFORE_FIRST}.partial-journal"),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.18 - Copy.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-v.db".to_string(),
            "lockon-ewac-backup-2026-12-18-143005-before-v2.0.18.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-1430-before-v2.0.18.db".to_string(),
            "LOCKON-EWAC-backup-notes-before-v2.0.18.db".to_string(),
            "ewac.db".to_string(),
        ] {
            assert_eq!(before_update_copy(&other), None, "{other}");
        }
    }

    #[test]
    fn no_database_is_a_fresh_install_and_nothing_is_copied() {
        let dir = scratch("fresh");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        tauri::async_runtime::block_on(async {
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.0.18", WHEN).await;
            assert!(matches!(outcome, BeforeUpdate::NotNeeded), "{outcome:?}");
            // Created, never migrated: an empty file.
            std::fs::write(&db, b"").unwrap();
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.0.18", WHEN).await;
            assert!(matches!(outcome, BeforeUpdate::NotNeeded), "{outcome:?}");
        });
        assert!(!downloads.exists(), "nothing was to be written");
        assert_eq!(std::fs::metadata(&db).unwrap().len(), 0, "the empty file was left as it was");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_database_with_every_migration_applied_is_not_copied() {
        let dir = scratch("current");
        let downloads = dir.join("Downloads");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1, 2, 3]).await;
            let outcome =
                copy_before_migrations(&dir.join("ewac.db"), Some(&downloads), &[1, 2, 3], "2.0.18", WHEN).await;
            assert!(matches!(outcome, BeforeUpdate::NotNeeded), "{outcome:?}");
            // Newer than this build (an older version installed over a newer
            // one): sqlx refuses it unchanged, so there is nothing to copy for.
            migrate(&dir, &pool, &[1, 2, 3, 4]).await;
            let outcome =
                copy_before_migrations(&dir.join("ewac.db"), Some(&downloads), &[1, 2, 3], "2.0.17", WHEN).await;
            assert!(matches!(outcome, BeforeUpdate::NotNeeded), "{outcome:?}");
            pool.close().await;
        });
        assert!(!downloads.exists(), "nothing was to be written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The update the copy exists for. The rows still in the WAL are in it, the
    /// copy opens and holds the same rows, and the database is only read.
    #[test]
    fn a_database_with_a_migration_to_run_is_copied_first() {
        let dir = scratch("pending");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1, 2, 3]).await;
            assert!(std::fs::metadata(dir.join("ewac.db-wal")).unwrap().len() > 0);
            let before = (sha(&db), sha(&dir.join("ewac.db-wal")));

            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3, 4], "2.0.18", WHEN).await;
            let BeforeUpdate::Saved { path, size_bytes } = outcome else {
                panic!("no copy before the migration: {outcome:?}")
            };
            assert_eq!(path, downloads.join(BEFORE_FIRST));
            assert_eq!(size_bytes, std::fs::metadata(&path).unwrap().len());
            assert_eq!(names(&downloads), [BEFORE_FIRST], "only the copy, no .partial");
            assert!(
                before == (sha(&db), sha(&dir.join("ewac.db-wal"))),
                "the database was written to"
            );

            let mut original = pool.acquire().await.unwrap();
            let want = inventory(&mut original).await;
            assert!(want.contains(&("_sqlx_migrations".to_string(), 3)), "{want:?}");
            assert!(want.contains(&("scan_logs".to_string(), 500)), "{want:?}");
            let mut copy = open(&path).await;
            assert_eq!(inventory(&mut copy).await, want);
            assert_eq!(integrity(&mut copy).await, "ok");
            copy.close().await.unwrap();
            drop(original);
            pool.close().await;
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Tables and no `_sqlx_migrations`: every migration would run against it.
    #[test]
    fn a_database_with_no_record_of_migrations_is_copied() {
        let dir = scratch("unrecorded");
        let downloads = dir.join("Downloads");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            let outcome =
                copy_before_migrations(&dir.join("ewac.db"), Some(&downloads), &[1], "2.0.18", WHEN).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { .. }), "{outcome:?}");
            pool.close().await;
        });
        assert_eq!(names(&downloads), [BEFORE_FIRST]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What a crash or a forced shutdown leaves, and what the copy meets with
    /// no other connection open: rows still in the WAL. They are in the copy,
    /// and the files are left byte for byte as they were, for the SQL plugin to
    /// open next. (The last connection to close a WAL database checkpoints it;
    /// a read-only one cannot write the database, so it does not.)
    #[test]
    fn a_database_left_mid_session_is_copied_whole_and_not_changed() {
        let dir = scratch("left");
        let left = dir.join("left");
        let downloads = dir.join("Downloads");
        std::fs::create_dir_all(&left).unwrap();
        let db = left.join("ewac.db");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1, 2, 3]).await;
            let mut original = pool.acquire().await.unwrap();
            let want = inventory(&mut original).await;
            drop(original);
            // The files as they stand mid-session.
            for name in ["ewac.db", "ewac.db-wal"] {
                std::fs::write(left.join(name), std::fs::read(dir.join(name)).unwrap()).unwrap();
            }
            pool.close().await;
            let before = (sha(&db), sha(&left.join("ewac.db-wal")));
            assert!(!before.1.is_empty());

            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3, 4], "2.0.18", WHEN).await;
            let BeforeUpdate::Saved { path, .. } = outcome else {
                panic!("no copy before the migration: {outcome:?}")
            };
            assert!(
                before == (sha(&db), sha(&left.join("ewac.db-wal"))),
                "the database or its WAL was changed"
            );
            let mut copy = open(&path).await;
            assert_eq!(inventory(&mut copy).await, want);
            copy.close().await.unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_the_newest_three_copies_made_before_an_update_are_kept() {
        let dir = scratch("prune");
        let downloads = dir.join("Downloads");
        std::fs::create_dir_all(&downloads).unwrap();
        let older = [
            "LOCKON-EWAC-backup-2026-01-05-090000-before-v2.0.10.db",
            "LOCKON-EWAC-backup-2026-03-05-090000-before-v2.0.12.db",
            "LOCKON-EWAC-backup-2026-06-05-090000-before-v2.0.14.db",
            "LOCKON-EWAC-backup-2026-09-05-090000-before-v2.0.16.db",
            "LOCKON-EWAC-backup-2026-09-05-090000-before-v2.0.16-2.db",
        ];
        // Never deleted: BACK UP NOW's copies, a copy cut short, one someone
        // copied, another file, and a folder named like a copy.
        let others = [
            "LOCKON-EWAC-backup-2025-12-01-080000.db",
            "LOCKON-EWAC-backup-2026-12-01-080000-2.db",
            "LOCKON-EWAC-backup-2026-02-05-090000-before-v2.0.11.db.partial",
            "LOCKON-EWAC-backup-2026-02-05-090000-before-v2.0.11.db.partial-journal",
            "LOCKON-EWAC-backup-2026-01-05-090000-before-v2.0.10 - Copy.db",
            "survey notes.txt",
        ];
        for name in older.iter().chain(others.iter()) {
            std::fs::write(downloads.join(name), name.as_bytes()).unwrap();
        }
        let folder_like = downloads.join("LOCKON-EWAC-backup-2025-01-05-090000-before-v1.0.0.db");
        std::fs::create_dir_all(&folder_like).unwrap();

        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            let outcome =
                copy_before_migrations(&dir.join("ewac.db"), Some(&downloads), &[1], "2.0.18", WHEN).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { .. }), "{outcome:?}");
            pool.close().await;
        });

        let mut want: Vec<String> = [BEFORE_FIRST, older[3], older[4]]
            .iter()
            .chain(others.iter())
            .map(|s| s.to_string())
            .collect();
        want.push("LOCKON-EWAC-backup-2025-01-05-090000-before-v1.0.0.db".to_string());
        want.sort();
        assert_eq!(names(&downloads), want);
        for name in others {
            assert_eq!(std::fs::read(downloads.join(name)).unwrap(), name.as_bytes(), "{name} was changed");
        }
        assert!(folder_like.is_dir());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// No Downloads folder, one that cannot be written, or a damaged database:
    /// no copy, said in words, nothing deleted, and the migration can still run.
    #[test]
    fn a_copy_that_cannot_be_made_does_not_stop_the_update() {
        let dir = scratch("failed");
        let db = dir.join("ewac.db");
        let downloads = dir.join("Downloads");
        std::fs::create_dir_all(&downloads).unwrap();
        // An earlier copy, which a failed one must not cost.
        let earlier = "LOCKON-EWAC-backup-2026-01-05-090000-before-v2.0.10.db";
        std::fs::write(downloads.join(earlier), b"kept").unwrap();
        let not_a_folder = dir.join("not a folder");
        std::fs::write(&not_a_folder, b"a file where a folder should be").unwrap();

        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1, 2]).await;
            pool.close().await;

            let outcome = copy_before_migrations(&db, None, &[1, 2, 3], "2.0.18", WHEN).await;
            let BeforeUpdate::Failed { error } = outcome else { panic!("{outcome:?}") };
            assert_eq!(error, "Your Downloads folder could not be found.");

            let outcome = copy_before_migrations(&db, Some(&not_a_folder), &[1, 2, 3], "2.0.18", WHEN).await;
            let BeforeUpdate::Failed { error } = outcome else { panic!("{outcome:?}") };
            assert!(error.contains("could not be created"), "{error}");

            // Nothing was left open: the migration this build brings still runs.
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(SqliteConnectOptions::new().filename(&db))
                .await
                .unwrap();
            migrate(&dir, &pool, &[1, 2, 3]).await;
            pool.close().await;

            // And a database that is not one.
            std::fs::write(&db, vec![0x5Au8; 8192]).unwrap();
            let _ = std::fs::remove_file(dir.join("ewac.db-wal"));
            let _ = std::fs::remove_file(dir.join("ewac.db-shm"));
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3, 4], "2.0.18", WHEN).await;
            let BeforeUpdate::Failed { error } = outcome else { panic!("{outcome:?}") };
            assert!(error.starts_with("ewac.db itself is damaged (file is not a database)"), "{error}");
        });
        assert_eq!(names(&downloads), [earlier], "a failed copy left a file or deleted one");
        assert_eq!(std::fs::read(downloads.join(earlier)).unwrap(), b"kept");
        assert_eq!(std::fs::read(&not_a_folder).unwrap(), b"a file where a folder should be");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The copy has to be finished before the first migration starts.
    ///
    /// tauri-plugin-sql migrates a preloaded database in its own setup, and Tauri
    /// runs plugin setups one at a time in the order they were registered (see
    /// the comment where lib.rs registers them). So the order of registration is
    /// the order of events, and this holds lib.rs to it: single-instance first,
    /// whose setup ends a second copy of the app before it copies anything; then
    /// the copy; then the SQL plugin. And the database the copy reads is the one
    /// the SQL plugin preloads.
    #[test]
    fn the_copy_is_registered_before_the_plugin_that_migrates() {
        let lib = include_str!("lib.rs");
        let at = |what: &str| {
            lib.find(what)
                .unwrap_or_else(|| panic!("lib.rs no longer has `{what}`"))
        };
        let single = at(".plugin(tauri_plugin_single_instance::init(");
        let copy = at(".plugin(backup::before_migrations(");
        let sql = at("tauri_plugin_sql::Builder::default()");
        assert!(
            single < copy && copy < sql,
            "lib.rs registers the copy before single-instance or after the SQL plugin"
        );
        assert_eq!(lib.matches("backup::before_migrations(").count(), 1);

        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        assert_eq!(conf["plugins"]["sql"]["preload"], serde_json::json!([DB]));
        assert!(lib.contains(&format!(".add_migrations(\"{DB}\", migrations)")));
    }
}
