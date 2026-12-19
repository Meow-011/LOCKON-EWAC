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
//! a finished backup's name. A finished copy that another program holds open
//! for longer than the rename waits keeps its `.partial` name instead, and the
//! message says where it is ([`finish`]): it is never deleted for want of a name.
//!
//! Nothing deletes a BACK UP NOW copy: not the uninstaller, not PURGE. Copies
//! made before an update are kept three at a time, and the first one made for
//! the running version as well: each new one deletes the oldest beyond that,
//! and only files named exactly as those copies are named
//! ([`prune_before_update`]). What such a copy left when it was cut short is
//! deleted before the next one is made ([`remove_stale_partials`]).
//!
//! Restoring stays manual (docs/TROUBLESHOOTING.md, and the Local Data row).

use std::fs::OpenOptions;
use std::future::Future;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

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

/// What SQLite names the journal it keeps beside a `.partial` it is writing.
const PARTIAL_JOURNAL: &str = ".partial-journal";

/// The final rename is tried again, while another program holds the new file,
/// for as long as the copy took ([`rename_wait`]), but never for less than this,
/// the 1.5 s it used to be tried for whatever the size...
const RENAME_WAIT_MIN: Duration = Duration::from_millis(1_500);

/// ...and never for more than this. Before an update no window exists yet, so
/// this is also how much longer such a start can show nothing.
const RENAME_WAIT_MAX: Duration = Duration::from_secs(30);

/// The pause before the second try of the final rename. Each pause after it is
/// twice the one before, up to [`RENAME_PAUSE_MAX`].
const RENAME_PAUSE_FIRST: Duration = Duration::from_millis(50);
const RENAME_PAUSE_MAX: Duration = Duration::from_secs(1);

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
    /// Set when the copy is complete but could not be given its name, so `path`
    /// still ends in `.partial`: why, and what to do ([`finish`]).
    pub note: Option<String>,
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

/// The time a copy made before an update is named for, the version it was made
/// before, and its `-n`; or None for every other name: BACK UP NOW's copies, a
/// `.partial`, a copy someone renamed, and anything else in Downloads. Only a
/// name this reads is ever deleted ([`prune_before_update`], and with
/// `.partial` after it [`remove_stale_partials`]).
///
/// Exactly what [`file_name`] writes for a release: a plain `2.0.18`, then
/// nothing or `-2` to `-99`. This read any version-like text, so a copy renamed
/// `…-before-v2.0.18-KEEP.db`, `…_keep.db` or `….pre-incident.db` to keep it
/// was still one of these, and pruned once three newer ones existed. A
/// pre-release version is not read either, so its copies are never deleted.
fn before_update_copy(name: &str) -> Option<(&str, &str, u32)> {
    let rest = name.strip_prefix(PREFIX)?.strip_suffix(".db")?;
    let stamp = rest.get(..17)?;
    let shaped = stamp.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 | 10 => b == b'-',
        _ => b.is_ascii_digit(),
    });
    if !shaped {
        return None;
    }
    let tail = rest[17..].strip_prefix(BEFORE)?;
    let (version, n) = match tail.split_once('-') {
        None => (tail, 1),
        // As `file_name` writes it: no sign, no leading zero, never `-1`.
        Some((version, n)) => {
            let parsed = n.parse::<u32>().ok()?;
            if !(2..=MAX_NAMES).contains(&parsed) || parsed.to_string() != n {
                return None;
            }
            (version, parsed)
        }
    };
    let number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let parts: Vec<&str> = version.split('.').collect();
    (parts.len() == 3 && parts.iter().all(|p| number(p))).then_some((stamp, version, n))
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

/// How long [`publish`] keeps trying the final rename while another program
/// holds the new file: as long as the copy took, from [`RENAME_WAIT_MIN`] to
/// [`RENAME_WAIT_MAX`]. What holds a new file, a scanner or a sync client
/// reading it, holds a larger one longer, and a larger one takes longer to copy.
fn rename_wait(copy_took: Duration) -> Duration {
    copy_took.clamp(RENAME_WAIT_MIN, RENAME_WAIT_MAX)
}

/// Give the finished copy the first free name. Never replaces a file.
///
/// A rename refused because another program has the new file open is tried
/// again until `wait` has passed, after pauses that start at 50 ms and double
/// up to a second. It used to be given up at once, and the complete copy
/// deleted with it; then it was tried for 1.5 s whatever the copy's size.
async fn publish(
    partial: &Path,
    folder: &Path,
    when: &Stamp,
    kind: Kind<'_>,
    wait: Duration,
) -> Result<PathBuf, String> {
    let started = Instant::now();
    let mut pause = RENAME_PAUSE_FIRST;
    for n in 1..=MAX_NAMES {
        let path = folder.join(file_name(when, kind, n));
        loop {
            match rename_no_replace(partial, &path) {
                Ok(()) => return Ok(path),
                Err(e) if e.kind() == ErrorKind::AlreadyExists => break,
                Err(e) if held_open(&e) => {
                    let left = wait.saturating_sub(started.elapsed());
                    if left.is_zero() {
                        return Err(format!(
                            "Another program kept the copy open, so it could not be given its name: {e}."
                        ));
                    }
                    tokio::time::sleep(pause.min(left)).await;
                    pause = (pause * 2).min(RENAME_PAUSE_MAX);
                }
                Err(e) => return Err(format!("The copy could not be given its name: {e}.")),
            }
        }
    }
    Err(all_taken(folder))
}

/// Name the finished copy ([`publish`]), or keep it as it is and say where.
///
/// By now the copy is complete and flushed to disk, so it is never deleted
/// for want of a name: it is returned under its `.partial` name, with a note
/// that says why and what to do. Deleting it lost the copy made before an
/// update, and the update went ahead without one. Only a copy that is no longer
/// there is an error.
async fn finish(
    partial: &Path,
    folder: &Path,
    when: &Stamp,
    kind: Kind<'_>,
    size_bytes: u64,
    wait: Duration,
) -> Result<Backup, String> {
    match publish(partial, folder, when, kind, wait).await {
        Ok(path) => Ok(Backup {
            path,
            size_bytes,
            note: None,
        }),
        Err(why) if partial.is_file() => Ok(Backup {
            path: partial.to_path_buf(),
            size_bytes,
            note: Some(format!(
                "{why} The copy is complete and was kept as {}: remove .partial from the end of its name to use it.",
                partial.display()
            )),
        }),
        Err(why) => Err(why),
    }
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
/// created are removed, and nothing else in `folder` is touched; a complete copy
/// that could not be named is kept ([`finish`]).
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
/// afterwards, never handed back. If the copy fails, the `.partial` this
/// reserved is removed, with the journal SQLite keeps beside it, and nothing
/// else in `folder` is touched. A complete copy is never removed ([`finish`]).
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
        let conn = connect.await?;
        let started = Instant::now();
        let size_bytes = write_copy(conn, &partial, folder).await?;
        Ok::<_, String>((size_bytes, started.elapsed()))
    }
    .await;
    match written {
        Ok((size_bytes, took)) => {
            finish(&partial, folder, &when, kind, size_bytes, rename_wait(took)).await
        }
        Err(e) => {
            // Only the files this copy created, whatever they hold by now.
            let _ = std::fs::remove_file(&partial);
            let _ = std::fs::remove_file(journal_of(&partial));
            Err(e)
        }
    }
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
/// Local Data, as a warning when the window opens if it failed, and in the
/// startup error if a migration then fails.
///
/// `first` is the first copy made for this version, when the one this start
/// made is not it. sqlx runs each migration in a transaction of its own and
/// stops at the first that fails, so a start after a failed one copies a
/// database the migrations before it have already changed. The copy from before
/// the update is the first one, so that is the one named as such.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BeforeUpdate {
    /// No database yet (a fresh install), or no migration waiting to change it.
    NotNeeded,
    /// The copy, in Downloads. `note` as in [`Backup`].
    Saved {
        path: PathBuf,
        size_bytes: u64,
        first: Option<PathBuf>,
        note: Option<String>,
    },
    /// Why there is none. The update went ahead regardless.
    Failed { error: String, first: Option<PathBuf> },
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
/// copy that cannot be made is reported, and the update goes ahead.
///
/// Before the copy, what an earlier one that was cut short left is deleted
/// ([`remove_stale_partials`]). After a copy is made, older copies made before
/// an update are pruned to [`KEEP_BEFORE_UPDATE`], and the first one made for
/// `version` is kept whatever its age; after a failure no copy is deleted.
pub async fn copy_before_migrations(
    db: &Path,
    downloads: Option<&Path>,
    versions: &[i64],
    version: &str,
    when: Stamp,
) -> BeforeUpdate {
    let failed = |error: String| BeforeUpdate::Failed { error, first: None };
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
    remove_stale_partials(folder);
    let first = first_copy(folder, &version_tag(version));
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
            prune_before_update(folder, &copy.path, first.as_deref());
            BeforeUpdate::Saved {
                path: copy.path,
                size_bytes: copy.size_bytes,
                first,
                note: copy.note,
            }
        }
        Err(error) => BeforeUpdate::Failed { error, first },
    }
}

/// A copy made before an update, found in Downloads by its name.
struct Found {
    stamp: String,
    version: String,
    n: u32,
    path: PathBuf,
}

/// Every regular file in `folder` that [`before_update_copy`] reads.
fn before_update_copies(folder: &Path) -> Vec<Found> {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let (stamp, version, n) = before_update_copy(&name)?;
            Some(Found {
                stamp: stamp.to_string(),
                version: version.to_string(),
                n,
                path: e.path(),
            })
        })
        .collect()
}

/// The oldest copy in `folder` made before an update to `version`, by the time
/// in its name: the first one, made before that version's migrations first ran,
/// and so the only one sure to hold none of them.
fn first_copy(folder: &Path, version: &str) -> Option<PathBuf> {
    before_update_copies(folder)
        .into_iter()
        .filter(|c| c.version == version)
        .min_by(|a, b| (&a.stamp, a.n).cmp(&(&b.stamp, b.n)))
        .map(|c| c.path)
}

/// Delete the copies made before an update beyond the newest
/// [`KEEP_BEFORE_UPDATE`], counting `keep`, which is never deleted, and never
/// deleting `first` either: the first copy made for the running version
/// ([`first_copy`]). Only files whose names [`before_update_copy`] reads are
/// considered: BACK UP NOW's copies and every other file are left alone. Newest
/// is by the time in the name.
///
/// `first` is what a retry after a failed migration would otherwise lose. Each
/// retry makes a copy, so the fourth deleted the only one from before the
/// update and kept three of a database the update had already changed.
fn prune_before_update(folder: &Path, keep: &Path, first: Option<&Path>) -> Vec<PathBuf> {
    let mut older: Vec<Found> = before_update_copies(folder)
        .into_iter()
        .filter(|c| c.path.file_name() != keep.file_name())
        .collect();
    older.sort_by(|a, b| (&b.stamp, b.n).cmp(&(&a.stamp, a.n)));
    let mut deleted = Vec::new();
    for copy in older.into_iter().skip(KEEP_BEFORE_UPDATE.saturating_sub(1)) {
        if first.is_some_and(|f| f.file_name() == copy.path.file_name()) {
            continue;
        }
        if delete(&copy.path, "an older copy made before an update") {
            deleted.push(copy.path);
        }
    }
    deleted
}

/// Delete what a copy made before an update left when it was cut short: its
/// `….db.partial`, and SQLite's `….db.partial-journal` beside it.
///
/// The copy runs before any window exists, so a large database on a slow disk
/// is a start that shows nothing for minutes, and an operator may end it. Every
/// start after that copied again, and each one cut short left another pair,
/// together up to the database's size, that nothing deleted.
///
/// Only names that read exactly as one of these copies' with `.partial` or
/// `.partial-journal` after them, and only regular files. A `.partial` with
/// data in it and no journal beside it stays: SQLite writes the journal before
/// it writes the copy (`VACUUM INTO` keeps one, the default kind, deleted when
/// the copy commits), so that one is complete. It is one [`finish`] kept, or
/// one the app was ended after, and either way it is a copy. BACK UP NOW's are
/// not this function's: nothing makes those again by itself.
fn remove_stale_partials(folder: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    let mut partials = Vec::new();
    let mut journals = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if let Some(copy) = name.strip_suffix(PARTIAL_JOURNAL) {
            if before_update_copy(copy).is_some() {
                journals.push((entry.path(), folder.join(format!("{copy}{PARTIAL}"))));
            }
        } else if let Some(copy) = name.strip_suffix(PARTIAL) {
            if before_update_copy(copy).is_some() {
                partials.push(entry.path());
            }
        }
    }
    let mut deleted = Vec::new();
    for partial in partials {
        let empty = std::fs::metadata(&partial).is_ok_and(|m| m.len() == 0);
        let cut_short = empty || journal_of(&partial).exists();
        if cut_short && delete(&partial, "a copy made before an update that was cut short") {
            deleted.push(partial);
        }
    }
    // A journal goes only once its copy has: one beside a copy that could not
    // be deleted still says that copy is incomplete.
    for (journal, partial) in journals {
        if !partial.exists() && delete(&journal, "the journal of a copy that was cut short") {
            deleted.push(journal);
        }
    }
    deleted
}

/// Delete one file, and say so on stderr either way.
fn delete(path: &Path, what: &str) -> bool {
    match std::fs::remove_file(path) {
        Ok(()) => {
            eprintln!("[backup] deleted {what}: {}", path.display());
            true
        }
        Err(e) => {
            eprintln!("[backup] {} could not be deleted: {e}", path.display());
            false
        }
    }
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
                first: None,
            }
        }
    };
    let when = match local_now() {
        Ok(when) => when,
        Err(error) => return BeforeUpdate::Failed { error, first: None },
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
///
/// Tauri creates the window only after every setup has returned, so no window
/// appears while the copy runs: seconds for most databases, and minutes for a
/// large one on a slow disk. docs/INSTALL.md says so.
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
                BeforeUpdate::Failed { error, .. } => {
                    eprintln!("[backup] before the update: no copy was made: {error}")
                }
            }
            *BEFORE_UPDATE.lock().unwrap_or_else(PoisonError::into_inner) = Some(outcome);
            Ok(())
        })
        .build()
}

/// What the copy before this version's migrations did, for Settings → Local
/// Data and the warning the window opens with when it failed. Takes nothing
/// from the page.
#[tauri::command(async)]
pub fn automatic_backup() -> BeforeUpdate {
    BEFORE_UPDATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .unwrap_or(BeforeUpdate::NotNeeded)
}

/// For the startup error: which copy to go back to, or why there is none.
pub fn before_update_note() -> Option<String> {
    BEFORE_UPDATE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .as_ref()
        .and_then(startup_note)
}

/// [`before_update_note`] for one outcome.
///
/// At a later start the copy this start made may already hold some of the
/// update, so it is not called a copy from before the update: the first one
/// is ([`BeforeUpdate`]). It said "as it was before this update" of every copy,
/// and from the second start on that was false.
fn startup_note(outcome: &BeforeUpdate) -> Option<String> {
    let also = |note: &Option<String>| note.as_ref().map(|n| format!(" {n}")).unwrap_or_default();
    match outcome {
        BeforeUpdate::NotNeeded => None,
        BeforeUpdate::Saved {
            path,
            first: None,
            note,
            ..
        } => Some(format!(
            "A copy of the database as it was before this update was saved as {}.{}",
            path.display(),
            also(note)
        )),
        BeforeUpdate::Saved {
            path,
            first: Some(first),
            note,
            ..
        } => Some(format!(
            "The copy of the database from before this update is {}. A copy made at this start, \
             which may already hold some of this update's changes, was saved as {}.{}",
            first.display(),
            path.display(),
            also(note)
        )),
        BeforeUpdate::Failed { error, first: None } => Some(format!(
            "No copy of the database was made before this update: {error}"
        )),
        BeforeUpdate::Failed {
            error,
            first: Some(first),
        } => Some(format!(
            "No copy of the database was made at this start: {error} The copy from before this \
             update is {}.",
            first.display()
        )),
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
        back_up, before_update_copy, copy_before_migrations, copy_into, file_name, finish,
        journal_of, plain, publish, remove_stale_partials, rename_wait, startup_note,
        BeforeUpdate, Kind, Stamp, DB, PREFIX,
    };
    use crate::sql_guard::guard_every_connection;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sqlx::{AssertSqlSafe, Connection, SqliteConnection, SqlitePool};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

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
        // A copy that took no time: the shortest wait, 1.5 s.
        let named = tauri::async_runtime::block_on(publish(
            &partial,
            &dir,
            &WHEN,
            Kind::Now,
            rename_wait(Duration::ZERO),
        ));
        release.join().unwrap();
        assert_eq!(named.expect("the copy was given up"), dir.join(FIRST));
        assert_eq!(std::fs::read(dir.join(FIRST)).unwrap(), b"a finished copy");
        assert!(!partial.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The wait follows the copy: as long as it took, from 1.5 s to 30 s.
    #[test]
    fn the_rename_waits_as_long_as_the_copy_took_within_limits() {
        assert_eq!(rename_wait(Duration::ZERO), Duration::from_millis(1_500));
        assert_eq!(rename_wait(Duration::from_millis(900)), Duration::from_millis(1_500));
        assert_eq!(rename_wait(Duration::from_secs(12)), Duration::from_secs(12));
        assert_eq!(rename_wait(Duration::from_secs(25 * 60)), Duration::from_secs(30));
    }

    /// Held for longer than the 1.5 s the rename used to be tried for: after a
    /// copy that took 4 s, it is waited for, and the copy still gets its name.
    #[cfg(windows)]
    #[test]
    fn a_large_copy_held_for_seconds_is_still_named() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = scratch("held-long");
        let partial = dir.join(format!("{BEFORE_FIRST}.partial"));
        std::fs::write(&partial, b"a finished copy").unwrap();
        let holder = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&partial)
            .unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(2_200));
            drop(holder);
        });
        let named = tauri::async_runtime::block_on(publish(
            &partial,
            &dir,
            &WHEN,
            Kind::BeforeUpdate("2.0.18"),
            rename_wait(Duration::from_secs(4)),
        ));
        release.join().unwrap();
        assert_eq!(named.expect("the copy was given up"), dir.join(BEFORE_FIRST));
        assert_eq!(std::fs::read(dir.join(BEFORE_FIRST)).unwrap(), b"a finished copy");
        assert!(!partial.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Held for longer than the whole wait: the complete copy is kept under its
    /// `.partial` name, and the note gives its path, for BACK UP NOW and for the
    /// copy before an update alike. It used to be deleted.
    #[cfg(windows)]
    #[test]
    fn a_copy_held_past_the_wait_is_kept_and_the_note_says_where() {
        use std::os::windows::fs::OpenOptionsExt;
        for (i, kind) in [Kind::Now, Kind::BeforeUpdate("2.0.18")].into_iter().enumerate() {
            let dir = scratch(&format!("held-past-{i}"));
            let partial = dir.join(file_name(&WHEN, kind, 1) + ".partial");
            std::fs::write(&partial, b"a finished copy").unwrap();
            let holder = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&partial)
                .unwrap();
            let kept = tauri::async_runtime::block_on(finish(
                &partial,
                &dir,
                &WHEN,
                kind,
                15,
                Duration::from_millis(300),
            ));
            drop(holder);
            let kept = kept.expect("a complete copy was reported as lost");
            assert_eq!(kept.path, partial);
            assert_eq!(kept.size_bytes, 15);
            let note = kept.note.expect("a copy without its name came with no note");
            assert!(
                note.starts_with("Another program kept the copy open, so it could not be given its name: "),
                "{note}"
            );
            assert!(
                note.ends_with(&format!(
                    "The copy is complete and was kept as {}: remove .partial from the end of its name to use it.",
                    partial.display()
                )),
                "{note}"
            );
            assert_eq!(std::fs::read(&partial).unwrap(), b"a finished copy");
            assert_eq!(names(&dir), [file_name(&WHEN, kind, 1) + ".partial"]);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Once the copy is written it is never deleted for want of a name. Here
    /// every name for the second is taken while it is written, which needs no
    /// other program: the copy is kept whole, and the note says where.
    ///
    /// And it has no journal beside it, which is how the next copy before an
    /// update tells it from one cut short ([`remove_stale_partials`]): SQLite
    /// deletes the journal when the copy commits. Were that to change, the
    /// cleanup would delete the copy this kept, so it is run over it here.
    #[test]
    fn a_finished_copy_with_no_name_left_is_kept() {
        for (scratch_name, kind) in [("no-name-now", Kind::Now), ("no-name-before", Kind::BeforeUpdate("2.0.18"))] {
            let dir = scratch(scratch_name);
            let downloads = dir.join("Downloads");
            let partial = downloads.join(format!("{}.partial", file_name(&WHEN, kind, 1)));
            tauri::async_runtime::block_on(async {
                let pool = source(&dir).await;
                let copied = copy_into(&downloads, WHEN, kind, async {
                    // Asked for once the copy's own name is reserved.
                    for n in 1..=99 {
                        std::fs::write(downloads.join(file_name(&WHEN, kind, n)), b"").unwrap();
                    }
                    Ok(pool.acquire().await.map_err(|e| e.to_string())?.detach())
                })
                .await;
                let kept = copied.expect("a finished copy was thrown away");
                assert_eq!(kept.path, partial);
                assert_eq!(kept.size_bytes, std::fs::metadata(&partial).unwrap().len());
                let note = kept.note.expect("a copy without its name came with no note");
                assert!(
                    note.ends_with(&format!(
                        "The copy is complete and was kept as {}: remove .partial from the end of its name to use it.",
                        partial.display()
                    )),
                    "{note}"
                );
                assert!(!journal_of(&partial).exists(), "a finished copy left its journal beside it");
                assert_eq!(remove_stale_partials(&downloads), Vec::<std::path::PathBuf>::new());
                let mut copy = open(&partial).await;
                assert_eq!(integrity(&mut copy).await, "ok");
                let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM scan_logs")
                    .fetch_one(&mut copy)
                    .await
                    .unwrap();
                assert_eq!(rows, 500);
                copy.close().await.unwrap();
                pool.close().await;
            });
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A copy that is gone by the time it is named is an error, and nothing is
    /// claimed about it.
    #[test]
    fn a_copy_that_is_gone_before_its_name_is_an_error() {
        let dir = scratch("gone");
        let partial = dir.join(format!("{FIRST}.partial"));
        let lost = tauri::async_runtime::block_on(finish(
            &partial,
            &dir,
            &WHEN,
            Kind::Now,
            15,
            Duration::from_millis(300),
        ));
        let error = lost.expect_err("a copy that is not there was reported as kept");
        assert!(error.starts_with("The copy could not be given its name: "), "{error}");
        assert_eq!(names(&dir), Vec::<String>::new());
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
        assert_eq!(
            before_update_copy(BEFORE_FIRST),
            Some(("2026-12-18-143005", "2.0.18", 1))
        );
        assert_eq!(
            before_update_copy(&before(2)),
            Some(("2026-12-18-143005", "2.0.18", 2))
        );
        assert_eq!(
            before_update_copy(&before(99)),
            Some(("2026-12-18-143005", "2.0.18", 99))
        );
        assert_eq!(
            before_update_copy("LOCKON-EWAC-backup-2026-12-18-143005-before-v10.20.300.db"),
            Some(("2026-12-18-143005", "10.20.300", 1))
        );
        let base = "LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.18";
        for other in [
            FIRST.to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-2.db".to_string(),
            format!("{BEFORE_FIRST}.partial"),
            format!("{BEFORE_FIRST}.partial-journal"),
            format!("{base} - Copy.db"),
            format!("{base} (1).db"),
            format!("KEEP-{BEFORE_FIRST}"),
            // Renamed to keep: the version is followed by something else.
            format!("{base}-KEEP.db"),
            format!("{base}_keep.db"),
            format!("{base}-good-before-restore.db"),
            format!("{base}.pre-incident.db"),
            format!("{base}-2-KEEP.db"),
            // Never written as a `-n`: 1, a leading zero, a sign, past 99.
            format!("{base}-1.db"),
            format!("{base}-02.db"),
            format!("{base}-+2.db"),
            format!("{base}-100.db"),
            // Not a plain release version.
            "LOCKON-EWAC-backup-2026-12-18-143005-before-v2.1.0-rc.1.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-v2.1.0_beta_1.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.18.1.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-v2..18.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-vv2.0.18.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-v.db".to_string(),
            "lockon-ewac-backup-2026-12-18-143005-before-v2.0.18.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-1430-before-v2.0.18.db".to_string(),
            "LOCKON-EWAC-backup-notes-before-v2.0.18.db".to_string(),
            "ewac.db".to_string(),
        ] {
            assert_eq!(before_update_copy(&other), None, "{other}");
        }
    }

    /// A copy someone renamed to keep it is not one of these any more, so it is
    /// never pruned, however old. Each name here used to be.
    #[test]
    fn a_copy_renamed_to_keep_is_never_deleted() {
        let dir = scratch("renamed");
        let downloads = dir.join("Downloads");
        std::fs::create_dir_all(&downloads).unwrap();
        let renamed = [
            "LOCKON-EWAC-backup-2026-01-05-090000-before-v2.0.10-KEEP.db",
            "LOCKON-EWAC-backup-2026-01-05-090000-before-v2.0.10_keep.db",
            "LOCKON-EWAC-backup-2026-01-05-090000-before-v2.0.10-good-before-restore.db",
            "LOCKON-EWAC-backup-2026-01-05-090000-before-v2.0.10.pre-incident.db",
        ];
        let newer = [
            "LOCKON-EWAC-backup-2026-06-05-090000-before-v2.0.15.db",
            "LOCKON-EWAC-backup-2026-09-05-090000-before-v2.0.16.db",
            "LOCKON-EWAC-backup-2026-11-05-090000-before-v2.0.17.db",
        ];
        for name in renamed.iter().chain(newer.iter()) {
            std::fs::write(downloads.join(name), name.as_bytes()).unwrap();
        }
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            let outcome =
                copy_before_migrations(&dir.join("ewac.db"), Some(&downloads), &[1], "2.0.18", WHEN).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { .. }), "{outcome:?}");
            pool.close().await;
        });
        // The newest three copies, the new one among them, and every renamed one.
        let mut want: Vec<String> = renamed
            .iter()
            .chain(newer[1..].iter())
            .chain([BEFORE_FIRST].iter())
            .map(|s| s.to_string())
            .collect();
        want.sort();
        assert_eq!(names(&downloads), want);
        for name in renamed {
            assert_eq!(std::fs::read(downloads.join(name)).unwrap(), name.as_bytes());
        }
        let _ = std::fs::remove_dir_all(&dir);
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
            let BeforeUpdate::Saved { path, size_bytes, first: None, note: None } = outcome else {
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
        // Never deleted: BACK UP NOW's copies, one of them cut short, one someone
        // copied, another file, and a folder named like a copy. (What a copy
        // before an update left when it was cut short has a test of its own.)
        let others = [
            "LOCKON-EWAC-backup-2025-12-01-080000.db",
            "LOCKON-EWAC-backup-2026-12-01-080000-2.db",
            "LOCKON-EWAC-backup-2026-02-05-090000.db.partial",
            "LOCKON-EWAC-backup-2026-02-05-090000.db.partial-journal",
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
            let BeforeUpdate::Failed { error, first: None } = outcome else { panic!("{outcome:?}") };
            assert_eq!(error, "Your Downloads folder could not be found.");

            let outcome = copy_before_migrations(&db, Some(&not_a_folder), &[1, 2, 3], "2.0.18", WHEN).await;
            let BeforeUpdate::Failed { error, first: None } = outcome else { panic!("{outcome:?}") };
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
            let BeforeUpdate::Failed { error, first: None } = outcome else { panic!("{outcome:?}") };
            assert!(error.starts_with("ewac.db itself is damaged (file is not a database)"), "{error}");
        });
        assert_eq!(names(&downloads), [earlier], "a failed copy left a file or deleted one");
        assert_eq!(std::fs::read(downloads.join(earlier)).unwrap(), b"kept");
        assert_eq!(std::fs::read(&not_a_folder).unwrap(), b"a file where a folder should be");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An update with several migrations, and one that fails. sqlx keeps the
    /// ones before it, so each start after that copies a database the update
    /// has partly changed, and the error then named that copy as the one
    /// "before this update". The first copy is the only one from before the
    /// update: every later start names it, and pruning never takes it. The
    /// fourth start used to delete it.
    #[test]
    fn the_copy_from_before_the_update_outlives_every_retry() {
        let dir = scratch("retry");
        let downloads = dir.join("Downloads");
        std::fs::create_dir_all(&downloads).unwrap();
        let db = dir.join("ewac.db");
        // Made before the update before this one: the newest-three rule takes it.
        let earlier = "LOCKON-EWAC-backup-2026-11-01-090000-before-v2.0.17.db";
        std::fs::write(downloads.join(earlier), b"older").unwrap();
        let at = |minute| Stamp { minute, ..WHEN };
        let copy = |minute: u16| {
            downloads.join(format!("LOCKON-EWAC-backup-2026-12-18-14{minute:02}05-before-v2.0.18.db"))
        };
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            // The first start: 2 and 3 to run.
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.0.18", at(30)).await;
            let BeforeUpdate::Saved { path, first: None, .. } = &outcome else { panic!("{outcome:?}") };
            assert_eq!(path, &copy(30));
            assert_eq!(
                startup_note(&outcome).unwrap(),
                format!("A copy of the database as it was before this update was saved as {}.", copy(30).display())
            );
            // 2 is kept and 3 fails: what the first start leaves.
            migrate(&dir, &pool, &[1, 2]).await;
            // Four more starts, each failing at 3 again.
            for minute in 31..=34 {
                let outcome =
                    copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.0.18", at(minute)).await;
                let BeforeUpdate::Saved { path, first, .. } = &outcome else { panic!("{outcome:?}") };
                assert_eq!(path, &copy(minute));
                assert_eq!(first.as_ref(), Some(&copy(30)), "the start at :{minute}");
                assert_eq!(
                    startup_note(&outcome).unwrap(),
                    format!(
                        "The copy of the database from before this update is {}. A copy made at this start, \
                         which may already hold some of this update's changes, was saved as {}.",
                        copy(30).display(),
                        copy(minute).display()
                    )
                );
            }
            pool.close().await;
            // The first copy holds none of the update; the last one holds 2.
            let tables = |list: Vec<(String, i64)>| list.into_iter().map(|(t, _)| t).collect::<Vec<_>>();
            let mut first = open(&copy(30)).await;
            assert!(!tables(inventory(&mut first).await).contains(&"step_2".to_string()));
            first.close().await.unwrap();
            let mut last = open(&copy(34)).await;
            assert!(tables(inventory(&mut last).await).contains(&"step_2".to_string()));
            last.close().await.unwrap();
        });
        // The newest three and the first: the copy before v2.0.17 and the one
        // from the second start were pruned.
        let mut want: Vec<String> = [30, 32, 33, 34]
            .map(|m| copy(m).file_name().unwrap().to_string_lossy().into_owned())
            .to_vec();
        want.sort();
        assert_eq!(names(&downloads), want);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What the startup error says in each case. A copy that could not be made
    /// is said too: the window that would have shown it never opens.
    #[test]
    fn the_startup_error_says_which_copy_to_go_back_to() {
        let a = PathBuf::from(r"C:\Users\x\Downloads\LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.18.db");
        let b = PathBuf::from(r"C:\Users\x\Downloads\LOCKON-EWAC-backup-2026-12-18-143105-before-v2.0.18.db.partial");
        assert_eq!(startup_note(&BeforeUpdate::NotNeeded), None);
        let kept = "Another program kept the copy open, so it could not be given its name: (os error 32). \
                    The copy is complete and was kept as x: remove .partial from the end of its name to use it.";
        let later = BeforeUpdate::Saved {
            path: b.clone(),
            size_bytes: 1,
            first: Some(a.clone()),
            note: Some(kept.to_string()),
        };
        assert_eq!(
            startup_note(&later).unwrap(),
            format!(
                "The copy of the database from before this update is {}. A copy made at this start, which may \
                 already hold some of this update's changes, was saved as {}. {kept}",
                a.display(),
                b.display()
            )
        );
        let error = "Your Downloads folder could not be found.".to_string();
        assert_eq!(
            startup_note(&BeforeUpdate::Failed { error: error.clone(), first: None }).unwrap(),
            "No copy of the database was made before this update: Your Downloads folder could not be found."
        );
        assert_eq!(
            startup_note(&BeforeUpdate::Failed { error, first: Some(a.clone()) }).unwrap(),
            format!(
                "No copy of the database was made at this start: Your Downloads folder could not be found. \
                 The copy from before this update is {}.",
                a.display()
            )
        );
    }

    /// The app ended during a copy before an update, as an operator might end
    /// a start that shows no window. The next copy deletes what that one left
    /// first, and nothing else: not a complete copy that kept its `.partial`
    /// name, not BACK UP NOW's, not a name this app does not write.
    #[test]
    fn what_a_copy_cut_short_left_is_deleted_before_the_next_and_nothing_else() {
        let dir = scratch("stale");
        let downloads = dir.join("Downloads");
        std::fs::create_dir_all(&downloads).unwrap();
        let cut = "LOCKON-EWAC-backup-2026-12-18-140000-before-v2.0.18.db";
        let stale = [
            // Ended while SQLite wrote it: data, and its journal beside it.
            (format!("{cut}.partial"), "half a copy"),
            (format!("{cut}.partial-journal"), "journal"),
            // Ended before SQLite wrote anything.
            ("LOCKON-EWAC-backup-2026-12-17-080000-before-v2.0.17.db.partial".to_string(), ""),
            // A journal whose copy is gone.
            ("LOCKON-EWAC-backup-2026-12-16-080000-before-v2.0.16-2.db.partial-journal".to_string(), "journal"),
        ];
        let kept = [
            // Complete, with no journal: a copy another program kept from its name.
            ("LOCKON-EWAC-backup-2026-12-15-080000-before-v2.0.15.db.partial", "a whole copy"),
            // BACK UP NOW's, cut short.
            ("LOCKON-EWAC-backup-2026-12-14-080000.db.partial", "half a copy"),
            ("LOCKON-EWAC-backup-2026-12-14-080000.db.partial-journal", "journal"),
            // Names this app does not write.
            ("LOCKON-EWAC-backup-2026-12-13-080000-before-v2.0.18-KEEP.db.partial", "theirs"),
            ("LOCKON-EWAC-backup-2026-12-13-080000-before-v2.0.18-KEEP.db.partial-journal", "theirs"),
            ("LOCKON-EWAC-backup-2026-12-13-080000-before-v2.0.18.db.partial.txt", "theirs"),
            ("survey notes.txt", "notes"),
        ];
        for (name, body) in &stale {
            std::fs::write(downloads.join(name), body).unwrap();
        }
        for (name, body) in &kept {
            std::fs::write(downloads.join(name), body).unwrap();
        }
        let folder_like = "LOCKON-EWAC-backup-2026-12-12-080000-before-v2.0.14.db.partial";
        std::fs::create_dir_all(downloads.join(folder_like)).unwrap();

        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            let outcome =
                copy_before_migrations(&dir.join("ewac.db"), Some(&downloads), &[1], "2.0.18", WHEN).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { first: None, .. }), "{outcome:?}");
            pool.close().await;
        });
        let mut want: Vec<String> = kept.iter().map(|(name, _)| name.to_string()).collect();
        want.push(BEFORE_FIRST.to_string());
        want.push(folder_like.to_string());
        want.sort();
        assert_eq!(names(&downloads), want);
        for (name, body) in kept {
            assert_eq!(std::fs::read(downloads.join(name)).unwrap(), body.as_bytes(), "{name} was changed");
        }
        assert!(downloads.join(folder_like).is_dir());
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
