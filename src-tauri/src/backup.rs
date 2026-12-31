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
//! Nothing deletes a BACK UP NOW copy: not the uninstaller, not PURGE. Of the
//! copies made before an update, the first and the newest made by each of the
//! last three versions are kept, and up to two more of each that hold what those
//! do not ([`copies_of_their_own`]); after an update fails, so is the copy from
//! before it, with the copies that lead back to it and the one another version
//! made before them ([`copy_from_before`]). Each new copy deletes the
//! others, and only files named exactly as those copies are named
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
use sqlx::{AssertSqlSafe, Connection, SqliteConnection, SqlitePool};
use tauri::plugin::{Builder as PluginBuilder, TauriPlugin};
use tauri::{AppHandle, Manager, Runtime, State};
use tauri_plugin_sql::{DbInstances, DbPool};

use crate::app_log;
use crate::sql_guard::OneFilePermit;

/// The database the host preloads (tauri.conf.json) and the page uses.
const DB: &str = "sqlite:ewac.db";

/// Every copy's name starts with this. The uninstaller and PURGE tell the
/// operator these files are not deleted, by this name (`npm run
/// check:installer` reads it here).
pub const PREFIX: &str = "LOCKON-EWAC-backup-";

/// What follows the time in the name of a copy made before an update.
const BEFORE: &str = "-before-v";

/// For how many versions the first and the newest copy made before an update
/// are kept, with up to two more that hold what those do not
/// ([`copies_of_their_own`]), the versions that made one most recently first. A
/// version that started at once made one copy, its first and its newest, so
/// after updates that start, this is how many are kept.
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
    let stamp = rest.get(..17).filter(|s| stamp_shaped(s))?;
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
    release_version(version).then_some((stamp, version, n))
}

/// `YYYY-MM-DD-HHMMSS`, the time as [`file_name`] writes it.
fn stamp_shaped(stamp: &str) -> bool {
    stamp.len() == 17
        && stamp.bytes().enumerate().all(|(i, b)| match i {
            4 | 7 | 10 => b == b'-',
            _ => b.is_ascii_digit(),
        })
}

/// A release's version as a name holds it: three numbers, `2.0.18`.
fn release_version(version: &str) -> bool {
    let parts: Vec<&str> = version.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The time, the version and the `-n` of a copy made before an update, read
/// loosely: for naming the copy from before an update, never for deleting one.
///
/// [`before_update_copy`] reads only the names the host writes, because only
/// those are ever deleted. But the copy from before an update is still that
/// copy after the operator renames it to keep it (`…-before-v2.0.18-KEEP.db`,
/// `… - Copy.db`, `….pre-incident.db`), and after it kept its `.partial` name
/// because another program held it ([`finish`]). So this reads the time,
/// `-before-v` and a version of three numbers, then anything, then `.db` or
/// `.db.partial`. The `-n` is read where one follows the version, and is 1
/// otherwise. A pre-release's copy (`…-before-v2.1.0-rc.1.db`) reads as one
/// of its release renamed; only development builds make those.
fn named_before_update(name: &str) -> Option<(&str, &str, u32)> {
    let rest = name.strip_prefix(PREFIX)?;
    let rest = rest.strip_suffix(PARTIAL).unwrap_or(rest).strip_suffix(".db")?;
    let stamp = rest.get(..17).filter(|s| stamp_shaped(s))?;
    let tail = rest[17..].strip_prefix(BEFORE)?;
    let end = tail
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(tail.len());
    // `….pre-incident` leaves a dot after the version.
    let version = tail[..end].trim_end_matches('.');
    if !release_version(version) {
        return None;
    }
    let n = tail[version.len()..]
        .strip_prefix('-')
        .map(|s| &s[..s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len())])
        .and_then(|digits| digits.parse::<u32>().ok())
        .filter(|n| (2..=MAX_NAMES).contains(n))
        .unwrap_or(1);
    Some((stamp, version, n))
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
/// `first` is the copy that holds the database as it was before the update this
/// start continues, when the one this start made is not it. sqlx runs each
/// migration in a transaction of its own and stops at the first that fails, so
/// a start after a failed one copies a database the migrations before it have
/// already changed, whether this version or one that fixes it makes the start.
/// The copy from before the update is then an earlier one, under whatever name
/// it now has ([`copy_from_before`]), so that is the one named as such.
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

/// The migrations the database `conn` reads records as applied, in order; None
/// when it has no `_sqlx_migrations` at all.
///
/// That is all the record says. Each migration's row is written in the
/// migration's own transaction (`success` is always true in SQLite), and
/// nothing is written when a start succeeds, so the database cannot say
/// whether one did.
async fn recorded_migrations(conn: &mut SqliteConnection) -> Result<Option<Vec<i64>>, sqlx::Error> {
    let recorded: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name = '_sqlx_migrations'",
    )
    .fetch_one(&mut *conn)
    .await?;
    if recorded == 0 {
        return Ok(None);
    }
    let applied = sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
        .fetch_all(&mut *conn)
        .await?;
    Ok(Some(applied))
}

/// The migrations the database `conn` reads has had applied, when it has one
/// still to run: one of `versions`, the migrations this build carries, that
/// sqlx has not recorded. None when it has none.
///
/// sqlx applies exactly those (`Migrator::run`: a version with no row in
/// `_sqlx_migrations` is applied; one with a row is only checked). A database
/// with tables and no `_sqlx_migrations` at all predates that record, and every
/// migration would run against it, so it counts as pending, with none applied.
/// One with no tables has nothing in it to lose.
async fn migrations_pending(
    conn: &mut SqliteConnection,
    versions: &[i64],
) -> Result<Option<Vec<i64>>, sqlx::Error> {
    if let Some(applied) = recorded_migrations(conn).await? {
        return Ok(versions.iter().any(|v| !applied.contains(v)).then_some(applied));
    }
    let tables: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
    )
    .fetch_one(&mut *conn)
    .await?;
    Ok((tables > 0).then(Vec::new))
}

/// Copy `db` into `downloads` if this build's migrations are about to change it.
///
/// Only when there is something to lose and something about to change it: no
/// file is a fresh install, and a database with every migration applied is left
/// alone. It is read through a read-only connection of its own. Never fails: a
/// copy that cannot be made is reported, and the update goes ahead.
///
/// Before the copy, what an earlier one that was cut short left is deleted
/// ([`remove_stale_partials`]), and the copy from before the update this start
/// continues is found, if it is an earlier one ([`copy_from_before`]). After a
/// copy is made, older copies made before an update are pruned
/// ([`prune_before_update`]), and that one is kept whatever its age; after a
/// failure no copy is deleted.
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
    let (applied, folder) = match (pending, downloads) {
        (Ok(Some(applied)), Some(folder)) => (applied, folder),
        (pending, _) => {
            let _ = conn.close().await;
            return match pending {
                Ok(None) => BeforeUpdate::NotNeeded,
                Ok(Some(_)) => failed("Your Downloads folder could not be found.".to_string()),
                Err(e) => failed(unreadable(e)),
            };
        }
    };
    remove_stale_partials(folder);
    let from_before = copy_from_before(folder, version, &applied).await;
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
            prune_before_update(folder, &copy.path, &from_before).await;
            BeforeUpdate::Saved {
                path: copy.path,
                size_bytes: copy.size_bytes,
                first: from_before.first,
                note: copy.note,
            }
        }
        Err(error) => BeforeUpdate::Failed {
            error,
            first: from_before.first,
        },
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

/// A copy made before an update, found in Downloads under any name
/// [`named_before_update`] reads.
struct Named {
    stamp: String,
    version: String,
    n: u32,
    path: PathBuf,
    /// Only in the cloud ([`only_in_the_cloud`]), so it is not read.
    remote: bool,
}

/// Every regular file in `folder` that [`named_before_update`] reads, but a
/// `.partial` that is not complete: an empty one, or one with its journal still
/// beside it ([`remove_stale_partials`]).
fn named_copies(folder: &Path) -> Vec<Named> {
    let Ok(entries) = std::fs::read_dir(folder) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter_map(|e| {
            // On Windows, from the directory listing: the file is not opened.
            let metadata = e.metadata().ok().filter(std::fs::Metadata::is_file)?;
            let name = e.file_name().into_string().ok()?;
            let (stamp, version, n) = named_before_update(&name)?;
            let path = e.path();
            if name.ends_with(PARTIAL) && (metadata.len() == 0 || journal_of(&path).exists()) {
                return None;
            }
            Some(Named {
                stamp: stamp.to_string(),
                version: version.to_string(),
                n,
                remote: only_in_the_cloud(&metadata),
                path,
            })
        })
        .collect()
}

/// A file that is only in the cloud, which reading would first download: a
/// Downloads folder synced by OneDrive with Files On-Demand, where Storage
/// Sense can leave an old copy online only. No window is open while the copy
/// before an update is made, so a start would hang with nothing on screen.
#[cfg(windows)]
fn only_in_the_cloud(metadata: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    };
    let remote =
        FILE_ATTRIBUTE_OFFLINE.0 | FILE_ATTRIBUTE_RECALL_ON_OPEN.0 | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0;
    metadata.file_attributes() & remote != 0
}

#[cfg(not(windows))]
fn only_in_the_cloud(_: &std::fs::Metadata) -> bool {
    false
}

/// The migrations the copy at `path` records, or None when it cannot be read:
/// another program holds it, or it is not a database. A copy with no record of
/// migrations records none. Read-only, and closed before this returns.
async fn recorded_in(path: &Path) -> Option<Vec<i64>> {
    read_recorded(path).await.ok()
}

/// [`recorded_in`], with why it could not be read ([`holds_no_database`]).
async fn read_recorded(path: &Path) -> Result<Vec<i64>, sqlx::Error> {
    let options = SqliteConnectOptions::new().filename(path).read_only(true);
    let mut conn = SqliteConnection::connect_with(&options).await?;
    let recorded = recorded_migrations(&mut conn).await;
    let _ = conn.close().await;
    Ok(recorded?.unwrap_or_default())
}

/// Whether reading a copy failed because of what is in it: SQLite says it is not
/// a database (SQLITE_NOTADB, 26) or a damaged one (SQLITE_CORRUPT, 11). Any
/// other failure, such as an antivirus or a sync client holding the file, says
/// nothing about what it holds.
fn holds_no_database(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|e| e.code())
        .and_then(|code| code.parse::<i32>().ok())
        .is_some_and(|code| matches!(code & 0xff, 11 | 26))
}

/// What [`copy_from_before`] found in Downloads.
#[derive(Debug, Default)]
struct FromBefore {
    /// The copy from before the update this start continues, when it is not
    /// the one this start makes.
    first: Option<PathBuf>,
    /// The copies between this start's and `first` where the version that made
    /// them changes: the next start finds `first` again through them.
    links: Vec<PathBuf>,
    /// The copy the walk stopped at because another version made it, at a
    /// start that may have succeeded or failed: if it failed, its error named
    /// this copy when it named its own, and neither this start nor the next can
    /// tell. Kept, so going back to that version does not delete it.
    stopped_at: Option<PathBuf>,
}

/// The copy that holds the database as it was before the update this start
/// continues, when that is not the copy this start is about to make.
///
/// sqlx runs each migration in a transaction of its own and stops at the first
/// that fails, so a start after a failed one copies a database the migrations
/// before it may already have changed, and the copy from before the update is
/// an earlier one. That was the first copy made for the running version, read
/// by its exact name: so after an update whose second migration failed, the
/// version that fixed it named its own first copy, which holds the first
/// migration, and a copy renamed to keep it was passed over for the next one.
///
/// The database records which migrations it has had applied, not whether a
/// start succeeded ([`recorded_migrations`]), and each copy records the same of
/// the database it copied. So the copies are walked back from this start,
/// newest first, for as long as each was made at a start that cannot have
/// succeeded: one made by the version that made the next copy, which found a
/// migration still to run again; or one that records what the next records, so
/// nothing was applied in between, where a start that succeeds applies at
/// least one (a copy is only made when one is waiting). The walk stops at a
/// copy that records a migration the next lacks: the database was put back past
/// it, as the restore steps tell the operator to, and the copies before it are
/// another history. It also stops at one made by another version that records
/// less than the next: that start may have succeeded. A version that applied
/// part of its migrations and failed, followed by another version, looks the
/// same in the database and in Downloads as one that applied them all and
/// started, and naming the earlier copy then would send the operator back past
/// everything recorded since.
///
/// The copy it stops at there is kept ([`FromBefore::stopped_at`]): if that
/// start failed, its error named that copy when it named its own. It was not:
/// a version that failed, then a newer one that failed too, then the first
/// again, which made a newer copy of its own and failed the same way, left
/// that copy between the first version's first and newest, and pruning deleted
/// it after only one newer version had made a copy. It is at most one more
/// copy: after an update that started, it is the previous version's newest.
///
/// Every copy walked holds the database at a start that failed. The oldest
/// records what the database had before the update. If this start's database
/// records the same, none of the update has been applied, and this start's copy
/// is from before it, and newer. Otherwise the copy from before it is the newest
/// that records what the oldest does: after a restore and work under the
/// previous version, that is the one with the work in it.
///
/// A copy that is not read (only in the cloud, held, or not a database) is
/// walked past only when the next was made by the same version, and if it is
/// the oldest it is named by its name alone, as the first copy was.
async fn copy_from_before(folder: &Path, version: &str, applied: &[i64]) -> FromBefore {
    let mut copies = named_copies(folder);
    copies.sort_by(|a, b| (&b.stamp, b.n, &b.path).cmp(&(&a.stamp, a.n, &a.path)));
    // The version that made the next copy, and what that copy records: this
    // start's first.
    let running = version_tag(version);
    let mut next_version = running.clone();
    let mut next_held = Some(applied.to_vec());
    let mut walked: Vec<(Named, Option<Vec<i64>>)> = Vec::new();
    let mut stopped_at = None;
    for copy in copies {
        let held = if copy.remote {
            None
        } else {
            recorded_in(&copy.path).await
        };
        let same_version = copy.version == next_version;
        let failed = match (&held, &next_held) {
            (Some(held), Some(next)) => {
                if !held.iter().all(|m| next.contains(m)) {
                    break;
                }
                same_version || held == next
            }
            _ => same_version,
        };
        if !failed {
            stopped_at = Some(copy.path);
            break;
        }
        next_version.clone_from(&copy.version);
        next_held.clone_from(&held);
        walked.push((copy, held));
    }
    let Some((_, oldest)) = walked.last() else {
        return FromBefore { stopped_at, ..FromBefore::default() };
    };
    let at = match oldest {
        None => walked.len() - 1,
        Some(oldest) if oldest.as_slice() == applied => return FromBefore { stopped_at, ..FromBefore::default() },
        Some(oldest) => walked
            .iter()
            .position(|(_, held)| held.as_ref() == Some(oldest))
            .unwrap_or(walked.len() - 1),
    };
    let walked = &walked[..=at];
    let mut links = Vec::new();
    let mut newer = running.as_str();
    for (i, (copy, _)) in walked.iter().enumerate() {
        if copy.version != newer {
            links.extend(i.checked_sub(1).map(|j| walked[j].0.path.clone()));
            links.push(copy.path.clone());
        }
        newer = &copy.version;
    }
    FromBefore {
        first: Some(walked[at].0.path.clone()),
        links,
        stopped_at,
    }
}

/// Whether the database copied to `newer` had been through everything the one
/// copied to `older` had: the last row of each of `older`'s tables is in
/// `newer`. False when either cannot be read.
///
/// The app only adds rows: a survey, a sweep and an archive are each new ones,
/// with an id or a time no other history of the database gives them. So a copy
/// that has a table's last row was made from a database that had been where the
/// other was when it was written, and has the rows before it too. A row is told
/// by its key; by all of it where the key is a number SQLite gives out, which
/// two histories give to different rows. A row the operator deleted since, or
/// one of those that changed, reads as missing, which keeps a copy more. A
/// change to a row that adds none (a mission renamed) is not seen.
///
/// `_sqlx_migrations` is left out ([`stands_for`] compares it), and so is a
/// table only `older` has: the update that made it had not run on `newer`.
async fn has_the_work_of(newer: &Path, older: &Path) -> bool {
    async fn compare(newer: &Path, older: &Path) -> Result<bool, sqlx::Error> {
        let options = |path: &Path| SqliteConnectOptions::new().filename(path).read_only(true);
        let mut newer = SqliteConnection::connect_with(&options(newer)).await?;
        let mut older = SqliteConnection::connect_with(&options(older)).await?;
        let has = has_last_rows(&mut newer, &mut older).await;
        let _ = newer.close().await;
        let _ = older.close().await;
        has
    }
    compare(newer, older).await.unwrap_or(false)
}

/// [`has_the_work_of`], on two open copies.
async fn has_last_rows(
    newer: &mut SqliteConnection,
    older: &mut SqliteConnection,
) -> Result<bool, sqlx::Error> {
    const COLUMNS: &str = "SELECT name, type, pk FROM pragma_table_info(?)";
    let quoted = |name: &str| format!("\"{}\"", name.replace('"', "\"\""));
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name <> '_sqlx_migrations' \
         AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name",
    )
    .fetch_all(&mut *older)
    .await?;
    for table in tables {
        let there: Vec<(String, String, i64)> =
            sqlx::query_as(COLUMNS).bind(&table).fetch_all(&mut *newer).await?;
        if there.is_empty() {
            continue;
        }
        let columns: Vec<(String, String, i64)> =
            sqlx::query_as(COLUMNS).bind(&table).fetch_all(&mut *older).await?;
        let key: Vec<&(String, String, i64)> = columns.iter().filter(|(_, _, pk)| *pk > 0).collect();
        let numbered = key.is_empty() || (key.len() == 1 && key[0].1.eq_ignore_ascii_case("INTEGER"));
        let compared: Vec<String> = columns
            .iter()
            .filter(|(name, _, pk)| (numbered || *pk > 0) && there.iter().any(|(n, _, _)| n == name))
            .map(|(name, _, _)| format!("quote({})", quoted(name)))
            .collect();
        if compared.is_empty() {
            return Ok(false);
        }
        let row = compared.join(" || ',' || ");
        let table = quoted(&table);
        let last: Option<(i64, String)> = sqlx::query_as(AssertSqlSafe(format!(
            "SELECT rowid, {row} FROM {table} ORDER BY rowid DESC LIMIT 1"
        )))
        .fetch_optional(&mut *older)
        .await?;
        let Some((id, last)) = last else { continue };
        // A numbered row is at its number. Any other can be at another place:
        // VACUUM numbers those again.
        let at = if key.len() == 1 && numbered { "rowid = ?2 AND" } else { "?2 = ?2 AND" };
        let found: bool = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT EXISTS (SELECT 1 FROM {table} WHERE {at} {row} = ?1)"
        )))
        .bind(&last)
        .bind(id)
        .fetch_one(&mut *newer)
        .await?;
        if !found {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A copy that is read, and the migrations it records.
struct Read<'a> {
    copy: &'a Path,
    applied: Vec<i64>,
}

/// Whether putting `kept` back loses nothing that putting `other` back would
/// give: it holds no migration `other` lacks, which the previous version would
/// refuse, and all of its work ([`has_the_work_of`]).
async fn stands_for(kept: &Read<'_>, other: &Read<'_>) -> bool {
    kept.applied.iter().all(|m| other.applied.contains(m)) && has_the_work_of(kept.copy, other.copy).await
}

/// Of the copies one version made between its first and its newest, those that
/// hold what `kept` do not, at most two: the newest of those that record the
/// fewest migrations, and the newest of what is left that the first does not
/// stand for ([`stands_for`]), again from those with the fewest before any
/// other.
///
/// A start that fails makes a copy, and a retry's holds no more than the one
/// before it, so those between went. That is not so once an older copy was put
/// back. An update failed; its copy was put back and used for a week; the
/// update failed again, and its error named that start's own copy, the only one
/// with the week. The operator put the first back by mistake, both being named
/// for the same version, and the next start made a third: the one with the week
/// was neither the first nor the newest, and was deleted (review of v2.1.4).
/// Migrations cannot tell this from a retry, because all three record the same
/// ones, so the copies are compared.
///
/// Those with the fewest come first both times because the others may hold
/// nothing: an update can rewrite a table's last row and fail at a later
/// migration, and the copy a retry then makes no longer matches the one before
/// it. Such a copy took the second place from an earlier week's only copy
/// (review of the v2.1.5 candidate).
///
/// Two, so mistakes do not collect copies the size of the database. Only after
/// an older copy was put back is there any. A copy only in the cloud is not
/// opened ([`only_in_the_cloud`]), and one another program holds cannot be, so
/// neither can be told from these: they are kept, and take no room here. One
/// that is not a database, or a damaged one, is not ([`holds_no_database`]).
async fn copies_of_their_own<'a>(between: Vec<&'a Found>, kept: &[&Path]) -> Vec<&'a Path> {
    let remote = |path: &Path| std::fs::metadata(path).is_ok_and(|m| only_in_the_cloud(&m));
    if between.is_empty() {
        return Vec::new();
    }
    let mut standing: Vec<Read<'_>> = Vec::new();
    for &copy in kept {
        if !remote(copy) {
            if let Some(applied) = recorded_in(copy).await {
                standing.push(Read { copy, applied });
            }
        }
    }
    let mut own = Vec::new();
    let mut left: Vec<Read<'a>> = Vec::new();
    for found in between {
        let copy = found.path.as_path();
        if remote(copy) {
            own.push(copy);
            continue;
        }
        let applied = match read_recorded(copy).await {
            Ok(applied) => applied,
            Err(error) => {
                if !holds_no_database(&error) {
                    own.push(copy);
                }
                continue;
            }
        };
        let read = Read { copy, applied };
        let mut covered = false;
        for other in &standing {
            covered = covered || stands_for(other, &read).await;
        }
        if !covered {
            left.push(read);
        }
    }
    // Newest first, and a stable sort: the newest first of those with the fewest,
    // then of those with one more, and so on.
    left.sort_by_key(|r| r.applied.len());
    let Some((before, rest)) = left.split_first() else {
        return own;
    };
    own.push(before.copy);
    for read in rest {
        if !stands_for(before, read).await {
            own.push(read.copy);
            break;
        }
    }
    own
}

/// Delete the copies made before an update but these: the first and the newest
/// made by each of the [`KEEP_BEFORE_UPDATE`] versions that made one most
/// recently, and those of its others that hold what these do not
/// ([`copies_of_their_own`]); `keep`, the copy this start made; and the copy
/// from before the update this start continues, with the copies that lead back
/// to it ([`copy_from_before`]). Only files whose names [`before_update_copy`] reads
/// are considered: BACK UP NOW's copies and every other file are left alone.
/// First, newest and most recently are by the time in the name.
///
/// This kept the newest three, and the first made for the running version.
/// After an update whose second migration failed, at every start, the version
/// that fixed it kept its own first copy instead, and its first start deleted
/// the only copy from before the update. A version's first copy is the one made
/// before its migrations first ran.
///
/// Then it kept each version's first copy and not its newest. An update failed
/// part-way, the copy its error named was put back and used under the previous
/// version, and the update, tried again, failed the same way. Its error named
/// that start's own copy, the version's newest, the only one with the work in
/// it and none of the update. The next version cannot tell such a start from
/// one that succeeded ([`copy_from_before`]), so it names its own copy, and its
/// first start deleted the one the last error named. A version's newest copy is
/// the one its last start made. The copies between its first and its newest,
/// made at starts that failed, hold no more than the newest unless an older
/// copy was put back; otherwise they are kept only where the version that made
/// them changes, on the way back to the copy from before the update, because
/// that is how the next start recognises it. A
/// version that started at once made one copy, its first and its newest, so
/// updates that start keep three.
///
/// When the next version cannot tell a start failed, the copy that start's
/// error named was kept only while it was the first or the newest of one of the
/// last three versions. An update failed part-way, its copy was put back and
/// used under the previous version, and the update, tried again, failed the
/// same way; a newer version failed too, and the update, installed again, made
/// a newer copy of its own and failed once more. The copy the second try's
/// error named, the only one with the work in it and none of the update, was
/// then neither that version's first nor its newest, and its start deleted it
/// after only one newer version had made a copy. The copy [`copy_from_before`]
/// stops at, made by another version, is kept as well: there, it is that copy.
/// After an update that started it is the previous version's newest, kept
/// anyway.
///
/// That was so only while the walk from each start stopped at it. A newer
/// version that applied part of its update and failed moved the stop past it,
/// and so did a restore of a copy that held part of the update. Now a copy
/// that no kept copy of its version stands for is kept for itself, two at most,
/// until three other versions have made one since that version last did. In
/// 3,000 modelled histories of 60 starts, 178 copies went sooner than that with
/// no other copy standing for them, and now none does (docs/ENGINEERING_LOG.md).
async fn prune_before_update(folder: &Path, keep: &Path, from_before: &FromBefore) -> Vec<PathBuf> {
    let copies = before_update_copies(folder);
    // Each version's first copy and its newest.
    let mut versions: Vec<(&Found, &Found)> = Vec::new();
    for copy in &copies {
        match versions.iter_mut().find(|(f, _)| f.version == copy.version) {
            Some((f, l)) => {
                if (&copy.stamp, copy.n) < (&f.stamp, f.n) {
                    *f = copy;
                }
                if (&copy.stamp, copy.n) > (&l.stamp, l.n) {
                    *l = copy;
                }
            }
            None => versions.push((copy, copy)),
        }
    }
    // The versions that made a copy most recently first.
    versions.sort_by(|(_, a), (_, b)| (&b.stamp, b.n, &b.version).cmp(&(&a.stamp, a.n, &a.version)));
    let mut own: Vec<&Path> = Vec::new();
    for (first, newest) in versions.iter().take(KEEP_BEFORE_UPDATE) {
        let kept = [first.path.as_path(), newest.path.as_path(), keep];
        let mut between: Vec<&Found> = copies
            .iter()
            .filter(|c| c.version == first.version && !kept.contains(&c.path.as_path()))
            .collect();
        between.sort_by(|a, b| (&b.stamp, b.n).cmp(&(&a.stamp, a.n)));
        own.extend(copies_of_their_own(between, &kept).await);
    }
    let kept: Vec<&std::ffi::OsStr> = versions
        .iter()
        .take(KEEP_BEFORE_UPDATE)
        .flat_map(|(first, newest)| [first.path.as_path(), newest.path.as_path()])
        .chain(own)
        .chain([keep])
        .chain(from_before.first.as_deref())
        .chain(from_before.links.iter().map(PathBuf::as_path))
        .chain(from_before.stopped_at.as_deref())
        .filter_map(Path::file_name)
        .collect();
    let mut deleted = Vec::new();
    for copy in &copies {
        if copy.path.file_name().is_some_and(|name| kept.contains(&name)) {
            continue;
        }
        if delete(&copy.path, "an older copy made before an update") {
            deleted.push(copy.path.clone());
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

/// Delete one file, and say so in the app's log either way: what it was, not
/// its path, which names the user's folder.
fn delete(path: &Path, what: &str) -> bool {
    match std::fs::remove_file(path) {
        Ok(()) => {
            app_log::info("backup", &format!("deleted {what}"));
            true
        }
        Err(e) => {
            let code = e.raw_os_error().map(|c| format!(": Windows error {c}")).unwrap_or_default();
            app_log::warning("backup", &format!("{what} could not be deleted{code}"));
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
            // The app's log: what happened, in fixed words and the size, and no
            // path or error text, which name the user's folders.
            let earlier = |first: &Option<PathBuf>| {
                if first.is_some() { "; the copy from before the update is an earlier one" } else { "" }
            };
            match &outcome {
                BeforeUpdate::NotNeeded => {
                    app_log::info("backup", "no migration to run, so no copy was made before it")
                }
                BeforeUpdate::Saved { path, size_bytes, first, note } => {
                    app_log::info(
                        "backup",
                        &format!(
                            "the database was copied to Downloads before this version's migrations, {size_bytes} bytes{}{}",
                            earlier(first),
                            if note.is_some() { "; another program kept the copy from its name" } else { "" },
                        ),
                    );
                    // So SHOW IN FOLDER finds it.
                    if let Some(last) = app.try_state::<LastBackup>() {
                        *last.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(path.clone());
                    }
                }
                BeforeUpdate::Failed { first, .. } => app_log::warning(
                    "backup",
                    &format!(
                        "no copy of the database could be made before this version's migrations{}",
                        earlier(first)
                    ),
                ),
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
/// update, so it is not called a copy from before the update: the earlier one
/// that holds none of it is ([`BeforeUpdate`]). It said "as it was before this
/// update" of every copy, and from the second start on that was false.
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

/// The local time, which the standard library does not give. The app's log
/// reads it too.
#[cfg(windows)]
pub(crate) fn local_now() -> Result<Stamp, String> {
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
pub(crate) fn local_now() -> Result<Stamp, String> {
    Err("Backing up is only supported on Windows.".to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        back_up, before_update_copies, before_update_copy, copies_of_their_own, copy_before_migrations,
        copy_into, file_name, finish,
        has_the_work_of, journal_of, named_before_update, plain, publish, remove_stale_partials, rename_wait,
        startup_note, BeforeUpdate, Kind, Stamp, DB, PREFIX,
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
        // The copies of the last three versions, the new one among them, and
        // every renamed one.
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

    /// The first and the newest copy each of the last three versions made. A
    /// version that started at once made one copy, so this is three after
    /// updates that start. v2.0.16 here made two in one second and a third a
    /// week later, and its second goes: the time in the name decides which is
    /// newest before the `-n` does. The newest three were kept, whichever
    /// version made them; then each version's first, and not its newest.
    #[test]
    fn the_first_and_the_newest_copy_of_each_of_the_last_three_versions_are_kept() {
        let dir = scratch("prune");
        let downloads = dir.join("Downloads");
        std::fs::create_dir_all(&downloads).unwrap();
        let older = [
            "LOCKON-EWAC-backup-2026-01-05-090000-before-v2.0.10.db",
            "LOCKON-EWAC-backup-2026-03-05-090000-before-v2.0.12.db",
            "LOCKON-EWAC-backup-2026-06-05-090000-before-v2.0.14.db",
            "LOCKON-EWAC-backup-2026-09-05-090000-before-v2.0.16.db",
            "LOCKON-EWAC-backup-2026-09-05-090000-before-v2.0.16-2.db",
            "LOCKON-EWAC-backup-2026-09-12-090000-before-v2.0.16.db",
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

        let mut want: Vec<String> = [BEFORE_FIRST, older[2], older[3], older[5]]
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
        // Made before the update before this one, the only copy of v2.0.17.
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
        // The first and the last copy of v2.0.18, and v2.0.17's. The retries'
        // copies between held what the last one does. The newest three used to
        // be kept instead, and the copy made before v2.0.17 deleted.
        let mut want: Vec<String> = [30, 34]
            .map(|m| copy(m).file_name().unwrap().to_string_lossy().into_owned())
            .to_vec();
        want.push(earlier.to_string());
        want.sort();
        assert_eq!(names(&downloads), want);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A copy made before an update by `version`, on 2026-12-`day` at 14:`minute`:05.
    fn made(downloads: &Path, day: u16, minute: u16, version: &str) -> PathBuf {
        downloads.join(format!(
            "LOCKON-EWAC-backup-2026-12-{day:02}-14{minute:02}05-before-v{version}.db"
        ))
    }

    fn on(day: u16, minute: u16) -> Stamp {
        Stamp { day, minute, ..WHEN }
    }

    /// Every table in the database at `path`.
    async fn tables(path: &Path) -> Vec<String> {
        let mut conn = open(path).await;
        let names = inventory(&mut conn).await.into_iter().map(|(t, _)| t).collect();
        conn.close().await.unwrap();
        names
    }

    /// The names of `paths`, sorted, as [`names`] lists a folder.
    fn listing(paths: &[&PathBuf]) -> Vec<String> {
        let mut names: Vec<String> = paths
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// The v2.1.0 review's finding 2. An update brings two migrations; the first
    /// is kept and the second fails, at every start. The previous version refuses
    /// a database with a migration it does not know, so what follows is a version
    /// that fixes the second. Its first start found no copy named for itself,
    /// called its own copy, which holds the first migration, the one "as it was
    /// before this update", and kept the newest three, deleting the only copy
    /// from before the update.
    #[test]
    fn a_version_that_fixes_a_failed_update_names_and_keeps_the_copy_from_before_it() {
        let dir = scratch("hotfix");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        let note = |outcome: &BeforeUpdate| startup_note(outcome).unwrap();
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            // v2.1.1 brings 2 and 3: 2 is kept and 3 fails, at three starts.
            for minute in 30..=32 {
                let outcome =
                    copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.1", on(18, minute)).await;
                assert!(matches!(outcome, BeforeUpdate::Saved { .. }), "{outcome:?}");
                migrate(&dir, &pool, &[1, 2]).await;
            }
            let before = made(&downloads, 18, 30, "2.1.1");
            // v2.1.2 fixes 3, and fails at it too, at four starts.
            for minute in 0..=3 {
                let outcome =
                    copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.2", on(19, minute)).await;
                let BeforeUpdate::Saved { path, first, .. } = &outcome else { panic!("{outcome:?}") };
                assert_eq!(path, &made(&downloads, 19, minute, "2.1.2"));
                assert_eq!(first.as_ref(), Some(&before), "the start at 19 Dec 14:{minute:02}");
                assert_eq!(
                    note(&outcome),
                    format!(
                        "The copy of the database from before this update is {}. A copy made at this start, \
                         which may already hold some of this update's changes, was saved as {}.",
                        before.display(),
                        path.display()
                    )
                );
                assert!(before.is_file(), "the copy from before the update was deleted at 14:{minute:02}");
            }
            pool.close().await;
            // It holds none of the update; the fix's own first copy holds 2.
            assert!(!tables(&before).await.contains(&"step_2".to_string()));
            assert!(tables(&made(&downloads, 19, 0, "2.1.2")).await.contains(&"step_2".to_string()));
        });
        // The first and the last copy of each version; the ones between held
        // what the last one does.
        let mut want: Vec<String> = [(18, 30, "2.1.1"), (18, 32, "2.1.1"), (19, 0, "2.1.2"), (19, 3, "2.1.2")]
            .iter()
            .map(|&(d, m, v)| made(&downloads, d, m, v).file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        want.sort();
        assert_eq!(names(&downloads), want);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Versions that each fail the same way, one after another. The copy from
    /// before the update is named and kept through all of them, and the copies
    /// that lead back to it are kept while the update has not started. Once it
    /// has, the next update keeps the first and the newest copy of each of the
    /// last three versions: v2.1.4 made three, so four are left. Later updates
    /// take Downloads back to three as v2.1.4 drops out of the last three, as
    /// `the_copies_a_failed_update_kept_go_as_later_updates_start` shows.
    #[test]
    fn the_copy_from_before_the_update_is_found_across_versions_that_all_fail() {
        let dir = scratch("chain");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        let before = made(&downloads, 18, 30, "2.1.1");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.1", on(18, 30)).await;
            migrate(&dir, &pool, &[1, 2]).await;
            let starts = [
                (18, 31, "2.1.1"),
                (19, 0, "2.1.2"),
                (20, 0, "2.1.3"),
                (21, 0, "2.1.4"),
                (21, 1, "2.1.4"),
                (21, 2, "2.1.4"),
            ];
            for (day, minute, version) in starts {
                let outcome =
                    copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], version, on(day, minute)).await;
                let BeforeUpdate::Saved { first, .. } = &outcome else { panic!("{outcome:?}") };
                assert_eq!(first.as_ref(), Some(&before), "v{version} on the {day}th at 14:{minute:02}");
            }
            // v2.1.4 starts at last, and v2.1.5 comes.
            migrate(&dir, &pool, &[1, 2, 3]).await;
            let outcome =
                copy_before_migrations(&db, Some(&downloads), &[1, 2, 3, 4], "2.1.5", on(22, 0)).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { first: None, .. }), "{outcome:?}");
            pool.close().await;
        });
        let mut want: Vec<String> = [(20, 0, "2.1.3"), (21, 0, "2.1.4"), (21, 2, "2.1.4"), (22, 0, "2.1.5")]
            .iter()
            .map(|&(d, m, v)| made(&downloads, d, m, v).file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        want.sort();
        assert_eq!(names(&downloads), want);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Names ending in `-KEEP` are never pruned, so renaming the copy from before
    /// an update is a way to keep it. The next start then named the copy after it
    /// as the one from before the update, because it read exact names only. A
    /// copy that kept its `.partial` name is the same copy too.
    #[test]
    fn the_copy_from_before_the_update_is_named_under_the_name_it_was_given() {
        for (case, renamed) in [("keep", "-KEEP.db"), ("copy", " - Copy.db"), ("partial", ".db.partial")] {
            let dir = scratch(&format!("renamed-first-{case}"));
            let downloads = dir.join("Downloads");
            let db = dir.join("ewac.db");
            tauri::async_runtime::block_on(async {
                let pool = source(&dir).await;
                migrate(&dir, &pool, &[1]).await;
                let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.1", on(18, 30)).await;
                let BeforeUpdate::Saved { path, .. } = outcome else { panic!("{outcome:?}") };
                migrate(&dir, &pool, &[1, 2]).await;
                let kept = downloads.join(
                    path.file_name().unwrap().to_string_lossy().replace(".db", "") + renamed,
                );
                std::fs::rename(&path, &kept).unwrap();
                for minute in 31..=33 {
                    let outcome =
                        copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.1", on(18, minute)).await;
                    let BeforeUpdate::Saved { first, .. } = &outcome else { panic!("{outcome:?}") };
                    assert_eq!(first.as_ref(), Some(&kept), "{case}, the start at 14:{minute:02}");
                }
                pool.close().await;
                assert!(kept.is_file());
            });
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The database put back to the copy from before the update, as the restore
    /// steps say, and used under the previous version. The copy from before the
    /// update is then the next one made, with that work in it, not the first.
    #[test]
    fn after_a_restore_the_copy_named_is_the_one_with_the_work_in_it() {
        let dir = scratch("restored");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        let work = |path: PathBuf| async move {
            let mut conn = open(&path).await;
            let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM missions WHERE id = 'm3'")
                .fetch_one(&mut conn)
                .await
                .unwrap();
            conn.close().await.unwrap();
            n == 1
        };
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            for minute in 30..=31 {
                copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.1", on(18, minute)).await;
                migrate(&dir, &pool, &[1, 2]).await;
            }
            pool.close().await;
            // The restore steps: the database moved aside, the copy put in its place.
            for name in ["ewac.db", "ewac.db-wal", "ewac.db-shm"] {
                let _ = std::fs::remove_file(dir.join(name));
            }
            std::fs::copy(made(&downloads, 18, 30, "2.1.1"), &db).unwrap();
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(SqliteConnectOptions::new().filename(&db))
                .await
                .unwrap();
            sqlx::query("INSERT INTO missions VALUES ('m3', 'Port Kestrel north')")
                .execute(&pool)
                .await
                .unwrap();

            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.2", on(19, 0)).await;
            let BeforeUpdate::Saved { path, first: None, .. } = &outcome else { panic!("{outcome:?}") };
            let fresh = made(&downloads, 19, 0, "2.1.2");
            assert_eq!(path, &fresh);
            assert_eq!(
                startup_note(&outcome).unwrap(),
                format!("A copy of the database as it was before this update was saved as {}.", fresh.display())
            );
            // The fix keeps 2 and fails at 3, and is started again.
            migrate(&dir, &pool, &[1, 2]).await;
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.2", on(19, 1)).await;
            let BeforeUpdate::Saved { first, .. } = &outcome else { panic!("{outcome:?}") };
            assert_eq!(first.as_ref(), Some(&fresh));
            pool.close().await;
            assert!(work(fresh).await, "the copy named lacks the work");
            assert!(!work(made(&downloads, 18, 30, "2.1.1")).await);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A first migration that fails changes nothing, so the previous version
    /// still opens the database and can be used meanwhile. The copy from before
    /// the update is the newest one made before any of it was applied: the one
    /// with that work in it.
    #[test]
    fn after_work_under_the_previous_version_the_copy_named_is_the_one_with_it() {
        let dir = scratch("worked");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            // v2.1.1 fails at 2, which changes nothing.
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.1", on(18, 30)).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { first: None, .. }), "{outcome:?}");
            // A week's work under the previous version.
            sqlx::query("INSERT INTO missions VALUES ('m3', 'Port Kestrel north')")
                .execute(&pool)
                .await
                .unwrap();
            // v2.1.2's first start: none of the update is in the database yet.
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.2", on(25, 0)).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { first: None, .. }), "{outcome:?}");
            // It keeps 2 and fails at 3, and is started again.
            migrate(&dir, &pool, &[1, 2]).await;
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.2", on(25, 1)).await;
            let BeforeUpdate::Saved { first, .. } = &outcome else { panic!("{outcome:?}") };
            assert_eq!(first.as_ref(), Some(&made(&downloads, 25, 0, "2.1.2")), "not the copy without the week");
            pool.close().await;
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The previous update started, and the database has been used since. Its
    /// copy is not the one from before this update, and naming it would send the
    /// operator back past everything recorded since. Nor is the first copy named
    /// when this update failed without changing anything: the newest is as good.
    #[test]
    fn a_copy_from_before_an_update_that_started_is_not_named_again() {
        let dir = scratch("started");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            copy_before_migrations(&db, Some(&downloads), &[1, 2], "2.1.0", on(1, 0)).await;
            migrate(&dir, &pool, &[1, 2]).await;
            for minute in 30..=31 {
                let outcome =
                    copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.1", on(18, minute)).await;
                let BeforeUpdate::Saved { path, first: None, .. } = &outcome else { panic!("{outcome:?}") };
                assert_eq!(
                    startup_note(&outcome).unwrap(),
                    format!("A copy of the database as it was before this update was saved as {}.", path.display())
                );
            }
            pool.close().await;
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What the app cannot tell. A version that kept part of its migrations at
    /// its one start, followed by another version, looks the same in the
    /// database and in Downloads as a version that applied them all, started,
    /// and was used. So the newer copy is named, which never predates work done
    /// since; but the older version's copy is still kept, through every retry.
    /// The newest three were kept, and the newer version's third start deleted it.
    #[test]
    fn a_version_that_failed_once_keeps_its_copy_through_the_next_versions_retries() {
        let dir = scratch("once");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        let before = made(&downloads, 18, 30, "2.1.1");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.1", on(18, 30)).await;
            migrate(&dir, &pool, &[1, 2]).await;
            for minute in 0..=4 {
                let outcome =
                    copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.2", on(19, minute)).await;
                assert!(matches!(outcome, BeforeUpdate::Saved { first: None, .. }), "{outcome:?}");
                assert!(before.is_file(), "deleted at 14:{minute:02}");
            }
            pool.close().await;
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The v2.1.2 review's finding 1. An update fails part-way, and the
    /// operator does what the restore steps say: puts back the copy its error
    /// named, goes back to the previous version and works on. Tried again, the
    /// update fails the same way, and its error names that start's own copy,
    /// the only one with the work in it and none of the update. The version
    /// after it cannot tell that start from one that succeeded, so it names its
    /// own copy, the limit above; and pruning kept each version's first copy
    /// only, so its first start deleted the one the last error named. That copy
    /// is now kept, as the docs say, until three newer versions have each made
    /// one.
    #[test]
    fn after_a_restore_and_a_retry_the_copy_the_last_error_named_is_kept() {
        let dir = scratch("retried");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        let restored = made(&downloads, 10, 0, "2.1.6");
        let retried = made(&downloads, 17, 0, "2.1.6");
        let fix = made(&downloads, 24, 0, "2.1.7");
        let next = [made(&downloads, 25, 0, "2.1.8"), made(&downloads, 26, 0, "2.1.9")];
        let worked = |path: PathBuf| async move {
            let mut conn = open(&path).await;
            let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM missions WHERE id = 'm3'")
                .fetch_one(&mut conn)
                .await
                .unwrap();
            conn.close().await.unwrap();
            n == 1
        };
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            // v2.1.6 brings 2 and 3: 2 is kept and 3 fails. Its error names its copy.
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.6", on(10, 0)).await;
            let BeforeUpdate::Saved { path, first: None, .. } = &outcome else { panic!("{outcome:?}") };
            assert_eq!(path, &restored);
            migrate(&dir, &pool, &[1, 2]).await;
            pool.close().await;
            // The restore steps: the database moved aside and that copy put in its
            // place. The previous version makes no copy, and a week's work follows.
            for name in ["ewac.db", "ewac.db-wal", "ewac.db-shm"] {
                let _ = std::fs::remove_file(dir.join(name));
            }
            std::fs::copy(&restored, &db).unwrap();
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(SqliteConnectOptions::new().filename(&db))
                .await
                .unwrap();
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1], "2.1.5", on(10, 30)).await;
            assert!(matches!(outcome, BeforeUpdate::NotNeeded), "{outcome:?}");
            sqlx::query("INSERT INTO missions VALUES ('m3', 'Port Kestrel north')")
                .execute(&pool)
                .await
                .unwrap();
            // v2.1.6 a week later fails the same way. Its error names its own
            // copy, which holds the week.
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.6", on(17, 0)).await;
            let BeforeUpdate::Saved { path, first: None, .. } = &outcome else { panic!("{outcome:?}") };
            assert_eq!(path, &retried);
            migrate(&dir, &pool, &[1, 2]).await;
            // v2.1.7, which fails at 3 too, names its own copy: the limit.
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.7", on(24, 0)).await;
            let BeforeUpdate::Saved { path, first: None, .. } = &outcome else { panic!("{outcome:?}") };
            assert_eq!(path, &fix);
            assert_eq!(
                names(&downloads),
                listing(&[&restored, &retried, &fix]),
                "v2.1.7's first start deleted the copy v2.1.6's last error named"
            );
            // That copy is the one to go back to v2.1.5 with: the week, and none
            // of the update. The one restored lacks the week; v2.1.7's holds 2.
            assert!(worked(retried.clone()).await, "the copy kept lacks the week");
            assert!(!tables(&retried).await.contains(&"step_2".to_string()));
            assert!(!worked(restored.clone()).await);
            assert!(tables(&fix).await.contains(&"step_2".to_string()));
            // v2.1.8 fixes 3 and starts, and v2.1.9 brings 4. v2.1.6's copies are
            // kept until three newer versions have each made one.
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.8", on(25, 0)).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { first: None, .. }), "{outcome:?}");
            migrate(&dir, &pool, &[1, 2, 3]).await;
            assert_eq!(names(&downloads), listing(&[&restored, &retried, &fix, &next[0]]));
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3, 4], "2.1.9", on(26, 0)).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { first: None, .. }), "{outcome:?}");
            pool.close().await;
        });
        assert_eq!(names(&downloads), listing(&[&fix, &next[0], &next[1]]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The v2.1.3 review's finding 1. The same history as above, until the
    /// version that fixes it fails as well; then the operator installs the
    /// update that failed again, and it fails once more. Its error names its
    /// own copy, which holds 2, the limit. The copy the retry's error named,
    /// the only one with the week in it and none of the update, was neither
    /// that version's first copy nor its newest, so this start deleted it after
    /// only one newer version had made a copy. It is the copy the walk back
    /// from this start stops at, and is kept; since v2.1.5 it is kept for what it
    /// alone holds too, and goes with its version, once three others have made
    /// one since that version last did.
    #[test]
    fn going_back_to_the_update_that_failed_keeps_the_copy_its_error_named() {
        let dir = scratch("returned");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        let restored = made(&downloads, 10, 0, "2.1.6");
        let retried = made(&downloads, 17, 0, "2.1.6");
        let fix = made(&downloads, 24, 0, "2.1.7");
        let again = made(&downloads, 25, 0, "2.1.6");
        let next = [
            made(&downloads, 26, 0, "2.1.8"),
            made(&downloads, 27, 0, "2.1.9"),
            made(&downloads, 28, 0, "2.1.10"),
        ];
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            // v2.1.6 brings 2 and 3: 2 is kept and 3 fails. Its copy is put back
            // and a week's work follows under v2.1.5, which makes no copy.
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.6", on(10, 0)).await;
            let BeforeUpdate::Saved { path, first: None, .. } = &outcome else { panic!("{outcome:?}") };
            assert_eq!(path, &restored);
            migrate(&dir, &pool, &[1, 2]).await;
            pool.close().await;
            for name in ["ewac.db", "ewac.db-wal", "ewac.db-shm"] {
                let _ = std::fs::remove_file(dir.join(name));
            }
            std::fs::copy(&restored, &db).unwrap();
            let pool = SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(SqliteConnectOptions::new().filename(&db))
                .await
                .unwrap();
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1], "2.1.5", on(10, 30)).await;
            assert!(matches!(outcome, BeforeUpdate::NotNeeded), "{outcome:?}");
            sqlx::query("INSERT INTO missions VALUES ('m3', 'Port Kestrel north')")
                .execute(&pool)
                .await
                .unwrap();
            // v2.1.6 a week later fails the same way, and v2.1.7 fails at 3 too.
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.6", on(17, 0)).await;
            let BeforeUpdate::Saved { path, first: None, .. } = &outcome else { panic!("{outcome:?}") };
            assert_eq!(path, &retried);
            migrate(&dir, &pool, &[1, 2]).await;
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.7", on(24, 0)).await;
            let BeforeUpdate::Saved { path, first: None, .. } = &outcome else { panic!("{outcome:?}") };
            assert_eq!(path, &fix);
            // Back to v2.1.6, which fails at 3 again and names its own copy.
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.6", on(25, 0)).await;
            let BeforeUpdate::Saved { path, first: None, .. } = &outcome else { panic!("{outcome:?}") };
            assert_eq!(path, &again);
            assert_eq!(
                names(&downloads),
                listing(&[&restored, &retried, &fix, &again]),
                "going back to v2.1.6 deleted the copy its retry's error named"
            );
            let mut conn = open(&retried).await;
            let week: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM missions WHERE id = 'm3'")
                .fetch_one(&mut conn)
                .await
                .unwrap();
            conn.close().await.unwrap();
            assert_eq!(week, 1, "the copy kept lacks the week");
            assert!(!tables(&retried).await.contains(&"step_2".to_string()));
            for holds_2 in [&fix, &again] {
                assert!(tables(holds_2).await.contains(&"step_2".to_string()));
            }
            // v2.1.8 fixes 3 and starts, v2.1.9 brings 4 and v2.1.10 brings 5:
            // the copy goes with v2.1.6's others. Two versions have made one
            // since v2.1.6 last did, and v2.1.7 before it, when v2.1.9 has.
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.8", on(26, 0)).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { first: None, .. }), "{outcome:?}");
            migrate(&dir, &pool, &[1, 2, 3]).await;
            assert_eq!(names(&downloads), listing(&[&restored, &retried, &fix, &again, &next[0]]));
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3, 4], "2.1.9", on(27, 0)).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { first: None, .. }), "{outcome:?}");
            migrate(&dir, &pool, &[1, 2, 3, 4]).await;
            assert_eq!(names(&downloads), listing(&[&restored, &retried, &again, &next[0], &next[1]]));
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3, 4, 5], "2.1.10", on(28, 0)).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { first: None, .. }), "{outcome:?}");
            pool.close().await;
        });
        assert_eq!(names(&downloads), listing(&[&next[0], &next[1], &next[2]]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `db` replaced by `copy`, as the restore steps say.
    fn put_back(dir: &Path, copy: &Path) {
        for name in ["ewac.db", "ewac.db-wal", "ewac.db-shm"] {
            let _ = std::fs::remove_file(dir.join(name));
        }
        std::fs::copy(copy, dir.join("ewac.db")).unwrap();
    }

    async fn open_pool(path: &Path) -> SqlitePool {
        SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(SqliteConnectOptions::new().filename(path))
            .await
            .unwrap()
    }

    /// Work under the previous version, which makes no copy: a mission and a
    /// reading in it. `migrated` is what an update then applied before it failed.
    async fn work_then(dir: &Path, mission: Option<&str>, migrated: &[i64]) {
        let pool = open_pool(&dir.join("ewac.db")).await;
        if let Some(id) = mission {
            for sql in [
                "INSERT INTO missions VALUES (?, 'Port Kestrel north')",
                "INSERT INTO scan_logs (mission_id, rssi) VALUES (?, -61)",
            ] {
                sqlx::query(sql).bind(id).execute(&pool).await.unwrap();
            }
        }
        if !migrated.is_empty() {
            migrate(dir, &pool, migrated).await;
        }
        pool.close().await;
    }

    /// The v2.1.4 review's finding 4. An update fails, its copy is put back and
    /// a week's work follows; the update fails again, and its copy is the only
    /// one with the week. The operator puts back the older of the two copies,
    /// both named for the same version. That start made a third, so the one with
    /// the week was neither the first nor the newest, and was deleted. It is
    /// kept through every retry, until it is put back and used, or three other
    /// versions have made a copy.
    #[test]
    fn putting_the_older_copy_back_by_mistake_does_not_delete_the_newer_one() {
        // Nothing of the update applied before it failed, then part of it.
        for (case, partly) in [("mistake", vec![]), ("mistake-partly", vec![1, 2])] {
            let dir = scratch(case);
            let downloads = dir.join("Downloads");
            let db = dir.join("ewac.db");
            let at = |day, minute| made(&downloads, day, minute, "2.1.6");
            let start = |day, minute| {
                let (db, downloads) = (db.clone(), downloads.clone());
                async move {
                    let outcome =
                        copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.6", on(day, minute)).await;
                    assert!(matches!(outcome, BeforeUpdate::Saved { .. }), "{outcome:?}");
                }
            };
            tauri::async_runtime::block_on(async {
                let pool = source(&dir).await;
                migrate(&dir, &pool, &[1]).await;
                pool.close().await;
                start(10, 0).await;
                work_then(&dir, None, &partly).await;
                put_back(&dir, &at(10, 0));
                work_then(&dir, Some("m3"), &[]).await;
                start(17, 0).await;
                work_then(&dir, None, &partly).await;
                // The mistake, with the update still the version installed.
                put_back(&dir, &at(10, 0));
                start(17, 15).await;
                work_then(&dir, None, &partly).await;
                assert_eq!(names(&downloads), listing(&[&at(10, 0), &at(17, 0), &at(17, 15)]), "{case}");
                // Retried twice more, each with a newer copy of its own. The
                // copies those leave behind hold nothing more, and go.
                // Once part of the update is applied, the one it was before is
                // the one the error names.
                start(17, 16).await;
                start(17, 17).await;
                let (first, week, named, newest) = (at(10, 0), at(17, 0), at(17, 15), at(17, 17));
                let mut kept = vec![&first, &week, &newest];
                if !partly.is_empty() {
                    kept.push(&named);
                }
                assert_eq!(names(&downloads), listing(&kept), "{case}");
                assert!(has_the_work_of(&at(17, 0), &at(10, 0)).await);
                assert!(!has_the_work_of(&at(17, 17), &at(17, 0)).await);
                // The right one, and another week. The next copy has both.
                put_back(&dir, &at(17, 0));
                work_then(&dir, Some("m4"), &[]).await;
                start(24, 0).await;
                assert_eq!(names(&downloads), listing(&[&at(10, 0), &at(24, 0)]), "{case}");
            });
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The same mistake over and over, with work after each: the copies kept for
    /// what they alone hold are two at most, and they go with their version.
    #[test]
    fn the_copies_kept_for_what_they_alone_hold_are_two_at_most() {
        let dir = scratch("mistakes");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        let at = |minute| made(&downloads, 10, minute, "2.1.6");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            pool.close().await;
            for i in 0..6 {
                if i > 0 {
                    put_back(&dir, &at(0));
                    work_then(&dir, Some(&format!("week-{i}")), &[]).await;
                }
                let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2], "2.1.6", on(10, i)).await;
                assert!(matches!(outcome, BeforeUpdate::Saved { .. }), "{outcome:?}");
            }
            // The first, the newest, and the two newest between them.
            let kept = [at(0), at(3), at(4), at(5)];
            assert_eq!(names(&downloads), listing(&[&kept[0], &kept[1], &kept[2], &kept[3]]));
            // Kept until three other versions have each made one.
            for (i, version) in ["2.1.7", "2.1.8", "2.1.9"].into_iter().enumerate() {
                assert!(kept.iter().all(|c| c.exists()), "{:?} before v{version}", names(&downloads));
                let upto: Vec<i64> = (1..=2 + i as i64).collect();
                let outcome = copy_before_migrations(&db, Some(&downloads), &upto, version, on(11 + i as u16, 0)).await;
                assert!(matches!(outcome, BeforeUpdate::Saved { .. }), "{outcome:?}");
                work_then(&dir, None, &upto).await;
            }
        });
        let left = [made(&downloads, 11, 0, "2.1.7"), made(&downloads, 12, 0, "2.1.8"), made(&downloads, 13, 0, "2.1.9")];
        assert_eq!(names(&downloads), listing(&[&left[0], &left[1], &left[2]]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The update rewrites the last reading before it fails, so a retry's copy
    /// no longer matches the one before it. It holds nothing of its own, and took
    /// the place of the only copy with the first week (review of the v2.1.5
    /// candidate).
    #[test]
    fn a_retry_of_an_update_that_rewrote_a_row_does_not_cost_an_earlier_week() {
        let dir = scratch("rewritten");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        let at = |minute| made(&downloads, 10, minute, "2.1.6");
        let start = |minute| {
            let (db, downloads) = (db.clone(), downloads.clone());
            async move {
                let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.6", on(10, minute)).await;
                assert!(matches!(outcome, BeforeUpdate::Saved { .. }), "{outcome:?}");
            }
        };
        let partly = || async {
            work_then(&dir, None, &[1, 2]).await;
            let pool = open_pool(&db).await;
            sqlx::query("UPDATE scan_logs SET rssi = rssi - 1 WHERE id = (SELECT MAX(id) FROM scan_logs)")
                .execute(&pool)
                .await
                .unwrap();
            pool.close().await;
        };
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            pool.close().await;
            start(0).await;
            partly().await;
            for (minute, week) in [(1, "week-a"), (2, "week-b")] {
                put_back(&dir, &at(0));
                work_then(&dir, Some(week), &[]).await;
                start(minute).await;
                partly().await;
            }
            // The retry, and the first copy put back once more.
            start(3).await;
            assert!(!has_the_work_of(&at(3), &at(2)).await);
            put_back(&dir, &at(0));
            start(4).await;
        });
        assert_eq!(names(&downloads), listing(&[&at(0), &at(1), &at(2), &at(4)]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A copy another program holds for a moment is kept, as one only in the
    /// cloud is: it was read as holding nothing, and deleted if the program let
    /// go before the delete. One that is not a database holds nothing.
    #[cfg(windows)]
    #[test]
    fn a_copy_another_program_holds_is_not_taken_for_an_empty_one() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = scratch("held");
        let downloads = dir.join("Downloads");
        let at = |minute| made(&downloads, 10, minute, "2.1.6");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            pool.close().await;
            std::fs::create_dir_all(&downloads).unwrap();
            for minute in [0, 1, 3] {
                std::fs::copy(dir.join("ewac.db"), at(minute)).unwrap();
            }
            std::fs::write(at(2), "survey notes ".repeat(100)).unwrap();
            let found = before_update_copies(&downloads);
            let between = || found.iter().filter(|f| f.path == at(1) || f.path == at(2)).collect::<Vec<_>>();
            let (first, newest) = (at(0), at(3));
            let kept = [first.as_path(), newest.as_path()];
            // Free, it holds nothing the first does not.
            assert!(copies_of_their_own(between(), &kept).await.is_empty());
            let held = std::fs::OpenOptions::new().read(true).share_mode(0).open(at(1)).unwrap();
            assert_eq!(copies_of_their_own(between(), &kept).await, [at(1).as_path()]);
            drop(held);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two histories of one database number their readings alike, so a copy with
    /// more of them does not have the other's work for that.
    #[test]
    fn a_copy_has_the_work_of_another_only_when_it_came_after_it() {
        let dir = scratch("lineage");
        let copy = |name: &str| dir.join(format!("{name}.db"));
        tauri::async_runtime::block_on(async {
            source(&dir).await.close().await;
            let keep = |name: &'static str| {
                let (from, to) = (dir.join("ewac.db"), dir.join(format!("{name}.db")));
                async move {
                    let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&from))
                        .await
                        .unwrap();
                    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(&mut conn).await.unwrap();
                    conn.close().await.unwrap();
                    std::fs::copy(&from, &to).unwrap();
                }
            };
            keep("base").await;
            work_then(&dir, Some("m3"), &[1]).await;
            keep("week").await;
            work_then(&dir, Some("m4"), &[1, 2]).await;
            keep("later").await;
            put_back(&dir, &copy("base"));
            for id in ["n1", "n2", "n3"] {
                work_then(&dir, Some(id), &[]).await;
            }
            keep("other").await;
            for (newer, older, want) in [
                ("base", "base", true),
                ("week", "base", true),
                ("later", "week", true),
                ("later", "base", true),
                ("other", "base", true),
                ("base", "week", false),
                ("week", "later", false),
                ("other", "week", false),
                ("later", "other", false),
            ] {
                assert_eq!(has_the_work_of(&copy(newer), &copy(older)).await, want, "{newer} against {older}");
            }
            // The same after VACUUM INTO, which writes every copy.
            let pool = open_pool(&copy("later")).await;
            let vacuumed = back_up(&pool, &dir.join("Downloads"), WHEN).await.unwrap();
            pool.close().await;
            assert!(has_the_work_of(&vacuumed.path, &copy("week")).await);
            assert!(has_the_work_of(&copy("later"), &vacuumed.path).await);
            // What is not a database has nothing, and nothing has its work.
            std::fs::write(copy("notes"), "survey notes").unwrap();
            assert!(!has_the_work_of(&copy("notes"), &copy("base")).await);
            assert!(!has_the_work_of(&copy("base"), &copy("notes")).await);
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The extra copies a failed update kept go as later updates start, so
    /// Downloads does not collect one per release.
    #[test]
    fn the_copies_a_failed_update_kept_go_as_later_updates_start() {
        let dir = scratch("drained");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            for minute in 30..=32 {
                copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.1", on(18, minute)).await;
                migrate(&dir, &pool, &[1, 2]).await;
            }
            // The fix starts.
            copy_before_migrations(&db, Some(&downloads), &[1, 2, 3], "2.1.2", on(19, 0)).await;
            migrate(&dir, &pool, &[1, 2, 3]).await;
            assert_eq!(names(&downloads).len(), 3, "{:?}", names(&downloads));
            // Three more updates, each starting.
            for (i, version) in ["2.1.3", "2.1.4", "2.1.5"].into_iter().enumerate() {
                let upto: Vec<i64> = (1..=4 + i as i64).collect();
                let outcome =
                    copy_before_migrations(&db, Some(&downloads), &upto, version, on(20 + i as u16, 0)).await;
                assert!(matches!(outcome, BeforeUpdate::Saved { first: None, .. }), "{outcome:?}");
                migrate(&dir, &pool, &upto).await;
            }
            pool.close().await;
        });
        let mut want: Vec<String> = [(20, "2.1.3"), (21, "2.1.4"), (22, "2.1.5")]
            .iter()
            .map(|&(d, v)| made(&downloads, d, 0, v).file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        want.sort();
        assert_eq!(names(&downloads), want);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A copy only in the cloud is not opened: reading it would download it
    /// first, with no window to say why the start is slow. Here the update
    /// changed nothing, so reading it would have named this start's copy; unread,
    /// it is named by its name alone, as the first copy of this version.
    #[cfg(windows)]
    #[test]
    fn a_copy_only_in_the_cloud_is_not_read() {
        use windows::core::HSTRING;
        use windows::Win32::Storage::FileSystem::{
            GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_OFFLINE, FILE_FLAGS_AND_ATTRIBUTES,
        };
        let dir = scratch("cloud");
        let downloads = dir.join("Downloads");
        let db = dir.join("ewac.db");
        let first = made(&downloads, 18, 30, "2.1.1");
        let set = |attributes: u32| {
            // SAFETY: a NUL-terminated wide string that outlives the call.
            unsafe { SetFileAttributesW(&HSTRING::from(first.as_path()), FILE_FLAGS_AND_ATTRIBUTES(attributes)) }
                .unwrap()
        };
        tauri::async_runtime::block_on(async {
            let pool = source(&dir).await;
            migrate(&dir, &pool, &[1]).await;
            copy_before_migrations(&db, Some(&downloads), &[1, 2], "2.1.1", on(18, 30)).await;
            // SAFETY: as above.
            let attributes = unsafe { GetFileAttributesW(&HSTRING::from(first.as_path())) };
            set(attributes | FILE_ATTRIBUTE_OFFLINE.0);
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2], "2.1.1", on(18, 31)).await;
            set(attributes);
            let BeforeUpdate::Saved { first: named, .. } = &outcome else { panic!("{outcome:?}") };
            assert_eq!(named.as_ref(), Some(&first));
            // Read, it would not have been.
            let outcome = copy_before_migrations(&db, Some(&downloads), &[1, 2], "2.1.1", on(18, 32)).await;
            assert!(matches!(outcome, BeforeUpdate::Saved { first: None, .. }), "{outcome:?}");
            pool.close().await;
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// For naming the copy from before an update, a renamed one still counts,
    /// and so does one kept under its `.partial` name; never for deleting one.
    #[test]
    fn a_copy_is_read_loosely_for_naming_it() {
        let base = "LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.18";
        for (name, n) in [
            (format!("{base}.db"), 1),
            (format!("{base}-2.db"), 2),
            (format!("{base}-KEEP.db"), 1),
            (format!("{base}_keep.db"), 1),
            (format!("{base} - Copy.db"), 1),
            (format!("{base} (1).db"), 1),
            (format!("{base}.pre-incident.db"), 1),
            (format!("{base}-good-before-restore.db"), 1),
            (format!("{base}-2-KEEP.db"), 2),
            (format!("{base}.db.partial"), 1),
            (format!("{base}-3.db.partial"), 3),
            (format!("{base}-KEEP.db.partial"), 1),
        ] {
            assert_eq!(
                named_before_update(&name),
                Some(("2026-12-18-143005", "2.0.18", n)),
                "{name}"
            );
            if name != format!("{base}.db") && name != format!("{base}-2.db") {
                assert_eq!(before_update_copy(&name), None, "{name} would be pruned");
            }
        }
        for other in [
            format!("{base}.db.partial-journal"),
            format!("{base}.db.bak"),
            format!("KEEP-{base}.db"),
            "LOCKON-EWAC-backup-2026-12-18-143005.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-2.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-v2.0.18.1.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-v2..18.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-143005-before-vv2.0.18.db".to_string(),
            "lockon-ewac-backup-2026-12-18-143005-before-v2.0.18.db".to_string(),
            "LOCKON-EWAC-backup-2026-12-18-1430-before-v2.0.18.db".to_string(),
            "ewac.db".to_string(),
        ] {
            assert_eq!(named_before_update(&other), None, "{other}");
        }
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
