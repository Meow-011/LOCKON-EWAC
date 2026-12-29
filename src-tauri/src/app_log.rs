//! The app's own log: `lockon-ewac.log`, beside the engine's `ewac-engine.log`
//! in `%LOCALAPPDATA%\LOCKON-EWAC\logs`.
//!
//! The engine keeps a log (engine/logging_setup.py), and Settings loads it. The
//! host and the page kept none. This build has no console, so what they printed
//! went nowhere: an engine that would not start, a copy before an update that
//! failed, a database that would not open, or a page stopped by an error left
//! nothing to read afterwards. An engine that never started has nothing in its
//! own log either.
//!
//! What it records: the app's start, with its version, and its close; each
//! engine start, stop and exit, with the exit code and whether it was asked to
//! stop, and an engine that could not be started; what the copy before an update
//! did; a database that could not be opened or updated; a panic in the host, by
//! place. From the page, through one command ([`app_log`]): an error nothing
//! caught, by kind, name and message.
//!
//! What it never holds: an SSID, BSSID, MAC, IP address, host name, coordinate,
//! passphrase or password. The host writes fixed words and numbers: no path, no
//! error text from Windows or a library, and no panic message, which can carry
//! whatever the code that panicked held. A page error's message is masked here
//! ([`mask`]) whatever the page did first, and no more than [`PAGE_PER_MINUTE`]
//! a minute or [`PAGE_PER_RUN`] a run are written.
//!
//! Rotated by size as the engine's log is: 2 MB a file and three older files,
//! about 8 MB at most. Nothing to set. The uninstaller deletes it with the rest
//! of the folder when asked to; PURGE leaves it, as it leaves the engine's.

use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use tauri::plugin::{Builder as PluginBuilder, TauriPlugin};
use tauri::Runtime;

/// Beside the engine's `ewac-engine.log`.
const FILE_NAME: &str = "lockon-ewac.log";
/// The engine's limits (engine/logging_setup.py): 2 MB a file, three older.
const MAX_BYTES: u64 = 2 * 1024 * 1024;
const BACKUP_COUNT: u32 = 3;
/// A page error's message, at most, once masked.
const MESSAGE_CHARS: usize = 300;
/// How much of a page error's message is read at all.
const INPUT_CHARS: usize = 2000;
/// A longer error name, or one that is not a plain name, is written as `Error`.
const NAME_CHARS: usize = 40;
/// Page errors written, at most, in any minute and in one run of the app. A
/// page that throws on every frame would otherwise fill the log and rotate away
/// what came before it.
const PAGE_PER_MINUTE: usize = 10;
const PAGE_PER_RUN: u32 = 100;
const MINUTE: Duration = Duration::from_secs(60);

static LOG: OnceLock<Log> = OnceLock::new();
static STARTED: OnceLock<Instant> = OnceLock::new();
static PAGE: Mutex<PageLimit> = Mutex::new(PageLimit::new());

#[derive(Clone, Copy)]
enum Level {
    Info,
    Warning,
    Error,
}

impl Level {
    fn name(self) -> &'static str {
        match self {
            Level::Info => "INFO",
            Level::Warning => "WARNING",
            Level::Error => "ERROR",
        }
    }
}

/// One log file and its older copies, `.1` the newest of them.
struct Log {
    path: PathBuf,
    max_bytes: u64,
    backups: u32,
    /// One writer at a time, so a rotation is not interleaved with a line.
    lock: Mutex<()>,
}

impl Log {
    fn new(path: PathBuf, max_bytes: u64, backups: u32) -> Self {
        Self { path, max_bytes, backups, lock: Mutex::new(()) }
    }

    /// `lockon-ewac.log.n`
    fn older(&self, n: u32) -> PathBuf {
        let mut name = self.path.clone().into_os_string();
        name.push(format!(".{n}"));
        PathBuf::from(name)
    }

    /// Add one line. Never fails: a log that cannot be written is no reason for
    /// the app to stop, or to say so.
    fn append(&self, line: &str) {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.append_locked(line, true);
    }

    /// [`Log::append`] from the panic hook, which must not wait: the thread that
    /// panicked may be the one writing. Then the line is added without rotating.
    fn append_from_panic(&self, line: &str) {
        match self.lock.try_lock() {
            Ok(_guard) => self.append_locked(line, true),
            Err(TryLockError::Poisoned(poisoned)) => {
                let _guard = poisoned.into_inner();
                self.append_locked(line, true);
            }
            Err(TryLockError::WouldBlock) => self.append_locked(line, false),
        }
    }

    /// Rotate first when the line would take the file to `max_bytes`, as the
    /// engine's `RotatingFileHandler` does.
    fn append_locked(&self, line: &str, may_rotate: bool) {
        if let Some(folder) = self.path.parent() {
            let _ = fs::create_dir_all(folder);
        }
        let size = fs::metadata(&self.path).map_or(0, |m| m.len());
        if may_rotate && size > 0 && size + line.len() as u64 >= self.max_bytes {
            self.rotate();
        }
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&self.path) {
            let _ = file.write_all(line.as_bytes());
        }
    }

    /// `.2` becomes `.3`, `.1` becomes `.2`, the file becomes `.1`; the oldest
    /// goes.
    fn rotate(&self) {
        for n in (1..self.backups).rev() {
            let from = self.older(n);
            if from.exists() {
                let to = self.older(n + 1);
                let _ = fs::remove_file(&to);
                let _ = fs::rename(&from, &to);
            }
        }
        let first = self.older(1);
        let _ = fs::remove_file(&first);
        let _ = fs::rename(&self.path, &first);
    }
}

/// Find the log's folder and record panics. Called first in `run`; writes
/// nothing itself. Tests never call it, so they write no log.
pub fn init() {
    let _ = STARTED.set(Instant::now());
    if let Some(folder) = folder() {
        let _ = LOG.set(Log::new(folder.join(FILE_NAME), MAX_BYTES, BACKUP_COUNT));
    }
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let place = info.location().map(|at| (at.file(), at.line()));
        let thread = std::thread::current();
        let line = line(&timestamp(), Level::Error, "host", "panic", &panic_text(place, thread.name()));
        eprint!("{line}");
        if let Some(log) = LOG.get() {
            log.append_from_panic(&line);
        }
        previous(info);
    }));
}

/// `%LOCALAPPDATA%\LOCKON-EWAC\logs`, found as engine/logging_setup.py finds
/// it, so the two logs share a folder: the user's profile folder when
/// LOCALAPPDATA is not set.
#[cfg(windows)]
fn folder() -> Option<PathBuf> {
    let base = std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))?;
    Some(PathBuf::from(base).join("LOCKON-EWAC").join("logs"))
}

#[cfg(not(windows))]
fn folder() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local").join("share")))?;
    Some(base.join("LOCKON-EWAC").join("logs"))
}

/// Writes the app's start, with its version. Registered right after
/// single-instance, which ends a second copy of the app in its own setup: a
/// second start only brings the window forward, and writes nothing.
pub fn started<R: Runtime>() -> TauriPlugin<R> {
    PluginBuilder::new("app-log")
        .setup(|app, _api| {
            info("app", &format!("LOCKON EWAC {} started", app.package_info().version));
            Ok(())
        })
        .build()
}

/// Something the host did, in fixed words and numbers.
pub fn info(source: &str, text: &str) {
    record(Level::Info, "host", source, text);
}

/// Something that went wrong without stopping the app.
pub fn warning(source: &str, text: &str) {
    record(Level::Warning, "host", source, text);
}

/// Something that stopped what it was part of.
pub fn error(source: &str, text: &str) {
    record(Level::Error, "host", source, text);
}

fn record(level: Level, who: &str, source: &str, text: &str) {
    let line = line(&timestamp(), level, who, source, text);
    // `tauri dev` has a console; the built app has none.
    eprint!("{line}");
    if let Some(log) = LOG.get() {
        log.append(&line);
    }
}

/// The engine's layout, with who wrote it where the engine names its thread:
/// `2026-12-29T22:40:01 INFO     [host] engine: the engine started, process 4120`.
fn line(time: &str, level: Level, who: &str, source: &str, text: &str) -> String {
    format!("{time} {:<8} [{who}] {source}: {text}\n", level.name())
}

/// Local time to the second, as the engine writes it.
fn timestamp() -> String {
    match crate::backup::local_now() {
        Ok(t) => format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            t.year, t.month, t.day, t.hour, t.minute, t.second
        ),
        Err(_) => std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or_else(|_| String::from("0"), |d| d.as_secs().to_string()),
    }
}

/// Where the host panicked, and on which thread: the file's name and not its
/// path, which for a dependency names the user of the machine that built it.
/// Not the message.
fn panic_text(place: Option<(&str, u32)>, thread: Option<&str>) -> String {
    let thread = thread.filter(|t| plain_thread(t)).unwrap_or("unnamed");
    match place {
        Some((file, line)) => {
            let file = Path::new(file).file_name().and_then(|f| f.to_str()).unwrap_or("?");
            format!(
                "the host panicked on thread {thread}, at {file} line {line}; the message is not recorded"
            )
        }
        None => format!("the host panicked on thread {thread}; the message is not recorded"),
    }
}

/// A thread's name as the code that started it chose it: letters, digits,
/// spaces, `.`, `_` and `-`.
fn plain_thread(name: &str) -> bool {
    !name.is_empty()
        && name.chars().count() <= NAME_CHARS
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-'))
}

/// An error the page did not catch, by name and message: nothing else of it,
/// and none of the page's state. `kind` is `error` (thrown), `rejection` (a
/// promise nothing awaited) or `boundary` (caught by an error boundary, which
/// drew its fault screen instead). The message is masked here whatever the page
/// did first. A record over the limit is not written, and that is no error: the
/// page has nothing to do about it.
#[tauri::command(async)]
pub fn app_log(kind: String, name: String, message: String) -> Result<(), String> {
    let kind = page_kind(&kind).ok_or_else(|| "kind must be error, rejection or boundary".to_string())?;
    let now = STARTED.get().map_or(Duration::ZERO, Instant::elapsed);
    let Some(admitted) = PAGE.lock().unwrap_or_else(PoisonError::into_inner).admit(now) else {
        return Ok(());
    };
    if admitted.refused > 0 {
        record(
            Level::Warning,
            "host",
            "page",
            &format!(
                "{} page errors were not recorded: no more than {PAGE_PER_MINUTE} a minute are",
                admitted.refused
            ),
        );
    }
    record(Level::Error, "page", kind, &page_text(&name, &message));
    if admitted.last {
        record(
            Level::Warning,
            "host",
            "page",
            &format!("{PAGE_PER_RUN} page errors recorded, the most one run records; later ones are not"),
        );
    }
    Ok(())
}

fn page_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "error" => Some("error"),
        "rejection" => Some("rejection"),
        "boundary" => Some("boundary"),
        _ => None,
    }
}

/// How many page errors are written: [`PAGE_PER_MINUTE`] in any 60 seconds,
/// and [`PAGE_PER_RUN`] in all.
struct PageLimit {
    /// When those written in the last minute were, from the app's start.
    times: VecDeque<Duration>,
    written: u32,
    /// Refused since the last one written.
    refused: u32,
}

struct Admitted {
    /// How many were refused before this one, to say so.
    refused: u32,
    /// The last one this run writes.
    last: bool,
}

impl PageLimit {
    const fn new() -> Self {
        Self { times: VecDeque::new(), written: 0, refused: 0 }
    }

    fn admit(&mut self, now: Duration) -> Option<Admitted> {
        if self.written >= PAGE_PER_RUN {
            return None;
        }
        while self.times.front().is_some_and(|&t| now.saturating_sub(t) >= MINUTE) {
            self.times.pop_front();
        }
        if self.times.len() >= PAGE_PER_MINUTE {
            self.refused += 1;
            return None;
        }
        self.times.push_back(now);
        self.written += 1;
        Some(Admitted { refused: std::mem::take(&mut self.refused), last: self.written == PAGE_PER_RUN })
    }
}

/// `name: message`, as written: the name if it is a plain name of up to
/// [`NAME_CHARS`] characters, as `TypeError` is, else `Error`; the message
/// masked.
fn page_text(name: &str, message: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let name = if chars.len() <= NAME_CHARS && is_identifier(&chars) { name } else { "Error" };
    format!("{name}: {}", mask(message))
}

/// What a page error's message becomes before it is written. The rules of
/// `maskMessage` in src/lib/appLog.ts, and one list of cases tests both
/// (tests/app-log-cases.json):
///
/// - every control character and every kind of space becomes a space, so a
///   message is one line and cannot write a line of its own;
/// - only the first 2,000 characters are read, back to a space;
/// - the value after `passphrase`, `password`, `secret` or `key` and a `:` or
///   `=` is `<withheld>`, as the engine withholds it from a line it could not
///   read (engine/main.py);
/// - text in double quotes or backquotes becomes `…`, from the first quote to
///   the last: where a JSON parse error quotes what it could not parse, that is
///   a survey's data. Text in single quotes too, unless it is one character or
///   a name, as the property in `reading 'map'` is;
/// - a URL becomes `<url>`, a Windows path `<path>`, a MAC address `<mac>`, an
///   IPv4 or IPv6 address `<ip>`, and a number with four or more decimals, as a
///   coordinate has, `<num>`;
/// - then it is cut to 300 characters.
///
/// An SSID or a host name written plainly, outside quotes and URLs, is not
/// recognised; none of the errors the app throws itself writes one.
fn mask(message: &str) -> String {
    let s = bounded(message);
    let s = withhold_secrets(&s);
    let s = hide_quoted(&s);
    let s = hide_urls(&s);
    let s = hide_paths(&s);
    let s = hide_macs(&s);
    let s = hide_ipv6(&s);
    let s = hide_numbers(&s);
    cut(s, MESSAGE_CHARS)
}

fn space_like(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00A0}'
                | '\u{1680}'
                | '\u{2000}'..='\u{200A}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202F}'
                | '\u{205F}'
                | '\u{3000}'
                | '\u{FEFF}'
        )
}

/// One line of at most [`INPUT_CHARS`] characters, cut back to a space so no
/// address is cut in half.
fn bounded(message: &str) -> Vec<char> {
    let mut s: Vec<char> = message.chars().map(|c| if space_like(c) { ' ' } else { c }).collect();
    if s.len() > INPUT_CHARS {
        let next_is_space = s[INPUT_CHARS] == ' ';
        s.truncate(INPUT_CHARS);
        if !next_is_space {
            if let Some(space) = s.iter().rposition(|&c| c == ' ') {
                s.truncate(space);
            }
        }
    }
    s
}

fn is_identifier(s: &[char]) -> bool {
    s.first().is_some_and(|&c| c.is_ascii_alphabetic() || c == '_' || c == '$')
        && s.iter().all(|&c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

const SECRET_WORDS: [&str; 4] = ["passphrase", "password", "secret", "key"];
const WITHHELD: &str = "<withheld>";

fn withhold_secrets(s: &[char]) -> Vec<char> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if let Some((start, end)) = secret_at(s, i) {
            out.extend_from_slice(&s[i..start]);
            match s[start] {
                quote @ ('"' | '\'') => {
                    out.push(quote);
                    out.extend(WITHHELD.chars());
                    out.push(quote);
                }
                _ => out.extend(WITHHELD.chars()),
            }
            i = end;
        } else {
            out.push(s[i]);
            i += 1;
        }
    }
    out
}

/// At `i`, a secret's name, a quote or none, spaces, `:` or `=`, spaces and a
/// value: where the value starts and ends.
fn secret_at(s: &[char], i: usize) -> Option<(usize, usize)> {
    let word = SECRET_WORDS.iter().find(|w| {
        w.chars().enumerate().all(|(k, wc)| s.get(i + k).is_some_and(|c| c.to_ascii_lowercase() == wc))
    })?;
    let mut j = i + word.len();
    if matches!(s.get(j), Some('"' | '\'')) {
        j += 1;
    }
    while s.get(j) == Some(&' ') {
        j += 1;
    }
    if !matches!(s.get(j), Some(':' | '=')) {
        return None;
    }
    j += 1;
    while s.get(j) == Some(&' ') {
        j += 1;
    }
    let start = j;
    match s.get(start)? {
        '"' => {
            let mut k = start + 1;
            while k < s.len() {
                match s[k] {
                    // An escape takes the character after it; a backslash
                    // with none after it ends the value before it.
                    '\\' if k + 1 < s.len() => k += 2,
                    '\\' => return Some((start, k)),
                    '"' => return Some((start, k + 1)),
                    _ => k += 1,
                }
            }
            Some((start, s.len()))
        }
        '\'' => {
            let end = s[start + 1..].iter().position(|&c| c == '\'').map_or(s.len(), |p| start + p + 2);
            Some((start, end))
        }
        _ => {
            let end = s[start..]
                .iter()
                .position(|&c| matches!(c, ' ' | ',' | ';' | '&' | ')' | ']' | '}' | '"' | '\''))
                .map_or(s.len(), |p| start + p);
            (end > start).then_some((start, end))
        }
    }
}

fn hide_quoted(s: &[char]) -> Vec<char> {
    let s = hide_between(s, '"');
    let s = hide_between(&s, '`');
    hide_single_quoted(&s)
}

/// The text from the first `quote` to the last becomes `…`; after a lone one,
/// the rest of the message.
fn hide_between(s: &[char], quote: char) -> Vec<char> {
    let Some(first) = s.iter().position(|&c| c == quote) else {
        return s.to_vec();
    };
    let last = s.iter().rposition(|&c| c == quote).unwrap_or(first);
    let inner_end = if last > first { last } else { s.len() };
    if inner_end == first + 1 {
        return s.to_vec();
    }
    let mut out = s[..=first].to_vec();
    out.push('…');
    out.extend_from_slice(&s[inner_end..]);
    out
}

/// Text in single quotes becomes `…` unless it is one character or a name. A
/// quote with a letter or digit before it opens nothing, and one with a letter
/// or digit after it closes nothing: they are apostrophes.
fn hide_single_quoted(s: &[char]) -> Vec<char> {
    let alnum = |c: Option<&char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == '\'' && !alnum(i.checked_sub(1).and_then(|p| s.get(p))) {
            if let Some(k) = (i + 1..s.len()).find(|&k| s[k] == '\'' && !alnum(s.get(k + 1))) {
                let inner = &s[i + 1..k];
                out.push('\'');
                if inner.len() <= 1 || (inner.len() <= NAME_CHARS && is_identifier(inner)) {
                    out.extend_from_slice(inner);
                } else {
                    out.push('…');
                }
                out.push('\'');
                i = k + 1;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

/// `scheme://` and everything up to the next space.
fn hide_urls(s: &[char]) -> Vec<char> {
    let scheme_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-');
    let mut out = Vec::with_capacity(s.len());
    let mut copied = 0;
    let mut k = 0;
    while k + 3 <= s.len() {
        if s[k..k + 3] == [':', '/', '/'] {
            let mut start = k;
            while start > copied && scheme_char(s[start - 1]) {
                start -= 1;
            }
            // A scheme starts with a letter.
            while start < k && !s[start].is_ascii_alphabetic() {
                start += 1;
            }
            if start < k {
                let mut end = k + 3;
                while end < s.len() && s[end] != ' ' {
                    end += 1;
                }
                out.extend_from_slice(&s[copied..start]);
                out.extend("<url>".chars());
                copied = end;
                k = end;
                continue;
            }
        }
        k += 1;
    }
    out.extend_from_slice(&s[copied..]);
    out
}

/// `C:\…`, `C:/…` or `\\server\…` up to a space, and each word after a space
/// that holds a separator: a folder name with a space in it.
fn hide_paths(s: &[char]) -> Vec<char> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if !path_starts(s, i) {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let mut end = i;
        while end < s.len() && s[end] != ' ' {
            end += 1;
        }
        while end < s.len() {
            let mut next = end + 1;
            while next < s.len() && s[next] != ' ' {
                next += 1;
            }
            if !s[end + 1..next].iter().any(|&c| c == '\\' || c == '/') {
                break;
            }
            end = next;
        }
        out.extend("<path>".chars());
        i = end;
    }
    out
}

fn path_starts(s: &[char], i: usize) -> bool {
    let before = i.checked_sub(1).map(|p| s[p]);
    let drive = s[i].is_ascii_alphabetic()
        && s.get(i + 1) == Some(&':')
        && matches!(s.get(i + 2), Some('\\' | '/'))
        && !before.is_some_and(|c| c.is_ascii_alphanumeric());
    let unc = s[i] == '\\'
        && s.get(i + 1) == Some(&'\\')
        && s.get(i + 2).is_some_and(|&c| c != ' ' && c != '\\')
        && before != Some('\\');
    drive || unc
}

/// Six pairs of hex digits joined by `:` or by `-`, or three fours joined by
/// `.`, with no hex digit on either side.
fn hide_macs(s: &[char]) -> Vec<char> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let before = i.checked_sub(1).map(|p| s[p]);
        if !before.is_some_and(|c| c.is_ascii_hexdigit()) {
            if let Some(len) = mac_at(s, i, before) {
                out.extend("<mac>".chars());
                i += len;
                continue;
            }
        }
        out.push(s[i]);
        i += 1;
    }
    out
}

fn mac_at(s: &[char], i: usize, before: Option<char>) -> Option<usize> {
    let hex = |k: usize| s.get(k).is_some_and(|c| c.is_ascii_hexdigit());
    for sep in [':', '-'] {
        let pairs = (0..6).all(|g| {
            let at = i + g * 3;
            hex(at) && hex(at + 1) && (g == 5 || s.get(at + 2) == Some(&sep))
        });
        if pairs && !hex(i + 17) {
            return Some(17);
        }
    }
    let fours = (0..3).all(|g| {
        let at = i + g * 5;
        (0..4).all(|d| hex(at + d)) && (g == 2 || s.get(at + 4) == Some(&'.'))
    });
    (fours && before != Some('.') && !hex(i + 14)).then_some(14)
}

/// A run of hex digits, colons and dots with `::` in it or seven colons, and no
/// letter or `_` on either side: not `std::io`, nor a time.
fn hide_ipv6(s: &[char]) -> Vec<char> {
    let in_run = |c: char| c.is_ascii_hexdigit() || c == ':' || c == '.';
    let word = |c: Option<&char>| c.is_some_and(|&c| c.is_ascii_alphanumeric() || c == '_');
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if !in_run(s[i]) {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let mut end = i;
        while end < s.len() && in_run(s[end]) {
            end += 1;
        }
        let run = &s[i..end];
        let colons = run.iter().filter(|&&c| c == ':').count();
        let double = run.windows(2).any(|w| w == [':', ':']);
        let before = i.checked_sub(1).and_then(|p| s.get(p));
        if colons >= 2 && (double || colons >= 7) && !word(before) && !word(s.get(end)) {
            out.extend("<ip>".chars());
        } else {
            out.extend_from_slice(run);
        }
        i = end;
    }
    out
}

/// In each run of digits and dots, dots at either end aside: four or more
/// groups of one to three digits are an IPv4 address, `<ip>`; two groups, the
/// second of four digits or more, a coordinate or as precise, `<num>`.
fn hide_numbers(s: &[char]) -> Vec<char> {
    let in_run = |c: char| c.is_ascii_digit() || c == '.';
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if !in_run(s[i]) {
            out.push(s[i]);
            i += 1;
            continue;
        }
        let mut end = i;
        while end < s.len() && in_run(s[end]) {
            end += 1;
        }
        let mut a = i;
        while a < end && s[a] == '.' {
            a += 1;
        }
        let mut b = end;
        while b > a && s[b - 1] == '.' {
            b -= 1;
        }
        let groups: Vec<&[char]> = s[a..b].split(|&c| c == '.').collect();
        let ip = groups.len() >= 4 && groups.iter().all(|g| (1..=3).contains(&g.len()));
        let decimal = groups.len() == 2 && !groups[0].is_empty() && groups[1].len() >= 4;
        out.extend_from_slice(&s[i..a]);
        if ip {
            out.extend("<ip>".chars());
        } else if decimal {
            out.extend("<num>".chars());
        } else {
            out.extend_from_slice(&s[a..b]);
        }
        out.extend_from_slice(&s[b..end]);
        i = end;
    }
    out
}

fn cut(s: Vec<char>, max: usize) -> String {
    if s.len() <= max {
        return s.into_iter().collect();
    }
    let mut text: String = s[..max - 1].iter().collect();
    text.push('…');
    text
}

#[cfg(test)]
mod tests {
    use super::{line, mask, page_kind, page_text, panic_text, Level, Log, PageLimit, MINUTE};
    use std::path::PathBuf;
    use std::time::Duration;

    /// A folder of the test's own in the temp folder, emptied first.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lockon-app-log-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn size(path: &PathBuf) -> u64 {
        std::fs::metadata(path).map_or(0, |m| m.len())
    }

    /// Rotated as engine/logging_setup.py's RotatingFileHandler rotates the
    /// engine's: a line that would take the file to the limit goes to a new
    /// file, the old ones move up one, and only three older files are kept.
    #[test]
    fn the_log_rotates_as_the_engines_does() {
        let dir = scratch("rotate");
        let path = dir.join("lockon-ewac.log");
        let log = Log::new(path.clone(), 1000, 3);
        // 100 lines of 50 bytes: 5,000 bytes through a log that keeps at most
        // four files of under 1,000.
        for n in 0..100 {
            log.append(&format!("{n:03} {}\n", "x".repeat(45)));
        }
        let files = [path.clone(), log.older(1), log.older(2), log.older(3)];
        for file in &files {
            assert!(file.exists(), "{} is missing", file.display());
            assert!(size(file) < 1000, "{} holds {} bytes", file.display(), size(file));
        }
        assert!(!log.older(4).exists(), "a fourth older file was kept");
        // The newest line is in the file itself, and the oldest have gone.
        let newest = std::fs::read_to_string(&path).unwrap();
        assert!(newest.ends_with(&format!("099 {}\n", "x".repeat(45))), "{newest}");
        let all: String = files.iter().map(|f| std::fs::read_to_string(f).unwrap()).collect();
        assert!(!all.contains("000 "), "the oldest line was kept");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The size cap: however much is written, the files together stay under
    /// four times the limit, which for the app's 2 MB is the engine's 8 MB.
    #[test]
    fn the_files_together_stay_under_four_times_the_limit() {
        let dir = scratch("cap");
        let path = dir.join("lockon-ewac.log");
        let log = Log::new(path.clone(), 4096, 3);
        let mut written = 0u64;
        for n in 0..2000 {
            let line = format!("{n:05} the engine exited by itself, code 1\n");
            written += line.len() as u64;
            log.append(&line);
        }
        let total: u64 = [path.clone(), log.older(1), log.older(2), log.older(3)].iter().map(size).sum();
        assert!(written > 4 * 4096, "the test wrote too little to fill the files");
        assert!(total < 4 * 4096, "{total} bytes kept");
        // Each older file was rotated within a line of the limit.
        assert!(total > 3 * (4096 - 64), "only {total} bytes kept: rotation threw away too much");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A line that would take the file exactly to the limit starts a new file,
    /// as `stream.tell() + len(msg) >= maxBytes` does in Python; one byte short
    /// of it does not.
    #[test]
    fn a_line_that_would_reach_the_limit_goes_to_a_new_file() {
        let dir = scratch("edge");
        let path = dir.join("lockon-ewac.log");
        let log = Log::new(path.clone(), 100, 3);
        log.append(&format!("{}\n", "a".repeat(59)));
        log.append(&format!("{}\n", "b".repeat(38)));
        assert_eq!(size(&path), 99, "99 bytes should still be one file");
        assert!(!log.older(1).exists());
        log.append("\n");
        assert!(log.older(1).exists(), "the line that reached 100 bytes did not rotate");
        assert_eq!(size(&log.older(1)), 99);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Both masks, the page's and this one, against one list of cases.
    #[test]
    fn the_masking_cases_shared_with_the_page() {
        let cases: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/app-log-cases.json")).unwrap();
        let cases = cases["cases"].as_array().unwrap();
        assert!(cases.len() >= 20, "only {} cases", cases.len());
        for case in cases {
            let input = case["in"].as_str().unwrap();
            let want = case["out"].as_str().unwrap();
            assert_eq!(mask(input), want, "{}", case["why"]);
        }
    }

    /// The redaction the engine applies to a line it could not read, here: the
    /// value after a secret's name goes, quoted or not, and nothing before it.
    #[test]
    fn a_secrets_value_is_withheld() {
        assert_eq!(mask(r#"bad line {"cmd":"connect","passphrase":"Kestrel-2026"}"#), r#"bad line {"…"}"#);
        assert_eq!(mask("PASSWORD = hunter2; retry"), "PASSWORD = <withheld>; retry");
        assert_eq!(mask("client_secret:abc&key=def"), "client_secret:<withheld>&key=<withheld>");
        assert_eq!(mask("the key was not found"), "the key was not found");
    }

    /// No more than 300 characters, the last of them `…`, however long the
    /// message; and a message cut at 2,000 characters loses the word it cut in
    /// half, so half an address is not left.
    #[test]
    fn a_page_message_is_cut() {
        let long = format!("TypeError {}", "word ".repeat(400));
        let masked = mask(&long);
        assert_eq!(masked.chars().count(), 300);
        assert!(masked.ends_with('…'));
        // The address starts at 1,994 and the cut at 2,000 would leave `192.0.`
        // after the URL, which masks to five characters.
        let message = format!("https://{} 192.0.2.17", "x".repeat(1985));
        assert_eq!(mask(&message), "<url>");
    }

    /// A message cannot add a line: a newline in it is a space, so a page cannot
    /// write a line that looks like the host's.
    #[test]
    fn a_page_message_is_one_line() {
        let text = page_text("Error", "boom\n2026-12-29T10:00:00 INFO     [host] app: LOCKON EWAC closed");
        assert!(!text.contains('\n'));
        assert!(text.starts_with("Error: boom "), "{text}");
    }

    /// A name is kept only if it is a plain name, as `TypeError` is; anything
    /// else, which the page could fill with data, is written as `Error`.
    #[test]
    fn a_page_errors_name_is_a_plain_name_or_error() {
        assert_eq!(page_text("TypeError", "x"), "TypeError: x");
        assert_eq!(page_text("Port Kestrel Guest", "x"), "Error: x");
        assert_eq!(page_text(&"A".repeat(41), "x"), "Error: x");
        assert_eq!(page_text("", "x"), "Error: x");
        assert_eq!(page_kind("error"), Some("error"));
        assert_eq!(page_kind("boundary"), Some("boundary"));
        assert_eq!(page_kind("rejection"), Some("rejection"));
        assert_eq!(page_kind("warning"), None);
    }

    /// Ten a minute, then none until a minute has passed since the first of
    /// them, and the next one written says how many were not; a hundred a run.
    #[test]
    fn page_errors_are_limited() {
        let mut limit = PageLimit::new();
        let at = |s: u64| Duration::from_secs(s);
        for n in 0..10 {
            let admitted = limit.admit(at(n)).expect("one of the first ten was refused");
            assert_eq!(admitted.refused, 0);
        }
        assert!(limit.admit(at(10)).is_none());
        assert!(limit.admit(at(59)).is_none());
        let admitted = limit.admit(MINUTE).expect("refused a minute after the first");
        assert_eq!(admitted.refused, 2);
        // A hundred in all, a minute's worth at a time.
        let mut written = 11;
        let mut minute = 2;
        let mut last = false;
        while !last {
            for s in 0..10 {
                if let Some(admitted) = limit.admit(at(minute * 60 + s)) {
                    written += 1;
                    last = admitted.last;
                    if last {
                        break;
                    }
                }
            }
            minute += 1;
        }
        assert_eq!(written, 100);
        assert!(limit.admit(at(10_000)).is_none(), "the 101st was written");
    }

    /// The engine's layout, so both logs read alike.
    #[test]
    fn a_line_has_the_engines_layout() {
        assert_eq!(
            line("2026-12-29T22:40:01", Level::Info, "host", "engine", "the engine started, process 4120"),
            "2026-12-29T22:40:01 INFO     [host] engine: the engine started, process 4120\n"
        );
        assert_eq!(
            line("2026-12-29T22:40:01", Level::Warning, "page", "error", "x"),
            "2026-12-29T22:40:01 WARNING  [page] error: x\n"
        );
    }

    /// A panic is recorded by file name and line, never by the path, which for
    /// a dependency names the user of the machine that built it, nor by its
    /// message.
    #[test]
    fn a_panic_is_recorded_by_place() {
        let registry = r"C:\Users\builder\.cargo\registry\src\index.crates.io-0000\tauri-2.9.5\src\app.rs";
        assert_eq!(
            panic_text(Some((registry, 1234)), Some("tokio-runtime-worker")),
            "the host panicked on thread tokio-runtime-worker, at app.rs line 1234; the message is not recorded"
        );
        assert_eq!(
            panic_text(None, Some("Port Kestrel / 192.0.2.17")),
            "the host panicked on thread unnamed; the message is not recorded"
        );
    }

    /// The start is written by a plugin registered right after single-instance,
    /// which ends a second copy of the app in its own setup: so a second start,
    /// which only brings the window forward, writes no start without a close.
    #[test]
    fn the_start_is_written_after_single_instance_lets_the_app_through() {
        let lib = include_str!("lib.rs");
        let at = |needle: &str| lib.find(needle).unwrap_or_else(|| panic!("{needle} is not in lib.rs"));
        let single = at("tauri_plugin_single_instance::init(");
        let started = at(".plugin(app_log::started())");
        let backup = at("backup::before_migrations(");
        assert!(single < started && started < backup, "app_log::started() is not between single-instance and the backup");
        assert!(lib.find("app_log::init();").is_some_and(|init| init < single), "app_log::init() does not come first");
    }
}
