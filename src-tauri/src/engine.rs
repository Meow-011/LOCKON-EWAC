//! The Python engine, owned by the host rather than by the page.
//!
//! The sidecar used to be spawned from JavaScript through `tauri-plugin-shell`.
//! That gave the renderer `shell:allow-spawn`, and while the capability fixed the
//! program and its arguments, the plugin applies a caller-supplied working
//! directory and environment without any scope check. The engine runs Windows
//! tools, so whoever controls its working directory controls which `ipconfig.exe`
//! a bare name resolves to. It also tied the process to the page: a reload or a
//! renderer crash left the old engine running with nothing holding it, and the
//! next page load started a second one.
//!
//! Here the host spawns the engine with a fixed working directory (the directory
//! holding the executable) and the host's own environment. That directory is
//! writable only by an administrator on a per-machine install (Program Files),
//! but a per-user install lives in `%LOCALAPPDATA%\Programs`, which the user
//! owns: there, anything running as that user can plant a binary beside the
//! engine. That is no escalation while the app runs as the same user, which is
//! how it is meant to run; it becomes one if a per-user install is run elevated,
//! which docs/INSTALL.md advises against. The page asks to start it, sends it
//! lines and asks to stop it; it never names a program, a directory or a
//! variable. A start while one is running stops the old one first, so a reload
//! replaces the engine instead of orphaning it.
//!
//! **Nothing here may block on the engine's stdin.** The plugin's
//! `CommandChild::write` is a blocking `write_all` on a pipe of about 4 KB. An
//! engine that stops reading -- a C extension wedged while holding the GIL --
//! fills it within minutes from the status polling alone, and a write made under
//! the host lock then blocked every later start, stop and the app's own exit: the
//! window closed, the process stayed, and the single-instance plugin made it
//! impossible to start again. So each engine gets a writer thread fed by a
//! bounded queue (a full queue is an error, not a wait), and the kill goes
//! through a process handle rather than through the child the writer owns.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tauri::async_runtime::Mutex;
use tauri::{AppHandle, Emitter, Manager, Runtime, State};
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;
use tokio::sync::watch;

use crate::app_log;

/// One command line, bounded: a message larger than this is not one the
/// application ever sends.
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;
/// How long a stop waits for the engine to finish its own shutdown.
const STOP_GRACE: Duration = Duration::from_secs(4);
/// Lines queued for an engine that is not reading. Normal traffic never comes
/// close; a full queue means the engine is hung, and is reported as that.
const QUEUE_LINES: usize = 128;
const SHUTDOWN: &[u8] = b"{\"cmd\":\"shutdown\",\"data\":{}}\n";

struct Running {
    session: String,
    exited: watch::Receiver<bool>,
    /// To this engine's writer thread, which owns the plugin's child. The only
    /// sender: dropping it ends the thread, which closes the engine's stdin.
    lines: SyncSender<Vec<u8>>,
    killer: Killer,
    /// Set when the host asks this engine to stop, so the app's log can say
    /// whether its exit was asked for.
    asked: Arc<AtomicBool>,
}

/// Who asked an engine to stop, for the app's log.
#[derive(Clone, Copy)]
enum Why {
    Page,
    Replaced,
    Closing,
}

impl Why {
    fn text(self) -> &'static str {
        match self {
            Why::Page => "the page asked",
            Why::Replaced => "a new engine is starting in its place",
            Why::Closing => "the app is closing",
        }
    }
}

/// An exit code as Windows gives it, and in hex when it is negative: a crash's
/// status, such as 0xC0000005.
fn exit_code(code: Option<i32>) -> String {
    match code {
        Some(code) if code < 0 => format!("code {code} (0x{:08X})", code as u32),
        Some(code) => format!("code {code}"),
        None => "no exit code".to_string(),
    }
}

#[cfg(windows)]
mod killer {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    /// A handle to the engine process, opened as it starts.
    ///
    /// Independent of the stdin pipe, so a write stuck on a hung engine cannot
    /// stop it being killed. Holding the handle also pins the process object, so
    /// a recycled pid can never be the one terminated.
    pub struct Killer(Option<HANDLE>);

    // SAFETY: a process handle refers to a kernel object and is valid from any
    // thread; this type only terminates and closes it.
    unsafe impl Send for Killer {}

    impl Killer {
        pub fn for_pid(pid: u32) -> Self {
            Self(unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }.ok())
        }

        pub fn kill(&self) {
            if let Some(handle) = self.0 {
                // Fails harmlessly if the process has already exited.
                let _ = unsafe { TerminateProcess(handle, 1) };
            }
        }
    }

    impl Drop for Killer {
        fn drop(&mut self) {
            if let Some(handle) = self.0.take() {
                let _ = unsafe { CloseHandle(handle) };
            }
        }
    }
}

#[cfg(not(windows))]
mod killer {
    /// Linux support is experimental; a pid is the best available without the
    /// plugin's child, which the writer thread owns.
    pub struct Killer(u32);

    impl Killer {
        pub fn for_pid(pid: u32) -> Self {
            Self(pid)
        }

        pub fn kill(&self) {
            let _ = std::process::Command::new("kill")
                .args(["-9", &self.0.to_string()])
                .status();
        }
    }
}

use killer::Killer;

#[derive(Default)]
pub struct EngineHost {
    running: Mutex<Option<Running>>,
}

#[derive(Clone, Serialize)]
struct LinePayload<'a> {
    session: &'a str,
    line: String,
}

#[derive(Clone, Serialize)]
struct TerminatedPayload<'a> {
    session: &'a str,
    code: Option<i32>,
}

/// Ask the engine to stop, wait for it, and kill it if it does not.
///
/// Bounded whatever state the engine is in: the request is queued without
/// waiting, and the kill does not need the pipe.
async fn stop(running: Running, why: Why) {
    let Running { lines, mut exited, killer, asked, .. } = running;
    asked.store(true, Ordering::SeqCst);
    app_log::info("engine", &format!("stopping the engine: {}", why.text()));
    let _ = lines.try_send(SHUTDOWN.to_vec());
    // The last sender: once the queue is written the writer thread ends and the
    // engine's stdin closes, and EOF stops it too.
    drop(lines);
    let finished = tokio::time::timeout(STOP_GRACE, async {
        while !*exited.borrow() {
            if exited.changed().await.is_err() {
                break;
            }
        }
    })
    .await;
    if finished.is_err() {
        app_log::warning(
            "engine",
            &format!("the engine had not stopped {} s after it was asked to, so it was ended", STOP_GRACE.as_secs()),
        );
        killer.kill();
    }
}

/// A spawn error for the app's log: the Windows error number when there is
/// one, never the error's text, which names the program's path.
fn spawn_error(e: &tauri_plugin_shell::Error) -> String {
    match e {
        tauri_plugin_shell::Error::Io(io) => match io.raw_os_error() {
            Some(code) => format!("the engine could not be started: Windows error {code}"),
            None => "the engine could not be started".to_string(),
        },
        _ => "the engine could not be started".to_string(),
    }
}

fn spawn_engine<R: Runtime>(app: &AppHandle<R>, session: String) -> Result<Running, String> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .ok_or_else(|| {
            app_log::error("engine", "the engine could not be started: the app's folder could not be found");
            "could not resolve the application directory"
        })?;

    let (mut events, child) = app
        .shell()
        .sidecar("ewac-engine")
        .map_err(|e| {
            app_log::error("engine", "the engine could not be started: its program could not be found");
            e.to_string()
        })?
        .current_dir(&exe_dir)
        // Defence in depth for any bare program name the engine still runs:
        // CreateProcess then skips the working directory when searching.
        .env("NoDefaultCurrentDirectoryInExePath", "1")
        .spawn()
        .map_err(|e| {
            app_log::error("engine", &spawn_error(&e));
            format!("the engine could not be started: {e}")
        })?;

    let pid = child.pid();
    let killer = Killer::for_pid(pid);
    let (lines, queued) = mpsc::sync_channel::<Vec<u8>>(QUEUE_LINES);
    // If this fails the closure, and with it the child, is dropped: the engine's
    // stdin closes and it exits on EOF.
    std::thread::Builder::new()
        .name("engine-stdin".into())
        .spawn(move || write_lines(child, queued))
        .map_err(|e| {
            app_log::error("engine", "the engine was started, but its input could not be set up");
            format!("the engine's input could not be set up: {e}")
        })?;
    app_log::info("engine", &format!("the engine started, process {pid}"));

    let asked = Arc::new(AtomicBool::new(false));
    let asked_here = asked.clone();
    let (exited_tx, exited) = watch::channel(false);
    let handle = app.clone();
    let tag = session.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(event) = events.recv().await {
            match event {
                CommandEvent::Stdout(bytes) => {
                    let line = String::from_utf8_lossy(&bytes).trim_end().to_string();
                    let _ = handle.emit("engine://stdout", LinePayload { session: &tag, line });
                }
                CommandEvent::Stderr(bytes) => {
                    let line = String::from_utf8_lossy(&bytes).trim_end().to_string();
                    let _ = handle.emit("engine://stderr", LinePayload { session: &tag, line });
                }
                CommandEvent::Error(message) => {
                    app_log::warning("engine", "the engine's output could not be read");
                    let _ = handle.emit("engine://stderr", LinePayload { session: &tag, line: message });
                }
                CommandEvent::Terminated(payload) => {
                    if asked_here.load(Ordering::SeqCst) {
                        app_log::info(
                            "engine",
                            &format!("the engine exited, {}, after it was asked to stop", exit_code(payload.code)),
                        );
                    } else {
                        app_log::warning(
                            "engine",
                            &format!("the engine exited by itself, {}; it was not asked to stop", exit_code(payload.code)),
                        );
                    }
                    let _ = exited_tx.send(true);
                    // Forget the handle if it is still this run's, so a later
                    // send fails cleanly instead of queueing for a dead engine.
                    let host = handle.state::<EngineHost>();
                    let mut slot = host.running.lock().await;
                    if slot.as_ref().is_some_and(|r| r.session == tag) {
                        *slot = None;
                    }
                    drop(slot);
                    let _ = handle.emit(
                        "engine://terminated",
                        TerminatedPayload { session: &tag, code: payload.code },
                    );
                    break;
                }
                _ => {}
            }
        }
    });

    Ok(Running { session, exited, lines, killer, asked })
}

/// The writer thread: the only code that touches the engine's stdin.
///
/// Ends when the queue's sender is dropped (a stop) or a write fails (the engine
/// has gone, or was killed while this was blocked). Dropping `child` on the way
/// out closes the pipe.
fn write_lines(mut child: CommandChild, queued: mpsc::Receiver<Vec<u8>>) {
    for line in queued {
        if child.write(&line).is_err() {
            break;
        }
    }
}

/// Start the engine for `session`, replacing any engine already running.
#[tauri::command]
pub async fn engine_start<R: Runtime>(
    app: AppHandle<R>,
    host: State<'_, EngineHost>,
    session: String,
) -> Result<(), String> {
    if session.is_empty() || session.len() > 64 {
        return Err("a session id of 1 to 64 characters is required".into());
    }
    let mut slot = host.running.lock().await;
    if let Some(previous) = slot.take() {
        stop(previous, Why::Replaced).await;
    }
    *slot = Some(spawn_engine(&app, session)?);
    Ok(())
}

/// Queue one command line for the engine's stdin.
#[tauri::command]
pub async fn engine_send(host: State<'_, EngineHost>, line: String) -> Result<(), String> {
    if line.len() > MAX_LINE_BYTES {
        return Err("command line too large".into());
    }
    if line.contains('\n') || line.contains('\r') {
        return Err("a command must be a single line".into());
    }
    let slot = host.running.lock().await;
    let running = slot.as_ref().ok_or("Engine not connected")?;
    let mut bytes = line.into_bytes();
    bytes.push(b'\n');
    // Queued, never written here: this holds the host lock, and a blocking write
    // under it is what used to wedge every later start, stop and exit.
    running.lines.try_send(bytes).map_err(|e| match e {
        TrySendError::Full(_) => {
            "the engine is not reading its input and may be hung; restart it".to_string()
        }
        TrySendError::Disconnected(_) => "Engine not connected".to_string(),
    })
}

/// Stop the engine, letting it shut down cleanly first.
#[tauri::command]
pub async fn engine_stop(host: State<'_, EngineHost>) -> Result<(), String> {
    let previous = host.running.lock().await.take();
    if let Some(running) = previous {
        stop(running, Why::Page).await;
    }
    Ok(())
}

/// Stop the engine as the application exits. Blocking by design: the process is
/// about to end and nothing else needs the thread. Bounded by `STOP_GRACE`,
/// because nothing in `stop` waits on the engine's pipe.
pub fn shutdown_blocking<R: Runtime>(app: &AppHandle<R>) {
    let host = app.state::<EngineHost>();
    let previous = tauri::async_runtime::block_on(async { host.running.lock().await.take() });
    if let Some(running) = previous {
        tauri::async_runtime::block_on(stop(running, Why::Closing));
    }
}
