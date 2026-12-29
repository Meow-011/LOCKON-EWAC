mod app_log;
mod backup;
mod basemap;
mod db;
mod engine;
mod explorer;
mod keep_awake;
mod sql_guard;
mod web_cache;

use tauri_plugin_sql::{Migration, MigrationKind};

/// Show a fatal startup error to the operator.
///
/// The binary is built with `windows_subsystem = "windows"`, so it has no
/// console: the `.expect()` this replaces produced a panic with nowhere to
/// print, and the process just disappeared. "I double-clicked the icon and
/// nothing happened", with no log and nothing to report.
///
/// The failure this is most likely to carry is a migration checksum mismatch.
/// sqlx hashes each migration over the **entire file text, comments included**,
/// and compares it on every start, so editing so much as a typo in a comment in
/// any of the fourteen migration files — six of which are 70-85% prose — makes
/// every existing installation refuse to open. Naming the version in the
/// message is the difference between a five-minute fix and an unexplained
/// brick.
#[cfg(windows)]
fn show_fatal_error(message: &str) {
    use windows::core::HSTRING;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let body = HSTRING::from(message);
    let title = HSTRING::from("LOCKON EWAC could not start");
    unsafe {
        MessageBoxW(None, &body, &title, MB_OK | MB_ICONERROR);
    }
}

#[cfg(not(windows))]
fn show_fatal_error(message: &str) {
    eprintln!("LOCKON EWAC could not start: {message}");
}

/// Put this process in a job object so every descendant dies with it.
///
/// The engine host asks the engine to shut down on `RunEvent::Exit` and kills it
/// if it does not (src/engine.rs), and the engine also exits on stdin EOF, so a
/// clean window close already reaps the sidecar. Neither covers the cases that
/// matter:
///
///   * A hard kill — Task Manager's "End task", or a panic that aborts — never
///     reaches `RunEvent::Exit`.
///   * The engine's own children are not tracked by anything. The interpreter
///     exits without unwinding its daemon threads, so a `tracert` it launched
///     can outlive the application.
///
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` makes the kernel terminate every
/// process in the job once the last handle to it closes, which happens when
/// this process dies for any reason. Assigning *this* process rather than the
/// sidecar is deliberate: descendants inherit the job, so it covers the engine
/// and anything the engine starts, without tracking every pid the engine
/// starts.
///
/// The handle is leaked on purpose. Closing it would trigger the kill.
///
/// Failure is not fatal. Nested jobs are supported from Windows 8, but a
/// launcher that already placed us in a job with incompatible limits can refuse
/// this, and that is a reason to run without the safety net rather than not to
/// run.
#[cfg(windows)]
fn confine_descendants_to_job() {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, SetInformationJobObject,
        JobObjectExtendedLimitInformation, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows::Win32::System::Threading::GetCurrentProcess;

    unsafe {
        // An unnamed job: nothing else needs to find it, and a name would let
        // another process open and interfere with it.
        let job: HANDLE = match CreateJobObjectW(None, windows::core::PCWSTR::null()) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("[lifecycle] could not create job object: {e}");
                return;
            }
        };

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        if let Err(e) = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const core::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        ) {
            eprintln!("[lifecycle] could not set job limits: {e}");
            return;
        }

        if let Err(e) = AssignProcessToJobObject(job, GetCurrentProcess()) {
            eprintln!("[lifecycle] could not assign process to job: {e}");
        }

        // The handle is intentionally left open for the process lifetime.
        //
        // `HANDLE` is a plain copyable value with no `Drop`, so there is nothing
        // to leak and nothing to suppress — it simply is never closed, because
        // `CloseHandle` is never called on it. That is the point:
        // KILL_ON_JOB_CLOSE fires when the last handle to the job goes away, so
        // closing this early would terminate the very processes it is meant to
        // outlive. It is released by the kernel when this process exits, which
        // is exactly when the kill should happen.
    }
}

#[cfg(not(windows))]
fn confine_descendants_to_job() {}

// `get_wifi_ssid` was removed.
//
// It shelled out to `netsh wlan show interfaces` and had three faults, all of
// which `engine/scanner/net_context.py` had already solved for the same output:
//
//   * No CREATE_NO_WINDOW. This is a GUI-subsystem binary with no console, so
//     Windows allocated one per child — a black window blinked on screen every
//     five seconds for as long as the Intrusion page was open, because the
//     frontend polled it on a timer.
//   * It matched the literal English field name `SSID`, so on a localised
//     Windows it reported "Disconnected" forever while the adapter was
//     associated.
//   * It was an `async fn` performing a blocking `Command::output()`, parking a
//     Tauri runtime worker for the 100-800 ms netsh takes — a thread that also
//     serves every other IPC call.
//
// The engine already publishes the associated SSID in `net_context`, and the
// frontend already keeps that in `engineStore`. Two implementations of one
// lookup, where the worse one was the one being used.

use serde::Serialize;
use std::sync::Mutex;
use sysinfo::{CpuRefreshKind, MemoryRefreshKind, RefreshKind, System};

struct SystemState(Mutex<System>);

#[derive(Serialize)]
struct SystemVitals {
    cpu_usage: f32,
    ram_usage: f32,
    ram_total: f32,
}

// `async`, so this does not run on the thread handling the IPC message.
//
// A non-`async` `#[tauri::command]` compiles to `ExecutionContext::Blocking` and is
// resolved inline on the main thread. `TopBar` polls this on a two-second interval for
// the entire life of the application, so `refresh_cpu_usage()` and `refresh_memory()`
// were running on the UI thread under a mutex, forever. Each call is only single-digit
// milliseconds on Windows, but it is permanent, and it is the same mistake the comment
// above `get_wifi_ssid`'s removal describes. The `async` marker routes it to the sync
// threadpool instead; the body does not need to change.
#[tauri::command(async)]
fn get_system_vitals(state: tauri::State<'_, SystemState>) -> Result<SystemVitals, String> {
    // `lock().unwrap()` panicked on a poisoned mutex, and a `std::sync::Mutex`
    // stays poisoned forever once any thread panics while holding it — so one
    // panic anywhere in this critical section would make every subsequent
    // vitals poll panic too. The command already returns a Result; an error is
    // the correct way to say "not available", and the TopBar renders that as a
    // missing reading rather than taking the app down.
    let mut sys = state
        .0
        .lock()
        .map_err(|e| format!("system state unavailable: {e}"))?;
    // Refreshing CPU usage requires it to be called twice with some delay if new, 
    // but since we keep the state, it will be accurate on subsequent polls.
    sys.refresh_cpu_usage();
    sys.refresh_memory();

    let cpus = sys.cpus();
    let cpu_usage = if !cpus.is_empty() {
        cpus.iter().map(|c| c.cpu_usage()).sum::<f32>() / cpus.len() as f32
    } else {
        0.0
    };

    let ram_usage = sys.used_memory() as f32 / 1024.0 / 1024.0 / 1024.0;
    let ram_total = sys.total_memory() as f32 / 1024.0 / 1024.0 / 1024.0;

    Ok(SystemVitals {
        cpu_usage,
        ram_usage,
        ram_total,
    })
}

/// Keep the window on the application.
///
/// No `on_navigation` handler was registered, so script in the page could send
/// it anywhere (`location.href = 'https://…/?' + data`) — an exfiltration path
/// the CSP's `connect-src` does not govern, from a renderer that can read the
/// whole survey database. Only the app's own origins (and the dev server in a
/// debug build) may be navigated to; blob: is the in-app PDF preview.
fn navigation_guard<R: tauri::Runtime>() -> tauri::plugin::TauriPlugin<R> {
    tauri::plugin::Builder::new("navigation-guard")
        .on_navigation(|_webview, url| {
            let host = url.host_str().unwrap_or("");
            match url.scheme() {
                "tauri" | "blob" | "about" => true,
                "http" | "https" if host == "tauri.localhost" => true,
                "http" if cfg!(debug_assertions)
                    && (host == "localhost" || host == "127.0.0.1")
                    && url.port() == Some(1420) => true,
                _ => {
                    eprintln!("[navigation-guard] refused {url}");
                    false
                }
            }
        })
        .build()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // First, so a panic anywhere after it is written down (src/app_log.rs).
    app_log::init();

    let migrations = vec![
        Migration {
            version: 1,
            description: "create_initial_schema",
            sql: include_str!("../migrations/001_initial_schema.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 2,
            description: "create_intrusion_schema",
            sql: include_str!("../migrations/002_intrusion_schema.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 3,
            description: "create_wardriving_schema",
            sql: include_str!("../migrations/003_wardriving_schema.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 4,
            description: "create_benchmark_schema",
            sql: include_str!("../migrations/004_benchmark_schema.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 5,
            description: "create_credential_vault",
            sql: include_str!("../migrations/005_credential_vault.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 6,
            description: "create_reports_schema",
            sql: include_str!("../migrations/006_reports_schema.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 7,
            description: "create_cracking_history",
            sql: include_str!("../migrations/007_cracking_history.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 8,
            description: "create_integrity_and_scope",
            sql: include_str!("../migrations/008_integrity_and_scope.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 9,
            description: "create_findings_and_evidence",
            sql: include_str!("../migrations/009_findings_and_evidence.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 10,
            description: "add_rogue_ap_verdict",
            sql: include_str!("../migrations/010_rogue_ap_verdict.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 11,
            description: "add_location_uncertainty",
            sql: include_str!("../migrations/011_location_uncertainty.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 12,
            description: "encrypt_credential_vault",
            sql: include_str!("../migrations/012_credential_vault_encryption.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 13,
            description: "wps_measurement",
            sql: include_str!("../migrations/013_wps_measurement.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 14,
            description: "vault_page_reclaim",
            sql: include_str!("../migrations/014_vault_page_reclaim.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 15,
            description: "live_ap_fields",
            sql: include_str!("../migrations/015_live_ap_fields.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 16,
            description: "query_indexes",
            sql: include_str!("../migrations/016_query_indexes.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 17,
            description: "cracking_history_vault",
            sql: include_str!("../migrations/017_cracking_history_vault.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 18,
            description: "missing_query_indexes",
            sql: include_str!("../migrations/018_missing_query_indexes.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 19,
            description: "one_active_engagement",
            sql: include_str!("../migrations/019_one_active_engagement.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 20,
            description: "remove_credential_recovery",
            sql: include_str!("../migrations/020_remove_credential_recovery.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 21,
            description: "mission_end_reason",
            sql: include_str!("../migrations/021_mission_end_reason.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 22,
            description: "per_mission_observations",
            sql: include_str!("../migrations/022_per_mission_observations.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 23,
            description: "host_is_self",
            sql: include_str!("../migrations/023_host_is_self.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 24,
            description: "recording_record",
            sql: include_str!("../migrations/024_recording_record.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 25,
            description: "owe_transition_pair",
            sql: include_str!("../migrations/025_owe_transition_pair.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 26,
            description: "route_fix_quality",
            sql: include_str!("../migrations/026_route_fix_quality.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 27,
            description: "mission_sleep_events",
            sql: include_str!("../migrations/027_mission_sleep_events.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 28,
            description: "session_subnets",
            sql: include_str!("../migrations/028_session_subnets.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 29,
            description: "per_mission_wps",
            sql: include_str!("../migrations/029_per_mission_wps.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 30,
            description: "findings_per_scope",
            sql: include_str!("../migrations/030_findings_per_scope.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 31,
            description: "report_digest",
            sql: include_str!("../migrations/031_report_digest.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 32,
            description: "mission_risk_cache",
            sql: include_str!("../migrations/032_mission_risk_cache.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 33,
            description: "drop_unsurveyed_access_points",
            sql: include_str!("../migrations/033_drop_unsurveyed_access_points.sql"),
            kind: MigrationKind::Up,
        },
        Migration {
            version: 34,
            description: "session_probed_ports",
            sql: include_str!("../migrations/034_session_probed_ports.sql"),
            kind: MigrationKind::Up,
        },
    ];
    // The migrations sqlx will apply, for the copy made before it does.
    let migration_versions: Vec<i64> = migrations
        .iter()
        .filter(|m| matches!(m.kind, MigrationKind::Up))
        .map(|m| m.version)
        .collect();

    // Before anything is spawned, so the engine and whatever it starts are
    // inside the job from the moment they exist.
    confine_descendants_to_job();

    // Before the SQL plugin is built: its `preload` opens the pool during setup,
    // and the guard applies to connections opened after it is installed. Without
    // it the renderer's SQL could write files anywhere (src/sql_guard.rs), so
    // failing to install it is a reason not to start.
    if let Err(e) = sql_guard::guard_every_connection() {
        app_log::error("app", "LOCKON EWAC did not start: the SQL guard could not be installed");
        show_fatal_error(&e);
        std::process::exit(1);
    }

    // Only what `get_system_vitals` reads.
    //
    // `System::new_all()` enumerates every process, disk, network interface and
    // component before the window opens, and keeps the resulting process table alive in
    // `SystemState` for the life of the application -- while the only things ever read
    // from it are `cpus()`, `used_memory()` and `total_memory()`. On a cold start that
    // is work the operator waits for and memory nobody uses.
    let mut sys = System::new_with_specifics(
        RefreshKind::nothing()
            .with_cpu(CpuRefreshKind::nothing().with_cpu_usage())
            .with_memory(MemoryRefreshKind::nothing().with_ram()),
    );
    // CPU usage needs two samples to mean anything; this is the first.
    sys.refresh_cpu_usage();

    // `build()` rather than `run()`, so a setup failure is catchable.
    //
    // This was `.run(...).expect("error while running LOCKON EWAC")`. The
    // plugin's migration work happens during build, and any failure there —
    // most plausibly a migration checksum mismatch after an edit, or two
    // instances racing the migrations on a fresh profile — propagated into the
    // `expect()` and panicked a binary with no console attached. Nothing was
    // printed, no dialog appeared, and the process vanished.
    let app = match tauri::Builder::default()
        /*
          One instance per machine, and this has to be the first plugin.

          Two copies of LOCKON open one SQLite file through two sqlx pools and
          two sidecars. Three consequences, in order of how badly they end:

            * Both run the migrations on a fresh profile. sqlx takes no lock
              across processes, so they race `_sqlx_migrations` and one of them
              loses with a checksum or "already applied" error — the failure the
              dialog below exists to explain, arrived at without anyone editing
              a migration.
            * Two engines, two radios' worth of commands to one adapter. A
              deauthentication started in one window cannot be stopped from the
              other, because the strike state lives in the engine that sent it.
            * Both write to `access_points` and `scan_logs` for the same
              mission. The rows interleave, and a report built afterwards
              cannot tell which sighting came from which drive.

          The second instance focuses the existing window instead of exiting
          silently: an operator who double-clicks the icon wants the app, and a
          launcher that appears to do nothing is the reason they click again.
        */
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            use tauri::Manager;
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        // The app's start, in its own log: here, so a second copy, which
        // single-instance has just ended, writes none (src/app_log.rs).
        .plugin(app_log::started())
        /*
          A copy of ewac.db in Downloads before this version's migrations
          change it, when they are about to (src/backup.rs). Where it is
          registered is what makes it come first.

          Tauri runs each plugin's setup inside `build()` below, one at a time,
          in the order the plugins were registered (tauri 2.13.0: `PluginStore`
          is a Vec, `register` pushes, and `initialize_all` walks it in order
          at the end of `Builder::build`). The SQL plugin, registered further
          down, opens every preloaded database in its setup and applies its
          migrations there, and returns when they are done (tauri-plugin-sql
          2.7.0). Single-instance, above, ends a second copy of the app in its
          setup, before that copy gets here.

          So this setup runs once, in the one instance, and returns only when
          the copy is written or has failed: before the first migration starts.
          A test in src/backup.rs fails if it is moved below the SQL plugin or
          above single-instance. Its setup never fails: a copy that cannot be
          made is a warning when the window opens and is shown in Settings ->
          Local Data, and the update goes ahead. No window exists while it
          runs: Tauri creates windows after `build()` returns.
        */
        .plugin(backup::before_migrations(migration_versions))
        .manage(SystemState(Mutex::new(sys)))
        .manage(engine::EngineHost::default())
        .manage(keep_awake::KeepAwake::default())
        .manage(backup::LastBackup::default())
        .invoke_handler(tauri::generate_handler![
            get_system_vitals,
            app_log::app_log,
            backup::automatic_backup,
            backup::backup_database,
            backup::show_backup_in_folder,
            basemap::basemap_status,
            basemap::read_basemap_range,
            basemap::open_basemap_folder,
            db::db_transaction,
            engine::engine_start,
            engine::engine_send,
            engine::engine_stop,
            keep_awake::set_keep_awake,
            web_cache::clear_web_cache
        ])
        // `tauri.conf.json` preloads `sqlite:ewac.db`, so the pool exists before the
        // page does and the page reaches it with `Database.get`. The renderer holds
        // `sql:allow-select` and `sql:allow-execute` and nothing else from this
        // plugin: no `allow-load`, which would let it open (and create) a
        // database at any absolute path.
        .plugin(
            tauri_plugin_sql::Builder::default()
                .add_migrations("sqlite:ewac.db", migrations)
                .build(),
        )
        // Still registered: the host spawns the engine through it (src/engine.rs).
        // The renderer holds no shell permission at all.
        .plugin(tauri_plugin_shell::init())
        .plugin(navigation_guard())
        // `tauri_plugin_dialog` was registered here for the DECRYPTOR's capture-file
        // picker. That page went in v2.0, and an unused plugin with `dialog:allow-open`
        // is a file-system prompt any script in the webview could raise.
        // `tauri_plugin_opener` was registered here and used nowhere. Its default
        // permission set grants `allow-open-url`, so script in the webview could
        // launch the default browser at any http(s) URL -- an exfiltration channel the
        // CSP cannot see, because `connect-src` does not govern handing a URL to the
        // shell. This renderer also holds `sql:allow-execute`: it can read and rewrite
        // anything in `ewac.db` -- every survey and the audit trail -- though not write
        // a file outside it (src/sql_guard.rs). And it displays SSIDs, hostnames and
        // service banners chosen by whoever owns the equipment being assessed, which
        // is why the CSP exists at all. A capability nothing uses is not worth that.
        .build(tauri::generate_context!())
    {
        Ok(app) => app,
        Err(e) => {
            let detail = e.to_string();
            // A checksum mismatch is the failure an operator has no chance of
            // diagnosing on their own, so it is named explicitly and the fix is
            // spelled out.
            let mismatch = detail.contains("checksum")
                || detail.contains("VersionMismatch")
                || detail.contains("was previously applied");
            // The app's log gets the kind of failure, not `detail`, which can
            // name the database's path.
            let (source, text) = if mismatch {
                ("database", "LOCKON EWAC did not start: a migration in this build differs from the one the database applied")
            } else if detail.contains("already exists") {
                ("database", "LOCKON EWAC did not start: another copy of the app was creating the database")
            } else {
                (
                    "app",
                    "LOCKON EWAC did not start: the database could not be opened or updated, or another part \
                     of the start failed; the error was shown on screen and is not recorded here",
                )
            };
            app_log::error(source, text);
            let hint = if mismatch {
                "\n\nThis looks like a database migration mismatch: a migration file in this \
                 build differs from the one that was applied to your existing database. sqlx \
                 hashes the whole file, comments included, so even a reworded comment causes \
                 this.\n\nEither install the build this database was created with, or move \
                 the existing ewac.db aside to start a fresh one (you will lose archived \
                 surveys, so copy it somewhere first)."
            } else if detail.contains("already exists") {
                "\n\nThis can happen when two copies of LOCKON EWAC start at the same time and \
                 both try to create the database. Close all copies and open one."
            } else {
                ""
            };
            // Which copy to go back to, or why there is none. From the second
            // start after a failed migration, by this version or one that
            // fixes it, the copy that start made may already hold part of the
            // update, so the note names the earlier copy that holds none of it.
            let copy = backup::before_update_note()
                .map(|note| format!("\n\n{note}"))
                .unwrap_or_default();
            show_fatal_error(&format!("{detail}{hint}{copy}"));
            std::process::exit(1);
        }
    };

    app.run(|app, event| {
        // Stop the engine cleanly on the way out, so its own shutdown runs
        // (a tracert child, a capture thread) instead of the job object's kill.
        if let tauri::RunEvent::Exit = event {
            engine::shutdown_blocking(app);
            app_log::info("app", "LOCKON EWAC closed");
        }
    });
}
