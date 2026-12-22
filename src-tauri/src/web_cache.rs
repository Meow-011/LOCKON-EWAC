// ── The WebView2 HTTP cache ────────────────────────────────────────────────
//
// WebView2 caches what the page fetches, in its profile under
// `%LOCALAPPDATA%\com.lockon.ewac\EBWebView\Default\Cache`, and what this page
// fetches online is map tiles: the streets around every area viewed, each
// survey site among them. PURGE deleted the database and left those (review of
// v2.1.0, item 17).
//
// WebView2 empties its HTTP disk cache alone with
// `ICoreWebView2Profile2::ClearBrowsingData` and the disk-cache kind. Tauri
// offers only `clear_all_browsing_data`, which takes local storage with it, and
// the settings live there; so this goes to WebView2 directly, through the
// `webview2-com` Tauri is built on. Nothing else of the profile is touched.
//
// Also here, because it too is about what WebView2 does on the network: a test
// that holds the browser arguments in `tauri.conf.json` to the ones wry would
// pass by itself, which setting them replaces.

/// Empty this webview's HTTP disk cache, and nothing else of its profile.
///
/// Returns once WebView2 says it has finished, so PURGE can report it.
#[tauri::command]
pub async fn clear_web_cache(webview: tauri::Webview) -> Result<(), String> {
    imp::clear(webview).await
}

#[cfg(windows)]
mod imp {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::sync::oneshot;
    use webview2_com::ClearBrowsingDataCompletedHandler;
    use webview2_com::Microsoft::Web::WebView2::Win32::{
        ICoreWebView2Controller, ICoreWebView2Profile2, ICoreWebView2_13,
        COREWEBVIEW2_BROWSING_DATA_KINDS, COREWEBVIEW2_BROWSING_DATA_KINDS_DISK_CACHE,
    };
    use windows_core::Interface;

    /// What is cleared: the HTTP disk cache. Not local or session storage,
    /// where the settings are, nor IndexedDB, cookies or anything else.
    pub(super) const KINDS: COREWEBVIEW2_BROWSING_DATA_KINDS =
        COREWEBVIEW2_BROWSING_DATA_KINDS_DISK_CACHE;

    /// How long WebView2 gets. A cache of map tiles goes in well under a
    /// second; this is for a runtime that never answers.
    const DEADLINE: Duration = Duration::from_secs(30);

    /// Where the answer goes: once, from whichever of the two paths ends first.
    type Reply = Arc<Mutex<Option<oneshot::Sender<Result<(), String>>>>>;

    fn answer(reply: &Reply, result: Result<(), String>) {
        if let Some(tx) = reply.lock().ok().and_then(|mut slot| slot.take()) {
            let _ = tx.send(result);
        }
    }

    pub(super) async fn clear(webview: tauri::Webview) -> Result<(), String> {
        let (tx, rx) = oneshot::channel();
        let reply: Reply = Arc::new(Mutex::new(Some(tx)));
        let on_ui = reply.clone();
        webview
            .with_webview(move |platform| {
                // This runs on the UI thread, where WebView2 must be called.
                if let Err(e) = unsafe { start(&platform.controller(), on_ui.clone()) } {
                    answer(&on_ui, Err(e.message()));
                }
            })
            .map_err(|e| format!("the webview could not be reached: {e}"))?;
        match tokio::time::timeout(DEADLINE, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err("WebView2 ended the request without an answer".into()),
            Err(_) => Err(format!(
                "WebView2 did not finish within {} seconds",
                DEADLINE.as_secs()
            )),
        }
    }

    /// Ask the profile to clear; `reply` hears when it has. A WebView2 runtime
    /// too old to have `ICoreWebView2Profile2` fails the cast, and PURGE says so.
    unsafe fn start(controller: &ICoreWebView2Controller, reply: Reply) -> windows_core::Result<()> {
        let profile = controller
            .CoreWebView2()?
            .cast::<ICoreWebView2_13>()?
            .Profile()?
            .cast::<ICoreWebView2Profile2>()?;
        let handler = ClearBrowsingDataCompletedHandler::create(Box::new(move |result| {
            answer(&reply, result.map_err(|e| e.message()));
            Ok(())
        }));
        profile.ClearBrowsingData(KINDS, &handler)
    }
}

#[cfg(not(windows))]
mod imp {
    pub(super) async fn clear(_webview: tauri::Webview) -> Result<(), String> {
        Err("the WebView2 cache exists only on Windows".into())
    }
}

#[cfg(test)]
mod tests {
    /// The disk cache, and not one of the kinds the settings or anything else
    /// the page keeps could be in.
    #[cfg(windows)]
    #[test]
    fn purge_clears_the_disk_cache_and_nothing_the_settings_live_in() {
        use webview2_com::Microsoft::Web::WebView2::Win32::*;
        let kinds = super::imp::KINDS;
        assert_eq!(kinds, COREWEBVIEW2_BROWSING_DATA_KINDS_DISK_CACHE);
        for kept in [
            COREWEBVIEW2_BROWSING_DATA_KINDS_LOCAL_STORAGE,
            COREWEBVIEW2_BROWSING_DATA_KINDS_ALL_DOM_STORAGE,
            COREWEBVIEW2_BROWSING_DATA_KINDS_ALL_SITE,
            COREWEBVIEW2_BROWSING_DATA_KINDS_ALL_PROFILE,
            COREWEBVIEW2_BROWSING_DATA_KINDS_INDEXED_DB,
            COREWEBVIEW2_BROWSING_DATA_KINDS_WEB_SQL,
            COREWEBVIEW2_BROWSING_DATA_KINDS_FILE_SYSTEMS,
            COREWEBVIEW2_BROWSING_DATA_KINDS_CACHE_STORAGE,
            COREWEBVIEW2_BROWSING_DATA_KINDS_SERVICE_WORKERS,
            COREWEBVIEW2_BROWSING_DATA_KINDS_COOKIES,
            COREWEBVIEW2_BROWSING_DATA_KINDS_SETTINGS,
        ] {
            assert_eq!(kinds.0 & kept.0, 0, "PURGE would also clear {kept:?}");
        }
    }

    /// wry passes these to WebView2 only when the app passes none; setting
    /// `additionalBrowserArgs` replaces them (wry 0.58.2,
    /// `webview2::InnerWebView::create_environment`). This app passes no
    /// autoplay or proxy setting, so wry's own come to the one string below.
    const WRY_DEFAULT_ARGS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection";

    /// Review of v2.1.0, idea 22: WebView2's own background requests (component
    /// updates and the like) are asked not to happen, and wry's arguments are kept.
    #[test]
    fn the_browser_arguments_keep_wrys_own_and_ask_for_no_background_requests() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let windows = conf["app"]["windows"].as_array().unwrap();
        assert_eq!(windows.len(), 1, "one window, one set of arguments");
        let args: Vec<&str> = windows[0]["additionalBrowserArgs"]
            .as_str()
            .expect("tauri.conf.json sets no additionalBrowserArgs")
            .split_whitespace()
            .collect();
        for wanted in [
            WRY_DEFAULT_ARGS,
            "--disable-background-networking",
            "--disable-component-update",
        ] {
            assert!(args.contains(&wanted), "additionalBrowserArgs lacks {wanted}");
        }
        assert_eq!(args.len(), 3, "an argument nobody checked: {args:?}");

        // Read off the wry this is locked to. Another wry may pass others: read
        // its `create_environment`, then update the arguments and this line.
        let lock = include_str!("../Cargo.lock").replace('\r', "");
        assert!(
            lock.contains("name = \"wry\"\nversion = \"0.58.2\"\n"),
            "wry is no longer 0.58.2: check the arguments it passes by itself"
        );
    }
}
