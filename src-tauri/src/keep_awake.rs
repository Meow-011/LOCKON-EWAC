//! Keep the computer awake while the app is collecting.
//!
//! A 30-minute Wi-Fi survey on a laptop nobody touches is exactly what the
//! idle timer is for: the display turns off, a Modern Standby machine goes into
//! standby with it, the adapter stops scanning and the GPS port goes quiet, and
//! the survey comes back with a hole in it that nothing explains.
//!
//! A power request, not `SetThreadExecutionState`: that one belongs to the
//! calling thread, and a Tauri command runs on whichever thread is free, so the
//! call that clears it would not reach the state the earlier call set. A power
//! request is a handle; any thread can clear it, and `powercfg /requests`
//! names it with the reason given here.
//!
//! The display is asked for as well as the system. On Modern Standby the
//! display turning off is itself what starts standby, so a system request on
//! its own does not keep a survey running.
//!
//! What this cannot do is overrule the lid. Closing it does whatever the power
//! plan says for "When I close the lid", and the app has no say in that.

use std::sync::Mutex;

#[cfg(windows)]
mod imp {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Power::{
        PowerClearRequest, PowerCreateRequest, PowerRequestDisplayRequired,
        PowerRequestSystemRequired, PowerSetRequest,
    };
    use windows::Win32::System::Threading::{
        POWER_REQUEST_CONTEXT_SIMPLE_STRING, REASON_CONTEXT, REASON_CONTEXT_0,
    };

    /// `POWER_REQUEST_CONTEXT_VERSION` from winnt.h. The crate puts it under
    /// `Win32_System_SystemServices`, a large feature for one zero.
    const POWER_REQUEST_CONTEXT_VERSION: u32 = 0;

    /// The request handle. A raw pointer, so not `Send` on its own; the handle
    /// is only ever used under the mutex in [`super::KeepAwake`].
    pub struct Request(HANDLE);
    unsafe impl Send for Request {}

    impl Request {
        pub fn create(reason: &str) -> Result<Self, String> {
            // Copied by PowerCreateRequest, so the buffer only has to outlive
            // the call.
            let mut wide: Vec<u16> = reason.encode_utf16().chain(std::iter::once(0)).collect();
            let context = REASON_CONTEXT {
                Version: POWER_REQUEST_CONTEXT_VERSION,
                Flags: POWER_REQUEST_CONTEXT_SIMPLE_STRING,
                Reason: REASON_CONTEXT_0 {
                    SimpleReasonString: PWSTR(wide.as_mut_ptr()),
                },
            };
            let handle = unsafe { PowerCreateRequest(&context) }
                .map_err(|e| format!("PowerCreateRequest failed: {e}"))?;
            let request = Request(handle);
            unsafe {
                PowerSetRequest(request.0, PowerRequestSystemRequired)
                    .map_err(|e| format!("PowerSetRequest(system) failed: {e}"))?;
                if let Err(e) = PowerSetRequest(request.0, PowerRequestDisplayRequired) {
                    let _ = PowerClearRequest(request.0, PowerRequestSystemRequired);
                    return Err(format!("PowerSetRequest(display) failed: {e}"));
                }
            }
            Ok(request)
        }
    }

    impl Drop for Request {
        fn drop(&mut self) {
            unsafe {
                let _ = PowerClearRequest(self.0, PowerRequestDisplayRequired);
                let _ = PowerClearRequest(self.0, PowerRequestSystemRequired);
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    /// Linux support is experimental; there is nothing to hold.
    pub struct Request;

    impl Request {
        pub fn create(_reason: &str) -> Result<Self, String> {
            Err("keeping the computer awake is only implemented on Windows".into())
        }
    }
}

#[derive(Default)]
pub struct KeepAwake {
    request: Mutex<Option<imp::Request>>,
}

/// The reason Windows shows for the request, kept short and plain.
const MAX_REASON_CHARS: usize = 120;

/// Hold the computer awake (`on`) or let it sleep again.
///
/// Idempotent: asking again while held replaces the request with one carrying
/// the new reason. Returns whether a request is now held.
#[tauri::command]
pub fn set_keep_awake(
    state: tauri::State<'_, KeepAwake>,
    on: bool,
    reason: Option<String>,
) -> Result<bool, String> {
    let mut held = state
        .request
        .lock()
        .map_err(|e| format!("keep-awake state unavailable: {e}"))?;
    // Dropping the old request clears it and closes its handle.
    *held = None;
    if !on {
        return Ok(false);
    }
    let reason: String = reason
        .unwrap_or_else(|| "LOCKON EWAC is collecting".into())
        .chars()
        .take(MAX_REASON_CHARS)
        .collect();
    *held = Some(imp::Request::create(&reason)?);
    Ok(true)
}
