// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Native OS Taskbar / Dock aggregate progress indicator:
//! - Linux: `com.canonical.Unity.LauncherEntry` D-Bus signal serialized through a single
//!   ordered `tokio::sync::watch` worker on the app's Tokio runtime (KDE Plasma, Dash-to-Dock, Plank)
//! - Windows: `ITaskbarList3` COM taskbar button progress bar (`SetProgressState` + `SetProgressValue`)

#![allow(dead_code)]

use std::sync::atomic::{AtomicIsize, AtomicU64, Ordering};

static LAST_KEY: AtomicU64 = AtomicU64::new(u64::MAX);
static LAST_HWND: AtomicIsize = AtomicIsize::new(0);

/// Maximum active count representable in the dedup key (24 bits, zero overlap with state code).
pub(crate) const MAX_PACKED_COUNT: u32 = 0x00FF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskbarState {
    Idle,
    Active,
    Paused,
    Error,
}

/// Pack `(state, progress, count)` into a collision-free deduplication key:
/// - bits `0..=15`: rounded percentage (`0..=100`)
/// - bits `16..=39`: clamped count (`0..=0x00FF_FFFF`)
/// - bits `48..=49`: state code (`0..=3`)
pub(crate) fn pack_key(state: TaskbarState, progress: f64, count: u32) -> u64 {
    let pct = if progress.is_finite() {
        (progress.clamp(0.0, 1.0) * 100.0).round() as u64
    } else {
        0u64
    };
    let st_code = match state {
        TaskbarState::Idle => 0u64,
        TaskbarState::Active => 1,
        TaskbarState::Paused => 2,
        TaskbarState::Error => 3,
    };
    let clamped_count = count.min(MAX_PACKED_COUNT) as u64;
    (st_code << 48) | (clamped_count << 16) | pct
}

/// Compute the Windows `ITaskbarList3::SetProgressValue` numerator out of `1000`.
/// Floors `Error` at `1000` when byte progress is `0` and `Paused` at `100` so red/amber
/// taskbar badges remain visibly rendered even before any bytes have transferred.
pub(crate) fn windows_taskbar_completed(state: TaskbarState, progress: f64) -> u64 {
    let completed = if progress.is_finite() {
        (progress.clamp(0.0, 1.0) * 1000.0).round() as u64
    } else {
        0
    };
    match state {
        TaskbarState::Error if completed == 0 => 1000,
        TaskbarState::Paused => completed.max(100),
        _ => completed,
    }
}

/// Reset taskbar deduplication state (e.g. when restoring/showing the window from tray so
/// the recreated taskbar button receives the current progress state immediately).
pub fn reset_taskbar_dedup() {
    LAST_KEY.store(u64::MAX, Ordering::Release);
    LAST_HWND.store(0, Ordering::Release);
}

/// Explicitly release any cached Windows COM taskbar interface on the UI thread right
/// alongside `cleanup_tray()` before event-loop / thread teardown, and clear any active
/// Linux Unity launcher progress/badge on quit.
pub fn cleanup_taskbar() {
    reset_taskbar_dedup();
    #[cfg(target_os = "linux")]
    clear_linux_unity_launcher();
    #[cfg(windows)]
    win_taskbar::cleanup();
}

/// Validate a Windows HWND and claim a deduplicated update slot without mutating `LAST_KEY`
/// or `LAST_HWND` when `hwnd` is `None` or `0`. Bypasses deduplication whenever `raw_hwnd`
/// changes (e.g. window recreation).
pub(crate) fn claim_windows_update(hwnd: Option<isize>, key: u64) -> Option<isize> {
    let raw_hwnd = hwnd.filter(|&h| h != 0)?;
    let prev_hwnd = LAST_HWND.swap(raw_hwnd, Ordering::AcqRel);
    let prev_key = LAST_KEY.swap(key, Ordering::AcqRel);
    if prev_hwnd == raw_hwnd && prev_key == key {
        return None;
    }
    Some(raw_hwnd)
}

/// Publish aggregate download progress (`0.0..=1.0`) to the OS dock/taskbar.
/// Deduplicated so redundant D-Bus / COM calls are never issued when values haven't changed.
pub fn update_dock_progress(
    rt: &tokio::runtime::Handle,
    hwnd: Option<isize>,
    state: TaskbarState,
    progress: f64,
    count: u32,
) {
    let safe_progress = if progress.is_finite() {
        progress.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let key = pack_key(state, safe_progress, count);

    #[cfg(target_os = "linux")]
    {
        let _ = hwnd;
        if LAST_KEY.swap(key, Ordering::AcqRel) == key {
            return;
        }
        emit_linux_unity_launcher(rt, state, safe_progress, count);
    }

    #[cfg(windows)]
    {
        let _ = rt;
        let Some(raw_hwnd) = claim_windows_update(hwnd, key) else {
            return;
        };
        if !win_taskbar::update(raw_hwnd, state, safe_progress) {
            LAST_KEY.store(u64::MAX, Ordering::Release);
        }
    }

    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (rt, hwnd, key, state, safe_progress, count);
    }
}

#[cfg(target_os = "linux")]
static LINUX_LAUNCHER_TX: parking_lot::Mutex<
    Option<tokio::sync::watch::Sender<(TaskbarState, f64, u32)>>,
> = parking_lot::Mutex::new(None);

#[cfg(target_os = "linux")]
static LINUX_CLEAR_ACK: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();

#[cfg(target_os = "linux")]
fn linux_clear_ack() -> &'static tokio::sync::Notify {
    LINUX_CLEAR_ACK.get_or_init(tokio::sync::Notify::new)
}

#[cfg(target_os = "linux")]
fn clear_linux_unity_launcher() {
    if let Some(tx) = LINUX_LAUNCHER_TX.lock().as_ref() {
        let _ = tx.send((TaskbarState::Idle, 0.0, 0));
    }
}

/// Flush the final `progress-visible=false` Unity launcher D-Bus signal on Linux before
/// Tokio runtime teardown, bounded to 300ms so shutdown never hangs if D-Bus is absent.
pub async fn flush_linux_taskbar_clear() {
    #[cfg(target_os = "linux")]
    {
        let Some(tx) = LINUX_LAUNCHER_TX.lock().clone() else {
            return;
        };
        let ack = linux_clear_ack();
        let notified = ack.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if tx.send((TaskbarState::Idle, 0.0, 0)).is_err() {
            return;
        }
        let _ = tokio::time::timeout(std::time::Duration::from_millis(300), notified).await;
    }
}

#[cfg(target_os = "linux")]
fn emit_linux_unity_launcher(
    rt: &tokio::runtime::Handle,
    state: TaskbarState,
    progress: f64,
    count: u32,
) {
    use std::collections::HashMap;
    use tokio::sync::watch;
    use zbus::zvariant::Value;

    let mut slot = LINUX_LAUNCHER_TX.lock();
    if let Some(tx) = slot.as_ref()
        && tx.send((state, progress, count)).is_ok()
    {
        return;
    }
    let (tx, mut rx) = watch::channel((state, progress, count));
    *slot = Some(tx);
    drop(slot);
    let app_uri = format!("application://{}.desktop", aether_core::APP_ID);
    rt.spawn(async move {
        let Ok(conn) = zbus::Connection::session().await else {
            // Allow future updates with the same key to retry initialization if D-Bus comes up.
            *LINUX_LAUNCHER_TX.lock() = None;
            LAST_KEY.store(u64::MAX, Ordering::Release);
            linux_clear_ack().notify_waiters();
            return;
        };
        loop {
            let (st, prog, cnt) = *rx.borrow_and_update();
            let visible = st != TaskbarState::Idle;
            let urgent = st == TaskbarState::Error;
            let mut props: HashMap<&str, Value<'_>> = HashMap::new();
            props.insert("progress", Value::F64(prog));
            props.insert("progress-visible", Value::Bool(visible));
            props.insert("count", Value::I64(cnt as i64));
            props.insert("count-visible", Value::Bool(cnt > 0));
            props.insert("urgent", Value::Bool(urgent));
            let _ = conn
                .emit_signal(
                    Option::<&str>::None,
                    "/dev/n3k0ch1/AetherDL",
                    "com.canonical.Unity.LauncherEntry",
                    "Update",
                    &(app_uri.as_str(), props),
                )
                .await;
            if st == TaskbarState::Idle && cnt == 0 {
                linux_clear_ack().notify_waiters();
            }
            if rx.changed().await.is_err() {
                break;
            }
        }
    });
}

#[cfg(windows)]
mod win_taskbar {
    use std::cell::RefCell;
    use std::ffi::c_void;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::HWND;
    use windows_sys::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
        CoUninitialize,
    };
    use windows_sys::Win32::UI::Shell::{
        TBPF_ERROR, TBPF_NOPROGRESS, TBPF_NORMAL, TBPF_PAUSED, TBPFLAG,
    };
    use windows_sys::core::{BOOL, GUID, HRESULT, IUnknown_Vtbl};

    use super::{TaskbarState, windows_taskbar_completed};

    const CLSID_TASKBAR_LIST: GUID = GUID::from_u128(0x56fdf344_fd6d_11d0_958a_006097c9a090);
    const IID_ITASKBAR_LIST3: GUID = GUID::from_u128(0xea1afb91_9e28_4b86_90e9_9e9f8a5eefaf);

    #[repr(C)]
    #[allow(non_snake_case)]
    struct ITaskbarList3Vtbl {
        unknown: IUnknown_Vtbl,
        HrInit: unsafe extern "system" fn(this: *mut c_void) -> HRESULT,
        AddTab: unsafe extern "system" fn(this: *mut c_void, hwnd: HWND) -> HRESULT,
        DeleteTab: unsafe extern "system" fn(this: *mut c_void, hwnd: HWND) -> HRESULT,
        ActivateTab: unsafe extern "system" fn(this: *mut c_void, hwnd: HWND) -> HRESULT,
        SetActiveAlt: unsafe extern "system" fn(this: *mut c_void, hwnd: HWND) -> HRESULT,
        MarkFullscreenWindow:
            unsafe extern "system" fn(this: *mut c_void, hwnd: HWND, fullscreen: BOOL) -> HRESULT,
        SetProgressValue: unsafe extern "system" fn(
            this: *mut c_void,
            hwnd: HWND,
            completed: u64,
            total: u64,
        ) -> HRESULT,
        SetProgressState:
            unsafe extern "system" fn(this: *mut c_void, hwnd: HWND, flags: TBPFLAG) -> HRESULT,
    }

    #[repr(C)]
    struct ITaskbarList3Com {
        vtbl: *const ITaskbarList3Vtbl,
    }

    struct CachedTaskbarList3 {
        ptr: *mut ITaskbarList3Com,
        co_init_owned: bool,
    }

    impl CachedTaskbarList3 {
        fn create() -> Option<Self> {
            unsafe {
                // Every CoInitializeEx returning S_OK (0) or S_FALSE (1) increments the thread's
                // COM init count and must be paired with CoUninitialize().
                let co_hr = CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED as u32);
                let co_init_owned = co_hr == 0 || co_hr == 1;
                let mut raw: *mut c_void = null_mut();
                let hr = CoCreateInstance(
                    &CLSID_TASKBAR_LIST,
                    null_mut(),
                    CLSCTX_INPROC_SERVER,
                    &IID_ITASKBAR_LIST3,
                    &mut raw,
                );
                if hr < 0 || raw.is_null() {
                    if co_init_owned {
                        CoUninitialize();
                    }
                    return None;
                }
                let com = raw.cast::<ITaskbarList3Com>();
                let init_hr = ((*(*com).vtbl).HrInit)(raw);
                if init_hr < 0 {
                    let _ = ((*(*com).vtbl).unknown.Release)(raw);
                    if co_init_owned {
                        CoUninitialize();
                    }
                    return None;
                }
                Some(Self {
                    ptr: com,
                    co_init_owned,
                })
            }
        }

        fn set_progress(&self, hwnd: HWND, state: TaskbarState, progress: f64) {
            let flags = match state {
                TaskbarState::Idle => TBPF_NOPROGRESS,
                TaskbarState::Active => TBPF_NORMAL,
                TaskbarState::Paused => TBPF_PAUSED,
                TaskbarState::Error => TBPF_ERROR,
            };
            unsafe {
                let this = self.ptr.cast::<c_void>();
                let vtbl = &*(*self.ptr).vtbl;
                // Call SetProgressValue BEFORE SetProgressState so Windows Explorer never
                // resets TBPF_PAUSED / TBPF_ERROR back to TBPF_NORMAL when setting the bar value.
                if state != TaskbarState::Idle {
                    let completed = windows_taskbar_completed(state, progress);
                    let _ = (vtbl.SetProgressValue)(this, hwnd, completed, 1000);
                }
                let _ = (vtbl.SetProgressState)(this, hwnd, flags);
            }
        }
    }

    impl Drop for CachedTaskbarList3 {
        fn drop(&mut self) {
            unsafe {
                if !self.ptr.is_null() {
                    let _ = ((*(*self.ptr).vtbl).unknown.Release)(self.ptr.cast::<c_void>());
                    self.ptr = null_mut();
                }
                if self.co_init_owned {
                    CoUninitialize();
                    self.co_init_owned = false;
                }
            }
        }
    }

    thread_local! {
        static TASKBAR_LIST3: RefCell<Option<CachedTaskbarList3>> = const { RefCell::new(None) };
    }

    pub(super) fn update(raw_hwnd: isize, state: TaskbarState, progress: f64) -> bool {
        TASKBAR_LIST3.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
                *slot = CachedTaskbarList3::create();
            }
            if let Some(tb) = slot.as_ref() {
                tb.set_progress(raw_hwnd as HWND, state, progress);
                true
            } else {
                false
            }
        })
    }

    pub(super) fn cleanup() {
        TASKBAR_LIST3.with(|cell| {
            cell.borrow_mut().take();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pack_key_separates_state_large_count_and_progress_without_bit_overlap() {
        // Large counts (even u32::MAX) must never bleed into state bits (48..=49)
        let states = [
            TaskbarState::Idle,
            TaskbarState::Active,
            TaskbarState::Paused,
            TaskbarState::Error,
        ];
        for (idx, &st) in states.iter().enumerate() {
            let k_zero = pack_key(st, 0.0, 0);
            let k_big = pack_key(st, 1.0, u32::MAX);
            assert_eq!(k_zero >> 48, idx as u64);
            assert_eq!(k_big >> 48, idx as u64);
            assert_eq!((k_big >> 16) & 0xFFFF_FFFF, MAX_PACKED_COUNT as u64);
            assert_eq!(k_big & 0xFFFF, 100);
        }

        // Distinct states with identical max count and progress must produce distinct keys
        let k_active = pack_key(TaskbarState::Active, 0.5, u32::MAX);
        let k_paused = pack_key(TaskbarState::Paused, 0.5, u32::MAX);
        let k_error = pack_key(TaskbarState::Error, 0.5, u32::MAX);
        assert_ne!(k_active, k_paused);
        assert_ne!(k_active, k_error);
        assert_ne!(k_paused, k_error);

        // Non-finite progress safely clamps to 0%
        assert_eq!(pack_key(TaskbarState::Active, f64::NAN, 2) & 0xFFFF, 0);
    }

    #[test]
    fn windows_taskbar_completed_floors_zero_error_and_paused_for_visibility() {
        assert_eq!(windows_taskbar_completed(TaskbarState::Error, 0.0), 1000);
        assert_eq!(
            windows_taskbar_completed(TaskbarState::Error, f64::NAN),
            1000
        );
        assert_eq!(windows_taskbar_completed(TaskbarState::Error, 0.45), 450);

        assert_eq!(windows_taskbar_completed(TaskbarState::Paused, 0.0), 100);
        assert_eq!(windows_taskbar_completed(TaskbarState::Paused, 0.05), 100);
        assert_eq!(windows_taskbar_completed(TaskbarState::Paused, 0.65), 650);

        assert_eq!(windows_taskbar_completed(TaskbarState::Active, 0.0), 0);
        assert_eq!(windows_taskbar_completed(TaskbarState::Active, 0.5), 500);
    }

    #[test]
    fn windows_dedup_guards_null_hwnd_tracks_hwnd_change_and_resets() {
        reset_taskbar_dedup();
        let k1 = pack_key(TaskbarState::Active, 0.5, 2);

        // Missing or zero HWND must return None WITHOUT mutating LAST_KEY
        assert_eq!(claim_windows_update(None, k1), None);
        assert_eq!(claim_windows_update(Some(0), k1), None);
        assert_eq!(LAST_KEY.load(Ordering::Acquire), u64::MAX);

        // First valid HWND dispatches; repeat with identical HWND+key deduplicates
        assert_eq!(claim_windows_update(Some(0x1001), k1), Some(0x1001));
        assert_eq!(claim_windows_update(Some(0x1001), k1), None);

        // Recreated window (new HWND) bypasses dedup even with identical key
        assert_eq!(claim_windows_update(Some(0x2002), k1), Some(0x2002));
        assert_eq!(claim_windows_update(Some(0x2002), k1), None);

        // Explicit reset allows re-emission on the same HWND
        reset_taskbar_dedup();
        assert_eq!(claim_windows_update(Some(0x2002), k1), Some(0x2002));
        reset_taskbar_dedup();
    }
}
