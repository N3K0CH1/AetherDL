// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Reactive UI Controller bridging `AetherEngine` with Slint's `AppWindow` and `AppTray`.
//! Organized into modular submodules for window/tray/geometry, downloads/history/multi-select,
//! LinkGrabber/thumbnails, settings, overlays/updater/context-menus, and unit tests.

mod downloads;
mod grabber;
mod overlays;
mod settings;
mod window;

pub use window::{cleanup_tray, restore_window_geometry};

#[cfg(test)]
mod tests;

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aether_core::APP_VERSION;
use aether_core::models::{
    AppSettings, DownloadItem, DownloadStatus, EngineStatusRow, ProxySummary, ProxyUiStatus,
    new_short_id,
};
use aether_core::platform::{open_external_url, open_path};
use aether_engine::CaptureActivity;
use aether_engine::{AetherEngine, EngineEvent, EngineSnapshot, GrabberSnapshot};
use aether_i18n::Translator;
use parking_lot::Mutex;
use slint::winit_030::WinitWindowAccessor;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};
use tokio::runtime::Handle as TokioHandle;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tracing::{debug, warn};

use crate::clipboard::ClipboardHandle;
use crate::gpu_renderer::{GpuSharedState, borrowed_gl_image};
use crate::i18n_sync::{apply_translations, apply_tray_translations};
use crate::models_bridge::{
    build_command_palette_items, build_context_menu_for_stage, build_shortcuts_rows,
    capture_activity_to_pill, compute_settings_search_matches, format_bytes, format_limit_kbps,
    format_speed, proxy_ui_to_row, quota_snapshot_to_rows, settings_to_slint,
};
use crate::motion::{
    CoreSatellite, MotionEngine, UniverseStar, category_rgb, pack_speed_samples_f64,
};
use crate::software_canvas::{render_core_software, render_starmap_software};
use crate::sparkline::render_sparkline_styled;
use crate::taskbar::{TaskbarState, update_dock_progress};
use crate::{
    AppTray, AppWindow, ChunkBarData, DownloadRow, GrabbedRow, GrabberStore, OverlayStore,
    QuotaRow, QuotasStore, SettingsStore, Theme, ToastRow, Tr,
};

pub(super) const CONFIRM_DISARM_SECS: u64 = 4;
pub(super) const TOAST_AUTO_DISMISS_SECS: u64 = 5;
pub(super) const MAX_EPHEMERAL_TOASTS: usize = 4;
pub(super) const MAX_ACTIVE_TOASTS: usize = 6;

pub(super) type DbJob = Box<dyn FnOnce(&Arc<AetherEngine>) + Send>;
type MotionTimerSlot = (Rc<slint::Timer>, Rc<RefCell<Instant>>);

thread_local! {
    /// Holds the live `AppTray` instance on the main UI thread so tray menu i18n updates,
    /// dynamic throughput tooltips, and clean hide-on-quit work without cross-thread `Rc` issues.
    pub(super) static ACTIVE_TRAY: RefCell<Option<AppTray>> = const { RefCell::new(None) };

    /// Holds the UI-thread kinetic animation timer + `last_tick` timestamp so the 16ms timer can
    /// fully stop at true `0 Hz` when idle/minimized/hidden and restart instantaneously on wake.
    pub(super) static ACTIVE_MOTION_TIMER: RefCell<Option<MotionTimerSlot>> =
        const { RefCell::new(None) };

    /// Persistent `VecModel<GrabbedRow>` bound once to `AppWindow.grabbed-items` and mutated
    /// in place on `GrabberUpdated` so active inline edits and format popups are preserved.
    pub(super) static GRABBER_MODEL: RefCell<Option<Rc<VecModel<GrabbedRow>>>> = const { RefCell::new(None) };

    /// Persistent `VecModel<DownloadRow>` bound once to `AppWindow.downloads` and mutated
    /// in place on `DownloadsUpdated` so progress animations, hover/click states, and error
    /// text selection are preserved across 500ms telemetry ticks.
    pub(super) static DOWNLOADS_MODEL: RefCell<Option<Rc<VecModel<DownloadRow>>>> = const { RefCell::new(None) };

    /// Pre-filtered top-4 active/seeding downloads bound to `AppWindow.focus-active-downloads`
    /// so Focus Mode's satellite legend stays centered with zero invisible `0×0` flex gaps.
    pub(super) static FOCUS_DOWNLOADS_MODEL: RefCell<Option<Rc<VecModel<DownloadRow>>>> = const { RefCell::new(None) };

    /// Persistent `VecModel<DownloadRow>` bound once to `AppWindow.history-items` and mutated
    /// in place so completed history cards preserve stable widget identity across updates.
    pub(super) static HISTORY_MODEL: RefCell<Option<Rc<VecModel<DownloadRow>>>> = const { RefCell::new(None) };

    /// Persistent `VecModel<QuotaRow>` bound once to `AppWindow.quotas` and mutated in place
    /// so quota cards preserve hover/click states across 500ms updates.
    pub(super) static QUOTAS_MODEL: RefCell<Option<Rc<VecModel<QuotaRow>>>> = const { RefCell::new(None) };
}

#[derive(Debug, Clone)]
pub(super) enum CtxTarget {
    Download { id: String, is_history: bool },
    GrabberItem(String),
    GrabberPackage(String),
    Stage,
}

#[derive(Debug, Clone)]
pub(super) struct UiToast {
    pub(super) id: String,
    pub(super) kind: String,
    pub(super) title: String,
    pub(super) message: String,
    pub(super) persistent: bool,
    pub(super) action_hint: String,
    pub(super) action_route: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum ConfirmKey {
    ClearDone,
    ClearHistory,
    ClearGrabber,
    ClearPasswords,
    ClearProxies,
    ActiveCancel,
    BatchRemove,
    InspectorDelete,
}

#[derive(Debug, Default)]
pub(super) struct ArmedEntry {
    pub(super) armed: bool,
    pub(super) target_id: Option<String>,
    pub(super) token: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SparklineKey {
    pub(super) samples_bits: Vec<u64>,
    pub(super) dark_mode: bool,
    pub(super) glow_bits: u32,
    pub(super) accent_index: u32,
    pub(super) high_contrast: bool,
}

impl SparklineKey {
    pub(super) fn from_inputs(
        samples: &[f64],
        dark_mode: bool,
        glow_strength: f32,
        accent_index: u32,
        high_contrast: bool,
    ) -> Self {
        Self {
            samples_bits: samples.iter().map(|v| v.to_bits()).collect(),
            dark_mode,
            glow_bits: glow_strength.to_bits(),
            accent_index,
            high_contrast,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PendingWindowGeometry {
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) x: Option<i32>,
    pub(super) y: Option<i32>,
    pub(super) maximized: bool,
    pub(super) has_unmaximized_bounds: bool,
}

pub(super) struct UiState {
    pub(super) cached_translator: Translator,
    pub(super) active_view: String,
    pub(super) active_category: String,
    pub(super) dl_status_filter: String,
    pub(super) dl_search: String,
    pub(super) dl_sort: String,
    pub(super) hist_search: String,
    pub(super) hist_sort: String,
    pub(super) hovered_history_star_id: String,
    pub(super) grab_search: String,
    pub(super) collapsed_pkgs: HashSet<String>,
    pub(super) quota_filter: String,
    pub(super) quota_search: String,
    pub(super) settings_cat: String,
    pub(super) settings_search: String,
    pub(super) inspected_id: Option<String>,
    pub(super) multi_selected_dl_ids: HashSet<String>,
    pub(super) dl_anchor_id: Option<String>,
    pub(super) dl_kb_focus_id: Option<String>,
    pub(super) grabber_anchor_id: Option<String>,
    pub(super) grabber_kb_focus_id: Option<String>,
    pub(super) thumb_inflight: HashSet<String>,
    pub(super) thumb_failed: HashMap<String, Instant>,
    pub(super) expected_sha256: String,
    pub(super) next_sha_job_id: u64,
    pub(super) active_sha_jobs: HashMap<String, u64>,
    pub(super) toasts: Vec<UiToast>,
    pub(super) ctx_target: Option<CtxTarget>,
    pub(super) armed: HashMap<ConfirmKey, ArmedEntry>,
    pub(super) next_arm_token: u64,
    pub(super) last_snapshot: EngineSnapshot,
    pub(super) last_grabber: GrabberSnapshot,
    pub(super) last_proxies: Vec<ProxyUiStatus>,
    pub(super) last_proxy_summary: ProxySummary,
    pub(super) testing_proxy_ids: HashSet<String>,
    pub(super) capture_activity: CaptureActivity,
    pub(super) last_sparkline_key: Option<SparklineKey>,
    pub(super) last_tray_tooltip: String,
    pub(super) last_window_title: String,
    pub(super) last_history_completed_count: Option<usize>,
    pub(super) last_stars_cache_key: Option<(usize, u64, String, String, String)>,
    pub(super) latest_app_update_tag: Option<String>,
    pub(super) pending_geometry: Option<PendingWindowGeometry>,
    pub(super) has_tray: bool,
    pub(super) quitting: bool,
}

impl UiState {
    pub(super) fn new(
        language: &str,
        snapshot: EngineSnapshot,
        grabber: GrabberSnapshot,
        proxies: Vec<ProxyUiStatus>,
        proxy_summary: ProxySummary,
    ) -> Self {
        Self {
            cached_translator: Translator::new(language),
            active_view: "downloads".into(),
            active_category: "all".into(),
            dl_status_filter: "all".into(),
            dl_search: String::new(),
            dl_sort: "queue".into(),
            hist_search: String::new(),
            hist_sort: "newest".into(),
            hovered_history_star_id: String::new(),
            grab_search: String::new(),
            collapsed_pkgs: HashSet::new(),
            quota_filter: "all".into(),
            quota_search: String::new(),
            settings_cat: "all".into(),
            settings_search: String::new(),
            inspected_id: None,
            multi_selected_dl_ids: HashSet::new(),
            dl_anchor_id: None,
            dl_kb_focus_id: None,
            grabber_anchor_id: None,
            grabber_kb_focus_id: None,
            thumb_inflight: HashSet::new(),
            thumb_failed: HashMap::new(),
            expected_sha256: String::new(),
            next_sha_job_id: 1,
            active_sha_jobs: HashMap::new(),
            toasts: Vec::new(),
            ctx_target: None,
            armed: HashMap::new(),
            next_arm_token: 1,
            last_snapshot: snapshot,
            last_grabber: grabber,
            last_proxies: proxies,
            last_proxy_summary: proxy_summary,
            testing_proxy_ids: HashSet::new(),
            capture_activity: CaptureActivity::default(),
            last_sparkline_key: None,
            last_tray_tooltip: String::new(),
            last_window_title: String::new(),
            last_history_completed_count: None,
            last_stars_cache_key: None,
            latest_app_update_tag: None,
            pending_geometry: None,
            has_tray: false,
            quitting: false,
        }
    }

    pub(super) fn is_armed(&self, key: ConfirmKey, expected_target: Option<&str>) -> bool {
        self.armed
            .get(&key)
            .map(|e| {
                e.armed && (expected_target.is_none() || e.target_id.as_deref() == expected_target)
            })
            .unwrap_or(false)
    }

    pub(super) fn armed_target(&self, key: ConfirmKey) -> Option<String> {
        self.armed
            .get(&key)
            .filter(|e| e.armed)
            .and_then(|e| e.target_id.clone())
    }

    pub(super) fn arm(&mut self, key: ConfirmKey, target_id: Option<String>) -> u64 {
        let tok = self.next_arm_token;
        self.next_arm_token = self.next_arm_token.wrapping_add(1).max(1);
        self.armed.insert(
            key,
            ArmedEntry {
                armed: true,
                target_id,
                token: tok,
            },
        );
        tok
    }

    pub(super) fn disarm(&mut self, key: ConfirmKey) {
        self.armed.remove(&key);
    }

    pub(super) fn disarm_all(&mut self) -> bool {
        let had = !self.armed.is_empty();
        self.armed.clear();
        had
    }

    pub(super) fn disarm_if_token(&mut self, key: ConfirmKey, token: u64) -> bool {
        if let Some(e) = self.armed.get(&key)
            && e.token == token
        {
            self.armed.remove(&key);
            return true;
        }
        false
    }

    pub(super) fn begin_sha_job(&mut self, id: &str) -> Option<u64> {
        if self.active_sha_jobs.contains_key(id) {
            return None;
        }
        let job_id = self.next_sha_job_id;
        self.next_sha_job_id = self.next_sha_job_id.wrapping_add(1).max(1);
        self.active_sha_jobs.insert(id.to_string(), job_id);
        Some(job_id)
    }

    pub(super) fn finish_sha_job(&mut self, id: &str, job_id: u64) -> bool {
        if self.active_sha_jobs.get(id).copied() == Some(job_id) {
            self.active_sha_jobs.remove(id);
            true
        } else {
            false
        }
    }

    pub(super) fn invalidate_sha_job(&mut self, id: &str) {
        self.active_sha_jobs.remove(id);
    }

    pub(super) fn invalidate_all_sha_jobs(&mut self) {
        self.active_sha_jobs.clear();
    }

    pub(super) fn is_sha_computing(&self, id: &str) -> bool {
        self.active_sha_jobs.contains_key(id)
    }

    pub(super) fn is_inspected_sha_computing(&self) -> bool {
        self.inspected_id
            .as_deref()
            .is_some_and(|id| self.is_sha_computing(id))
    }

    /// Record the currently hovered Universe (History) card ID; returns `true` when changed.
    pub(super) fn set_hovered_history_star(&mut self, id: &str) -> bool {
        if self.hovered_history_star_id != id {
            self.hovered_history_star_id.clear();
            self.hovered_history_star_id.push_str(id);
            true
        } else {
            false
        }
    }

    /// Recompute Universe Constellation stars preserving active `hist_search`, `active_category`,
    /// and `hovered_history_star_id`.
    pub(super) fn compute_universe_stars(&self) -> Arc<[UniverseStar]> {
        Arc::from(
            build_universe_stars(
                &self.last_snapshot.downloads,
                &self.hist_search,
                &self.active_category,
                &self.hovered_history_star_id,
            )
            .0,
        )
    }
}

/// RAII guard keeping the UI-thread kinetic animation timer alive until `AppWindow` exits,
/// clearing the thread-local timer registry on drop.
pub struct MotionTimerGuard {
    _timer: Rc<slint::Timer>,
}

impl Drop for MotionTimerGuard {
    fn drop(&mut self) {
        self._timer.stop();
        ACTIVE_MOTION_TIMER.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }
}

/// Local UI-thread cache of bound OpenGL FBO texture descriptors and `gl_epoch` tracked by
/// `start_motion_timer`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct MotionGpuTexCache {
    pub(super) gl_epoch: u64,
    pub(super) core: Option<crate::gpu_renderer::GpuTexDesc>,
    pub(super) waveform: Option<crate::gpu_renderer::GpuTexDesc>,
    pub(super) starmap: Option<crate::gpu_renderer::GpuTexDesc>,
}

impl MotionGpuTexCache {
    /// Detect `gl_epoch` changes (from `RenderingSetup`, `RenderingTeardown`, or `hide_to_tray`)
    /// and invalidate cached descriptors while `gpu_active` so identical GL texture names rebind.
    pub(super) fn advance_epoch(&mut self, gl_epoch: u64, gpu_active: bool) -> bool {
        if gl_epoch == self.gl_epoch {
            return false;
        }
        self.gl_epoch = gl_epoch;
        if gpu_active {
            self.core = None;
            self.waveform = None;
            self.starmap = None;
        }
        true
    }
}

/// Extract a compact, safe display hostname (e.g. `fileq.net`, `mega.nz`, or `Magnet`) from a URL.
pub(super) fn extract_display_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.to_ascii_lowercase().starts_with("magnet:") {
        return Some("Magnet Link".to_string());
    }
    let after_scheme = trimmed.split_once("://")?.1;
    let authority = after_scheme.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = host_port
        .strip_prefix('[')
        .and_then(|s| s.split(']').next())
        .unwrap_or_else(|| host_port.split(':').next().unwrap_or(""));
    let clean = host.trim_start_matches("www.").trim().to_ascii_lowercase();
    if clean.is_empty() || clean.len() > 42 || !clean.contains('.') {
        return None;
    }
    Some(clean)
}

/// Central desktop UI controller shared between Slint callbacks and Tokio tasks.
pub struct UiController {
    pub engine: Arc<AetherEngine>,
    pub rt: TokioHandle,
    pub clipboard: ClipboardHandle,
    pub(super) window_weak: Weak<AppWindow>,
    pub(super) state: Mutex<UiState>,
    pub(super) shutdown_requested: AtomicBool,
    pub(crate) window_visible: Arc<AtomicBool>,
    pub(crate) window_minimized: AtomicBool,
    pub(super) downloads_dirty: Arc<AtomicBool>,
    pub(super) torrent_status_gen: Arc<AtomicU64>,
    pub(super) capture_status_gen: Arc<AtomicU64>,
    pub(super) geometry_save_gen: Arc<AtomicU64>,
    pub(super) db_tx: mpsc::UnboundedSender<DbJob>,
    pub(super) thumb_sem: Arc<Semaphore>,
    pub(super) gpu_shared: Arc<Mutex<GpuSharedState>>,
    pub(crate) motion: Arc<Mutex<MotionEngine>>,
    pub(super) celebrated_record_bps: Mutex<f64>,
    pub(super) record_flare_until: Mutex<Option<Instant>>,
    pub(super) last_lifetime_completed_count: Mutex<Option<u64>>,
    pub(super) cached_grab_err_count: AtomicI32,
    pub(super) cached_err_toast_count: AtomicI32,
}

/// Build an `rfd::AsyncFileDialog` parented to the live `AppWindow` (when available) so
/// native OS file pickers stay properly stacked above the main window.
pub(super) fn new_file_dialog(
    window: Option<&AppWindow>,
    title: impl Into<String>,
) -> rfd::AsyncFileDialog {
    let mut dlg = rfd::AsyncFileDialog::new().set_title(title);
    if let Some(w) = window {
        let mut parented: Option<rfd::AsyncFileDialog> = None;
        let base = std::mem::replace(&mut dlg, rfd::AsyncFileDialog::new());
        let slot = RefCell::new(Some(base));
        w.window().with_winit_window(|ww| {
            if let Some(d) = slot.borrow_mut().take() {
                parented = Some(d.set_parent(ww));
            }
        });
        dlg = parented.unwrap_or_else(|| slot.into_inner().unwrap_or_default());
    }
    dlg
}

impl UiController {
    /// Construct and wire `UiController` to `AppWindow` (and optional `AppTray`).
    pub fn attach(
        engine: Arc<AetherEngine>,
        rt: TokioHandle,
        clipboard: ClipboardHandle,
        window: &AppWindow,
        tray: Option<AppTray>,
        gpu_shared: Arc<Mutex<GpuSharedState>>,
    ) -> Arc<Self> {
        let settings = engine.get_settings();
        let snap = engine.snapshot();
        let initial_record_bps = snap.peak_speed_bps;
        let grab = engine.grabber_snapshot();
        let (proxies, proxy_summary) = engine.proxies_snapshot();
        let capture_activity = engine.capture_status();

        let mut ui_state = UiState::new(&settings.language, snap, grab, proxies, proxy_summary);
        ui_state.capture_activity = capture_activity;
        ui_state.has_tray = tray.is_some();

        let grabber_model = Rc::new(VecModel::<GrabbedRow>::default());
        window
            .global::<GrabberStore>()
            .set_items(ModelRc::from(grabber_model.clone()));
        GRABBER_MODEL.with(|cell| {
            *cell.borrow_mut() = Some(grabber_model);
        });

        let downloads_model = Rc::new(VecModel::<DownloadRow>::default());
        window.set_downloads(ModelRc::from(downloads_model.clone()));
        DOWNLOADS_MODEL.with(|cell| {
            *cell.borrow_mut() = Some(downloads_model);
        });

        let focus_downloads_model = Rc::new(VecModel::<DownloadRow>::default());
        window.set_focus_active_downloads(ModelRc::from(focus_downloads_model.clone()));
        FOCUS_DOWNLOADS_MODEL.with(|cell| {
            *cell.borrow_mut() = Some(focus_downloads_model);
        });

        let history_model = Rc::new(VecModel::<DownloadRow>::default());
        window.set_history_items(ModelRc::from(history_model.clone()));
        HISTORY_MODEL.with(|cell| {
            *cell.borrow_mut() = Some(history_model);
        });

        let quotas_model = Rc::new(VecModel::<QuotaRow>::default());
        window
            .global::<QuotasStore>()
            .set_quotas(ModelRc::from(quotas_model.clone()));
        QUOTAS_MODEL.with(|cell| {
            *cell.borrow_mut() = Some(quotas_model);
        });

        // Serialized FIFO background DB/settings worker so UI frames never block on SQLite.
        let (db_tx, mut db_rx) = mpsc::unbounded_channel::<DbJob>();
        let db_engine = Arc::clone(&engine);
        rt.spawn(async move {
            while let Some(job) = db_rx.recv().await {
                let eng = Arc::clone(&db_engine);
                let _ = tokio::task::spawn_blocking(move || job(&eng)).await;
            }
        });

        let ctrl = Arc::new(Self {
            engine,
            rt,
            clipboard,
            window_weak: window.as_weak(),
            state: Mutex::new(ui_state),
            shutdown_requested: AtomicBool::new(false),
            window_visible: Arc::new(AtomicBool::new(true)),
            window_minimized: AtomicBool::new(false),
            downloads_dirty: Arc::new(AtomicBool::new(false)),
            torrent_status_gen: Arc::new(AtomicU64::new(0)),
            capture_status_gen: Arc::new(AtomicU64::new(0)),
            geometry_save_gen: Arc::new(AtomicU64::new(0)),
            db_tx,
            thumb_sem: Arc::new(Semaphore::new(grabber::THUMB_MAX_CONCURRENT)),
            gpu_shared,
            motion: Arc::new(Mutex::new(MotionEngine::new())),
            celebrated_record_bps: Mutex::new(initial_record_bps),
            record_flare_until: Mutex::new(None),
            last_lifetime_completed_count: Mutex::new(None),
            cached_grab_err_count: AtomicI32::new(0),
            cached_err_toast_count: AtomicI32::new(0),
        });

        // Register synchronous GPU lifecycle hooks so RenderingTeardown drops every
        // BorrowedOpenGLTexture before gl.delete_texture and RenderingSetup binds fresh FBO
        // textures immediately before Frame 0 paints.
        {
            let weak_td = window.as_weak();
            let shared_td = Arc::downgrade(&ctrl.gpu_shared);
            let weak_su = window.as_weak();
            let shared_su = Arc::downgrade(&ctrl.gpu_shared);
            let ctrl_su = Arc::downgrade(&ctrl);
            ctrl.gpu_shared.lock().set_lifecycle_hooks(
                move || {
                    if let Some(s) = shared_td.upgrade() {
                        s.lock().bound_starmap_tex_id = 0;
                    }
                    if let Some(w) = weak_td.upgrade() {
                        w.set_core_image(slint::Image::default());
                        w.set_sparkline_image(slint::Image::default());
                        w.set_starmap_image(slint::Image::default());
                    }
                },
                move |core_tex, wave_tex, star_tex| {
                    if let Some(w) = weak_su.upgrade() {
                        if let Some(ci) = borrowed_gl_image(core_tex) {
                            w.set_core_image(ci);
                        }
                        if let Some(wi) = borrowed_gl_image(wave_tex) {
                            w.set_sparkline_image(wi);
                        }
                        if let Some(si) = borrowed_gl_image(star_tex) {
                            w.set_starmap_image(si);
                            if let Some(s) = shared_su.upgrade() {
                                s.lock().bound_starmap_tex_id = star_tex.0;
                            }
                        }
                    }
                    if let Some(c) = ctrl_su.upgrade() {
                        c.motion.lock().wake();
                        c.wake_motion_timer();
                    }
                },
            );
        }

        // Apply initial i18n, Theme, Settings, and projections before wiring callbacks
        let tr = ctrl.translator();
        apply_translations(window, tr);
        if let Some(ref t) = tray {
            apply_tray_translations(t, tr);
            t.set_tray_tooltip(SharedString::from("AetherDL"));
        }
        window.set_app_version(SharedString::from(APP_VERSION));
        ctrl.apply_theme_to_window(window, &settings);
        ctrl.sync_settings_to_window(window, &settings, true);
        ctrl.refresh_capture_browser_status(window);
        ctrl.refresh_torrent_status(window);
        ctrl.refresh_all_views(window);

        // Wire every AppWindow callback
        ctrl.wire_window_management(window);
        ctrl.wire_navigation_and_global(window);
        ctrl.wire_downloads_and_history(window);
        ctrl.wire_grabber(window);
        ctrl.wire_quotas(window);
        ctrl.wire_settings(window);
        ctrl.wire_overlays_and_modals(window);

        // Wire v3 Focus Mode, motion wake & star hover callbacks
        {
            let c = Arc::clone(&ctrl);
            let w_weak = window.as_weak();
            window.on_toggle_focus_mode(move || {
                if let Some(w) = w_weak.upgrade() {
                    let fm = w.get_focus_mode();
                    w.global::<Theme>().set_focus_mode(fm);
                    if fm {
                        c.refresh_downloads_and_history(&w);
                    }
                    c.motion.lock().set_focus_mode(fm);
                    c.wake_motion_timer();
                    w.window().request_redraw();
                }
            });
        }
        {
            let c = Arc::clone(&ctrl);
            window.on_cancel_drag_overlay(move || {
                c.motion.lock().set_dragging(false);
                c.wake_motion_timer();
            });
        }
        {
            let c = Arc::clone(&ctrl);
            window.on_motion_wake_requested(move || {
                c.motion.lock().wake();
                c.wake_motion_timer();
            });
        }
        {
            let c = Arc::clone(&ctrl);
            let w_weak = window.as_weak();
            window.on_hover_history_star(move |id| {
                let changed = c.state.lock().set_hovered_history_star(id.as_str());
                if changed && let Some(w) = w_weak.upgrade() {
                    c.refresh_universe_stars(&w);
                }
            });
        }

        // Wire optional AppTray and keep it alive on the UI thread
        if let Some(t) = tray {
            ctrl.wire_tray(&t);
            if let Err(e) = t.show() {
                warn!("System tray could not be shown (continuing without tray): {e}");
                ctrl.state.lock().has_tray = false;
            } else {
                ACTIVE_TRAY.with(|cell| {
                    *cell.borrow_mut() = Some(t);
                });
            }
        }

        // Subscribe to live AetherEngine event broadcast stream
        ctrl.spawn_engine_event_pump();

        ctrl
    }

    /// Pure helper deciding whether the 16ms kinetic timer can safely stop at true `0 Hz`.
    pub(super) fn should_stop_motion_timer(
        frozen: bool,
        rebound: bool,
        needs_frame: bool,
        record_banner_pending: bool,
        awaiting_gpu_tex: bool,
    ) -> bool {
        frozen && !rebound && !needs_frame && !record_banner_pending && !awaiting_gpu_tex
    }

    /// Wake the UI-thread 60Hz kinetic animation timer if it is currently parked at `0 Hz`.
    /// Safe to call from either the Slint UI thread or background Tokio tasks.
    pub fn wake_motion_timer(&self) {
        if !self.window_visible.load(Ordering::Acquire)
            || self.window_minimized.load(Ordering::Acquire)
        {
            return;
        }
        let woke_on_ui_thread = ACTIVE_MOTION_TIMER.with(|cell| {
            let slot = cell.borrow();
            if let Some((timer, last_tick)) = slot.as_ref() {
                if !timer.running() {
                    *last_tick.borrow_mut() = Instant::now();
                    timer.restart();
                }
                true
            } else {
                false
            }
        });
        if !woke_on_ui_thread {
            let _ = slint::invoke_from_event_loop(|| {
                ACTIVE_MOTION_TIMER.with(|cell| {
                    if let Some((timer, last_tick)) = cell.borrow().as_ref()
                        && !timer.running()
                    {
                        *last_tick.borrow_mut() = Instant::now();
                        timer.restart();
                    }
                });
            });
        }
    }

    /// Immediately park the UI-thread motion timer at `0 Hz` (e.g. on `hide_to_tray()`).
    pub(super) fn stop_motion_timer_on_ui_thread() {
        ACTIVE_MOTION_TIMER.with(|cell| {
            if let Some((timer, last_tick)) = cell.borrow().as_ref() {
                *last_tick.borrow_mut() = Instant::now();
                timer.stop();
            }
        });
    }

    /// Start the 60Hz active / true-0Hz idle kinetic animation timer driving `MotionEngine` and
    /// binding zero-copy GPU FBO textures (or `tiny-skia` software fallbacks) to `AppWindow`.
    pub fn start_motion_timer(self: &Arc<Self>, window: &AppWindow) -> MotionTimerGuard {
        let timer = Rc::new(slint::Timer::default());
        let weak = window.as_weak();
        let ctrl = Arc::clone(self);
        let last_tick = Rc::new(RefCell::new(Instant::now()));
        let gpu_cache = Rc::new(RefCell::new(MotionGpuTexCache::default()));
        let sw_counter = Rc::new(RefCell::new(0u32));
        let last_visual_key = Rc::new(RefCell::new((
            true,
            false,
            0u32,
            2u32,
            false,
            (0u32, 0u32),
            0u32,
        )));
        let last_failure_count = Rc::new(RefCell::new(0i32));

        // Seed initial software Core & StarMap immediately so frame 0 is never blank
        {
            let scene_init = ctrl.motion.lock().scene.clone();
            let scale_init = window.window().scale_factor().max(0.5);
            let (sw_w, sw_h) = software_starmap_dims(
                (window.get_starmap_logical_w() * scale_init).round() as u32,
                (window.get_starmap_logical_h() * scale_init).round() as u32,
            );
            window.set_core_image(render_core_software(&scene_init, 256));
            window.set_starmap_image(render_starmap_software(&scene_init, sw_w, sw_h));
        }

        ACTIVE_MOTION_TIMER.with(|cell| {
            *cell.borrow_mut() = Some((Rc::clone(&timer), Rc::clone(&last_tick)));
        });

        let timer_cb = Rc::clone(&timer);
        let last_tick_cb = Rc::clone(&last_tick);
        timer.start(
            slint::TimerMode::Repeated,
            Duration::from_millis(16),
            move || {
                let now = Instant::now();
                // Park the timer completely at 0 Hz while hidden in tray or minimized, keeping
                // `last_tick` fresh so `dt` never spikes when the window is restored.
                if !ctrl.window_visible.load(Ordering::Acquire)
                    || ctrl.window_minimized.load(Ordering::Acquire)
                {
                    *last_tick_cb.borrow_mut() = now;
                    timer_cb.stop();
                    return;
                }
                let Some(w) = weak.upgrade() else {
                    timer_cb.stop();
                    return;
                };
                let dt = {
                    let mut lt = last_tick_cb.borrow_mut();
                    let d = now.saturating_duration_since(*lt).as_secs_f32();
                    *lt = now;
                    d
                };

                let theme = w.global::<Theme>();
                let dark = theme.get_dark_mode();
                let hc = theme.get_high_contrast();
                let accent_idx = accent_index_from_str(theme.get_accent_variant().as_str());
                let (tier, glow_scale) = match theme.get_glow_intensity().as_str() {
                    "none" => (0u32, 0.0f32),
                    "subtle" => (1u32, 0.45f32),
                    "vivid" => (2u32, 1.0f32),
                    _ => (3u32, 1.35f32),
                };
                let (gpu_active_hint, max_tex_hint) = {
                    let g = ctrl.gpu_shared.lock();
                    (g.active_gpu, g.max_texture_size.max(1024))
                };
                let view_is_history = w.get_active_view() == "history";
                let starmap_open = view_is_history && w.get_starmap_visible();
                // Live exact logical aspect ratio & 1:1 physical pixel dimensions of the Universe Star Map sky box
                let starmap_aspect = w.get_starmap_aspect().clamp(1.5, 10.0);
                let waveform_aspect = w.get_waveform_aspect().clamp(1.2, 28.0);
                let scale = w.window().scale_factor().max(0.5);
                let sm_phys_w = (w.get_starmap_logical_w() * scale)
                    .round()
                    .clamp(320.0, 3840.min(max_tex_hint) as f32)
                    as u32;
                let sm_phys_h = (w.get_starmap_logical_h() * scale)
                    .round()
                    .clamp(120.0, 1024.min(max_tex_hint) as f32)
                    as u32;
                let vis_key = (
                    dark,
                    hc,
                    accent_idx,
                    tier,
                    starmap_open,
                    if starmap_open {
                        (sm_phys_w, sm_phys_h)
                    } else {
                        (0, 0)
                    },
                    (waveform_aspect * 10.0).round() as u32,
                );
                let vis_changed = {
                    let mut prev = last_visual_key.borrow_mut();
                    if *prev != vis_key {
                        *prev = vis_key;
                        true
                    } else {
                        false
                    }
                };

                // Gracefully expire Champagne Gold banner after 8s so Gold stays scarce & memorable
                let expire_record = {
                    let mut until = ctrl.record_flare_until.lock();
                    if until.is_some_and(|t| now >= t) {
                        *until = None;
                        true
                    } else {
                        false
                    }
                };
                if expire_record && w.get_speed_record_active() {
                    w.set_speed_record_active(false);
                }

                let (scene_snap, frozen, scene_dirty, settled_this_tick) = {
                    let orb_center = [w.get_orb_center_x(), w.get_orb_center_y()];
                    // Lock-free atomic read of grabber/toast error counts (zero UiState lock at 60Hz!)
                    let grab_err_cnt = ctrl.cached_grab_err_count.load(Ordering::Relaxed);
                    let err_toast_cnt = ctrl.cached_err_toast_count.load(Ordering::Relaxed);
                    let failure_total = w
                        .get_failed_count()
                        .saturating_add(grab_err_cnt)
                        .saturating_add(err_toast_cnt);
                    let failure_increased = {
                        let mut prev_fail = last_failure_count.borrow_mut();
                        let inc = failure_total > *prev_fail;
                        *prev_fail = failure_total;
                        inc
                    };
                    let has_failure = failure_total > 0;
                    let mut m = ctrl.motion.lock();
                    m.set_orb_center(orb_center);
                    m.scene.high_contrast = hc;
                    m.scene.accent_index = accent_idx;
                    m.scene.effects_tier = if hc { 0 } else { tier };
                    m.scene.glow_scale = if hc { 0.0 } else { glow_scale };
                    m.scene.waveform_aspect = waveform_aspect;
                    // Software Star Map is static between scene/resize/theme updates, so only keep
                    // the 60 Hz sky-drift animation active when the live GPU shader is running.
                    m.set_starmap_view_with_height(
                        starmap_open && gpu_active_hint,
                        starmap_aspect,
                        w.get_starmap_logical_h(),
                    );
                    let win_sz = w.window().size();
                    let win_lw = (win_sz.width as f32 / scale).max(1.0);
                    let win_lh = (win_sz.height as f32 / scale).max(1.0);
                    if starmap_open {
                        m.set_starmap_rect([
                            w.get_starmap_abs_x() / win_lw,
                            w.get_starmap_abs_y() / win_lh,
                            w.get_starmap_logical_w() / win_lw,
                            w.get_starmap_logical_h() / win_lh,
                        ]);
                    } else {
                        m.set_starmap_rect([0.0, 0.0, 0.0, 0.0]);
                    }
                    if hc {
                        m.snap_dark_mode(dark);
                        m.snap_error_alert(has_failure);
                    } else {
                        m.set_dark_mode(dark);
                        m.set_error_alert(has_failure);
                        if failure_increased && has_failure {
                            m.pulse_error_agitation();
                        }
                    }
                    if vis_changed {
                        m.wake();
                    }
                    let was_frozen = m.is_idle_frozen();
                    m.tick(dt);
                    let now_frozen = m.is_idle_frozen();
                    let dirty = m.take_scene_dirty();
                    (
                        m.scene.clone(),
                        now_frozen,
                        dirty,
                        !was_frozen && now_frozen,
                    )
                };
                let needs_frame = vis_changed || scene_dirty || settled_this_tick;

                let next_err_ui = if hc { 0.0 } else { scene_snap.error_blend };
                let cur_err_ui = theme.get_error_blend();
                if (cur_err_ui - next_err_ui).abs() >= 0.003
                    || (next_err_ui == 0.0 && cur_err_ui != 0.0)
                    || (next_err_ui == 1.0 && cur_err_ui != 1.0)
                {
                    theme.set_error_blend(next_err_ui);
                }

                let (gpu_active, gl_epoch, core_tex, wave_tex, star_tex, starmap_failed_size) = {
                    let mut g = ctrl.gpu_shared.lock();
                    g.scene = scene_snap.clone();
                    g.render_starmap = starmap_open;
                    g.starmap_desired_size = (sm_phys_w, sm_phys_h);
                    (
                        g.active_gpu,
                        g.gl_epoch,
                        g.core_tex,
                        g.waveform_tex,
                        g.starmap_tex,
                        g.starmap_failed_size,
                    )
                };

                let want_gpu_atmo = gpu_active && scene_snap.effects_tier >= 1 && !hc;
                if theme.get_gpu_atmosphere_active() != want_gpu_atmo {
                    theme.set_gpu_atmosphere_active(want_gpu_atmo);
                }

                let gl_epoch_changed = gpu_cache.borrow_mut().advance_epoch(gl_epoch, gpu_active);

                let star_tex_ready = star_tex
                    .is_some_and(|(_, sw, sh)| (sw, sh) == (sm_phys_w, sm_phys_h))
                    || starmap_failed_size == Some((sm_phys_w, sm_phys_h));
                let mut rebound = false;
                if gpu_active {
                    let (need_core, need_wave, need_star) = {
                        let c = gpu_cache.borrow();
                        (
                            core_tex.is_some() && c.core != core_tex,
                            wave_tex.is_some() && c.waveform != wave_tex,
                            star_tex.is_some() && c.starmap != star_tex,
                        )
                    };
                    if need_core && let Some(ci) = core_tex.and_then(borrowed_gl_image) {
                        w.set_core_image(ci);
                        gpu_cache.borrow_mut().core = core_tex;
                        rebound = true;
                    }
                    if need_wave && let Some(wi) = wave_tex.and_then(borrowed_gl_image) {
                        w.set_sparkline_image(wi);
                        gpu_cache.borrow_mut().waveform = wave_tex;
                        rebound = true;
                    }
                    if need_star && let Some(si) = star_tex.and_then(borrowed_gl_image) {
                        w.set_starmap_image(si);
                        gpu_cache.borrow_mut().starmap = star_tex;
                        if let Some((tex_id, _, _)) = star_tex {
                            ctrl.gpu_shared.lock().bound_starmap_tex_id = tex_id;
                        }
                        rebound = true;
                    }
                    if rebound
                        || !frozen
                        || needs_frame
                        || core_tex.is_none()
                        || wave_tex.is_none()
                        || (starmap_open && !star_tex_ready)
                    {
                        w.window().request_redraw();
                    }
                } else {
                    let had_bound = {
                        let mut c = gpu_cache.borrow_mut();
                        c.core.take().is_some()
                            | c.waveform.take().is_some()
                            | c.starmap.take().is_some()
                    };
                    if had_bound || gl_epoch_changed {
                        ctrl.gpu_shared.lock().bound_starmap_tex_id = 0;
                        ctrl.state.lock().last_sparkline_key = None;
                        let (sw_w, sw_h) = software_starmap_dims(sm_phys_w, sm_phys_h);
                        w.set_core_image(render_core_software(&scene_snap, 256));
                        w.set_starmap_image(render_starmap_software(&scene_snap, sw_w, sw_h));
                        let samples_f64: Vec<f64> =
                            scene_snap.speed_samples.iter().map(|&v| v as f64).collect();
                        w.set_sparkline_image(render_sparkline_styled(
                            &samples_f64,
                            dark,
                            glow_scale,
                            accent_idx,
                            hc,
                        ));
                        w.window().request_redraw();
                        rebound = true;
                    } else if !frozen || needs_frame {
                        // Software fallback updates at ~20fps when active (or immediately on theme/accent/scene change)
                        let mut cnt = sw_counter.borrow_mut();
                        *cnt = cnt.wrapping_add(1);
                        if needs_frame || *cnt % 3 == 0 {
                            w.set_core_image(render_core_software(&scene_snap, 256));
                            if starmap_open {
                                let (sw_w, sw_h) = software_starmap_dims(sm_phys_w, sm_phys_h);
                                w.set_starmap_image(render_starmap_software(
                                    &scene_snap,
                                    sw_w,
                                    sw_h,
                                ));
                            }
                        }
                    }
                }

                let record_banner_pending = ctrl.record_flare_until.lock().is_some();
                let cache_matches = {
                    let c = gpu_cache.borrow();
                    c.core == core_tex
                        && c.waveform == wave_tex
                        && (!starmap_open || c.starmap == star_tex)
                };
                let awaiting_gpu_tex = gpu_active
                    && (core_tex.is_none()
                        || wave_tex.is_none()
                        || (starmap_open && !star_tex_ready)
                        || !cache_matches);
                if Self::should_stop_motion_timer(
                    frozen,
                    rebound,
                    needs_frame,
                    record_banner_pending,
                    awaiting_gpu_tex,
                ) {
                    timer_cb.stop();
                }
            },
        );
        MotionTimerGuard { _timer: timer }
    }

    /// Peek the OS clipboard once (e.g. on window focus) and populate the smart Omnibar
    /// `Paste <host>` pill if a supported URL is ready, without any background polling.
    /// Caps scanned clipboard slices to 64 KiB and offloads >4 KiB regex scans to `spawn_blocking`.
    pub fn refresh_clipboard_host_hint(self: &Arc<Self>) {
        const MAX_CLIP_SCAN_BYTES: usize = 64 * 1024;
        const BLOCKING_SCAN_THRESHOLD: usize = 4 * 1024;
        let ctrl = Arc::clone(self);
        self.rt.spawn(async move {
            let raw_host = match ctrl.clipboard.get_text().await {
                Ok(mut text) => {
                    if text.len() > MAX_CLIP_SCAN_BYTES {
                        let mut end = MAX_CLIP_SCAN_BYTES;
                        while end > 0 && !text.is_char_boundary(end) {
                            end -= 1;
                        }
                        text.truncate(end);
                    }
                    if text.len() > BLOCKING_SCAN_THRESHOLD {
                        tokio::task::spawn_blocking(move || {
                            aether_engine::extract_urls(&text)
                                .first()
                                .and_then(|u| extract_display_host(u))
                                .unwrap_or_default()
                        })
                        .await
                        .unwrap_or_default()
                    } else {
                        aether_engine::extract_urls(&text)
                            .first()
                            .and_then(|u| extract_display_host(u))
                            .unwrap_or_default()
                    }
                }
                Err(_) => String::new(),
            };
            let host = if raw_host == "Magnet Link" {
                ctrl.translator().t_or("omnibar.magnet_link", "Magnet Link")
            } else {
                raw_host
            };
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = ctrl.window_weak.upgrade()
                    && w.get_clipboard_url_host().as_str() != host
                {
                    w.set_clipboard_url_host(SharedString::from(host));
                }
            });
        });
    }

    pub(crate) fn is_restoring_geometry(&self) -> bool {
        window::is_restoring_geometry()
    }

    /// Return the cached [`Translator`] without cloning `AppSettings` or querying `sys_locale`.
    pub fn translator(&self) -> Translator {
        self.state.lock().cached_translator
    }

    /// Return whether an active system tray icon is available for hide/minimize-to-tray.
    pub(crate) fn has_tray(&self) -> bool {
        self.state.lock().has_tray
    }

    /// Enqueue a serialized blocking engine/DB task off the Slint UI thread.
    pub(super) fn run_bg_db<F>(&self, work: F)
    where
        F: FnOnce(&Arc<AetherEngine>) + Send + 'static,
    {
        let _ = self.db_tx.send(Box::new(work));
    }

    /// Wait until every previously enqueued FIFO DB/settings write on `db_tx` has finished
    /// committing to SQLite (used before shutdown WAL checkpointing and Settings Test actions).
    pub async fn flush_db_worker(&self) {
        flush_db_channel(&self.db_tx).await;
    }

    /// Update `AppSettings` asynchronously off the UI thread (strict FIFO order) and run
    /// `on_ui` back on the Slint event loop with the sanitized, committed settings.
    /// On DB persistence failure, logs the error, shows a warning toast, and rolls back
    /// optimistic UI state to the authoritative persisted settings.
    pub(super) fn update_settings_async<F, U>(self: &Arc<Self>, patch: F, on_ui: U)
    where
        F: FnOnce(&mut AppSettings) + Send + 'static,
        U: FnOnce(&Arc<Self>, &AppWindow, AppSettings) + Send + 'static,
    {
        let ctrl = Arc::clone(self);
        self.run_bg_db(move |eng| match eng.update_settings(patch) {
            Ok(new_s) => {
                let c2 = Arc::clone(&ctrl);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c2.window_weak.upgrade() {
                        on_ui(&c2, &w, new_s);
                    }
                });
            }
            Err(err) => {
                tracing::warn!("Failed to persist settings update: {err}");
                let fallback = eng.get_settings();
                ctrl.clipboard.set_enabled(fallback.clipboard_monitor);
                let tr = ctrl.translator();
                ctrl.push_toast(
                    "error",
                    tr.t_or("nav.settings", "Settings"),
                    tr.fmt_or(
                        "settings.save_failed",
                        "Failed to save settings: {error}",
                        &[("error", &err.to_string())],
                    ),
                    false,
                    "",
                    "",
                );
                let c2 = Arc::clone(&ctrl);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c2.window_weak.upgrade() {
                        c2.apply_theme_to_window(&w, &fallback);
                        c2.sync_settings_to_window(&w, &fallback, true);
                        c2.refresh_telemetry_and_sparkline(&w);
                    }
                });
            }
        });
    }

    /// Open an external URL off the Slint UI thread so OS browser launch never stutters frames.
    pub(super) fn open_external_url_async(&self, url: impl Into<String>) {
        let u = url.into();
        self.rt.spawn_blocking(move || {
            open_external_url(&u);
        });
    }

    /// Push a toast notification safely from any thread.
    pub fn push_toast(
        self: &Arc<Self>,
        kind: impl Into<String>,
        title: impl Into<String>,
        message: impl Into<String>,
        persistent: bool,
        action_hint: impl Into<String>,
        action_route: impl Into<String>,
    ) {
        let id = new_short_id();
        let toast = UiToast {
            id: id.clone(),
            kind: kind.into(),
            title: title.into(),
            message: message.into(),
            persistent,
            action_hint: action_hint.into(),
            action_route: action_route.into(),
        };
        let (inserted, err_cnt) = {
            let mut st = self.state.lock();
            let ins = enqueue_toast(&mut st.toasts, toast);
            let ec = st.toasts.iter().filter(|t| t.kind == "error").count() as i32;
            (ins, ec)
        };
        self.cached_err_toast_count
            .store(err_cnt, Ordering::Relaxed);

        let ctrl = Arc::clone(self);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = ctrl.window_weak.upgrade() {
                ctrl.refresh_toasts(&w);
            }
        });

        if inserted && !persistent {
            let ctrl_dismiss = Arc::clone(self);
            self.rt.spawn(async move {
                tokio::time::sleep(Duration::from_secs(TOAST_AUTO_DISMISS_SECS)).await;
                let (removed, err_cnt) = {
                    let mut st = ctrl_dismiss.state.lock();
                    let before = st.toasts.len();
                    st.toasts.retain(|t| t.id != id);
                    let ec = st.toasts.iter().filter(|t| t.kind == "error").count() as i32;
                    (st.toasts.len() != before, ec)
                };
                ctrl_dismiss
                    .cached_err_toast_count
                    .store(err_cnt, Ordering::Relaxed);
                if removed {
                    let c = Arc::clone(&ctrl_dismiss);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = c.window_weak.upgrade() {
                            c.refresh_toasts(&w);
                        }
                    });
                }
            });
        }
    }

    /// Arm a 2-click destructive action with an automatic 4-second disarm timer.
    pub(super) fn arm_confirmation(self: &Arc<Self>, key: ConfirmKey, target_id: Option<String>) {
        let tok = self.state.lock().arm(key.clone(), target_id);
        let ctrl = Arc::clone(self);
        self.rt.spawn(async move {
            tokio::time::sleep(Duration::from_secs(CONFIRM_DISARM_SECS)).await;
            let disarmed = ctrl.state.lock().disarm_if_token(key, tok);
            if disarmed {
                let c = Arc::clone(&ctrl);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c.window_weak.upgrade() {
                        c.sync_armed_flags(&w);
                        c.refresh_downloads_and_history(&w);
                    }
                });
            }
        });
    }

    /// Copy text to the OS clipboard cleanly via the persistent clipboard actor thread,
    /// suppressing Clipboard Monitor self-triggers atomically.
    pub fn copy_to_clipboard(self: &Arc<Self>, text: String, toast_msg: String) {
        if text.is_empty() {
            return;
        }
        let ctrl = Arc::clone(self);
        let tr = self.translator();
        let copied_title = tr.t_or("toast.copied", "Copied");
        let err_title = tr.t_or("toast.clipboard_error", "Clipboard Error");
        let err_msg = tr.t_or(
            "toast.clipboard_write_failed",
            "Could not write to system clipboard.",
        );
        self.rt.spawn(async move {
            let ok = ctrl.clipboard.copy_text(text).await.is_ok();
            if ok {
                ctrl.push_toast("info", copied_title, toast_msg, false, "", "");
            } else {
                ctrl.push_toast("error", err_title, err_msg, false, "", "");
            }
        });
    }

    // ── Live Engine Event Pump ─────────────────────────────────────────────

    fn spawn_engine_event_pump(self: &Arc<Self>) {
        let ctrl = Arc::clone(self);
        let mut rx = self.engine.subscribe();
        let mut imp_rx = self.engine.subscribe_imperative();
        self.rt.spawn(async move {
            let mut broadcast_open = true;
            let mut imperative_open = true;

            while broadcast_open || imperative_open {
                tokio::select! {
                    res = rx.recv(), if broadcast_open => {
                        match res {
                            Ok(ev) => match ev {
                                // Imperative events are consumed exclusively from `imp_rx` so
                                // they are never dropped on broadcast lag and never duplicated.
                                EngineEvent::Toast { .. }
                                | EngineEvent::ArchivePasswordDetected { .. }
                                | EngineEvent::Notification { .. } => {}
                                other => ctrl.handle_engine_event(other),
                            },
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                                debug!("UI event pump lagged by {skipped} events; resyncing full state");
                                let snap = ctrl.engine.snapshot();
                                let grab = ctrl.engine.grabber_snapshot();
                                let (proxies, proxy_summary) = ctrl.engine.proxies_snapshot();
                                let capture_activity = ctrl.engine.capture_status();
                                let grab_errs = grab.items.iter().filter(|g| g.status == "error").count() as i32;
                                ctrl.cached_grab_err_count.store(grab_errs, Ordering::Relaxed);
                                {
                                    let mut st = ctrl.state.lock();
                                    st.last_snapshot = snap;
                                    st.last_grabber = grab;
                                    st.last_proxies = proxies;
                                    st.last_proxy_summary = proxy_summary;
                                    st.capture_activity = capture_activity;
                                }
                                let c = Arc::clone(&ctrl);
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(w) = c.window_weak.upgrade() {
                                        if c.window_visible.load(Ordering::Acquire) {
                                            c.refresh_all_views(&w);
                                        } else {
                                            c.refresh_tray_tooltip_only();
                                        }
                                    }
                                });
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                                broadcast_open = false;
                            }
                        }
                    }
                    ev_opt = imp_rx.recv(), if imperative_open => {
                        match ev_opt {
                            Some(ev) => match ev {
                                EngineEvent::Toast { .. }
                                | EngineEvent::ArchivePasswordDetected { .. }
                                | EngineEvent::Notification { .. } => {
                                    ctrl.handle_engine_event(ev);
                                }
                                _ => {}
                            },
                            None => {
                                imperative_open = false;
                            }
                        }
                    }
                }
            }
        });
    }

    fn handle_engine_event(self: &Arc<Self>, ev: EngineEvent) {
        match ev {
            EngineEvent::DownloadsUpdated(snap) => {
                {
                    let mut st = self.state.lock();
                    st.last_snapshot = snap;
                }
                // Coalesce bursty DownloadsUpdated dispatches into a single Slint event-loop turn.
                if self.downloads_dirty.swap(true, Ordering::AcqRel) {
                    return;
                }
                let c = Arc::clone(self);
                let _ = slint::invoke_from_event_loop(move || {
                    c.downloads_dirty.store(false, Ordering::Release);
                    if !c.window_visible.load(Ordering::Acquire) {
                        c.refresh_tray_tooltip_only();
                        return;
                    }
                    if let Some(w) = c.window_weak.upgrade() {
                        c.refresh_downloads_and_history(&w);
                        c.refresh_quotas_view(&w);
                        c.refresh_telemetry_and_sparkline(&w);
                        c.refresh_grabber_disk_warning(&w);
                    }
                });
            }
            EngineEvent::GrabberUpdated(grab) => {
                let (wake_for_err, next_err_i32) = {
                    let mut st = self.state.lock();
                    let prev_err = st
                        .last_grabber
                        .items
                        .iter()
                        .filter(|g| g.status == "error")
                        .count();
                    let next_err = grab.items.iter().filter(|g| g.status == "error").count();
                    st.last_grabber = grab;
                    (next_err != prev_err || next_err > 0, next_err as i32)
                };
                self.cached_grab_err_count
                    .store(next_err_i32, Ordering::Relaxed);
                if wake_for_err {
                    self.motion.lock().wake();
                    self.wake_motion_timer();
                }
                if !self.window_visible.load(Ordering::Acquire) {
                    return;
                }
                let c = Arc::clone(self);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c.window_weak.upgrade() {
                        c.refresh_grabber_view(&w);
                    }
                });
            }
            EngineEvent::CaptureUpdated(act) => {
                {
                    let mut st = self.state.lock();
                    st.capture_activity = act;
                }
                if !self.window_visible.load(Ordering::Acquire) {
                    return;
                }
                let c = Arc::clone(self);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c.window_weak.upgrade() {
                        c.refresh_capture_pill(&w);
                    }
                });
            }
            EngineEvent::ProxiesUpdated { proxies, summary } => {
                {
                    let mut st = self.state.lock();
                    st.last_proxies = proxies;
                    st.last_proxy_summary = summary;
                }
                if !self.window_visible.load(Ordering::Acquire) {
                    return;
                }
                let c = Arc::clone(self);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c.window_weak.upgrade() {
                        c.refresh_proxies_view(&w);
                        c.refresh_quotas_view(&w);
                        c.refresh_telemetry_and_sparkline(&w);
                    }
                });
            }
            EngineEvent::Toast {
                kind,
                title,
                message,
                persistent,
                action_hint,
            } => {
                let tr = self.translator();
                let (display_hint, route) = match action_hint.as_str() {
                    "reveal_capture" => (
                        tr.t_or("capture.click_to_show", "Click to show Capture Browser →"),
                        "reveal_capture".to_string(),
                    ),
                    "grabber" => (
                        tr.t_or("toast.hint_open_grabber", "Click to open LinkGrabber →"),
                        "grabber".to_string(),
                    ),
                    "downloads" => (
                        tr.t_or("toast.hint_view_downloads", "Click to view Downloads →"),
                        "downloads".to_string(),
                    ),
                    "quotas" => (
                        tr.t_or("toast.hint_open_quotas", "Click to inspect Host Quotas →"),
                        "quotas".to_string(),
                    ),
                    other => (other.to_string(), other.to_string()),
                };
                self.push_toast(kind, title, message, persistent, display_hint, route);
            }
            EngineEvent::ArchivePasswordDetected {
                download_id,
                filename,
                is_completed,
            } => {
                let tr = self.translator();
                let has_saved = !self.engine.get_settings().archive_passwords.is_empty();
                let msg = if has_saved {
                    tr.fmt_or(
                        "toast.pw_has_saved",
                        "{name} is encrypted — will try your saved Archive Passwords on extract.",
                        &[("name", &filename)],
                    )
                } else {
                    tr.fmt_or(
                        "toast.pw_none_saved",
                        "{name} is encrypted and no Archive Passwords are saved yet.",
                        &[("name", &filename)],
                    )
                };
                let hint = tr.t_or("toast.pw_click_hint", "Click to enter password →");
                self.push_toast(
                    "warning",
                    tr.t_or("modal.pw.title", "Password-Protected Archive"),
                    msg,
                    true,
                    hint,
                    format!("archive_pw:{download_id}"),
                );

                // Automatically present the Archive Password modal when no other modal or Command Palette is open
                let c = Arc::clone(self);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c.window_weak.upgrade() {
                        let os = w.global::<OverlayStore>();
                        if os.get_active_modal().as_str() == "none"
                            && !os.get_command_palette_open()
                        {
                            c.present_archive_password_modal(
                                &w,
                                &download_id,
                                &filename,
                                is_completed,
                            );
                        }
                    }
                });
            }
            EngineEvent::Notification { .. } => {
                // Native desktop notifications are dispatched directly by AetherEngine when enabled
            }
        }
    }

    // ── Shared View Synchronization & Projections ──────────────────────────

    pub(super) fn apply_theme_to_window(&self, window: &AppWindow, settings: &AppSettings) {
        let theme = window.global::<Theme>();
        theme.set_dark_mode(settings.theme != "light");
        theme.set_accent_variant(SharedString::from(&settings.accent_variant));
        theme.set_high_contrast(settings.high_contrast);
        theme.set_glow_intensity(SharedString::from(&settings.glow_intensity));
        theme.set_compact_density(settings.card_density == "compact");
        self.motion.lock().wake();
        self.wake_motion_timer();
    }

    pub(super) fn sync_settings_to_window(
        &self,
        window: &AppWindow,
        settings: &AppSettings,
        sync_numeric_inputs: bool,
    ) {
        let ss = window.global::<SettingsStore>();
        let mut next = settings_to_slint(settings);
        if !sync_numeric_inputs {
            let focused = ss.get_focused_text_field();
            if !focused.is_empty() {
                let current = ss.get_settings();
                preserve_focused_settings_field(&mut next, &current, focused.as_str());
            }
        }
        ss.set_settings(next);
        let pw_vec: Vec<SharedString> = settings
            .archive_passwords
            .iter()
            .map(SharedString::from)
            .collect();
        ss.set_archive_passwords(ModelRc::new(VecModel::from(pw_vec)));

        if sync_numeric_inputs {
            ss.set_speed_limit_input(SharedString::from(settings.speed_limit_kbps.to_string()));
            ss.set_torrent_upload_input(SharedString::from(
                settings.torrent_upload_limit_kbps.to_string(),
            ));
            ss.set_torrent_seed_time_input(SharedString::from(
                settings.torrent_seed_time_mins.to_string(),
            ));
            ss.set_torrent_max_peers_input(SharedString::from(
                settings.torrent_max_peers.to_string(),
            ));
            ss.set_torrent_listen_port_input(SharedString::from(
                settings.torrent_listen_port.to_string(),
            ));
        }

        let tr = self.translator();
        let mode_lbl = if settings.proxy_mode == "off" {
            tr.t_or("status.proxy_direct", "Proxy: Direct")
        } else {
            tr.t_or("status.proxy_auto", "Proxy: Auto")
        };
        let summary = tr.fmt_or(
            "updater.summary_line",
            "AetherDL v{ver} • {mode} • Rust Core + yt-dlp / FFmpeg",
            &[("ver", APP_VERSION), ("mode", &mode_lbl)],
        );
        ss.set_updater_summary_text(SharedString::from(summary));
    }

    pub(super) fn sync_armed_flags(&self, window: &AppWindow) {
        let tr = self.translator();
        let (
            clear_done,
            clear_hist,
            clear_grab,
            clear_pw,
            clear_px,
            insp_armed,
            completed_cnt,
            grab_cnt,
            proxy_cnt,
        ) = {
            let st = self.state.lock();
            let comp = st
                .last_snapshot
                .downloads
                .iter()
                .filter(|d| d.status == DownloadStatus::Completed)
                .count();
            let grab = st.last_grabber.items.len();
            let proxies = st.last_proxies.len();
            let insp = st
                .inspected_id
                .as_deref()
                .map(|id| st.is_armed(ConfirmKey::InspectorDelete, Some(id)))
                .unwrap_or(false);
            (
                st.is_armed(ConfirmKey::ClearDone, None),
                st.is_armed(ConfirmKey::ClearHistory, None),
                st.is_armed(ConfirmKey::ClearGrabber, None),
                st.is_armed(ConfirmKey::ClearPasswords, None),
                st.is_armed(ConfirmKey::ClearProxies, None),
                insp,
                comp,
                grab,
                proxies,
            )
        };

        let g = window.global::<Tr>();
        let confirm_done = tr.fmt_or(
            "dl.confirm_remove_done",
            "Remove {count} from list?",
            &[("count", &completed_cnt.to_string())],
        );
        g.set_dl_confirm_clear_done(SharedString::from(&confirm_done));
        g.set_history_confirm_clear(SharedString::from(&confirm_done));
        g.set_grabber_confirm_clear(SharedString::from(tr.fmt_or(
            "grabber.confirm_clear",
            "Confirm Clear ({count})?",
            &[("count", &grab_cnt.to_string())],
        )));
        g.set_proxy_confirm_clear(SharedString::from(tr.fmt_or(
            "proxy.btn_clear_confirm",
            "Clear All ({count})?",
            &[("count", &proxy_cnt.to_string())],
        )));

        window.set_clear_done_armed(clear_done);
        window.set_clear_history_armed(clear_hist);
        window.global::<GrabberStore>().set_clear_armed(clear_grab);
        let ss = window.global::<SettingsStore>();
        ss.set_clear_passwords_armed(clear_pw);
        ss.set_clear_proxies_armed(clear_px);
        window.set_inspector_delete_armed(insp_armed);
    }

    pub(super) fn refresh_all_views(self: &Arc<Self>, window: &AppWindow) {
        self.sync_armed_flags(window);
        self.refresh_downloads_and_history(window);
        self.refresh_grabber_view(window);
        self.refresh_quotas_view(window);
        self.refresh_proxies_view(window);
        self.refresh_telemetry_and_sparkline(window);
        self.refresh_capture_pill(window);
        self.refresh_toasts(window);
        let tr = self.translator();
        window
            .global::<OverlayStore>()
            .set_shortcuts_list(ModelRc::new(VecModel::from(build_shortcuts_rows(tr))));
    }

    /// Offload `detect_capture_browsers()` off the Slint UI thread so settings / startup
    /// never block on filesystem PATH probes.
    pub(super) fn refresh_capture_browser_status(self: &Arc<Self>, window: &AppWindow) {
        let tr = self.translator();
        let generation = self.capture_status_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let ss = window.global::<SettingsStore>();
        if ss.get_capture_browser_status().is_empty() {
            ss.set_capture_browser_status(SharedString::from(tr.t_or(
                "settings.browser.selecting_sub",
                "Auto-selecting best available verification browser…",
            )));
        }

        let ctrl = Arc::clone(self);
        let gen_counter = Arc::clone(&self.capture_status_gen);
        self.rt.spawn(async move {
            let eng = Arc::clone(&ctrl.engine);
            let active_label = tokio::task::spawn_blocking(move || {
                let det = eng.detect_capture_browsers();
                if det.active_browser.is_empty() {
                    return None;
                }
                det.browsers
                    .iter()
                    .find(|b| b.available && (b.active || b.id == det.active_browser))
                    .map(|b| b.name.clone())
                    .or(Some(det.active_browser))
            })
            .await
            .ok()
            .flatten();

            if gen_counter.load(Ordering::SeqCst) != generation {
                return;
            }
            let tr_now = ctrl.translator();
            let status = if let Some(ref active) = active_label {
                tr_now.fmt_or(
                    "settings.browser.active_chromium_sub",
                    "Active: {name} • Full Cloudflare Turnstile support; closes automatically once download starts",
                    &[("name", active)],
                )
            } else {
                tr_now.t_or(
                    "settings.browser.none_sub",
                    "No verification browser found — install Google Chrome, Microsoft Edge, or Brave to verify protected links in-app",
                )
            };
            let weak = ctrl.window_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if gen_counter.load(Ordering::SeqCst) != generation {
                    return;
                }
                if let Some(w) = weak.upgrade() {
                    w.global::<SettingsStore>()
                        .set_capture_browser_status(SharedString::from(status));
                }
            });
        });
    }

    pub(super) fn refresh_torrent_status(&self, window: &AppWindow) {
        let settings = self.engine.get_settings();
        let selected = settings.torrent_engine;
        let lang = settings.language;
        let tr = self.translator();

        let generation = self.torrent_status_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let ss = window.global::<SettingsStore>();
        ss.set_torrent_status_badge(SharedString::from(
            tr.t_or("settings.torrent.checking", "Checking…"),
        ));
        ss.set_torrent_status_badge_tone(SharedString::from("neutral"));

        let generation_counter = Arc::clone(&self.torrent_status_gen);
        let weak = self.window_weak.clone();
        self.rt.spawn(async move {
            let engines = tokio::task::spawn_blocking(aether_engine::detect_torrent_engines)
                .await
                .unwrap_or_default();
            if generation_counter.load(Ordering::SeqCst) != generation {
                return;
            }
            let tr_bg = Translator::new(&lang);
            let (badge, sub, available) = format_torrent_engine_status(&selected, &engines, tr_bg);
            let _ = slint::invoke_from_event_loop(move || {
                if generation_counter.load(Ordering::SeqCst) != generation {
                    return;
                }
                if let Some(w) = weak.upgrade() {
                    let ss = w.global::<SettingsStore>();
                    ss.set_torrent_status_badge(SharedString::from(badge));
                    ss.set_torrent_status_sub(SharedString::from(sub));
                    ss.set_torrent_status_badge_tone(SharedString::from(if available {
                        "emerald"
                    } else {
                        "amber"
                    }));
                }
            });
        });
    }

    pub(super) fn refresh_capture_pill(&self, window: &AppWindow) {
        let tr = self.translator();
        let act = self.state.lock().capture_activity.clone();
        let pill = capture_activity_to_pill(&act, tr);
        {
            let mut m = self.motion.lock();
            if m.scene.capture_active != pill.active
                || (m.scene.capture_progress - pill.progress).abs() > 1e-3
            {
                m.mark_scene_dirty();
            }
            m.scene.capture_active = pill.active;
            m.scene.capture_progress = pill.progress;
            m.wake();
        }
        window.set_capture_pill(pill);
        self.wake_motion_timer();
        window.window().request_redraw();
    }

    pub(super) fn refresh_toasts(&self, window: &AppWindow) {
        let (rows, err_cnt): (Vec<ToastRow>, i32) = {
            let st = self.state.lock();
            let ec = st.toasts.iter().filter(|t| t.kind == "error").count() as i32;
            let r = st
                .toasts
                .iter()
                .map(|t| ToastRow {
                    id: SharedString::from(&t.id),
                    kind: SharedString::from(&t.kind),
                    title: SharedString::from(&t.title),
                    message: SharedString::from(&t.message),
                    persistent: t.persistent,
                    action_hint: SharedString::from(&t.action_hint),
                })
                .collect();
            (r, ec)
        };
        self.cached_err_toast_count
            .store(err_cnt, Ordering::Relaxed);
        window
            .global::<OverlayStore>()
            .set_toasts(ModelRc::new(VecModel::from(rows)));
        self.wake_motion_timer();
    }

    pub(super) fn refresh_proxies_view(&self, window: &AppWindow) {
        let settings = self.engine.get_settings();
        let tr = self.translator();
        let (proxies, summary, testing_ids) = {
            let st = self.state.lock();
            (
                st.last_proxies.clone(),
                st.last_proxy_summary.clone(),
                st.testing_proxy_ids.clone(),
            )
        };

        let rows: Vec<_> = proxies
            .iter()
            .map(|p| proxy_ui_to_row(p, &testing_ids, tr))
            .collect();
        let ss = window.global::<SettingsStore>();
        ss.set_proxies(ModelRc::new(VecModel::from(rows)));

        let (badge, tone) = if settings.proxy_mode == "off" || summary.total_proxies == 0 {
            (tr.t_or("proxy.badge.direct_only", "Direct Only"), "neutral")
        } else if summary.healthy_proxies > 0 {
            (
                tr.fmt_or(
                    "proxy.badge.healthy_count",
                    "{healthy}/{total} ready",
                    &[
                        ("healthy", &summary.healthy_proxies.to_string()),
                        ("total", &summary.total_proxies.to_string()),
                    ],
                ),
                "emerald",
            )
        } else {
            (
                tr.fmt_or(
                    "proxy.badge.healthy_count",
                    "{healthy}/{total} ready",
                    &[
                        ("healthy", "0"),
                        ("total", &summary.total_proxies.to_string()),
                    ],
                ),
                "amber",
            )
        };
        ss.set_proxy_pool_badge(SharedString::from(badge));
        ss.set_proxy_pool_badge_tone(SharedString::from(tone));
    }

    pub(super) fn refresh_quotas_view(&self, window: &AppWindow) {
        let tr = self.translator();
        // Always update sidebar cooldown badge cheaply; only rebuild/diff QUOTAS_MODEL when active!
        let (active_view, cooling_badge) = {
            let st = self.state.lock();
            let cooling = st
                .last_snapshot
                .quotas
                .hosts
                .iter()
                .filter(|h| h.remaining_seconds > 0 || h.route_cooling_count > 0)
                .count() as i32;
            (st.active_view.clone(), cooling)
        };
        window.set_quota_cooldown_count(cooling_badge);

        if active_view != "quotas" {
            return;
        }

        let (snap, proxy_summary, filter, search) = {
            let st = self.state.lock();
            (
                st.last_snapshot.quotas.clone(),
                st.last_proxy_summary.clone(),
                st.quota_filter.clone(),
                st.quota_search.clone(),
            )
        };
        let proj = quota_snapshot_to_rows(&snap, &proxy_summary, &filter, &search, tr);
        let qs = window.global::<QuotasStore>();
        QUOTAS_MODEL.with(|cell| {
            if let Some(ref model) = *cell.borrow() {
                sync_quota_rows_in_place(model, proj.rows);
            } else {
                let model = Rc::new(VecModel::from(proj.rows));
                qs.set_quotas(ModelRc::from(model.clone()));
                *cell.borrow_mut() = Some(model);
            }
        });
        qs.set_filter_mode(SharedString::from(&filter));
        qs.set_cooling_count(proj.cooling_count);
        qs.set_with_usage_count(proj.with_usage_count);
        qs.set_kpi_cooldowns(proj.kpi_cooldowns);
        qs.set_kpi_usage(proj.kpi_usage);
        qs.set_kpi_proxies(proj.kpi_proxies);
        window.set_quota_cooldown_count(proj.cooling_count);
    }

    /// Lightweight tray tooltip (and Linux Unity dock progress) update used when the main
    /// window is hidden in the system tray.
    pub(super) fn refresh_tray_tooltip_only(&self) {
        let tr = self.translator();
        let (active_count, total_speed_bps, dock_state, dock_progress) = {
            let st = self.state.lock();
            let snap = &st.last_snapshot;
            let mut sum_tot = 0u64;
            let mut sum_done = 0u64;
            let mut inactive_tot = 0u64;
            let mut inactive_done = 0u64;
            let mut has_active = false;
            let mut any_error = false;
            let mut any_paused = false;
            let mut any_queued = false;
            for d in &snap.downloads {
                match d.status {
                    DownloadStatus::Downloading
                    | DownloadStatus::Seeding
                    | DownloadStatus::Extracting => {
                        has_active = true;
                        sum_tot = sum_tot.saturating_add(d.total_bytes);
                        sum_done = sum_done.saturating_add(d.downloaded_bytes.min(d.total_bytes));
                    }
                    DownloadStatus::Failed => {
                        any_error = true;
                        inactive_tot = inactive_tot.saturating_add(d.total_bytes);
                        inactive_done =
                            inactive_done.saturating_add(d.downloaded_bytes.min(d.total_bytes));
                    }
                    DownloadStatus::Paused => {
                        any_paused = true;
                        inactive_tot = inactive_tot.saturating_add(d.total_bytes);
                        inactive_done =
                            inactive_done.saturating_add(d.downloaded_bytes.min(d.total_bytes));
                    }
                    DownloadStatus::Queued => {
                        any_queued = true;
                    }
                    DownloadStatus::Completed => {}
                }
            }
            let agg = if sum_tot > 0 {
                (sum_done as f64 / sum_tot as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let inactive_agg = if inactive_tot > 0 {
                (inactive_done as f64 / inactive_tot as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let (d_state, d_prog) = if has_active {
                (TaskbarState::Active, agg)
            } else if any_error {
                (TaskbarState::Error, inactive_agg)
            } else if any_paused && !any_queued {
                (TaskbarState::Paused, inactive_agg)
            } else {
                (TaskbarState::Idle, 0.0)
            };
            (snap.active_count, snap.total_speed_bps, d_state, d_prog)
        };
        self.update_tray_tooltip(active_count, total_speed_bps, tr);
        #[cfg(target_os = "linux")]
        update_dock_progress(
            &self.rt,
            None,
            dock_state,
            dock_progress,
            active_count as u32,
        );
        #[cfg(not(target_os = "linux"))]
        let _ = (dock_state, dock_progress);
    }

    pub(super) fn update_tray_tooltip(
        &self,
        active_count: usize,
        total_speed_bps: f64,
        tr: Translator,
    ) {
        let next_tip = if active_count > 0 {
            let speed_txt = format_speed(total_speed_bps);
            let active_txt = tr.fmt_or(
                "top.active_count",
                "{count} active",
                &[("count", &active_count.to_string())],
            );
            format!("AetherDL — {speed_txt} ({active_txt})")
        } else {
            "AetherDL".to_string()
        };

        let changed = {
            let mut st = self.state.lock();
            if st.last_tray_tooltip == next_tip {
                false
            } else {
                st.last_tray_tooltip = next_tip.clone();
                true
            }
        };
        if changed {
            ACTIVE_TRAY.with(|cell| {
                if let Some(ref tray) = *cell.borrow() {
                    tray.set_tray_tooltip(SharedString::from(&next_tip));
                }
            });
        }
    }

    /// Recompute Universe Star Map spotlight/dim state immediately (e.g. while typing in
    /// Universe search, switching category filter, hovering/unhovering a history card, or
    /// pressing Escape to clear search).
    pub(super) fn refresh_universe_stars(&self, window: &AppWindow) {
        let stars = {
            let mut st = self.state.lock();
            let comp_cnt = st
                .last_snapshot
                .downloads
                .iter()
                .filter(|d| d.status == DownloadStatus::Completed)
                .count();
            let comp_fp = completed_ids_fingerprint(&st.last_snapshot.downloads);
            st.last_stars_cache_key = Some((
                comp_cnt,
                comp_fp,
                st.hist_search.clone(),
                st.active_category.clone(),
                st.hovered_history_star_id.clone(),
            ));
            st.compute_universe_stars()
        };
        {
            let mut m = self.motion.lock();
            m.scene.stars = stars.clone();
            m.mark_scene_dirty();
            m.wake();
        }
        self.gpu_shared.lock().scene.stars = stars;
        self.wake_motion_timer();
        window.window().request_redraw();
    }

    pub(super) fn refresh_telemetry_and_sparkline(&self, window: &AppWindow) {
        let settings = self.engine.get_settings();
        let tr = self.translator();
        let dark_mode = settings.theme != "light";
        let high_contrast = settings.high_contrast;
        let accent_idx = accent_index_from_str(&settings.accent_variant);
        let glow_strength = match settings.glow_intensity.as_str() {
            "none" => 0.0f32,
            "subtle" => 0.45,
            "ultra" => 1.6,
            _ => 1.0,
        };

        // Extract scalars directly without cloning `last_snapshot` (zero Vec<DownloadItem> clone!).
        let (
            total_speed_bps,
            peak_speed_bps,
            active_count,
            queued_count,
            disk_free_bytes,
            lifetime_biggest_bytes,
            lifetime_total_bytes,
            lifetime_completed_count,
            active_dl_slots,
            active_cooldowns,
            proxy_summary,
            sparkline_samples_opt,
        ) = {
            let mut st = self.state.lock();
            let snap = &st.last_snapshot;
            let total_speed_bps = snap.total_speed_bps;
            let peak_speed_bps = snap.peak_speed_bps;
            let active_count = snap.active_count;
            let queued_count = snap.queued_count;
            let disk_free_bytes = snap.disk_free_bytes;
            let lifetime_biggest_bytes = snap.lifetime_biggest_bytes;
            let lifetime_total_bytes = snap.lifetime_total_bytes;
            let lifetime_completed_count = snap.lifetime_completed_count;
            let active_dl_slots = snap
                .downloads
                .iter()
                .filter(|d| d.status == DownloadStatus::Downloading)
                .count();
            let active_cooldowns = snap.quotas.active_cooldowns;
            let proxy_summary = st.last_proxy_summary.clone();

            let spark_opt = if settings.show_speed_graph {
                let key = SparklineKey::from_inputs(
                    &snap.speed_history,
                    dark_mode,
                    glow_strength,
                    accent_idx,
                    high_contrast,
                );
                if st.last_sparkline_key.as_ref() != Some(&key) {
                    let samples = snap.speed_history.clone();
                    st.last_sparkline_key = Some(key);
                    Some(samples)
                } else {
                    None
                }
            } else {
                None
            };

            (
                total_speed_bps,
                peak_speed_bps,
                active_count,
                queued_count,
                disk_free_bytes,
                lifetime_biggest_bytes,
                lifetime_total_bytes,
                lifetime_completed_count,
                active_dl_slots,
                active_cooldowns,
                proxy_summary,
                spark_opt,
            )
        };

        self.update_tray_tooltip(active_count, total_speed_bps, tr);

        let speed_txt = format_speed(total_speed_bps);
        let peak_txt = tr.fmt_or(
            "widget.peak",
            "Peak: {speed}",
            &[("speed", &format_speed(peak_speed_bps))],
        );
        let has_active = active_count > 0;
        let active_status = if active_count > 0 {
            tr.fmt_or(
                "top.active_count",
                "{count} active",
                &[("count", &active_count.to_string())],
            )
        } else if queued_count > 0 {
            tr.fmt_or(
                "top.queued_count",
                "{count} queued",
                &[("count", &queued_count.to_string())],
            )
        } else {
            tr.t_or("top.idle", "Idle")
        };

        let active_queued = tr.fmt_or(
            "widget.active_queued",
            "{active} active • {queued} queued",
            &[
                ("active", &active_count.to_string()),
                ("queued", &queued_count.to_string()),
            ],
        );

        window.set_speed_text(SharedString::from(speed_txt.clone()));
        window.set_active_status_text(SharedString::from(active_status));
        window.set_has_active_downloads(has_active);
        window.set_active_queued_text(SharedString::from(active_queued));
        window.set_peak_speed_text(SharedString::from(peak_txt));
        window.global::<Theme>().set_is_downloading(has_active);

        // Sync live Aether Core satellites, Universe stars, speed records, Route Shield,
        // window-title live progress, and OS dock/taskbar progress.
        let (
            agg_progress,
            inactive_progress,
            any_error,
            all_paused,
            satellites,
            stars_opt,
            biggest_bytes,
            total_done_bytes,
            completed_total_count,
            newest_completed_info,
            queue_eta_secs,
            capture_act,
            speed_samples_f32,
        ) = {
            let mut st = self.state.lock();
            let snap = &st.last_snapshot;
            let mut sum_done: u64 = 0;
            let mut sum_tot: u64 = 0;
            let mut inactive_done: u64 = 0;
            let mut inactive_tot: u64 = 0;
            let mut any_err = false;
            let mut paused_cnt = 0usize;
            let mut sats = Vec::new();
            let mut newest_comp: Option<(f64, String, [f32; 3])> = None;
            let mut biggest: u64 = 0;
            let mut completed_vol: u64 = 0;
            let mut comp_cnt: usize = 0;

            for (idx, d) in snap.downloads.iter().enumerate() {
                match d.status {
                    DownloadStatus::Downloading
                    | DownloadStatus::Seeding
                    | DownloadStatus::Extracting => {
                        sum_done = sum_done.saturating_add(d.downloaded_bytes);
                        sum_tot = sum_tot.saturating_add(d.total_bytes.max(d.downloaded_bytes));
                        let share = if total_speed_bps > 1.0 {
                            (d.speed_bps / total_speed_bps).clamp(0.08, 1.0) as f32
                        } else {
                            0.35
                        };
                        let prog = if d.total_bytes > 0 {
                            (d.downloaded_bytes as f64 / d.total_bytes as f64).clamp(0.0, 1.0)
                                as f32
                        } else {
                            0.0
                        };
                        sats.push(CoreSatellite {
                            category_rgb: category_rgb(&d.category),
                            share,
                            progress: prog,
                            seeding: d.status == DownloadStatus::Seeding,
                            extracting: d.status == DownloadStatus::Extracting,
                            error: false,
                            phase_offset: (idx as f32) * 1.37,
                        });
                    }
                    DownloadStatus::Queued => {
                        sum_tot = sum_tot.saturating_add(d.total_bytes);
                    }
                    DownloadStatus::Paused => {
                        paused_cnt += 1;
                        inactive_done = inactive_done.saturating_add(d.downloaded_bytes);
                        inactive_tot =
                            inactive_tot.saturating_add(d.total_bytes.max(d.downloaded_bytes));
                    }
                    DownloadStatus::Failed => {
                        any_err = true;
                        inactive_done = inactive_done.saturating_add(d.downloaded_bytes);
                        inactive_tot =
                            inactive_tot.saturating_add(d.total_bytes.max(d.downloaded_bytes));
                    }
                    DownloadStatus::Completed => {
                        comp_cnt += 1;
                        let sz = d.total_bytes.max(d.downloaded_bytes);
                        completed_vol = completed_vol.saturating_add(sz);
                        biggest = biggest.max(sz);
                        let ts = d.completed_at.unwrap_or(d.created_at);
                        if newest_comp
                            .as_ref()
                            .is_none_or(|(prev_ts, _, _)| ts > *prev_ts)
                        {
                            newest_comp = Some((ts, d.id.clone(), category_rgb(&d.category)));
                        }
                    }
                }
            }
            let samples_f32 = pack_speed_samples_f64(&snap.speed_history);
            let comp_fp = completed_ids_fingerprint(&snap.downloads);
            let stars_key = (
                comp_cnt,
                comp_fp,
                st.hist_search.clone(),
                st.active_category.clone(),
                st.hovered_history_star_id.clone(),
            );
            let need_stars = (st.active_view == "history" || st.last_stars_cache_key.is_none())
                && st.last_stars_cache_key.as_ref() != Some(&stars_key);
            let stars_opt = if need_stars {
                let (st_stars, _, _, _, _) = build_universe_stars(
                    &snap.downloads,
                    &st.hist_search,
                    &st.active_category,
                    &st.hovered_history_star_id,
                );
                st.last_stars_cache_key = Some(stars_key);
                Some(Arc::<[UniverseStar]>::from(st_stars))
            } else {
                None
            };

            let agg = if sum_tot > 0 {
                (sum_done as f64 / sum_tot as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let inactive_agg = if inactive_tot > 0 {
                (inactive_done as f64 / inactive_tot as f64).clamp(0.0, 1.0)
            } else {
                0.0
            };
            let rem_bytes = sum_tot.saturating_sub(sum_done);
            let eta_s = if total_speed_bps > 1024.0 && rem_bytes > 0 {
                (rem_bytes as f64 / total_speed_bps) as u64
            } else {
                0
            };
            (
                agg,
                inactive_agg,
                any_err,
                active_count == 0 && paused_cnt > 0,
                Arc::<[CoreSatellite]>::from(sats),
                stars_opt,
                biggest,
                completed_vol,
                comp_cnt,
                newest_comp.map(|(_, id, rgb)| (id, rgb)),
                eta_s,
                st.capture_activity.clone(),
                samples_f32,
            )
        };

        // Trigger speed record gold moment when breaking previous celebrated milestone above 15 MiB/s
        let new_record = {
            let mut rec = self.celebrated_record_bps.lock();
            check_speed_record_milestone(&mut rec, peak_speed_bps)
        };
        // Trigger supernova orb arc whenever a new transfer finishes — tracks monotonic
        // `lifetime_completed_count` so Clear History never suppresses the next completion's arc!
        let monotonic_completed = lifetime_completed_count.max(completed_total_count as u64);
        let just_completed = {
            let mut prev_c = self.last_lifetime_completed_count.lock();
            let fired = prev_c.is_some_and(|prev| monotonic_completed > prev);
            *prev_c = Some(monotonic_completed);
            fired
        };

        {
            let orb_center = [window.get_orb_center_x(), window.get_orb_center_y()];
            let rail_universe = [window.get_rail_universe_x(), window.get_rail_universe_y()];
            let mut m = self.motion.lock();
            m.set_orb_center(orb_center);
            let next_active = active_count as u32;
            let next_peak = peak_speed_bps as f32;
            let next_cap_prog = capture_activity_to_pill(&capture_act, tr).progress;
            let stars_changed = stars_opt
                .as_ref()
                .is_some_and(|next_stars| m.scene.stars != *next_stars);
            if m.scene.active_downloads != next_active
                || m.scene.satellites != satellites
                || stars_changed
                || m.scene.speed_samples != speed_samples_f32
                || (m.scene.peak_speed_bps - next_peak).abs() > 1e-2
                || m.scene.capture_active != capture_act.active
                || (m.scene.capture_progress - next_cap_prog).abs() > 1e-3
                || m.scene.paused_all != all_paused
            {
                m.mark_scene_dirty();
            }
            m.scene.active_downloads = next_active;
            m.scene.satellites = satellites;
            if let Some(next_stars) = stars_opt {
                m.scene.stars = next_stars;
            }
            m.scene.speed_samples = speed_samples_f32;
            m.scene.peak_speed_bps = next_peak;
            m.scene.capture_active = capture_act.active;
            m.scene.capture_progress = next_cap_prog;
            m.set_throughput_bps(total_speed_bps as f32, peak_speed_bps as f32);
            m.set_paused_all(all_paused);
            if new_record {
                m.trigger_speed_record(orb_center);
            }
            if just_completed {
                let (sup_id_opt, sup_rgb) = match newest_completed_info {
                    Some((id, rgb)) => (Some(id), rgb),
                    None => (None, crate::motion::tokens::PRISM_CYAN_DARK),
                };
                // Compute row-origin Y from visible DOWNLOADS_MODEL position when present
                let row_y = sup_id_opt
                    .as_deref()
                    .and_then(|target_id| {
                        DOWNLOADS_MODEL.with(|cell| {
                            let model = cell.borrow();
                            let m_ref = model.as_ref()?;
                            let idx = (0..m_ref.row_count()).find(|&i| {
                                m_ref
                                    .row_data(i)
                                    .is_some_and(|r| r.id.as_str() == target_id)
                            })?;
                            Some((0.38 + (idx.min(5) as f32) * 0.105).clamp(0.36, 0.88))
                        })
                    })
                    .unwrap_or(0.46);
                m.trigger_supernova([0.52, row_y], rail_universe, sup_rgb);
            }
        }
        self.wake_motion_timer();

        if new_record {
            *self.record_flare_until.lock() = Some(Instant::now() + Duration::from_secs(8));
            window.set_speed_record_active(true);
            window.set_speed_record_badge(SharedString::from(format_speed(peak_speed_bps)));
        } else if !has_active {
            *self.record_flare_until.lock() = None;
            window.set_speed_record_active(false);
        }

        // Queue Horizon ETA text (localized)
        let queue_eta_txt = if queue_eta_secs > 0 {
            tr.fmt_or(
                "telemetry.eta_done",
                "All done in ~{eta}",
                &[("eta", &aether_core::fs_io::format_eta(queue_eta_secs))],
            )
        } else {
            String::new()
        };
        window.set_queue_eta_text(SharedString::from(queue_eta_txt));

        // Universe Personal Records (persistent lifetime records survive restart & Clear History)
        let display_biggest = biggest_bytes.max(lifetime_biggest_bytes);
        let display_total = total_done_bytes.max(lifetime_total_bytes);
        let display_files = (completed_total_count as u64).max(lifetime_completed_count);
        window.set_record_fastest_text(SharedString::from(format_speed(peak_speed_bps)));
        window.set_record_biggest_text(SharedString::from(format_bytes(display_biggest)));
        window.set_record_total_text(SharedString::from(format_bytes(display_total)));
        window.set_record_files_text(SharedString::from(tr.fmt_or(
            "universe.files_count",
            "{count} files",
            &[("count", &display_files.to_string())],
        )));

        // Top-bar Live Route Shield (localized)
        let (shield_label, shield_tone) = match settings.proxy_mode.as_str() {
            "always_proxy" => (
                tr.fmt_or(
                    "titlebar.route_protected",
                    "Protected · {n} ready",
                    &[("n", &proxy_summary.healthy_proxies.to_string())],
                ),
                if proxy_summary.healthy_proxies > 0 {
                    "emerald"
                } else {
                    "amber"
                },
            ),
            "auto_rotate" => (
                tr.fmt_or(
                    "titlebar.route_auto",
                    "Auto-Route · {n}",
                    &[("n", &proxy_summary.healthy_proxies.to_string())],
                ),
                if proxy_summary.healthy_proxies > 0 {
                    "indigo"
                } else {
                    "neutral"
                },
            ),
            _ => (tr.t_or("titlebar.route_direct", "Direct"), "neutral"),
        };
        window.set_route_shield_label(SharedString::from(shield_label));
        window.set_route_shield_tone(SharedString::from(shield_tone));

        // Live Window Title Progress (deduplicated so OS titlebar isn't churned every 500ms)
        let live_title = if has_active {
            format!(
                "{}% · {} — AetherDL",
                (agg_progress * 100.0).round() as u32,
                speed_txt
            )
        } else {
            "AetherDL".to_string()
        };
        let title_changed = {
            let mut st = self.state.lock();
            if st.last_window_title != live_title {
                st.last_window_title = live_title.clone();
                true
            } else {
                false
            }
        };
        let win_hwnd: Option<isize> = window
            .window()
            .with_winit_window(|ww| {
                if title_changed {
                    ww.set_title(&live_title);
                }
                #[cfg(windows)]
                {
                    use slint::winit_030::winit::raw_window_handle::{
                        HasWindowHandle, RawWindowHandle,
                    };
                    if let Ok(handle) = ww.window_handle()
                        && let RawWindowHandle::Win32(win32) = handle.as_raw()
                    {
                        return Some(win32.hwnd.get());
                    }
                }
                None
            })
            .flatten();
        let (dock_state, dock_progress) = if has_active {
            (TaskbarState::Active, agg_progress)
        } else if any_error {
            (TaskbarState::Error, inactive_progress)
        } else if all_paused {
            (TaskbarState::Paused, inactive_progress)
        } else {
            (TaskbarState::Idle, 0.0)
        };
        update_dock_progress(
            &self.rt,
            win_hwnd,
            dock_state,
            dock_progress,
            active_count as u32,
        );

        if let Some(samples) = sparkline_samples_opt {
            let gpu_active = self.gpu_shared.lock().active_gpu;
            if !gpu_active {
                let img = render_sparkline_styled(
                    &samples,
                    dark_mode,
                    glow_strength,
                    accent_idx,
                    high_contrast,
                );
                window.set_sparkline_image(img);
            }
        }

        // Bottom Telemetry Bar
        let disk_txt = if disk_free_bytes > 0 {
            tr.fmt_or(
                "telemetry.disk_free",
                "Free: {size}",
                &[("size", &format_bytes(disk_free_bytes))],
            )
        } else {
            tr.t_or("telemetry.disk_unknown", "Disk: --")
        };
        let slots_txt = tr.fmt_or(
            "telemetry.slots",
            "Slots: {active} / {max}",
            &[
                ("active", &active_dl_slots.to_string()),
                ("max", &settings.max_concurrent.to_string()),
            ],
        );
        let limit_txt = if settings.speed_limit_kbps == 0 {
            tr.t_or("telemetry.limit_unlimited", "Limit: Unlimited")
        } else {
            tr.fmt_or(
                "telemetry.limit_val",
                "Limit: {speed}",
                &[("speed", &format_limit_kbps(settings.speed_limit_kbps, tr))],
            )
        };

        let proxy_txt = match settings.proxy_mode.as_str() {
            "auto_rotate" => {
                if proxy_summary.total_proxies > 0 {
                    tr.fmt_or(
                        "telemetry.proxy_auto",
                        "Proxy: Auto ({ready} ready)",
                        &[("ready", &proxy_summary.healthy_proxies.to_string())],
                    )
                } else {
                    tr.t_or("status.proxy_auto", "Proxy: Auto")
                }
            }
            "always_proxy" => tr.fmt_or(
                "telemetry.proxy_pool",
                "Proxy: Pool ({ready} ready)",
                &[("ready", &proxy_summary.healthy_proxies.to_string())],
            ),
            _ => {
                if proxy_summary.total_proxies > 0 {
                    tr.fmt_or(
                        "telemetry.proxy_off_saved",
                        "Proxy: Off ({total} saved)",
                        &[("total", &proxy_summary.total_proxies.to_string())],
                    )
                } else {
                    tr.t_or("status.proxy_direct", "Proxy: Direct")
                }
            }
        };

        // Plain provider name — `app.slint` renders a crisp bolt VectorIcon next to it.
        let debrid_txt =
            if settings.debrid_provider != "none" && !settings.debrid_api_key.trim().is_empty() {
                match settings.debrid_provider.as_str() {
                    "alldebrid" => "AllDebrid".to_string(),
                    "realdebrid" => "Real-Debrid".to_string(),
                    "torbox" => "TorBox".to_string(),
                    "debridlink" => "Debrid-Link".to_string(),
                    "premiumize" => "Premiumize".to_string(),
                    other => other.to_string(),
                }
            } else {
                String::new()
            };

        let cooldown_txt = if active_cooldowns > 0 {
            tr.fmt_or(
                "telemetry.cooldowns",
                "{count} host cooldown(s)",
                &[("count", &active_cooldowns.to_string())],
            )
        } else {
            String::new()
        };

        window.set_telemetry_disk_text(SharedString::from(disk_txt));
        window.set_telemetry_slots_text(SharedString::from(slots_txt));
        window.set_telemetry_limit_text(SharedString::from(limit_txt));
        window.set_telemetry_proxy_text(SharedString::from(proxy_txt));
        window.set_telemetry_debrid_text(SharedString::from(debrid_txt));
        window.set_telemetry_cooldown_text(SharedString::from(cooldown_txt));
    }

    pub(super) fn switch_view(self: &Arc<Self>, window: &AppWindow, view: &str) {
        if window.get_focus_mode() {
            window.set_focus_mode(false);
            window.global::<Theme>().set_focus_mode(false);
            self.motion.lock().set_focus_mode(false);
            self.wake_motion_timer();
        }
        {
            let mut st = self.state.lock();
            if st.active_view != view {
                st.multi_selected_dl_ids.clear();
                st.dl_anchor_id = None;
                st.dl_kb_focus_id = None;
            }
            st.active_view = view.to_string();
        }
        window.set_active_view(SharedString::from(view));
        window.invoke_close_titlebar_menus();
        let os = window.global::<OverlayStore>();
        os.set_context_menu_open(false);
        os.set_telemetry_popover(SharedString::from("none"));
        if view == "downloads" || view == "history" {
            self.refresh_downloads_and_history(window);
            if view == "history" {
                self.refresh_universe_stars(window);
            }
        } else if view == "grabber" {
            self.refresh_grabber_view(window);
        } else if view == "quotas" {
            self.refresh_quotas_view(window);
        } else if view == "settings" {
            let s = self.engine.get_settings();
            self.sync_settings_to_window(window, &s, true);
            self.refresh_proxies_view(window);
            self.refresh_capture_browser_status(window);
            self.refresh_torrent_status(window);
        }
        window.invoke_restore_key_focus();
    }

    pub(super) fn apply_language_change(self: &Arc<Self>, window: &AppWindow, lang_code: &str) {
        let code = lang_code.to_string();
        let tr_preview = Translator::new(&code);
        {
            let mut st = self.state.lock();
            st.cached_translator = tr_preview;
            st.last_tray_tooltip.clear();
        }
        apply_translations(window, tr_preview);
        ACTIVE_TRAY.with(|cell| {
            if let Some(ref tray) = *cell.borrow() {
                apply_tray_translations(tray, tr_preview);
            }
        });

        self.update_settings_async(
            move |s| s.language = code,
            |ctrl, w, new_s| {
                let tr = Translator::new(&new_s.language);
                ctrl.state.lock().cached_translator = tr;
                apply_translations(w, tr);
                ACTIVE_TRAY.with(|cell| {
                    if let Some(ref tray) = *cell.borrow() {
                        apply_tray_translations(tray, tr);
                    }
                });
                ctrl.sync_settings_to_window(w, &new_s, false);
                ctrl.refresh_capture_browser_status(w);
                ctrl.refresh_torrent_status(w);
                ctrl.refresh_all_views(w);
                let (active_view, settings_q) = {
                    let st = ctrl.state.lock();
                    (st.active_view.clone(), st.settings_search.clone())
                };
                let m = compute_settings_search_matches(&settings_q, tr);
                let ss = w.global::<SettingsStore>();
                ss.set_match_appearance(m.appearance);
                ss.set_match_storage(m.storage);
                ss.set_match_speed(m.speed);
                ss.set_match_passwords(m.passwords);
                ss.set_match_proxies(m.proxies);
                ss.set_match_browser(m.browser);
                ss.set_match_media(m.media);
                ss.set_match_torrent(m.torrent);
                ss.set_match_debrid(m.debrid);
                ss.set_match_updater(m.updater);
                let os = w.global::<OverlayStore>();
                let q = os.get_command_query();
                let cmds = build_command_palette_items(q.as_str(), &new_s, &active_view, tr);
                os.set_command_items(ModelRc::new(VecModel::from(cmds)));
            },
        );
    }

    pub(super) fn apply_theme_change(self: &Arc<Self>, window: &AppWindow, theme_name: &str) {
        let next = theme_name.to_string();
        window.global::<Theme>().set_dark_mode(next != "light");
        self.motion.lock().wake();
        self.wake_motion_timer();
        self.update_settings_async(
            move |s| s.theme = next,
            |ctrl, w, new_s| {
                ctrl.apply_theme_to_window(w, &new_s);
                ctrl.sync_settings_to_window(w, &new_s, false);
                ctrl.refresh_telemetry_and_sparkline(w);
            },
        );
    }

    // ── Callback Wiring: Navigation & Global Actions ───────────────────────

    fn wire_navigation_and_global(self: &Arc<Self>, window: &AppWindow) {
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_select_view(move |view| {
            if let Some(w) = weak.upgrade() {
                ctrl.switch_view(&w, view.as_str());
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_select_category(move |cat| {
            let in_history = {
                let mut st = ctrl.state.lock();
                st.active_category = cat.to_string();
                st.active_view == "history"
            };
            if let Some(w) = weak.upgrade() {
                w.set_active_category(cat);
                ctrl.refresh_downloads_and_history(&w);
                if in_history {
                    ctrl.refresh_universe_stars(&w);
                }
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_toggle_theme(move || {
            if let Some(w) = weak.upgrade() {
                let next = if w.global::<Theme>().get_dark_mode() {
                    "light"
                } else {
                    "dark"
                };
                ctrl.apply_theme_change(&w, next);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_open_command_palette(move || {
            if let Some(w) = weak.upgrade() {
                w.invoke_close_titlebar_menus();
                let os = w.global::<OverlayStore>();
                os.set_context_menu_open(false);
                os.set_telemetry_popover(SharedString::from("none"));
                let s = ctrl.engine.get_settings();
                let tr = ctrl.translator();
                let active_view = ctrl.state.lock().active_view.clone();
                os.set_command_query(SharedString::default());
                os.set_command_selected_index(0);
                let cmds = build_command_palette_items("", &s, &active_view, tr);
                os.set_command_items(ModelRc::new(VecModel::from(cmds)));
            }
        });

        let ctrl = Arc::clone(self);
        window.on_open_import_dialog(move || {
            ctrl.perform_import_dialog();
        });

        let ctrl = Arc::clone(self);
        window.on_open_download_dir(move || {
            let dir = PathBuf::from(ctrl.engine.get_settings().download_dir);
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn_blocking(move || {
                if !open_path(&dir) {
                    let tr = c.translator();
                    let p = dir.display().to_string();
                    c.push_toast(
                        "warning",
                        tr.t_or("common.unavailable", "Unavailable"),
                        tr.fmt_or(
                            "toast.folder_unavailable",
                            "Could not open {path}",
                            &[("path", &p)],
                        ),
                        false,
                        "",
                        "",
                    );
                }
            });
        });

        let ctrl = Arc::clone(self);
        window.on_paste_and_grab(move || {
            ctrl.perform_paste_and_grab();
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grab_links(move |text| {
            let count = ctrl.engine.grab_links_from_text(text.as_str(), Some(false));
            let tr = ctrl.translator();
            if count > 0 {
                if let Some(w) = weak.upgrade() {
                    let omni = [w.get_omnibar_center_x(), w.get_omnibar_center_y()];
                    ctrl.motion.lock().trigger_warp_in(
                        omni,
                        [0.36, 0.42],
                        crate::motion::tokens::PRISM_CYAN_DARK,
                    );
                    ctrl.wake_motion_timer();
                    w.set_omnibar_text(SharedString::default());
                    ctrl.switch_view(&w, "grabber");
                }
            } else {
                ctrl.push_toast(
                    "warning",
                    tr.t_or("toast.no_valid_urls_title", "No Valid URLs Found"),
                    tr.t_or(
                        "toast.no_valid_urls_msg",
                        "Input did not contain any supported links.",
                    ),
                    false,
                    "",
                    "",
                );
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_download_now(move |text| {
            let count = ctrl.engine.add_direct_urls(text.as_str(), true);
            let tr = ctrl.translator();
            if count > 0 {
                if let Some(w) = weak.upgrade() {
                    let omni = [w.get_omnibar_center_x(), w.get_omnibar_center_y()];
                    ctrl.motion.lock().trigger_warp_in(
                        omni,
                        [0.36, 0.46],
                        crate::motion::tokens::PRISM_CYAN_DARK,
                    );
                    ctrl.wake_motion_timer();
                    w.set_omnibar_text(SharedString::default());
                    ctrl.switch_view(&w, "downloads");
                }
            } else {
                ctrl.push_toast(
                    "warning",
                    tr.t_or("toast.no_valid_urls_title", "No Valid URLs Found"),
                    tr.t_or(
                        "toast.no_valid_urls_msg",
                        "Input did not contain any supported links.",
                    ),
                    false,
                    "",
                    "",
                );
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_start_all(move || {
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
            let c = Arc::clone(&ctrl);
            ctrl.run_bg_db(move |eng| {
                let started = eng.start_all();
                if started > 0 {
                    let tr = c.translator();
                    c.push_toast(
                        "info",
                        tr.t_or("dl.start_all", "Start All"),
                        tr.fmt_or(
                            "toast.queued_transfers",
                            "Queued {count} transfer(s).",
                            &[("count", &started.to_string())],
                        ),
                        false,
                        "",
                        "",
                    );
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_pause_all(move || {
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
            let c = Arc::clone(&ctrl);
            ctrl.run_bg_db(move |eng| {
                let paused = eng.pause_all();
                if paused > 0 {
                    let tr = c.translator();
                    c.push_toast(
                        "info",
                        tr.t_or("dl.pause_all", "Pause All"),
                        tr.fmt_or(
                            "toast.paused_transfers",
                            "Paused {count} transfer(s).",
                            &[("count", &paused.to_string())],
                        ),
                        false,
                        "",
                        "",
                    );
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_clear_done(move || {
            let armed = ctrl.state.lock().is_armed(ConfirmKey::ClearDone, None);
            if !armed {
                ctrl.arm_confirmation(ConfirmKey::ClearDone, None);
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                }
            } else {
                let inspected_computing = {
                    let mut st = ctrl.state.lock();
                    st.disarm(ConfirmKey::ClearDone);
                    st.invalidate_all_sha_jobs();
                    st.is_inspected_sha_computing()
                };
                ctrl.run_bg_db(|eng| {
                    let _ = eng.clear_completed();
                });
                if let Some(w) = weak.upgrade() {
                    w.set_inspector_sha_computing(inspected_computing);
                    ctrl.sync_armed_flags(&w);
                    w.invoke_restore_key_focus();
                }
            }
        });

        // Direct menu bar Clear Completed (executes immediately off UI thread)
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_menu_clear_completed(move || {
            let inspected_computing = {
                let mut st = ctrl.state.lock();
                st.disarm(ConfirmKey::ClearDone);
                st.disarm(ConfirmKey::ClearHistory);
                st.invalidate_all_sha_jobs();
                st.is_inspected_sha_computing()
            };
            ctrl.run_bg_db(|eng| {
                let _ = eng.clear_completed();
            });
            if let Some(w) = weak.upgrade() {
                w.set_inspector_sha_computing(inspected_computing);
                ctrl.sync_armed_flags(&w);
                w.invoke_restore_key_focus();
            }
        });

        // Direct menu bar Clear LinkGrabber
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_menu_clear_grabber(move || {
            {
                let mut st = ctrl.state.lock();
                st.disarm(ConfirmKey::ClearGrabber);
                st.collapsed_pkgs.clear();
                st.grabber_anchor_id = None;
                st.grabber_kb_focus_id = None;
                st.thumb_failed.clear();
            }
            ctrl.engine.grabber_clear();
            if let Some(w) = weak.upgrade() {
                w.global::<GrabberStore>()
                    .set_batch_quality(SharedString::default());
                ctrl.sync_armed_flags(&w);
                w.invoke_restore_key_focus();
            }
        });

        // Escape priority step 5: disarm 2-click confirmations, clear multi-select, or clear active search
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_escape_pressed(move || {
            let had_armed = ctrl.state.lock().disarm_all();
            if had_armed {
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                    ctrl.refresh_downloads_and_history(&w);
                }
                return true;
            }
            let cleared_multi = {
                let mut st = ctrl.state.lock();
                if !st.multi_selected_dl_ids.is_empty() {
                    st.multi_selected_dl_ids.clear();
                    true
                } else {
                    false
                }
            };
            if cleared_multi {
                if let Some(w) = weak.upgrade() {
                    ctrl.refresh_downloads_and_history(&w);
                }
                return true;
            }
            let cleared_view = {
                let mut st = ctrl.state.lock();
                match st.active_view.as_str() {
                    "downloads" if !st.dl_search.is_empty() => {
                        st.dl_search.clear();
                        Some("downloads")
                    }
                    "grabber" if !st.grab_search.is_empty() => {
                        st.grab_search.clear();
                        Some("grabber")
                    }
                    "history" if !st.hist_search.is_empty() => {
                        st.hist_search.clear();
                        Some("history")
                    }
                    "quotas" if !st.quota_search.is_empty() => {
                        st.quota_search.clear();
                        Some("quotas")
                    }
                    "settings" if !st.settings_search.is_empty() => {
                        st.settings_search.clear();
                        Some("settings")
                    }
                    _ => None,
                }
            };
            if let Some(view) = cleared_view {
                if let Some(w) = weak.upgrade() {
                    match view {
                        "downloads" => {
                            w.set_downloads_search_query(SharedString::default());
                            ctrl.refresh_downloads_and_history(&w);
                        }
                        "grabber" => {
                            w.global::<GrabberStore>()
                                .set_search_query(SharedString::default());
                            ctrl.refresh_grabber_view(&w);
                        }
                        "history" => {
                            w.set_history_search_query(SharedString::default());
                            ctrl.refresh_downloads_and_history(&w);
                            ctrl.refresh_universe_stars(&w);
                        }
                        "quotas" => {
                            w.global::<QuotasStore>()
                                .set_search_query(SharedString::default());
                            ctrl.refresh_quotas_view(&w);
                        }
                        "settings" => {
                            let ss = w.global::<SettingsStore>();
                            ss.set_search_query(SharedString::default());
                            ss.set_match_appearance(true);
                            ss.set_match_storage(true);
                            ss.set_match_speed(true);
                            ss.set_match_passwords(true);
                            ss.set_match_proxies(true);
                            ss.set_match_browser(true);
                            ss.set_match_media(true);
                            ss.set_match_torrent(true);
                            ss.set_match_debrid(true);
                            ss.set_match_updater(true);
                        }
                        _ => {}
                    }
                }
                return true;
            }
            false
        });

        // Escape step 6 / Inspector close button: clear inspected_id and un-highlight card
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_close_inspector(move || {
            {
                let mut st = ctrl.state.lock();
                st.inspected_id = None;
                st.expected_sha256.clear();
                st.disarm(ConfirmKey::InspectorDelete);
            }
            if let Some(w) = weak.upgrade() {
                w.set_inspector_open(false);
                w.set_inspector_sha_computing(false);
                w.set_inspector_expected_sha256(SharedString::default());
                w.set_inspector_sha_verify_state(SharedString::default());
                w.set_inspector_delete_armed(false);
                w.invoke_restore_key_focus();
                ctrl.refresh_downloads_and_history(&w);
            }
        });

        // Stage background right-click context menu
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_open_stage_context_menu(move |x, y| {
            if let Some(w) = weak.upgrade() {
                let tr = ctrl.translator();
                let menu = build_context_menu_for_stage(tr);
                ctrl.state.lock().ctx_target = Some(CtxTarget::Stage);
                w.invoke_close_titlebar_menus();
                let os = w.global::<OverlayStore>();
                os.set_telemetry_popover(SharedString::from("none"));
                os.set_context_menu_items(ModelRc::new(VecModel::from(menu)));
                os.set_context_menu_x(x);
                os.set_context_menu_y(y);
                os.set_context_menu_open(true);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_open_modal(move |modal| {
            if let Some(w) = weak.upgrade() {
                ctrl.open_modal_by_name(&w, modal.as_str());
            }
        });

        let ctrl = Arc::clone(self);
        window.on_capture_show_browser(move || {
            let eng = Arc::clone(&ctrl.engine);
            ctrl.rt.spawn(async move {
                eng.capture_reveal_browser().await;
            });
        });

        let ctrl = Arc::clone(self);
        window.on_capture_cancel(move || {
            let eng = Arc::clone(&ctrl.engine);
            ctrl.rt.spawn(async move {
                eng.capture_cancel().await;
            });
        });
    }

    fn wire_quotas(self: &Arc<Self>, window: &AppWindow) {
        let qs = window.global::<QuotasStore>();

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        qs.on_set_filter(move |mode| {
            ctrl.state.lock().quota_filter = mode.to_string();
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_quotas_view(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        qs.on_search_changed(move |q| {
            ctrl.state.lock().quota_search = q.to_string();
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_quotas_view(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        qs.on_refresh(move || {
            let snap = ctrl.engine.snapshot();
            ctrl.state.lock().last_snapshot = snap;
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_quotas_view(&w);
                ctrl.refresh_telemetry_and_sparkline(&w);
            }
        });

        let ctrl = Arc::clone(self);
        qs.on_reset_host_counter(move |host| {
            let h = host.to_string();
            ctrl.run_bg_db(move |eng| {
                eng.reset_host_quota(&h);
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        qs.on_clear_host_cooldown(move |host| {
            let h = host.to_string();
            ctrl.run_bg_db(move |eng| {
                eng.clear_host_cooldown(&h, None);
            });
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });
    }

    pub(super) fn perform_paste_and_grab(self: &Arc<Self>) {
        let ctrl = Arc::clone(self);
        self.rt.spawn(async move {
            let clip_res = ctrl.clipboard.get_text().await;
            let tr = ctrl.translator();
            let text = match clip_res {
                Ok(s) if !s.trim().is_empty() => s,
                _ => {
                    ctrl.push_toast(
                        "warning",
                        tr.t_or("toast.clipboard_empty_title", "Clipboard Empty"),
                        tr.t_or(
                            "toast.clipboard_empty_msg",
                            "No URLs found in your clipboard.",
                        ),
                        false,
                        "",
                        "",
                    );
                    return;
                }
            };
            let count = ctrl.engine.grab_links_from_text(&text, Some(false));
            if count > 0 {
                let c = Arc::clone(&ctrl);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c.window_weak.upgrade() {
                        let omni = [w.get_omnibar_center_x(), w.get_omnibar_center_y()];
                        {
                            let mut m = c.motion.lock();
                            m.trigger_paste_portal(omni);
                            m.trigger_warp_in(
                                omni,
                                [0.36, 0.42],
                                crate::motion::tokens::PRISM_CYAN_DARK,
                            );
                        }
                        c.wake_motion_timer();
                        w.set_clipboard_url_host(SharedString::default());
                        c.switch_view(&w, "grabber");
                    }
                });
            } else {
                ctrl.push_toast(
                    "warning",
                    tr.t_or("toast.no_valid_urls_title", "No Valid URLs Found"),
                    tr.t_or(
                        "toast.no_valid_urls_msg",
                        "Clipboard did not contain any supported links.",
                    ),
                    false,
                    "",
                    "",
                );
            }
        });
    }

    pub(super) fn perform_paste_and_download_now(self: &Arc<Self>) {
        let ctrl = Arc::clone(self);
        self.rt.spawn(async move {
            let clip_res = ctrl.clipboard.get_text().await;
            let tr = ctrl.translator();
            let text = match clip_res {
                Ok(s) if !s.trim().is_empty() => s,
                _ => {
                    ctrl.push_toast(
                        "warning",
                        tr.t_or("toast.clipboard_empty_title", "Clipboard Empty"),
                        tr.t_or(
                            "toast.clipboard_empty_msg",
                            "No URLs found in your clipboard.",
                        ),
                        false,
                        "",
                        "",
                    );
                    return;
                }
            };
            let count = ctrl.engine.add_direct_urls(&text, true);
            if count > 0 {
                let c = Arc::clone(&ctrl);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c.window_weak.upgrade() {
                        let omni = [w.get_omnibar_center_x(), w.get_omnibar_center_y()];
                        {
                            let mut m = c.motion.lock();
                            m.trigger_paste_portal(omni);
                            m.trigger_warp_in(
                                omni,
                                [0.36, 0.46],
                                crate::motion::tokens::PRISM_CYAN_DARK,
                            );
                        }
                        c.wake_motion_timer();
                        w.set_clipboard_url_host(SharedString::default());
                        c.switch_view(&w, "downloads");
                    }
                });
            } else {
                ctrl.push_toast(
                    "warning",
                    tr.t_or("toast.no_valid_urls_title", "No Valid URLs Found"),
                    tr.t_or(
                        "toast.no_valid_urls_msg",
                        "Clipboard did not contain any supported links.",
                    ),
                    false,
                    "",
                    "",
                );
            }
        });
    }

    pub(super) fn perform_import_dialog(self: &Arc<Self>) {
        let tr = self.translator();
        let title = tr.t_or("dialog.import_links_title", "Import Links or .torrent");
        let win_opt = self.window_weak.upgrade();
        let dlg = new_file_dialog(win_opt.as_ref(), title)
            .add_filter("Links & Torrents", &["txt", "urls", "list", "torrent"]);

        let ctrl = Arc::clone(self);
        self.rt.spawn(async move {
            let Some(handles) = dlg.pick_files().await else {
                return;
            };
            let tr_now = ctrl.translator();
            let mut total_accepted = 0usize;
            for h in handles {
                let fname = h.file_name();
                let path = h.path().to_path_buf();
                let bytes = match tokio::task::spawn_blocking(move || {
                    crate::read_bounded_import_file(&path)
                })
                .await
                {
                    Ok(Ok(b)) => b,
                    Ok(Err(e)) => {
                        ctrl.push_toast(
                            "error",
                            tr_now.t_or("toast.file_read_failed", "File Read Failed"),
                            format!("{fname}: {e}"),
                            false,
                            "",
                            "",
                        );
                        continue;
                    }
                    Err(e) => {
                        warn!("Import dialog file read worker panicked: {e}");
                        continue;
                    }
                };
                let outcome = ctrl.engine.import_file_bytes(&fname, &bytes);
                if let Some(reason) = outcome.rejected_reason {
                    ctrl.push_toast(
                        "error",
                        tr_now.t_or("toast.import_failed", "Import Failed"),
                        reason,
                        false,
                        "",
                        "",
                    );
                } else {
                    total_accepted += outcome.accepted_urls;
                }
            }
            if total_accepted > 0 {
                let c = Arc::clone(&ctrl);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c.window_weak.upgrade() {
                        c.switch_view(&w, "grabber");
                    }
                });
            }
        });
    }
}

// ── Shared Pure Projection / Diff Helpers ──────────────────────────────────

pub(super) fn accent_index_from_str(variant: &str) -> u32 {
    match variant {
        "aurora" => 1,
        "ember" => 2,
        "mint" => 3,
        "mono" => 4,
        _ => 0,
    }
}

/// Build up to 48 Universe Constellation stars from completed downloads, awarding `is_record = true`
/// strictly to the SINGLE largest completed transfer (> 500 MiB) via a first-pass scan.
/// Returns `(stars, star_ids, biggest_bytes, total_completed_bytes, completed_count)`.
pub(super) fn build_universe_stars(
    downloads: &[DownloadItem],
    hist_search: &str,
    active_category: &str,
    hovered_id: &str,
) -> (Vec<UniverseStar>, Vec<String>, u64, u64, usize) {
    let mut biggest: u64 = 0;
    let mut biggest_id: Option<&str> = None;
    let mut completed_vol: u64 = 0;
    let mut comp_cnt: usize = 0;

    for d in downloads {
        if d.status == DownloadStatus::Completed {
            comp_cnt += 1;
            let sz = d.total_bytes.max(d.downloaded_bytes);
            completed_vol = completed_vol.saturating_add(sz);
            if sz > biggest {
                biggest = sz;
                biggest_id = Some(d.id.as_str());
            }
        }
    }

    let record_id = if biggest > 500 * 1024 * 1024 {
        biggest_id
    } else {
        None
    };
    let q = hist_search.trim().to_ascii_lowercase();
    let cat_filter = if active_category.is_empty() || active_category == "all" {
        None
    } else {
        Some(active_category)
    };
    let mut stars = Vec::new();
    let mut star_ids = Vec::new();

    for d in downloads {
        if d.status != DownloadStatus::Completed {
            continue;
        }
        if stars.len() >= 48 {
            break;
        }
        let cluster_idx = (stars.len() / 5) as u32;
        let sz = d.total_bytes.max(d.downloaded_bytes);
        let h =
            d.id.bytes()
                .fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32));
        let nx = 0.08 + ((h % 840) as f32 / 1000.0);
        let ny = 0.14 + (((h / 13) % 620) as f32 / 1000.0);
        let log_sz = ((sz.max(1024) as f64).log10() as f32 - 3.0) / 7.5;
        let query_matches = q.is_empty()
            || d.filename.to_ascii_lowercase().contains(&q)
            || d.package_name.to_ascii_lowercase().contains(&q);
        let cat_matches = cat_filter.is_none_or(|c| d.category == c);
        let matches = query_matches && cat_matches;
        let filter_active = !q.is_empty() || cat_filter.is_some();
        let is_hovered = !hovered_id.is_empty() && hovered_id == d.id;
        stars.push(UniverseStar {
            x: nx,
            y: ny,
            size: log_sz.clamp(0.18, 1.0),
            rgb: category_rgb(&d.category),
            cluster: cluster_idx,
            highlighted: is_hovered || (filter_active && matches),
            dimmed: filter_active && !matches,
            is_record: record_id == Some(d.id.as_str()),
        });
        star_ids.push(d.id.clone());
    }

    (stars, star_ids, biggest, completed_vol, comp_cnt)
}

/// Compute aspect-matched software Star Map raster dimensions (capped at 1280px wide / 512px tall)
/// so rounded corners and circular star sprites match the live viewport aspect ratio without
/// squishing or bleeding outside `GlassSurface`.
pub(super) fn preserve_focused_settings_field(
    next: &mut crate::SettingsState,
    current: &crate::SettingsState,
    focused_field: &str,
) {
    match focused_field {
        "download-dir" => next.download_dir = current.download_dir.clone(),
        "cookies-file" => next.cookies_file = current.cookies_file.clone(),
        "proxy-hosts-filter" => next.proxy_hosts_filter = current.proxy_hosts_filter.clone(),
        "reconnect-command" => next.reconnect_command = current.reconnect_command.clone(),
        "debrid-api-key" => next.debrid_api_key = current.debrid_api_key.clone(),
        _ => {}
    }
}

pub(super) fn software_starmap_dims(phys_w: u32, phys_h: u32) -> (u32, u32) {
    if phys_w < 64 || phys_h < 64 {
        return (1280, 256);
    }
    let aspect = (phys_w as f32 / phys_h as f32).clamp(1.5, 10.0);
    let mut w = phys_w.clamp(320, 1280);
    let mut h = ((w as f32) / aspect).round() as u32;
    if h > 512 {
        h = 512;
        w = ((h as f32) * aspect).round().clamp(320.0, 1280.0) as u32;
    } else if h < 120 {
        h = 120;
        w = ((h as f32) * aspect).round().clamp(320.0, 1280.0) as u32;
    }
    (w.max(320), h.max(120))
}

fn completed_ids_fingerprint(downloads: &[DownloadItem]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for d in downloads
        .iter()
        .filter(|d| d.status == DownloadStatus::Completed)
        .take(48)
    {
        for b in d.id.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Send a fence job onto a serialized FIFO `db_tx` channel and await its completion.
pub(super) async fn flush_db_channel(db_tx: &mpsc::UnboundedSender<DbJob>) {
    let (tx, rx) = oneshot::channel::<()>();
    if db_tx
        .send(Box::new(move |_| {
            let _ = tx.send(());
        }))
        .is_ok()
    {
        let _ = rx.await;
    }
}

pub(super) fn enqueue_toast(toasts: &mut Vec<UiToast>, toast: UiToast) -> bool {
    if toast.persistent
        && let Some(existing) = toasts
            .iter_mut()
            .find(|t| t.persistent && t.kind == toast.kind && t.message == toast.message)
    {
        existing.title = toast.title;
        existing.action_hint = toast.action_hint;
        existing.action_route = toast.action_route;
        return false;
    }

    toasts.push(toast);

    let mut ephem_count = toasts.iter().filter(|t| !t.persistent).count();
    while ephem_count > MAX_EPHEMERAL_TOASTS {
        if let Some(drop_idx) = toasts.iter().position(|t| !t.persistent) {
            toasts.remove(drop_idx);
            ephem_count -= 1;
        } else {
            break;
        }
    }

    while toasts.len() > MAX_ACTIVE_TOASTS {
        let older_len = toasts.len().saturating_sub(1);
        if let Some(drop_idx) = toasts[..older_len].iter().position(|t| !t.persistent) {
            toasts.remove(drop_idx);
        } else {
            toasts.remove(0);
        }
    }

    true
}

/// Resolve and format the BitTorrent backend status badge, subtitle, and availability
/// against the user's configured `settings.torrent_engine` selection.
pub(super) fn format_torrent_engine_status(
    selected: &str,
    engines: &[EngineStatusRow],
    tr: Translator,
) -> (String, String, bool) {
    let avail: Vec<&EngineStatusRow> = engines.iter().filter(|e| e.available).collect();
    let avail_count = avail.len();

    let lowered = selected.trim().to_ascii_lowercase();
    let normalized = match lowered.as_str() {
        "" | "auto" => "auto",
        "native" | "librqbit" | "libtorrent" => "native",
        "aria2" | "aria2c" => "aria2c",
        "qbittorrent" => "qbittorrent",
        "transmission" => "transmission",
        "rtorrent" => "rtorrent",
        other => other,
    };

    let builtin_lbl = tr.t_or("settings.torrent.builtin", "built-in");
    let format_ready = |eng: &EngineStatusRow| {
        let ver = if eng.version.is_empty() {
            builtin_lbl.as_str()
        } else {
            eng.version.as_str()
        };
        let badge = tr.fmt_or(
            "settings.torrent.ready_badge",
            "{name} ready",
            &[("name", &eng.name)],
        );
        let sub = tr.fmt_or(
            "settings.torrent.active_sub",
            "Active: {name} ({ver}) • {count} engine(s) installed",
            &[
                ("name", &eng.name),
                ("ver", ver),
                ("count", &avail_count.to_string()),
            ],
        );
        (badge, sub, true)
    };

    if normalized == "auto" {
        if let Some(first) = avail.first() {
            return format_ready(first);
        }
        let badge = tr.t_or("settings.torrent.missing_badge", "Engine missing");
        let sub = if cfg!(windows) {
            tr.t_or(
                "settings.torrent.none_sub_win",
                "No BitTorrent engine found — install qBittorrent, Transmission, or aria2 (winget install Aria2.Aria2)",
            )
        } else {
            tr.t_or(
                "settings.torrent.none_sub",
                "No BitTorrent engine found — install libtorrent, qBittorrent, Transmission, rTorrent, or aria2",
            )
        };
        return (badge, sub, false);
    }

    if let Some(eng) = engines
        .iter()
        .find(|e| e.id.eq_ignore_ascii_case(normalized))
    {
        if eng.available {
            return format_ready(eng);
        }
        let missing_badge = tr.t_or("settings.torrent.missing_badge", "Engine missing");
        let not_installed = tr.t_or("updater.not_installed", "Not installed");
        let sub = if !eng.install_hint.trim().is_empty() {
            format!("{} ({}) • {}", eng.name, not_installed, eng.install_hint)
        } else {
            format!("{} ({})", eng.name, not_installed)
        };
        return (missing_badge, sub, false);
    }

    let missing_badge = tr.t_or("settings.torrent.missing_badge", "Engine missing");
    let unavailable = tr.t_or("common.unavailable", "Unavailable");
    let sub = format!("{normalized} ({unavailable})");
    (missing_badge, sub, false)
}

pub(super) fn f32_eq(a: f32, b: f32) -> bool {
    a == b || (a.is_nan() && b.is_nan())
}

pub(super) fn model_strings_eq(a: &ModelRc<SharedString>, b: &ModelRc<SharedString>) -> bool {
    let n = a.row_count();
    if n != b.row_count() {
        return false;
    }
    for i in 0..n {
        if a.row_data(i) != b.row_data(i) {
            return false;
        }
    }
    true
}

pub(super) fn chunk_bar_eq(a: &ChunkBarData, b: &ChunkBarData) -> bool {
    let ChunkBarData {
        id,
        start_ratio,
        width_ratio,
        fill_ratio,
        percent,
    } = a;
    *id == b.id
        && f32_eq(*start_ratio, b.start_ratio)
        && f32_eq(*width_ratio, b.width_ratio)
        && f32_eq(*fill_ratio, b.fill_ratio)
        && *percent == b.percent
}

pub(super) fn model_chunks_eq(a: &ModelRc<ChunkBarData>, b: &ModelRc<ChunkBarData>) -> bool {
    let n = a.row_count();
    if n != b.row_count() {
        return false;
    }
    for i in 0..n {
        match (a.row_data(i), b.row_data(i)) {
            (Some(ca), Some(cb)) if chunk_bar_eq(&ca, &cb) => {}
            _ => return false,
        }
    }
    true
}

pub(super) fn download_row_eq(a: &DownloadRow, b: &DownloadRow) -> bool {
    let DownloadRow {
        id,
        filename,
        package_name,
        url,
        save_dir,
        dest_path,
        engine,
        engine_label,
        quality_label,
        category,
        status,
        status_label,
        total_text,
        downloaded_text,
        size_summary,
        speed_text,
        eta_text,
        progress,
        percent_text,
        error,
        route_label,
        is_live,
        password_protected,
        has_extracted_dir,
        extracted_dir,
        can_verify,
        quota_countdown_text,
        active_chunks,
        bitrate_text,
        torrent_meta,
        sha256,
        media_profile,
        completed_at_text,
        chunks,
        is_selected,
        is_multi_selected,
        is_kb_focused,
        confirm_cancel,
    } = a;
    *id == b.id
        && *filename == b.filename
        && *package_name == b.package_name
        && *url == b.url
        && *save_dir == b.save_dir
        && *dest_path == b.dest_path
        && *engine == b.engine
        && *engine_label == b.engine_label
        && *quality_label == b.quality_label
        && *category == b.category
        && *status == b.status
        && *status_label == b.status_label
        && *total_text == b.total_text
        && *downloaded_text == b.downloaded_text
        && *size_summary == b.size_summary
        && *speed_text == b.speed_text
        && *eta_text == b.eta_text
        && f32_eq(*progress, b.progress)
        && *percent_text == b.percent_text
        && *error == b.error
        && *route_label == b.route_label
        && *is_live == b.is_live
        && *password_protected == b.password_protected
        && *has_extracted_dir == b.has_extracted_dir
        && *extracted_dir == b.extracted_dir
        && *can_verify == b.can_verify
        && *quota_countdown_text == b.quota_countdown_text
        && *active_chunks == b.active_chunks
        && *bitrate_text == b.bitrate_text
        && *torrent_meta == b.torrent_meta
        && *sha256 == b.sha256
        && *media_profile == b.media_profile
        && *completed_at_text == b.completed_at_text
        && *is_selected == b.is_selected
        && *is_multi_selected == b.is_multi_selected
        && *is_kb_focused == b.is_kb_focused
        && *confirm_cancel == b.confirm_cancel
        && model_chunks_eq(chunks, &b.chunks)
}

pub(super) fn quota_row_eq(a: &QuotaRow, b: &QuotaRow) -> bool {
    let QuotaRow {
        host,
        label,
        used_text,
        limit_text,
        window_text,
        percent_used,
        is_global_cap,
        is_cooling,
        status_badge,
        direct_badge,
        proxy_badge,
        reason,
        note,
        tracked_text,
    } = a;
    *host == b.host
        && *label == b.label
        && *used_text == b.used_text
        && *limit_text == b.limit_text
        && *window_text == b.window_text
        && f32_eq(*percent_used, b.percent_used)
        && *is_global_cap == b.is_global_cap
        && *is_cooling == b.is_cooling
        && *status_badge == b.status_badge
        && *direct_badge == b.direct_badge
        && *proxy_badge == b.proxy_badge
        && *reason == b.reason
        && *note == b.note
        && *tracked_text == b.tracked_text
}

pub(super) fn grabbed_row_eq(a: &GrabbedRow, b: &GrabbedRow) -> bool {
    a.id == b.id
        && a.url == b.url
        && a.filename == b.filename
        && a.package_name == b.package_name
        && a.size_text == b.size_text
        && a.engine == b.engine
        && a.category == b.category
        && a.status == b.status
        && a.error == b.error
        && a.selected == b.selected
        && a.is_kb_focused == b.is_kb_focused
        && a.has_thumbnail == b.has_thumbnail
        && a.thumbnail == b.thumbnail
        && a.is_pkg_header == b.is_pkg_header
        && a.pkg_collapsed == b.pkg_collapsed
        && a.pkg_count == b.pkg_count
        && a.pkg_selected_count == b.pkg_selected_count
        && a.pkg_size_text == b.pkg_size_text
        && a.pkg_summary_text == b.pkg_summary_text
        && a.speed_tier == b.speed_tier
        && a.route_label == b.route_label
        && a.is_live == b.is_live
        && a.live_from_start == b.live_from_start
        && a.meta_text == b.meta_text
        && a.custom_dir == b.custom_dir
        && a.can_open_browser == b.can_open_browser
        && a.selected_format == b.selected_format
        && a.selected_container == b.selected_container
        && a.selected_codec == b.selected_codec
        && a.has_media_options == b.has_media_options
        && model_strings_eq(&a.formats, &b.formats)
        && model_strings_eq(&a.containers, &b.containers)
        && model_strings_eq(&a.codecs, &b.codecs)
}

/// Diff and mutate a persistent `VecModel<T>` in place without replacing its `ModelRc`.
pub(super) fn sync_rows_in_place<T, K, FKey, FEq, FPrep>(
    model: &VecModel<T>,
    new_rows: Vec<T>,
    key_of: FKey,
    eq: FEq,
    prepare_update: FPrep,
) -> bool
where
    T: Clone + 'static,
    K: Eq + std::hash::Hash,
    FKey: Fn(&T) -> K,
    FEq: Fn(&T, &T) -> bool,
    FPrep: Fn(&T, &mut T),
{
    let mut new_index_by_key: HashMap<K, usize> = HashMap::with_capacity(new_rows.len());
    let mut unique_new_keys = true;
    for (idx, row) in new_rows.iter().enumerate() {
        if new_index_by_key.insert(key_of(row), idx).is_some() {
            unique_new_keys = false;
            break;
        }
    }

    if unique_new_keys {
        let mut surviving_in_order = true;
        let mut last_new_pos: Option<usize> = None;
        for i in 0..model.row_count() {
            if let Some(old_row) = model.row_data(i)
                && let Some(&new_pos) = new_index_by_key.get(&key_of(&old_row))
            {
                if last_new_pos.is_some_and(|prev| new_pos <= prev) {
                    surviving_in_order = false;
                    break;
                }
                last_new_pos = Some(new_pos);
            }
        }

        if surviving_in_order {
            for i in (0..model.row_count()).rev() {
                let keep = model
                    .row_data(i)
                    .is_some_and(|r| new_index_by_key.contains_key(&key_of(&r)));
                if !keep {
                    model.remove(i);
                }
            }

            for (i, mut row) in new_rows.into_iter().enumerate() {
                if let Some(existing) = model.row_data(i)
                    && key_of(&existing) == key_of(&row)
                {
                    if !eq(&existing, &row) {
                        prepare_update(&existing, &mut row);
                        model.set_row_data(i, row);
                    }
                } else {
                    model.insert(i, row);
                }
            }
            return false;
        }
    }

    let new_len = new_rows.len();
    for (i, mut row) in new_rows.into_iter().enumerate() {
        if i < model.row_count() {
            if let Some(existing) = model.row_data(i) {
                if !eq(&existing, &row) {
                    prepare_update(&existing, &mut row);
                    model.set_row_data(i, row);
                }
            } else {
                model.set_row_data(i, row);
            }
        } else {
            model.push(row);
        }
    }
    while model.row_count() > new_len {
        model.remove(model.row_count() - 1);
    }
    true
}

pub(super) fn sync_grabbed_rows_in_place(
    model: &VecModel<GrabbedRow>,
    new_rows: Vec<GrabbedRow>,
) -> bool {
    sync_rows_in_place(
        model,
        new_rows,
        |r| (r.id.clone(), r.is_pkg_header),
        grabbed_row_eq,
        |_, _| {},
    )
}

pub(super) fn sync_download_rows_in_place(
    model: &VecModel<DownloadRow>,
    new_rows: Vec<DownloadRow>,
) -> bool {
    sync_rows_in_place(
        model,
        new_rows,
        |r| r.id.clone(),
        download_row_eq,
        |existing, next| {
            if model_chunks_eq(&existing.chunks, &next.chunks) {
                next.chunks = existing.chunks.clone();
            }
        },
    )
}

pub(super) fn sync_quota_rows_in_place(
    model: &VecModel<QuotaRow>,
    new_rows: Vec<QuotaRow>,
) -> bool {
    sync_rows_in_place(model, new_rows, |r| r.host.clone(), quota_row_eq, |_, _| {})
}

/// Inclusive range of IDs between `anchor` and `target` in `ordered_ids`.
pub(super) fn compute_shift_range(
    ordered_ids: &[String],
    anchor: Option<&str>,
    target: &str,
) -> Vec<String> {
    let Some(t_idx) = ordered_ids.iter().position(|id| id == target) else {
        return Vec::new();
    };
    let a_idx = anchor
        .and_then(|a| ordered_ids.iter().position(|id| id == a))
        .unwrap_or(t_idx);
    let (lo, hi) = if a_idx <= t_idx {
        (a_idx, t_idx)
    } else {
        (t_idx, a_idx)
    };
    ordered_ids[lo..=hi].to_vec()
}

pub(super) fn compute_sha_verify_state(actual: &str, expected: &str) -> &'static str {
    let exp = expected.trim().to_ascii_lowercase();
    let act = actual.trim().to_ascii_lowercase();
    if exp.is_empty() || act.is_empty() {
        ""
    } else if exp == act {
        "match"
    } else {
        "mismatch"
    }
}

#[derive(Debug, Clone, PartialEq)]
pub(super) struct Sha256JobSnapshot {
    pub(super) completed_at: Option<f64>,
    pub(super) save_dir: String,
    pub(super) filename: String,
}

impl Sha256JobSnapshot {
    pub(super) fn from_item(item: &DownloadItem) -> Self {
        Self {
            completed_at: item.completed_at,
            save_dir: item.save_dir.clone(),
            filename: item.filename.clone(),
        }
    }

    pub(super) fn matches_completed(&self, item: &DownloadItem) -> bool {
        item.status == DownloadStatus::Completed
            && item.completed_at == self.completed_at
            && item.save_dir == self.save_dir
            && item.filename == self.filename
    }
}

pub(super) fn resolve_sha256_completion_ui(
    is_current_job: bool,
    still_selected: bool,
    orig: &Sha256JobSnapshot,
    current_item: Option<&DownloadItem>,
    expected_sha256: &str,
    digest_ok: Option<&str>,
) -> (Option<&'static str>, bool) {
    if !is_current_job {
        return (None, false);
    }
    let Some(item) = current_item else {
        return (None, false);
    };
    if !orig.matches_completed(item) {
        return (None, false);
    }
    if let Some(digest) = digest_ok {
        if still_selected && !digest.is_empty() && item.sha256 == digest {
            (
                Some(compute_sha_verify_state(digest, expected_sha256)),
                false,
            )
        } else {
            (None, false)
        }
    } else {
        (None, true)
    }
}

pub(super) const SPEED_RECORD_MIN_BPS: f64 = 15.0 * 1024.0 * 1024.0;
pub(super) const SPEED_RECORD_STEP_RATIO: f64 = 1.05;

/// Check whether `peak_speed_bps` crosses the Champagne Gold speed-record milestone relative to
/// `celebrated_record_bps`, without ratcheting `celebrated_record_bps` on sub-5% TCP ramp ticks.
pub(super) fn check_speed_record_milestone(
    celebrated_record_bps: &mut f64,
    peak_speed_bps: f64,
) -> bool {
    if !peak_speed_bps.is_finite() || peak_speed_bps <= 0.0 {
        return false;
    }
    if peak_speed_bps <= SPEED_RECORD_MIN_BPS {
        if peak_speed_bps > *celebrated_record_bps {
            *celebrated_record_bps = peak_speed_bps;
        }
        return false;
    }
    if peak_speed_bps > *celebrated_record_bps * SPEED_RECORD_STEP_RATIO {
        *celebrated_record_bps = peak_speed_bps;
        true
    } else {
        false
    }
}

pub(super) fn resolve_pw_modal_state(
    live_status: Option<DownloadStatus>,
    is_completed_hint: bool,
) -> (bool, bool, bool) {
    match live_status {
        Some(DownloadStatus::Completed) => (true, false, false),
        Some(DownloadStatus::Extracting) => (false, true, false),
        Some(DownloadStatus::Queued | DownloadStatus::Downloading | DownloadStatus::Seeding) => {
            (false, false, true)
        }
        Some(DownloadStatus::Paused | DownloadStatus::Failed) => (false, false, false),
        None => (is_completed_hint, false, false),
    }
}
