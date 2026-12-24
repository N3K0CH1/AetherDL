// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Reactive UI Controller bridging `AetherEngine` with Slint's `AppWindow` and `AppTray`.
//! Wires every window control, navigation view, Downloads/History/LinkGrabber/Quotas/Settings
//! callback, modal overlay, context menu, toast stack, 4-second armed confirmation timer,
//! clipboard self-copy tracking, and live engine event subscription.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use aether_capture::{validate_capture_target_url, CaptureActivity};
use aether_core::models::{
    new_short_id, unix_now_f64, AppSettings, DownloadItem, DownloadStatus, EngineStatusRow,
    ProxySummary, ProxyUiStatus,
};
use aether_core::platform::{open_external_url, open_path, reveal_in_file_manager};
use aether_core::security::sanitize_filename;
use aether_core::{APP_VERSION, RELEASES_URL};
use aether_engine::{AetherEngine, EngineEvent, EngineSnapshot, GrabberSnapshot};
use aether_i18n::Translator;
use aether_resolvers::analyzer::expand_url_pattern;
use parking_lot::Mutex;
use slint::winit_030::{winit::window::ResizeDirection, WinitWindowAccessor};
use slint::{CloseRequestResponse, ComponentHandle, Model, ModelRc, SharedString, VecModel, Weak};
use tokio::runtime::Handle as TokioHandle;
use tracing::{debug, warn};

use crate::clipboard::ClipboardHandle;
use crate::i18n_sync::{apply_translations, apply_tray_translations};
use crate::models_bridge::{
    build_command_palette_items, build_context_menu_for_download,
    build_context_menu_for_grabber_item, build_context_menu_for_package,
    build_context_menu_for_stage, build_shortcuts_rows, capture_activity_to_pill,
    compute_settings_search_matches, download_item_to_row, engine_status_to_row, format_bytes,
    format_duration_short, format_limit_kbps, format_speed, grabbed_items_to_rows,
    merge_archive_passwords, preview_batch_pattern, proxy_ui_to_row, quota_snapshot_to_rows,
    settings_to_slint, update_item_to_row, BATCH_PATTERN_MAX_ITEMS,
};
use crate::sparkline::render_sparkline;
use crate::{
    AppTray, AppWindow, ChunkBarData, DownloadRow, GrabbedRow, QuotaRow, Theme, ToastRow, Tr,
};

const CONFIRM_DISARM_SECS: u64 = 4;
const TOAST_AUTO_DISMISS_SECS: u64 = 5;
const MAX_EPHEMERAL_TOASTS: usize = 4;
const MAX_ACTIVE_TOASTS: usize = 6;

thread_local! {
    /// Holds the live `AppTray` instance on the main UI thread so tray menu i18n updates
    /// and clean hide-on-quit work without cross-thread `Rc` issues.
    static ACTIVE_TRAY: RefCell<Option<AppTray>> = const { RefCell::new(None) };

    /// Persistent `VecModel<GrabbedRow>` bound once to `AppWindow.grabbed-items` and mutated
    /// in place on `GrabberUpdated` so active inline edits and format popups are preserved.
    static GRABBER_MODEL: RefCell<Option<Rc<VecModel<GrabbedRow>>>> = const { RefCell::new(None) };

    /// Persistent `VecModel<DownloadRow>` bound once to `AppWindow.downloads` and mutated
    /// in place on `DownloadsUpdated` so progress animations, hover/click states, and error
    /// text selection are preserved across 500ms telemetry ticks.
    static DOWNLOADS_MODEL: RefCell<Option<Rc<VecModel<DownloadRow>>>> = const { RefCell::new(None) };

    /// Persistent `VecModel<DownloadRow>` bound once to `AppWindow.history-items` and mutated
    /// in place so completed history cards preserve stable widget identity across updates.
    static HISTORY_MODEL: RefCell<Option<Rc<VecModel<DownloadRow>>>> = const { RefCell::new(None) };

    /// Persistent `VecModel<QuotaRow>` bound once to `AppWindow.quotas` and mutated in place
    /// so quota cards preserve hover/click states across 500ms updates.
    static QUOTAS_MODEL: RefCell<Option<Rc<VecModel<QuotaRow>>>> = const { RefCell::new(None) };
}

#[derive(Debug, Clone)]
enum CtxTarget {
    Download { id: String, is_history: bool },
    GrabberItem(String),
    GrabberPackage(String),
    Stage,
}

#[derive(Debug, Clone)]
struct UiToast {
    id: String,
    kind: String,
    title: String,
    message: String,
    persistent: bool,
    action_hint: String,
    action_route: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ConfirmKey {
    ClearDone,
    ClearHistory,
    ClearGrabber,
    ClearPasswords,
    ClearProxies,
    ActiveCancel,
    InspectorDelete,
}

#[derive(Debug, Default)]
struct ArmedEntry {
    armed: bool,
    target_id: Option<String>,
    token: u64,
}

struct UiState {
    active_view: String,
    active_category: String,
    dl_status_filter: String,
    dl_search: String,
    dl_sort: String,
    hist_search: String,
    hist_sort: String,
    grab_search: String,
    collapsed_pkgs: HashSet<String>,
    quota_filter: String,
    quota_search: String,
    settings_cat: String,
    settings_search: String,
    inspected_id: Option<String>,
    expected_sha256: String,
    next_sha_job_id: u64,
    active_sha_jobs: HashMap<String, u64>,
    toasts: Vec<UiToast>,
    ctx_target: Option<CtxTarget>,
    armed: HashMap<ConfirmKey, ArmedEntry>,
    next_arm_token: u64,
    last_snapshot: EngineSnapshot,
    last_grabber: GrabberSnapshot,
    last_proxies: Vec<ProxyUiStatus>,
    last_proxy_summary: ProxySummary,
    testing_proxy_ids: HashSet<String>,
    capture_activity: CaptureActivity,
    has_tray: bool,
    quitting: bool,
}

impl UiState {
    fn new(
        snapshot: EngineSnapshot,
        grabber: GrabberSnapshot,
        proxies: Vec<ProxyUiStatus>,
        proxy_summary: ProxySummary,
    ) -> Self {
        Self {
            active_view: "downloads".into(),
            active_category: "all".into(),
            dl_status_filter: "all".into(),
            dl_search: String::new(),
            dl_sort: "queue".into(),
            hist_search: String::new(),
            hist_sort: "newest".into(),
            grab_search: String::new(),
            collapsed_pkgs: HashSet::new(),
            quota_filter: "all".into(),
            quota_search: String::new(),
            settings_cat: "all".into(),
            settings_search: String::new(),
            inspected_id: None,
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
            has_tray: false,
            quitting: false,
        }
    }

    fn is_armed(&self, key: ConfirmKey, expected_target: Option<&str>) -> bool {
        self.armed
            .get(&key)
            .map(|e| e.armed && (expected_target.is_none() || e.target_id.as_deref() == expected_target))
            .unwrap_or(false)
    }

    fn armed_target(&self, key: ConfirmKey) -> Option<String> {
        self.armed
            .get(&key)
            .filter(|e| e.armed)
            .and_then(|e| e.target_id.clone())
    }

    fn arm(&mut self, key: ConfirmKey, target_id: Option<String>) -> u64 {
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

    fn disarm(&mut self, key: ConfirmKey) {
        self.armed.remove(&key);
    }

    fn disarm_all(&mut self) -> bool {
        let had = !self.armed.is_empty();
        self.armed.clear();
        had
    }

    fn disarm_if_token(&mut self, key: ConfirmKey, token: u64) -> bool {
        if let Some(e) = self.armed.get(&key)
            && e.token == token
        {
            self.armed.remove(&key);
            return true;
        }
        false
    }

    fn begin_sha_job(&mut self, id: &str) -> Option<u64> {
        if self.active_sha_jobs.contains_key(id) {
            return None;
        }
        let job_id = self.next_sha_job_id;
        self.next_sha_job_id = self.next_sha_job_id.wrapping_add(1).max(1);
        self.active_sha_jobs.insert(id.to_string(), job_id);
        Some(job_id)
    }

    fn finish_sha_job(&mut self, id: &str, job_id: u64) -> bool {
        if self.active_sha_jobs.get(id).copied() == Some(job_id) {
            self.active_sha_jobs.remove(id);
            true
        } else {
            false
        }
    }

    fn invalidate_sha_job(&mut self, id: &str) {
        self.active_sha_jobs.remove(id);
    }

    fn invalidate_all_sha_jobs(&mut self) {
        self.active_sha_jobs.clear();
    }

    fn is_sha_computing(&self, id: &str) -> bool {
        self.active_sha_jobs.contains_key(id)
    }

    fn is_inspected_sha_computing(&self) -> bool {
        self.inspected_id
            .as_deref()
            .is_some_and(|id| self.is_sha_computing(id))
    }
}

/// Central desktop UI controller shared between Slint callbacks and Tokio tasks.
pub struct UiController {
    pub engine: Arc<AetherEngine>,
    pub rt: TokioHandle,
    pub clipboard: ClipboardHandle,
    window_weak: Weak<AppWindow>,
    state: Mutex<UiState>,
    shutdown_requested: AtomicBool,
    torrent_status_gen: Arc<AtomicU64>,
}

impl UiController {
    /// Construct and wire `UiController` to `AppWindow` (and optional `AppTray`).
    pub fn attach(
        engine: Arc<AetherEngine>,
        rt: TokioHandle,
        clipboard: ClipboardHandle,
        window: &AppWindow,
        tray: Option<AppTray>,
    ) -> Arc<Self> {
        let settings = engine.get_settings();
        let snap = engine.snapshot();
        let grab = engine.grabber_snapshot();
        let (proxies, proxy_summary) = engine.proxies_snapshot();
        let capture_activity = engine.capture_status();

        let mut ui_state = UiState::new(snap, grab, proxies, proxy_summary);
        ui_state.capture_activity = capture_activity;
        ui_state.has_tray = tray.is_some();

        let grabber_model = Rc::new(VecModel::<GrabbedRow>::default());
        window.set_grabbed_items(ModelRc::from(grabber_model.clone()));
        GRABBER_MODEL.with(|cell| {
            *cell.borrow_mut() = Some(grabber_model);
        });

        let downloads_model = Rc::new(VecModel::<DownloadRow>::default());
        window.set_downloads(ModelRc::from(downloads_model.clone()));
        DOWNLOADS_MODEL.with(|cell| {
            *cell.borrow_mut() = Some(downloads_model);
        });

        let history_model = Rc::new(VecModel::<DownloadRow>::default());
        window.set_history_items(ModelRc::from(history_model.clone()));
        HISTORY_MODEL.with(|cell| {
            *cell.borrow_mut() = Some(history_model);
        });

        let quotas_model = Rc::new(VecModel::<QuotaRow>::default());
        window.set_quotas(ModelRc::from(quotas_model.clone()));
        QUOTAS_MODEL.with(|cell| {
            *cell.borrow_mut() = Some(quotas_model);
        });

        let ctrl = Arc::new(Self {
            engine,
            rt,
            clipboard,
            window_weak: window.as_weak(),
            state: Mutex::new(ui_state),
            shutdown_requested: AtomicBool::new(false),
            torrent_status_gen: Arc::new(AtomicU64::new(0)),
        });

        // Apply initial i18n, Theme, Settings, and projections before wiring callbacks
        let tr = Translator::new(&settings.language);
        apply_translations(window, tr);
        if let Some(ref t) = tray {
            apply_tray_translations(t, tr);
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

    pub fn translator(&self) -> Translator {
        Translator::new(&self.engine.get_settings().language)
    }

    /// Bring the main window to the foreground (e.g., from tray click or single-instance IPC).
    pub fn show_and_focus_window(self: &Arc<Self>) {
        let weak = self.window_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = weak.upgrade() {
                let _ = w.show();
                w.window().with_winit_window(|ww| {
                    ww.set_minimized(false);
                    ww.focus_window();
                });
            }
        });
    }

    /// Trigger clean quit from any thread (hides tray & exits Slint event loop).
    pub fn request_quit(self: &Arc<Self>) {
        if self.shutdown_requested.swap(true, Ordering::SeqCst) {
            return;
        }
        self.state.lock().quitting = true;
        let weak = self.window_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            ACTIVE_TRAY.with(|cell| {
                if let Some(t) = cell.borrow_mut().take() {
                    let _ = t.hide();
                }
            });
            if let Some(w) = weak.upgrade() {
                let _ = w.hide();
            }
            let _ = slint::quit_event_loop();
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
        let inserted = {
            let mut st = self.state.lock();
            enqueue_toast(&mut st.toasts, toast)
        };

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
                let removed = {
                    let mut st = ctrl_dismiss.state.lock();
                    let before = st.toasts.len();
                    st.toasts.retain(|t| t.id != id);
                    st.toasts.len() != before
                };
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
    fn arm_confirmation(self: &Arc<Self>, key: ConfirmKey, target_id: Option<String>) {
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
        self.rt.spawn(async move {
            let ok = ctrl.clipboard.copy_text(text).await.is_ok();
            if ok {
                ctrl.push_toast("info", copied_title, toast_msg, false, "", "");
            } else {
                ctrl.push_toast(
                    "error",
                    "Clipboard Error",
                    "Could not write to system clipboard.",
                    false,
                    "",
                    "",
                );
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
                                        c.refresh_all_views(&w);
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
                let c = Arc::clone(self);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c.window_weak.upgrade() {
                        c.refresh_downloads_and_history(&w);
                        c.refresh_quotas_view(&w);
                        c.refresh_telemetry_and_sparkline(&w);
                        c.refresh_grabber_disk_warning(&w);
                    }
                });
            }
            EngineEvent::GrabberUpdated(grab) => {
                {
                    let mut st = self.state.lock();
                    st.last_grabber = grab;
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
                        "Click to show Capture Browser →".to_string(),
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
                    if let Some(w) = c.window_weak.upgrade()
                        && w.get_active_modal().as_str() == "none"
                        && !w.get_command_palette_open()
                    {
                        c.present_archive_password_modal(&w, &download_id, &filename, is_completed);
                    }
                });
            }
            EngineEvent::Notification { .. } => {
                // Native desktop notifications are dispatched directly by AetherEngine when enabled
            }
        }
    }

    // ── View Synchronization & Projections ─────────────────────────────────

    fn apply_theme_to_window(&self, window: &AppWindow, settings: &AppSettings) {
        let theme = window.global::<Theme>();
        theme.set_dark_mode(settings.theme != "light");
        theme.set_glow_intensity(SharedString::from(&settings.glow_intensity));
        theme.set_compact_density(settings.card_density == "compact");
    }

    fn sync_settings_to_window(
        &self,
        window: &AppWindow,
        settings: &AppSettings,
        sync_numeric_inputs: bool,
    ) {
        window.set_settings(settings_to_slint(settings));
        let pw_vec: Vec<SharedString> = settings
            .archive_passwords
            .iter()
            .map(SharedString::from)
            .collect();
        window.set_archive_passwords(ModelRc::new(VecModel::from(pw_vec)));

        if sync_numeric_inputs {
            window.set_speed_limit_input(SharedString::from(settings.speed_limit_kbps.to_string()));
            window.set_torrent_upload_input(SharedString::from(
                settings.torrent_upload_limit_kbps.to_string(),
            ));
            window.set_torrent_seed_time_input(SharedString::from(
                settings.torrent_seed_time_mins.to_string(),
            ));
            window.set_torrent_max_peers_input(SharedString::from(
                settings.torrent_max_peers.to_string(),
            ));
            window.set_torrent_listen_port_input(SharedString::from(
                settings.torrent_listen_port.to_string(),
            ));
        }

        let summary = {
            let s = self.engine.get_settings();
            format!(
                "AetherDL v{APP_VERSION} • {} • Native Rust core + optional yt-dlp & FFmpeg sidecars",
                if s.proxy_mode == "off" { "Direct" } else { "Proxy-Aware" }
            )
        };
        window.set_updater_summary_text(SharedString::from(summary));
    }

    fn sync_armed_flags(&self, window: &AppWindow) {
        let tr = self.translator();
        let (clear_done, clear_hist, clear_grab, clear_pw, clear_px, insp_armed, completed_cnt, grab_cnt) = {
            let st = self.state.lock();
            let comp = st
                .last_snapshot
                .downloads
                .iter()
                .filter(|d| d.status == DownloadStatus::Completed)
                .count();
            let grab = st.last_grabber.items.len();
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

        window.set_clear_done_armed(clear_done);
        window.set_clear_history_armed(clear_hist);
        window.set_grabber_clear_armed(clear_grab);
        window.set_clear_passwords_armed(clear_pw);
        window.set_clear_proxies_armed(clear_px);
        window.set_inspector_delete_armed(insp_armed);
    }

    fn refresh_all_views(&self, window: &AppWindow) {
        self.sync_armed_flags(window);
        self.refresh_downloads_and_history(window);
        self.refresh_grabber_view(window);
        self.refresh_quotas_view(window);
        self.refresh_proxies_view(window);
        self.refresh_telemetry_and_sparkline(window);
        self.refresh_capture_pill(window);
        self.refresh_toasts(window);
        let settings = self.engine.get_settings();
        let tr = Translator::new(&settings.language);
        window.set_shortcuts_list(ModelRc::new(VecModel::from(build_shortcuts_rows(tr))));
    }

    fn active_capture_browser_label(&self) -> Option<String> {
        let det = self.engine.detect_capture_browsers();
        if det.active_browser.is_empty() {
            return None;
        }
        det.browsers
            .iter()
            .find(|b| b.available && (b.active || b.id == det.active_browser))
            .map(|b| b.name.clone())
            .or(Some(det.active_browser))
    }

    fn refresh_capture_browser_status(&self, window: &AppWindow) {
        let tr = self.translator();
        let status = if let Some(ref active) = self.active_capture_browser_label() {
            tr.fmt_or(
                "settings.browser.active_chromium_sub",
                "Active: {name} • Full Cloudflare Turnstile support; closes automatically once download starts",
                &[("name", active)],
            )
        } else {
            tr.t_or(
                "settings.browser.none_sub",
                "No verification browser found — install Google Chrome, Microsoft Edge, or Brave to verify protected links in-app",
            )
        };
        window.set_capture_browser_status(SharedString::from(status));
    }

    fn refresh_torrent_status(&self, window: &AppWindow) {
        let settings = self.engine.get_settings();
        let selected = settings.torrent_engine;
        let lang = settings.language;
        let tr = Translator::new(&lang);

        let generation = self.torrent_status_gen.fetch_add(1, Ordering::SeqCst) + 1;
        window.set_torrent_status_badge(SharedString::from(tr.t_or(
            "settings.torrent.checking",
            "Checking…",
        )));
        window.set_torrent_status_badge_tone(SharedString::from("neutral"));

        let generation_counter = Arc::clone(&self.torrent_status_gen);
        let weak = self.window_weak.clone();
        self.rt.spawn(async move {
            let engines = tokio::task::spawn_blocking(aether_resolvers::detect_torrent_engines)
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
                    w.set_torrent_status_badge(SharedString::from(badge));
                    w.set_torrent_status_sub(SharedString::from(sub));
                    w.set_torrent_status_badge_tone(SharedString::from(if available {
                        "emerald"
                    } else {
                        "amber"
                    }));
                }
            });
        });
    }

    fn refresh_capture_pill(&self, window: &AppWindow) {
        let tr = self.translator();
        let act = self.state.lock().capture_activity.clone();
        window.set_capture_pill(capture_activity_to_pill(&act, tr));
    }

    fn refresh_toasts(&self, window: &AppWindow) {
        let rows: Vec<ToastRow> = self
            .state
            .lock()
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
        window.set_toasts(ModelRc::new(VecModel::from(rows)));
    }

    fn refresh_proxies_view(&self, window: &AppWindow) {
        let settings = self.engine.get_settings();
        let tr = Translator::new(&settings.language);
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
        window.set_proxies(ModelRc::new(VecModel::from(rows)));

        let (badge, tone) = if settings.proxy_mode == "off" || summary.total_proxies == 0 {
            (
                tr.t_or("proxy.badge.direct_only", "Direct Only"),
                "neutral",
            )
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
        window.set_proxy_pool_badge(SharedString::from(badge));
        window.set_proxy_pool_badge_tone(SharedString::from(tone));
    }

    fn refresh_quotas_view(&self, window: &AppWindow) {
        let tr = self.translator();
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
        QUOTAS_MODEL.with(|cell| {
            if let Some(ref model) = *cell.borrow() {
                sync_quota_rows_in_place(model, proj.rows);
            } else {
                let model = Rc::new(VecModel::from(proj.rows));
                window.set_quotas(ModelRc::from(model.clone()));
                *cell.borrow_mut() = Some(model);
            }
        });
        window.set_quotas_filter_mode(SharedString::from(&filter));
        window.set_quotas_cooling_count(proj.cooling_count);
        window.set_quotas_with_usage_count(proj.with_usage_count);
        window.set_quotas_kpi_cooldowns(proj.kpi_cooldowns);
        window.set_quotas_kpi_usage(proj.kpi_usage);
        window.set_quotas_kpi_proxies(proj.kpi_proxies);
        window.set_quota_cooldown_count(proj.cooling_count);
    }

    fn refresh_grabber_disk_warning(&self, window: &AppWindow) {
        let tr = self.translator();
        let (selected_bytes, disk_free) = {
            let st = self.state.lock();
            let bytes: u64 = st
                .last_grabber
                .items
                .iter()
                .filter(|g| g.status == "ready" && g.selected)
                .fold(0u64, |acc, g| acc.saturating_add(g.size_bytes));
            (bytes, st.last_snapshot.disk_free_bytes)
        };
        let exceeds_disk = disk_free > 0 && selected_bytes > disk_free;
        let disk_warning = if exceeds_disk {
            tr.fmt_or(
                "grabber.disk_exceeds",
                "Exceeds {free} free",
                &[("free", &format_bytes(disk_free))],
            )
        } else {
            String::new()
        };
        window.set_grabber_exceeds_disk(exceeds_disk);
        window.set_grabber_disk_warning(SharedString::from(disk_warning));
    }

    fn refresh_grabber_view(&self, window: &AppWindow) {
        let settings = self.engine.get_settings();
        let tr = Translator::new(&settings.language);
        let (grab, collapsed, search, disk_free) = {
            let st = self.state.lock();
            (
                st.last_grabber.clone(),
                st.collapsed_pkgs.clone(),
                st.grab_search.clone(),
                st.last_snapshot.disk_free_bytes,
            )
        };

        let total_items = grab.items.len();
        let ready_count = grab.items.iter().filter(|g| g.status == "ready").count();
        let error_count = grab.items.iter().filter(|g| g.status == "error").count();
        let selected_items: Vec<_> = grab
            .items
            .iter()
            .filter(|g| g.status == "ready" && g.selected)
            .collect();
        let selected_count = selected_items.len();
        let selected_bytes: u64 = selected_items
            .iter()
            .fold(0u64, |acc, g| acc.saturating_add(g.size_bytes));
        let all_selected = ready_count > 0 && selected_count == ready_count;

        let exceeds_disk = disk_free > 0 && selected_bytes > disk_free;
        let disk_warning = if exceeds_disk {
            tr.fmt_or(
                "grabber.disk_exceeds",
                "Exceeds {free} free",
                &[("free", &format_bytes(disk_free))],
            )
        } else {
            String::new()
        };

        let rows = grabbed_items_to_rows(
            &grab.items,
            &collapsed,
            &search,
            &settings.download_dir,
            tr,
        );

        let selected_size_str = if selected_bytes > 0 {
            format_bytes(selected_bytes)
        } else {
            String::new()
        };
        let batch_summary = {
            let base = tr.fmt_or(
                "grabber.batch_summary",
                "{sel} of {total} ready selected",
                &[
                    ("sel", &selected_count.to_string()),
                    ("total", &ready_count.to_string()),
                ],
            );
            if selected_size_str.is_empty() {
                base
            } else {
                format!("{base} • {selected_size_str}")
            }
        };
        let grab_analyzing_chip = if grab.analyzing_count > 0 {
            tr.fmt_or(
                "grabber.analyzing_count",
                "Analyzing {count} link(s)…",
                &[("count", &grab.analyzing_count.to_string())],
            )
        } else {
            String::new()
        };
        let grab_analyzing_title = if grab.analyzing_count > 0 {
            tr.fmt_or(
                "grabber.analyzing_empty_title",
                "Analyzing {count} Link(s)…",
                &[("count", &grab.analyzing_count.to_string())],
            )
        } else {
            String::new()
        };

        let f_gid = window.get_focused_grabber_item_id();
        let still_present = !f_gid.is_empty()
            && rows
                .iter()
                .any(|r| !r.is_pkg_header && r.id.as_str() == f_gid.as_str());
        let mut moved_by_reorder = false;
        let grabber_model = GRABBER_MODEL.with(|cell| cell.borrow().clone());
        if let Some(model) = grabber_model {
            let old_idx = if !f_gid.is_empty() {
                (0..model.row_count()).find(|&i| {
                    model
                        .row_data(i)
                        .is_some_and(|r| !r.is_pkg_header && r.id.as_str() == f_gid.as_str())
                })
            } else {
                None
            };
            let slot_changed = old_idx.is_some_and(|i| {
                rows.get(i)
                    .map(|r| !r.is_pkg_header && r.id.as_str() == f_gid.as_str())
                    != Some(true)
            });
            let reordered = sync_grabbed_rows_in_place(&model, rows);
            moved_by_reorder = reordered && slot_changed;
        } else {
            let model = Rc::new(VecModel::from(rows));
            window.set_grabbed_items(ModelRc::from(model.clone()));
            GRABBER_MODEL.with(|cell| {
                *cell.borrow_mut() = Some(model);
            });
        }
        if !f_gid.is_empty() && (!still_present || moved_by_reorder) {
            window.set_focused_grabber_item_id(SharedString::from(""));
            window.invoke_restore_key_focus_from_grabber_item();
        }
        window.set_grabber_count(total_items as i32);
        window.set_grabber_total_count(total_items as i32);
        window.set_grabber_ready_count(ready_count as i32);
        window.set_grabber_selected_count(selected_count as i32);
        window.set_grabber_error_count(error_count as i32);
        window.set_grabber_all_selected(all_selected);
        window.set_grabber_selected_size_text(SharedString::from(selected_size_str));
        window.set_grabber_summary_text(SharedString::from(batch_summary));
        window.set_grabber_analyzing_chip(SharedString::from(grab_analyzing_chip));
        window.set_grabber_analyzing_title(SharedString::from(grab_analyzing_title));
        window.set_grabber_exceeds_disk(exceeds_disk);
        window.set_grabber_disk_warning(SharedString::from(disk_warning));

        window.set_analyzing_count(grab.analyzing_count as i32);
        let analyzing_text = if grab.analyzing_count > 0 {
            tr.fmt_or(
                "omnibar.probing_count",
                "Probing {count}…",
                &[("count", &grab.analyzing_count.to_string())],
            )
        } else {
            String::new()
        };
        window.set_analyzing_text(SharedString::from(analyzing_text));
    }

    fn refresh_downloads_and_history(&self, window: &AppWindow) {
        let tr = self.translator();
        let now = unix_now_f64();

        let (
            downloads_all,
            total_speed,
            active_view,
            active_cat,
            dl_filter,
            dl_search,
            dl_sort,
            hist_search,
            hist_sort,
            inspected_id,
            confirm_cancel_id,
            expected_sha,
            inspected_sha_computing,
        ) = {
            let st = self.state.lock();
            (
                st.last_snapshot.downloads.clone(),
                st.last_snapshot.total_speed_bps,
                st.active_view.clone(),
                st.active_category.clone(),
                st.dl_status_filter.clone(),
                st.dl_search.clone(),
                st.dl_sort.clone(),
                st.hist_search.clone(),
                st.hist_sort.clone(),
                st.inspected_id.clone(),
                st.armed_target(ConfirmKey::ActiveCancel),
                st.expected_sha256.clone(),
                st.is_inspected_sha_computing(),
            )
        };

        // Category label for active chip
        let cat_label = match active_cat.as_str() {
            "video" => tr.t_or("cat.video", "Video"),
            "audio" => tr.t_or("cat.audio", "Audio"),
            "archive" => tr.t_or("cat.archive", "Archives"),
            "software" => tr.t_or("cat.software", "Software"),
            "document" => tr.t_or("cat.document", "Docs"),
            "image" => tr.t_or("cat.image", "Images"),
            "other" => tr.t_or("cat.other", "Other"),
            _ => String::new(),
        };
        window.set_active_category_label(SharedString::from(cat_label));

        // Sidebar category counts (reflects History when viewing Completed, else full queue)
        let cat_source: Vec<&DownloadItem> = if active_view == "history" {
            downloads_all
                .iter()
                .filter(|d| d.status == DownloadStatus::Completed)
                .collect()
        } else {
            downloads_all.iter().collect()
        };
        let mut c_video = 0i32;
        let mut c_audio = 0i32;
        let mut c_archive = 0i32;
        let mut c_software = 0i32;
        let mut c_document = 0i32;
        let mut c_image = 0i32;
        let mut c_other = 0i32;
        for d in &cat_source {
            match d.category.as_str() {
                "video" => c_video += 1,
                "audio" => c_audio += 1,
                "archive" => c_archive += 1,
                "software" => c_software += 1,
                "document" => c_document += 1,
                "image" => c_image += 1,
                _ => c_other += 1,
            }
        }
        window.set_cat_all_count(cat_source.len() as i32);
        window.set_cat_video_count(c_video);
        window.set_cat_audio_count(c_audio);
        window.set_cat_archive_count(c_archive);
        window.set_cat_software_count(c_software);
        window.set_cat_document_count(c_document);
        window.set_cat_image_count(c_image);
        window.set_cat_other_count(c_other);

        // Compute queue ranks for Queued items (priority DESC, created_at ASC)
        let mut queued_order: Vec<(&str, i32, f64)> = downloads_all
            .iter()
            .filter(|d| d.status == DownloadStatus::Queued)
            .map(|d| (d.id.as_str(), d.priority, d.created_at))
            .collect();
        queued_order.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.2.partial_cmp(&b.2).unwrap_or(std::cmp::Ordering::Equal))
        });
        let queue_ranks: HashMap<&str, usize> = queued_order
            .into_iter()
            .enumerate()
            .map(|(idx, (id, _, _))| (id, idx + 1))
            .collect();

        // Status counts across downloads
        let mut active_cnt = 0i32;
        let mut queued_cnt = 0i32;
        let mut paused_cnt = 0i32;
        let mut completed_cnt = 0i32;
        let mut failed_cnt = 0i32;
        let mut remaining_bytes: u64 = 0;

        for d in &downloads_all {
            match d.status {
                DownloadStatus::Downloading
                | DownloadStatus::Extracting
                | DownloadStatus::Seeding => {
                    active_cnt += 1;
                    if d.status == DownloadStatus::Downloading && d.total_bytes > d.downloaded_bytes
                    {
                        remaining_bytes = remaining_bytes
                            .saturating_add(d.total_bytes - d.downloaded_bytes);
                    }
                }
                DownloadStatus::Queued => {
                    queued_cnt += 1;
                    if d.total_bytes > d.downloaded_bytes {
                        remaining_bytes = remaining_bytes
                            .saturating_add(d.total_bytes - d.downloaded_bytes);
                    }
                }
                DownloadStatus::Paused => paused_cnt += 1,
                DownloadStatus::Completed => completed_cnt += 1,
                DownloadStatus::Failed => failed_cnt += 1,
            }
        }

        window.set_downloads_count(downloads_all.len() as i32);
        window.set_total_downloads_count(downloads_all.len() as i32);
        window.set_history_count(completed_cnt);
        window.set_total_history_count(completed_cnt);
        window.set_active_count(active_cnt);
        window.set_queued_count(queued_cnt);
        window.set_paused_count(paused_cnt);
        window.set_completed_count(completed_cnt);
        window.set_failed_count(failed_cnt);

        let queue_summary = if remaining_bytes > 0 {
            let sz = format_bytes(remaining_bytes);
            if total_speed > 10.0 {
                let eta_s = (remaining_bytes as f64 / total_speed).ceil() as u64;
                tr.fmt_or(
                    "dl.queue_summary",
                    "Remaining: {size} • ~{eta}",
                    &[("size", &sz), ("eta", &format_duration_short(eta_s))],
                )
            } else {
                tr.fmt_or("dl.queue_summary_no_eta", "Remaining: {size}", &[("size", &sz)])
            }
        } else {
            String::new()
        };
        window.set_queue_summary_text(SharedString::from(queue_summary));

        // Filter & sort Downloads view
        let dl_q = dl_search.trim().to_ascii_lowercase();
        let mut dl_filtered: Vec<&DownloadItem> = downloads_all
            .iter()
            .filter(|d| {
                let status_ok = match dl_filter.as_str() {
                    "active" => d.status.is_active(),
                    "queued" => d.status == DownloadStatus::Queued,
                    "paused" => d.status == DownloadStatus::Paused,
                    "completed" => d.status == DownloadStatus::Completed,
                    "failed" => d.status == DownloadStatus::Failed,
                    _ => true,
                };
                if !status_ok {
                    return false;
                }
                if active_cat != "all" && d.category != active_cat {
                    return false;
                }
                if !dl_q.is_empty() {
                    let hay_match = d.filename.to_ascii_lowercase().contains(&dl_q)
                        || d.package_name.to_ascii_lowercase().contains(&dl_q)
                        || d.url.to_ascii_lowercase().contains(&dl_q)
                        || d.engine.to_ascii_lowercase().contains(&dl_q)
                        || d.error.to_ascii_lowercase().contains(&dl_q);
                    if !hay_match {
                        return false;
                    }
                }
                true
            })
            .collect();

        match dl_sort.as_str() {
            "active" => {
                let rank_of = |s: DownloadStatus| match s {
                    DownloadStatus::Downloading => 0u8,
                    DownloadStatus::Extracting => 1,
                    DownloadStatus::Seeding => 2,
                    DownloadStatus::Queued => 3,
                    DownloadStatus::Paused => 4,
                    DownloadStatus::Failed => 5,
                    DownloadStatus::Completed => 6,
                };
                dl_filtered.sort_by(|a, b| {
                    rank_of(a.status)
                        .cmp(&rank_of(b.status))
                        .then_with(|| b.priority.cmp(&a.priority))
                        .then_with(|| {
                            b.created_at
                                .partial_cmp(&a.created_at)
                                .unwrap_or(std::cmp::Ordering::Equal)
                        })
                });
            }
            "newest" => {
                dl_filtered.sort_by(|a, b| {
                    b.created_at
                        .partial_cmp(&a.created_at)
                        .unwrap_or(std::cmp::Ordering::Equal)
                });
            }
            "name" => {
                dl_filtered.sort_by_key(|a| a.filename.to_ascii_lowercase());
            }
            "size" => {
                dl_filtered.sort_by_key(|a| std::cmp::Reverse(a.total_bytes));
            }
            _ => {
                // "queue": already ordered by (priority DESC, created_at DESC)
            }
        }

        let dl_rows: Vec<_> = dl_filtered
            .iter()
            .map(|d| {
                download_item_to_row(
                    d,
                    inspected_id.as_deref(),
                    confirm_cancel_id.as_deref(),
                    queue_ranks.get(d.id.as_str()).copied(),
                    now,
                    tr,
                )
            })
            .collect();
        let f_id = window.get_focused_card_error_id();
        let mut old_idx: Option<usize> = None;
        let mut reordered = false;
        let dl_model = DOWNLOADS_MODEL.with(|cell| cell.borrow().clone());
        if let Some(model) = dl_model {
            if !f_id.is_empty() {
                old_idx = (0..model.row_count()).find(|&i| {
                    model
                        .row_data(i)
                        .is_some_and(|r| r.id.as_str() == f_id.as_str())
                });
            }
            reordered = sync_download_rows_in_place(&model, dl_rows);
        } else {
            let model = Rc::new(VecModel::from(dl_rows));
            window.set_downloads(ModelRc::from(model.clone()));
            DOWNLOADS_MODEL.with(|cell| {
                *cell.borrow_mut() = Some(model);
            });
        }

        if !f_id.is_empty() {
            let error_still_visible = dl_filtered
                .iter()
                .any(|d| d.id == f_id.as_str() && !d.error.is_empty());
            let moved_by_reorder = reordered
                && old_idx.is_some_and(|i| {
                    dl_filtered.get(i).map(|d| d.id.as_str()) != Some(f_id.as_str())
                });
            if !error_still_visible || moved_by_reorder {
                window.set_focused_card_error_id(SharedString::from(""));
                window.invoke_restore_key_focus_from_card_error();
            }
        }

        // Filter & sort History (Completed) view
        let hist_q = hist_search.trim().to_ascii_lowercase();
        let mut hist_filtered: Vec<&DownloadItem> = downloads_all
            .iter()
            .filter(|d| {
                if d.status != DownloadStatus::Completed {
                    return false;
                }
                if active_cat != "all" && d.category != active_cat {
                    return false;
                }
                if !hist_q.is_empty()
                    && !d.filename.to_ascii_lowercase().contains(&hist_q)
                    && !d.package_name.to_ascii_lowercase().contains(&hist_q)
                    && !d.url.to_ascii_lowercase().contains(&hist_q)
                {
                    return false;
                }
                true
            })
            .collect();

        match hist_sort.as_str() {
            "name" => hist_filtered.sort_by_key(|a| a.filename.to_ascii_lowercase()),
            "size" => hist_filtered.sort_by_key(|a| std::cmp::Reverse(a.total_bytes)),
            _ => hist_filtered.sort_by(|a, b| {
                let ta = a.completed_at.unwrap_or(a.created_at);
                let tb = b.completed_at.unwrap_or(b.created_at);
                tb.partial_cmp(&ta).unwrap_or(std::cmp::Ordering::Equal)
            }),
        }

        let hist_rows: Vec<_> = hist_filtered
            .iter()
            .map(|d| {
                download_item_to_row(d, inspected_id.as_deref(), None, None, now, tr)
            })
            .collect();
        HISTORY_MODEL.with(|cell| {
            if let Some(ref model) = *cell.borrow() {
                sync_download_rows_in_place(model, hist_rows);
            } else {
                let model = Rc::new(VecModel::from(hist_rows));
                window.set_history_items(ModelRc::from(model.clone()));
                *cell.borrow_mut() = Some(model);
            }
        });

        // Sync Transfer Inspector panel if an item is selected
        if let Some(ref sel_id) = inspected_id {
            if let Some(item) = downloads_all.iter().find(|d| d.id == *sel_id) {
                let row = download_item_to_row(
                    item,
                    Some(sel_id.as_str()),
                    confirm_cancel_id.as_deref(),
                    queue_ranks.get(item.id.as_str()).copied(),
                    now,
                    tr,
                );
                window.set_inspected_item(row);
                let sha_state = compute_sha_verify_state(&item.sha256, &expected_sha);
                window.set_inspector_sha_verify_state(SharedString::from(sha_state));
                window.set_inspector_sha_computing(inspected_sha_computing);
            } else {
                // Inspected item was deleted
                {
                    let mut st = self.state.lock();
                    st.invalidate_sha_job(sel_id);
                    st.inspected_id = None;
                    st.expected_sha256.clear();
                    st.disarm(ConfirmKey::InspectorDelete);
                }
                window.set_inspector_open(false);
                window.set_inspector_sha_computing(false);
                window.set_inspector_expected_sha256(SharedString::default());
                window.set_inspector_sha_verify_state(SharedString::default());
                window.set_inspector_delete_armed(false);
                window.invoke_restore_key_focus_if_idle();
            }
        }
    }

    fn refresh_telemetry_and_sparkline(&self, window: &AppWindow) {
        let settings = self.engine.get_settings();
        let tr = Translator::new(&settings.language);
        let (snap, proxy_summary) = {
            let st = self.state.lock();
            (st.last_snapshot.clone(), st.last_proxy_summary.clone())
        };

        let speed_txt = format_speed(snap.total_speed_bps);
        let peak_txt = tr.fmt_or(
            "widget.peak",
            "Peak: {speed}",
            &[("speed", &format_speed(snap.peak_speed_bps))],
        );
        let has_active = snap.active_count > 0;
        let active_status = if snap.active_count > 0 {
            tr.fmt_or(
                "top.active_count",
                "{count} active",
                &[("count", &snap.active_count.to_string())],
            )
        } else if snap.queued_count > 0 {
            tr.fmt_or(
                "top.queued_count",
                "{count} queued",
                &[("count", &snap.queued_count.to_string())],
            )
        } else {
            tr.t_or("top.idle", "Idle")
        };

        let active_queued = tr.fmt_or(
            "widget.active_queued",
            "{active} active • {queued} queued",
            &[
                ("active", &snap.active_count.to_string()),
                ("queued", &snap.queued_count.to_string()),
            ],
        );

        window.set_speed_text(SharedString::from(speed_txt));
        window.set_active_status_text(SharedString::from(active_status));
        window.set_has_active_downloads(has_active);
        window.set_active_queued_text(SharedString::from(active_queued));
        window.set_peak_speed_text(SharedString::from(peak_txt));
        window.global::<Theme>().set_is_downloading(has_active);

        if settings.show_speed_graph {
            let dark_mode = settings.theme != "light";
            let glow_strength = match settings.glow_intensity.as_str() {
                "none" => 0.0,
                "subtle" => 0.45,
                "ultra" => 1.6,
                _ => 1.0,
            };
            let img = render_sparkline(&snap.speed_history, dark_mode, glow_strength);
            window.set_sparkline_image(img);
        }

        // Bottom Telemetry Bar
        let disk_txt = if snap.disk_free_bytes > 0 {
            tr.fmt_or(
                "telemetry.disk_free",
                "Free: {size}",
                &[("size", &format_bytes(snap.disk_free_bytes))],
            )
        } else {
            tr.t_or("telemetry.disk_unknown", "Disk: --")
        };
        let active_dl_slots = snap
            .downloads
            .iter()
            .filter(|d| d.status == DownloadStatus::Downloading)
            .count();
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
                    "Proxy: Auto".to_string()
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
                    "Proxy: Direct".to_string()
                }
            }
        };

        let debrid_txt = if settings.debrid_provider != "none"
            && !settings.debrid_api_key.trim().is_empty()
        {
            let name = match settings.debrid_provider.as_str() {
                "alldebrid" => "AllDebrid",
                "realdebrid" => "Real-Debrid",
                "torbox" => "TorBox",
                "debridlink" => "Debrid-Link",
                "premiumize" => "Premiumize",
                other => other,
            };
            format!("⚡ {name}")
        } else {
            String::new()
        };

        let cooldown_txt = if snap.quotas.active_cooldowns > 0 {
            tr.fmt_or(
                "telemetry.cooldowns",
                "{count} host cooldown(s)",
                &[("count", &snap.quotas.active_cooldowns.to_string())],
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

    fn present_archive_password_modal(
        &self,
        window: &AppWindow,
        download_id: &str,
        filename: &str,
        is_completed: bool,
    ) {
        let Some(item) = self.engine.get_download(download_id) else {
            return;
        };
        let display_filename = if !item.filename.is_empty() {
            item.filename.as_str()
        } else {
            filename
        };
        let tr = self.translator();
        let (effective_completed, is_extracting, can_pause) =
            resolve_pw_modal_state(Some(item.status), is_completed);
        let desc = if effective_completed {
            tr.fmt_or(
                "modal.pw.desc_completed",
                "{file} is password-protected. Enter the password to extract it now.",
                &[("file", display_filename)],
            )
        } else if is_extracting {
            tr.fmt_or(
                "modal.pw.desc_extracting",
                "{file} is currently extracting. Enter its password to save and retry extraction if needed.",
                &[("file", display_filename)],
            )
        } else {
            tr.fmt_or(
                "modal.pw.desc_downloading",
                "{file} is password-protected. It is downloading in the background — enter its password now so AetherDL auto-extracts it when done.",
                &[("file", display_filename)],
            )
        };
        window.invoke_close_titlebar_menus();
        window.set_context_menu_open(false);
        window.set_telemetry_popover(SharedString::from("none"));
        window.set_pw_modal_download_id(SharedString::from(download_id));
        window.set_pw_modal_filename(SharedString::from(display_filename));
        window.set_pw_modal_desc(SharedString::from(desc));
        window.set_pw_modal_is_completed(effective_completed);
        window.set_pw_modal_can_pause(can_pause);
        window.set_pw_modal_input(SharedString::default());
        window.set_active_modal(SharedString::from("archive-password"));
        window.invoke_restore_key_focus();
    }

    fn switch_view(&self, window: &AppWindow, view: &str) {
        {
            let mut st = self.state.lock();
            st.active_view = view.to_string();
        }
        window.set_active_view(SharedString::from(view));
        window.invoke_close_titlebar_menus();
        window.set_context_menu_open(false);
        window.set_telemetry_popover(SharedString::from("none"));
        if view == "downloads" || view == "history" {
            self.refresh_downloads_and_history(window);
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

    fn apply_language_change(&self, window: &AppWindow, lang_code: &str) {
        if let Ok(new_s) = self.engine.update_settings(|s| s.language = lang_code.to_string()) {
            let tr = Translator::new(&new_s.language);
            apply_translations(window, tr);
            ACTIVE_TRAY.with(|cell| {
                if let Some(ref tray) = *cell.borrow() {
                    apply_tray_translations(tray, tr);
                }
            });
            self.sync_settings_to_window(window, &new_s, false);
            self.refresh_capture_browser_status(window);
            self.refresh_torrent_status(window);
            self.refresh_all_views(window);
            let (active_view, settings_q) = {
                let st = self.state.lock();
                (st.active_view.clone(), st.settings_search.clone())
            };
            let m = compute_settings_search_matches(&settings_q, tr);
            window.set_settings_match_appearance(m.appearance);
            window.set_settings_match_storage(m.storage);
            window.set_settings_match_speed(m.speed);
            window.set_settings_match_passwords(m.passwords);
            window.set_settings_match_proxies(m.proxies);
            window.set_settings_match_browser(m.browser);
            window.set_settings_match_media(m.media);
            window.set_settings_match_torrent(m.torrent);
            window.set_settings_match_debrid(m.debrid);
            window.set_settings_match_updater(m.updater);
            let q = window.get_command_query();
            let cmds = build_command_palette_items(q.as_str(), &new_s, &active_view, tr);
            window.set_command_items(ModelRc::new(VecModel::from(cmds)));
        }
    }

    fn apply_theme_change(&self, window: &AppWindow, theme_name: &str) {
        if let Ok(new_s) = self.engine.update_settings(|s| s.theme = theme_name.to_string()) {
            self.apply_theme_to_window(window, &new_s);
            self.sync_settings_to_window(window, &new_s, false);
            self.refresh_telemetry_and_sparkline(window);
        }
    }

    fn open_modal_by_name(self: &Arc<Self>, window: &AppWindow, modal: &str) {
        window.invoke_close_titlebar_menus();
        window.set_context_menu_open(false);
        window.set_telemetry_popover(SharedString::from("none"));
        let tr = self.translator();
        match modal {
            "shortcuts" => {
                window.set_shortcuts_list(ModelRc::new(VecModel::from(build_shortcuts_rows(tr))));
                window.set_active_modal(SharedString::from("shortcuts"));
            }
            "batch" => {
                let pat = window.get_batch_pattern().to_string();
                let (prev, total, hint) = preview_batch_pattern(&pat, tr);
                let prev_ss: Vec<SharedString> = prev.into_iter().map(SharedString::from).collect();
                window.set_batch_preview(ModelRc::new(VecModel::from(prev_ss)));
                window.set_batch_total_count(total as i32);
                window.set_batch_hint(SharedString::from(hint));
                window.set_active_modal(SharedString::from("batch"));
            }
            "capture" => {
                let label = self
                    .active_capture_browser_label()
                    .unwrap_or_else(|| tr.t_or("modal.capture.default_browser", "Verification Browser"));
                let desc = tr.fmt_or(
                    "modal.capture.desc",
                    "Open any filehost, Cloudflare Turnstile page, or member download link using {browser}. Complete any human check and click Download — AetherDL intercepts the transfer automatically:",
                    &[("browser", &label)],
                );
                window.set_capture_modal_browser_label(SharedString::from(label));
                window.set_capture_modal_desc(SharedString::from(desc));
                window.set_capture_modal_hint(SharedString::default());
                window.set_active_modal(SharedString::from("capture"));
            }
            "engines" => {
                window.set_active_modal(SharedString::from("engines"));
                let ctrl = Arc::clone(self);
                self.rt.spawn(async move {
                    let eng = Arc::clone(&ctrl.engine);
                    let rows = tokio::task::spawn_blocking(move || eng.get_engines())
                        .await
                        .unwrap_or_default();
                    let ui_rows: Vec<_> = rows.iter().map(engine_status_to_row).collect();
                    let weak = ctrl.window_weak.clone();
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = weak.upgrade() {
                            w.set_engine_rows(ModelRc::new(VecModel::from(ui_rows)));
                        }
                    });
                });
            }
            "updater" => {
                window.set_active_modal(SharedString::from("updater"));
                self.trigger_update_check(window);
            }
            "about" => {
                window.set_legal_doc_mode(SharedString::default());
                window.set_active_modal(SharedString::from("about"));
            }
            other => {
                window.set_active_modal(SharedString::from(other));
            }
        }
        window.invoke_restore_key_focus();
    }

    fn trigger_update_check(self: &Arc<Self>, window: &AppWindow) {
        let tr = self.translator();
        window.set_updater_checking(true);
        window.set_updater_status_text(SharedString::from(tr.t_or(
            "updater.checking_btn",
            "Checking…",
        )));
        let ctrl = Arc::clone(self);
        self.rt.spawn(async move {
            let report = ctrl.engine.check_updates().await;
            let tr2 = ctrl.translator();
            let ui_rows: Vec<_> = report
                .items
                .iter()
                .map(|u| update_item_to_row(u, tr2))
                .collect();
            let eng_rows: Vec<_> = report.engines.iter().map(engine_status_to_row).collect();
            let status_txt = if !report.error.is_empty() {
                report.error.clone()
            } else if report.app_update_available {
                format!(
                    "AetherDL v{} is available (current v{})!",
                    report.latest_app_version, report.current_app_version
                )
            } else {
                format!(
                    "AetherDL v{} is up to date.",
                    report.current_app_version
                )
            };
            let weak = ctrl.window_weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(w) = weak.upgrade() {
                    w.set_updater_checking(false);
                    w.set_updater_status_text(SharedString::from(&status_txt));
                    w.set_updater_summary_text(SharedString::from(&status_txt));
                    w.set_update_rows(ModelRc::new(VecModel::from(ui_rows)));
                    w.set_engine_rows(ModelRc::new(VecModel::from(eng_rows)));
                }
            });
        });
    }

    // ── Callback Wiring: 1. Window Management & System Tray ────────────────

    fn wire_window_management(self: &Arc<Self>, window: &AppWindow) {
        let weak = window.as_weak();
        window.on_start_window_drag(move || {
            if let Some(w) = weak.upgrade() {
                w.window().with_winit_window(|ww| {
                    let _ = ww.drag_window();
                });
            }
        });

        let weak = window.as_weak();
        window.on_start_window_resize(move |dir| {
            let Some(resize_dir) = (match dir.as_str() {
                "n" => Some(ResizeDirection::North),
                "s" => Some(ResizeDirection::South),
                "e" => Some(ResizeDirection::East),
                "w" => Some(ResizeDirection::West),
                "nw" => Some(ResizeDirection::NorthWest),
                "ne" => Some(ResizeDirection::NorthEast),
                "sw" => Some(ResizeDirection::SouthWest),
                "se" => Some(ResizeDirection::SouthEast),
                _ => None,
            }) else {
                return;
            };
            if let Some(w) = weak.upgrade() {
                w.window().with_winit_window(|ww| {
                    let _ = ww.drag_resize_window(resize_dir);
                });
            }
        });

        let weak = window.as_weak();
        window.on_minimize_window(move || {
            if let Some(w) = weak.upgrade() {
                w.window().with_winit_window(|ww| {
                    ww.set_minimized(true);
                });
            }
        });

        let weak = window.as_weak();
        window.on_toggle_maximize(move || {
            if let Some(w) = weak.upgrade() {
                let next_max = w
                    .window()
                    .with_winit_window(|ww| {
                        let next = !ww.is_maximized();
                        ww.set_maximized(next);
                        next
                    })
                    .unwrap_or_else(|| {
                        let next = !w.global::<Theme>().get_is_maximized();
                        w.window().set_maximized(next);
                        next
                    });
                w.global::<Theme>().set_is_maximized(next_max);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_close_window(move || {
            let has_tray = ctrl.state.lock().has_tray;
            if has_tray {
                if let Some(w) = weak.upgrade() {
                    let _ = w.hide();
                }
            } else {
                ctrl.request_quit();
            }
        });

        let ctrl = Arc::clone(self);
        window.on_quit_app(move || {
            ctrl.request_quit();
        });

        // OS-initiated close request (e.g. Alt+F4 or taskbar close)
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.window().on_close_requested(move || {
            let (has_tray, quitting) = {
                let st = ctrl.state.lock();
                (st.has_tray, st.quitting)
            };
            if has_tray && !quitting {
                if let Some(w) = weak.upgrade() {
                    let _ = w.hide();
                }
                CloseRequestResponse::KeepWindowShown
            } else {
                ctrl.request_quit();
                CloseRequestResponse::HideWindow
            }
        });
    }

    fn wire_tray(self: &Arc<Self>, tray: &AppTray) {
        let ctrl = Arc::clone(self);
        tray.on_show_window(move || {
            ctrl.show_and_focus_window();
        });

        let ctrl = Arc::clone(self);
        tray.on_paste_and_grab(move || {
            ctrl.show_and_focus_window();
            ctrl.perform_paste_and_grab();
        });

        let ctrl = Arc::clone(self);
        tray.on_start_all(move || {
            ctrl.engine.start_all();
        });

        let ctrl = Arc::clone(self);
        tray.on_pause_all(move || {
            ctrl.engine.pause_all();
        });

        let ctrl = Arc::clone(self);
        tray.on_quit_app(move || {
            ctrl.request_quit();
        });
    }

    // ── Callback Wiring: 2. Navigation & Global Actions ────────────────────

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
            ctrl.state.lock().active_category = cat.to_string();
            if let Some(w) = weak.upgrade() {
                w.set_active_category(cat);
                ctrl.refresh_downloads_and_history(&w);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_toggle_theme(move || {
            if let Some(w) = weak.upgrade() {
                let next = if ctrl.engine.get_settings().theme == "light" {
                    "dark"
                } else {
                    "light"
                };
                ctrl.apply_theme_change(&w, next);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_open_command_palette(move || {
            if let Some(w) = weak.upgrade() {
                w.invoke_close_titlebar_menus();
                w.set_context_menu_open(false);
                w.set_telemetry_popover(SharedString::from("none"));
                let s = ctrl.engine.get_settings();
                let tr = Translator::new(&s.language);
                let active_view = ctrl.state.lock().active_view.clone();
                w.set_command_query(SharedString::default());
                w.set_command_selected_index(0);
                let cmds = build_command_palette_items("", &s, &active_view, tr);
                w.set_command_items(ModelRc::new(VecModel::from(cmds)));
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
                    c.push_toast(
                        "warning",
                        "Folder Unavailable",
                        format!("Could not open {}", dir.display()),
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
            let started = ctrl.engine.start_all();
            if started > 0 {
                let tr = ctrl.translator();
                ctrl.push_toast(
                    "info",
                    tr.t_or("dl.start_all", "Start All"),
                    format!("Queued {started} transfer(s)."),
                    false,
                    "",
                    "",
                );
            }
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_pause_all(move || {
            let paused = ctrl.engine.pause_all();
            if paused > 0 {
                let tr = ctrl.translator();
                ctrl.push_toast(
                    "info",
                    tr.t_or("dl.pause_all", "Pause All"),
                    format!("Paused {paused} transfer(s)."),
                    false,
                    "",
                    "",
                );
            }
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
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
                let _ = ctrl.engine.clear_completed();
                if let Some(w) = weak.upgrade() {
                    w.set_inspector_sha_computing(inspected_computing);
                    ctrl.sync_armed_flags(&w);
                    w.invoke_restore_key_focus();
                }
            }
        });

        // Direct menu bar Clear Completed (executes immediately without 2-click arming)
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
            let _ = ctrl.engine.clear_completed();
            if let Some(w) = weak.upgrade() {
                w.set_inspector_sha_computing(inspected_computing);
                ctrl.sync_armed_flags(&w);
                w.invoke_restore_key_focus();
            }
        });

        // Direct menu bar Clear LinkGrabber (executes immediately without 2-click arming)
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_menu_clear_grabber(move || {
            {
                let mut st = ctrl.state.lock();
                st.disarm(ConfirmKey::ClearGrabber);
                st.collapsed_pkgs.clear();
            }
            ctrl.engine.grabber_clear();
            if let Some(w) = weak.upgrade() {
                ctrl.sync_armed_flags(&w);
                w.invoke_restore_key_focus();
            }
        });

        // Escape priority step 5: disarm active 2-click confirmations or clear active view search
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
                            w.set_grabber_search_query(SharedString::default());
                            ctrl.refresh_grabber_view(&w);
                        }
                        "history" => {
                            w.set_history_search_query(SharedString::default());
                            ctrl.refresh_downloads_and_history(&w);
                        }
                        "quotas" => {
                            w.set_quotas_search_query(SharedString::default());
                            ctrl.refresh_quotas_view(&w);
                        }
                        "settings" => {
                            w.set_settings_search_query(SharedString::default());
                            w.set_settings_match_appearance(true);
                            w.set_settings_match_storage(true);
                            w.set_settings_match_speed(true);
                            w.set_settings_match_passwords(true);
                            w.set_settings_match_proxies(true);
                            w.set_settings_match_browser(true);
                            w.set_settings_match_media(true);
                            w.set_settings_match_torrent(true);
                            w.set_settings_match_debrid(true);
                            w.set_settings_match_updater(true);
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

        // Stage background right-click context menu (Downloads & LinkGrabber empty space)
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_open_stage_context_menu(move |x, y| {
            if let Some(w) = weak.upgrade() {
                let tr = ctrl.translator();
                let menu = build_context_menu_for_stage(tr);
                ctrl.state.lock().ctx_target = Some(CtxTarget::Stage);
                w.invoke_close_titlebar_menus();
                w.set_telemetry_popover(SharedString::from("none"));
                w.set_context_menu_items(ModelRc::new(VecModel::from(menu)));
                w.set_context_menu_x(x);
                w.set_context_menu_y(y);
                w.set_context_menu_open(true);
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

    fn perform_paste_and_grab(self: &Arc<Self>) {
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
                        tr.t_or("toast.clipboard_empty_msg", "No URLs found in your clipboard."),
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

    fn perform_paste_and_download_now(self: &Arc<Self>) {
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
                        tr.t_or("toast.clipboard_empty_msg", "No URLs found in your clipboard."),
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

    fn perform_import_dialog(self: &Arc<Self>) {
        let ctrl = Arc::clone(self);
        self.rt.spawn(async move {
            let files = rfd::AsyncFileDialog::new()
                .set_title("Import Links or .torrent")
                .add_filter("Links & Torrents", &["txt", "urls", "list", "torrent"])
                .pick_files()
                .await;
            let Some(handles) = files else {
                return;
            };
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
                            "File Read Failed",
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
                    ctrl.push_toast("error", "Import Failed", reason, false, "", "");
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

    // ── Callback Wiring: 3. Downloads, History & Inspector ─────────────────

    fn wire_downloads_and_history(self: &Arc<Self>, window: &AppWindow) {
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_downloads_status_filter(move |f| {
            ctrl.state.lock().dl_status_filter = f.to_string();
            if let Some(w) = weak.upgrade() {
                w.set_downloads_status_filter(f);
                ctrl.refresh_downloads_and_history(&w);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_downloads_search_changed(move |q| {
            ctrl.state.lock().dl_search = q.to_string();
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_downloads_and_history(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_downloads_sort_mode(move |m| {
            ctrl.state.lock().dl_sort = m.to_string();
            if let Some(w) = weak.upgrade() {
                w.set_downloads_sort_mode(m);
                ctrl.refresh_downloads_and_history(&w);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_retry_failed_downloads(move || {
            let (ids, inspected_computing) = {
                let mut st = ctrl.state.lock();
                let ids: Vec<String> = st
                    .last_snapshot
                    .downloads
                    .iter()
                    .filter(|d| d.status == DownloadStatus::Failed)
                    .map(|d| d.id.clone())
                    .collect();
                for id in &ids {
                    st.invalidate_sha_job(id);
                }
                (ids, st.is_inspected_sha_computing())
            };
            for id in ids {
                ctrl.engine.retry_download(&id);
            }
            if let Some(w) = weak.upgrade() {
                w.set_inspector_sha_computing(inspected_computing);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_reset_download_filters(move || {
            {
                let mut st = ctrl.state.lock();
                st.dl_status_filter = "all".into();
                st.active_category = "all".into();
                st.dl_search.clear();
            }
            if let Some(w) = weak.upgrade() {
                w.set_downloads_status_filter(SharedString::from("all"));
                w.set_active_category(SharedString::from("all"));
                w.set_downloads_search_query(SharedString::default());
                ctrl.refresh_downloads_and_history(&w);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_select_download(move |id| {
            if let Some(w) = weak.upgrade() {
                let id_str = id.to_string();
                let currently_open = w.get_inspector_open();
                let same = ctrl.state.lock().inspected_id.as_deref() == Some(id_str.as_str());
                if currently_open && same {
                    {
                        let mut st = ctrl.state.lock();
                        st.inspected_id = None;
                        st.expected_sha256.clear();
                        st.disarm(ConfirmKey::InspectorDelete);
                    }
                    w.set_inspector_open(false);
                    w.set_inspector_sha_computing(false);
                    w.set_inspector_expected_sha256(SharedString::default());
                    w.set_inspector_sha_verify_state(SharedString::default());
                    w.set_inspector_delete_armed(false);
                } else {
                    let is_computing = {
                        let mut st = ctrl.state.lock();
                        let computing = st.is_sha_computing(&id_str);
                        st.inspected_id = Some(id_str);
                        st.expected_sha256.clear();
                        st.disarm(ConfirmKey::InspectorDelete);
                        computing
                    };
                    w.set_inspector_expected_sha256(SharedString::default());
                    w.set_inspector_sha_verify_state(SharedString::default());
                    w.set_inspector_sha_computing(is_computing);
                    w.set_inspector_delete_armed(false);
                    w.set_inspector_open(true);
                }
                ctrl.refresh_downloads_and_history(&w);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_pause_download(move |id| {
            ctrl.engine.pause_download(id.as_str());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_resume_download(move |id| {
            ctrl.engine.resume_download(id.as_str());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_retry_download(move |id| {
            let id_str = id.to_string();
            let inspected_computing = {
                let mut st = ctrl.state.lock();
                st.invalidate_sha_job(&id_str);
                st.is_inspected_sha_computing()
            };
            ctrl.engine.retry_download(&id_str);
            if let Some(w) = weak.upgrade() {
                w.set_inspector_sha_computing(inspected_computing);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_stop_seeding(move |id| {
            ctrl.engine.stop_seeding(id.as_str());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_cancel_download(move |id, skip_confirm| {
            let id_str = id.to_string();
            let is_active = ctrl
                .state
                .lock()
                .last_snapshot
                .downloads
                .iter()
                .find(|d| d.id == id_str)
                .map(|d| d.status.is_active())
                .unwrap_or(false);

            if is_active
                && !skip_confirm
                && !ctrl.state.lock().is_armed(ConfirmKey::ActiveCancel, Some(&id_str))
            {
                ctrl.arm_confirmation(ConfirmKey::ActiveCancel, Some(id_str));
                if let Some(w) = weak.upgrade() {
                    ctrl.refresh_downloads_and_history(&w);
                }
                return;
            }

            let was_inspected = {
                let mut st = ctrl.state.lock();
                st.disarm(ConfirmKey::ActiveCancel);
                st.invalidate_sha_job(&id_str);
                if st.inspected_id.as_deref() == Some(&id_str) {
                    st.inspected_id = None;
                    st.expected_sha256.clear();
                    st.disarm(ConfirmKey::InspectorDelete);
                    true
                } else {
                    false
                }
            };
            if let Some(w) = weak.upgrade() {
                if was_inspected {
                    w.set_inspector_open(false);
                    w.set_inspector_sha_computing(false);
                    w.set_inspector_expected_sha256(SharedString::default());
                    w.set_inspector_sha_verify_state(SharedString::default());
                    w.set_inspector_delete_armed(false);
                }
                w.invoke_restore_key_focus();
            }
            let eng = Arc::clone(&ctrl.engine);
            ctrl.rt.spawn(async move {
                eng.remove_download(&id_str, false).await;
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_move_download_to_top(move |id| {
            ctrl.engine.move_to_top(id.as_str());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_force_start_download(move |id| {
            ctrl.engine.force_start_download(id.as_str());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        window.on_open_download_file(move |id| {
            if let Some(path) = ctrl.download_target_path(id.as_str()) {
                let c = Arc::clone(&ctrl);
                ctrl.rt.spawn_blocking(move || {
                    if !open_path(&path) {
                        let tr = c.translator();
                        c.push_toast(
                            "warning",
                            tr.t_or("common.unavailable", "Unavailable"),
                            format!("Could not open {}", path.display()),
                            false,
                            "",
                            "",
                        );
                    }
                });
            }
        });

        let ctrl = Arc::clone(self);
        window.on_open_download_extracted(move |id| {
            let dir_opt = ctrl
                .state
                .lock()
                .last_snapshot
                .downloads
                .iter()
                .find(|d| d.id == id.as_str())
                .map(|d| d.extracted_dir.clone())
                .filter(|s| !s.trim().is_empty());
            if let Some(dir) = dir_opt {
                let c = Arc::clone(&ctrl);
                ctrl.rt.spawn_blocking(move || {
                    if !open_path(&PathBuf::from(&dir)) {
                        let tr = c.translator();
                        c.push_toast(
                            "warning",
                            tr.t_or("common.unavailable", "Unavailable"),
                            format!("Could not open {dir}"),
                            false,
                            "",
                            "",
                        );
                    }
                });
            }
        });

        let ctrl = Arc::clone(self);
        window.on_open_download_folder(move |id| {
            if let Some(path) = ctrl.download_target_path(id.as_str()) {
                ctrl.rt.spawn_blocking(move || {
                    let _ = reveal_in_file_manager(&path);
                });
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_verify_download_in_app(move |id| {
            let id_str = id.to_string();
            let url_opt = ctrl
                .state
                .lock()
                .last_snapshot
                .downloads
                .iter()
                .find(|d| d.id == id_str)
                .map(|d| d.url.clone());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
            if let Some(url) = url_opt {
                let eng = Arc::clone(&ctrl.engine);
                ctrl.rt.spawn(async move {
                    let _ = eng.open_capture_for_url(&url, Some(&id_str), None).await;
                });
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_open_archive_password_modal(move |id| {
            let info = ctrl
                .engine
                .get_download(id.as_str())
                .map(|d| (d.id, d.filename, d.status == DownloadStatus::Completed));
            if let (Some((did, fname, done)), Some(w)) = (info, weak.upgrade()) {
                ctrl.present_archive_password_modal(&w, &did, &fname, done);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_redownload_item(move |id| {
            let id_str = id.to_string();
            let inspected_computing = {
                let mut st = ctrl.state.lock();
                st.invalidate_sha_job(&id_str);
                st.is_inspected_sha_computing()
            };
            if let Some(w) = weak.upgrade() {
                w.set_inspector_sha_computing(inspected_computing);
                w.invoke_restore_key_focus();
            }
            let eng = Arc::clone(&ctrl.engine);
            ctrl.rt.spawn(async move {
                eng.redownload_item(&id_str).await;
            });
        });

        let ctrl = Arc::clone(self);
        window.on_copy_download_url(move |id| {
            let url_opt = ctrl
                .state
                .lock()
                .last_snapshot
                .downloads
                .iter()
                .find(|d| d.id == id.as_str())
                .map(|d| d.url.clone());
            if let Some(url) = url_opt {
                let tr = ctrl.translator();
                ctrl.copy_to_clipboard(url, tr.t_or("toast.url_copied", "URL copied to clipboard"));
            }
        });

        let ctrl = Arc::clone(self);
        window.on_copy_download_path(move |id| {
            if let Some(path) = ctrl.download_target_path(id.as_str()) {
                let tr = ctrl.translator();
                ctrl.copy_to_clipboard(
                    path.to_string_lossy().into_owned(),
                    tr.t_or("inspector.path_copied", "Destination path copied to clipboard"),
                );
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_delete_download_file(move |id| {
            let id_str = id.to_string();
            if !ctrl
                .state
                .lock()
                .is_armed(ConfirmKey::InspectorDelete, Some(&id_str))
            {
                ctrl.arm_confirmation(ConfirmKey::InspectorDelete, Some(id_str));
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                }
                return;
            }
            {
                let mut st = ctrl.state.lock();
                st.disarm(ConfirmKey::InspectorDelete);
                st.invalidate_sha_job(&id_str);
                st.inspected_id = None;
                st.expected_sha256.clear();
            }
            if let Some(w) = weak.upgrade() {
                w.set_inspector_delete_armed(false);
                w.set_inspector_sha_computing(false);
                w.set_inspector_expected_sha256(SharedString::default());
                w.set_inspector_sha_verify_state(SharedString::default());
                w.set_inspector_open(false);
                w.invoke_restore_key_focus();
            }
            let eng = Arc::clone(&ctrl.engine);
            ctrl.rt.spawn(async move {
                eng.remove_download(&id_str, true).await;
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_compute_sha256(move |id| {
            let id_str = id.to_string();
            let Some(item) = ctrl.engine.get_download(&id_str) else {
                if let Some(w) = weak.upgrade() {
                    let computing = ctrl.state.lock().is_inspected_sha_computing();
                    w.set_inspector_sha_computing(computing);
                }
                return;
            };
            if item.status != DownloadStatus::Completed {
                if let Some(w) = weak.upgrade() {
                    let computing = ctrl.state.lock().is_inspected_sha_computing();
                    w.set_inspector_sha_computing(computing);
                }
                return;
            }
            let orig_snapshot = Sha256JobSnapshot::from_item(&item);
            let (job_id_opt, inspected_computing) = {
                let mut st = ctrl.state.lock();
                let jid = st.begin_sha_job(&id_str);
                (jid, st.is_inspected_sha_computing())
            };
            if let Some(w) = weak.upgrade() {
                w.set_inspector_sha_computing(inspected_computing);
            }
            let Some(job_id) = job_id_opt else {
                // Already computing SHA-256 for this item; avoid duplicate concurrent disk hash.
                return;
            };
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let res = c.engine.compute_sha256(&id_str).await;
                let c2 = Arc::clone(&c);
                let _ = slint::invoke_from_event_loop(move || {
                    let (is_current_job, still_selected, inspected_computing, exp) = {
                        let mut st = c2.state.lock();
                        let is_current = st.finish_sha_job(&id_str, job_id);
                        (
                            is_current,
                            st.inspected_id.as_deref() == Some(id_str.as_str()),
                            st.is_inspected_sha_computing(),
                            st.expected_sha256.clone(),
                        )
                    };
                    if let Some(w) = c2.window_weak.upgrade() {
                        w.set_inspector_sha_computing(inspected_computing);
                        let current_item = c2.engine.get_download(&id_str);
                        let (verify_opt, show_error_toast) = resolve_sha256_completion_ui(
                            is_current_job,
                            still_selected,
                            &orig_snapshot,
                            current_item.as_ref(),
                            &exp,
                            res.as_deref().ok(),
                        );
                        if let Some(verify) = verify_opt {
                            w.set_inspector_sha_verify_state(SharedString::from(verify));
                        } else if show_error_toast
                            && let Err(e) = res
                        {
                            c2.push_toast(
                                "error",
                                "SHA-256 Failed",
                                e.to_string(),
                                false,
                                "",
                                "",
                            );
                        }
                    }
                });
            });
        });

        let ctrl = Arc::clone(self);
        window.on_copy_sha256(move |id| {
            let sha_opt = ctrl
                .state
                .lock()
                .last_snapshot
                .downloads
                .iter()
                .find(|d| d.id == id.as_str())
                .map(|d| d.sha256.clone())
                .filter(|s| !s.is_empty());
            if let Some(sha) = sha_opt {
                let tr = ctrl.translator();
                ctrl.copy_to_clipboard(
                    sha,
                    tr.t_or("toast.sha_copied", "SHA-256 digest copied to clipboard"),
                );
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_expected_sha256_changed(move |val| {
            let expected = val.to_string();
            let actual_sha = {
                let mut st = ctrl.state.lock();
                st.expected_sha256 = expected.clone();
                st.inspected_id
                    .as_deref()
                    .and_then(|id| st.last_snapshot.downloads.iter().find(|d| d.id == id))
                    .map(|d| d.sha256.clone())
                    .unwrap_or_default()
            };
            if let Some(w) = weak.upgrade() {
                let verify = compute_sha_verify_state(&actual_sha, &expected);
                w.set_inspector_sha_verify_state(SharedString::from(verify));
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_open_download_context_menu(move |id, x, y| {
            let (item_opt, is_history) = {
                let st = ctrl.state.lock();
                let is_hist = st.active_view == "history";
                let found = st
                    .last_snapshot
                    .downloads
                    .iter()
                    .find(|d| d.id == id.as_str())
                    .cloned();
                (found, is_hist)
            };
            if let (Some(item), Some(w)) = (item_opt, weak.upgrade()) {
                let tr = ctrl.translator();
                let menu = build_context_menu_for_download(&item, is_history, tr);
                ctrl.state.lock().ctx_target = Some(CtxTarget::Download {
                    id: item.id,
                    is_history,
                });
                w.invoke_close_titlebar_menus();
                w.set_telemetry_popover(SharedString::from("none"));
                w.set_context_menu_items(ModelRc::new(VecModel::from(menu)));
                w.set_context_menu_x(x);
                w.set_context_menu_y(y);
                w.set_context_menu_open(true);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_history_search_changed(move |q| {
            ctrl.state.lock().hist_search = q.to_string();
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_downloads_and_history(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_history_sort_mode(move |m| {
            ctrl.state.lock().hist_sort = m.to_string();
            if let Some(w) = weak.upgrade() {
                w.set_history_sort_mode(m);
                ctrl.refresh_downloads_and_history(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_clear_history(move || {
            if !ctrl.state.lock().is_armed(ConfirmKey::ClearHistory, None) {
                ctrl.arm_confirmation(ConfirmKey::ClearHistory, None);
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                }
            } else {
                let inspected_computing = {
                    let mut st = ctrl.state.lock();
                    st.disarm(ConfirmKey::ClearHistory);
                    st.invalidate_all_sha_jobs();
                    st.is_inspected_sha_computing()
                };
                let _ = ctrl.engine.clear_completed();
                if let Some(w) = weak.upgrade() {
                    w.set_inspector_sha_computing(inspected_computing);
                    ctrl.sync_armed_flags(&w);
                    w.invoke_restore_key_focus();
                }
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_remove_history_item(move |id| {
            let id_str = id.to_string();
            let was_inspected = {
                let mut st = ctrl.state.lock();
                st.invalidate_sha_job(&id_str);
                if st.inspected_id.as_deref() == Some(id_str.as_str()) {
                    st.inspected_id = None;
                    st.expected_sha256.clear();
                    st.disarm(ConfirmKey::InspectorDelete);
                    true
                } else {
                    false
                }
            };
            if let Some(w) = weak.upgrade() {
                if was_inspected {
                    w.set_inspector_open(false);
                    w.set_inspector_sha_computing(false);
                    w.set_inspector_expected_sha256(SharedString::default());
                    w.set_inspector_sha_verify_state(SharedString::default());
                    w.set_inspector_delete_armed(false);
                }
                w.invoke_restore_key_focus();
            }
            let eng = Arc::clone(&ctrl.engine);
            ctrl.rt.spawn(async move {
                eng.remove_download(&id_str, false).await;
            });
        });
    }

    fn download_target_path(&self, id: &str) -> Option<PathBuf> {
        let st = self.state.lock();
        st.last_snapshot
            .downloads
            .iter()
            .find(|d| d.id == id)
            .map(|d| PathBuf::from(&d.save_dir).join(sanitize_filename(&d.filename)))
    }

    // ── Callback Wiring: 4. LinkGrabber ────────────────────────────────────

    fn wire_grabber(self: &Arc<Self>, window: &AppWindow) {
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_search_changed(move |q| {
            ctrl.state.lock().grab_search = q.to_string();
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_grabber_view(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_apply_batch_quality(move |q| {
            let mapped = match q.as_str() {
                "mp3" => "audio_mp3",
                "flac" => "audio_flac",
                other => other,
            };
            ctrl.engine.grabber_batch_format(mapped);
            if let Some(w) = weak.upgrade() {
                w.set_grabber_batch_quality(q);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_sort_fastest_first(move || {
            ctrl.engine.grabber_sort_fastest();
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_set_folder_for_all(move || {
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                if let Some(dir) = rfd::AsyncFileDialog::new()
                    .set_title("Select Download Folder for All Staged Links")
                    .pick_folder()
                    .await
                {
                    let p = dir.path().to_string_lossy().into_owned();
                    c.engine.grabber_set_all_dir(&p);
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_retry_failed(move || {
            ctrl.engine.grabber_retry_failed();
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_clear_errors(move || {
            ctrl.engine.grabber_clear_errors();
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_toggle_select_all(move || {
            let all_sel = {
                let st = ctrl.state.lock();
                let ready = st
                    .last_grabber
                    .items
                    .iter()
                    .filter(|g| g.status == "ready")
                    .count();
                let sel = st
                    .last_grabber
                    .items
                    .iter()
                    .filter(|g| g.status == "ready" && g.selected)
                    .count();
                ready > 0 && sel == ready
            };
            ctrl.engine.grabber_toggle_all(!all_sel);
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_clear_all(move || {
            let total = ctrl.state.lock().last_grabber.items.len();
            if total > 1 && !ctrl.state.lock().is_armed(ConfirmKey::ClearGrabber, None) {
                ctrl.arm_confirmation(ConfirmKey::ClearGrabber, None);
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                }
            } else {
                ctrl.state.lock().disarm(ConfirmKey::ClearGrabber);
                ctrl.state.lock().collapsed_pkgs.clear();
                ctrl.engine.grabber_clear();
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                    w.invoke_restore_key_focus();
                }
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_start_selected(move || {
            match ctrl.engine.grabber_start_selected() {
                Ok(started) => {
                    if let Some(w) = weak.upgrade() {
                        if started > 0 {
                            ctrl.switch_view(&w, "downloads");
                        } else {
                            w.invoke_restore_key_focus();
                        }
                    }
                }
                Err(e) => {
                    let tr = ctrl.translator();
                    ctrl.push_toast(
                        "error",
                        tr.t_or("toast.start_downloads_failed", "Failed to Start Downloads"),
                        e.to_string(),
                        false,
                        "",
                        "",
                    );
                    if let Some(w) = weak.upgrade() {
                        w.invoke_restore_key_focus();
                    }
                }
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_toggle_package_collapse(move |pkg| {
            {
                let mut st = ctrl.state.lock();
                let p = pkg.to_string();
                if !st.collapsed_pkgs.remove(&p) {
                    st.collapsed_pkgs.insert(p);
                }
            }
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_grabber_view(&w);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_toggle_package_select(move |pkg, val| {
            ctrl.engine.grabber_toggle_package_select(pkg.as_str(), val);
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_start_package(move |pkg| {
            match ctrl.engine.grabber_start_package(pkg.as_str()) {
                Ok(started) => {
                    if let Some(w) = weak.upgrade() {
                        if started > 0 {
                            ctrl.switch_view(&w, "downloads");
                        } else {
                            w.invoke_restore_key_focus();
                        }
                    }
                }
                Err(e) => {
                    let tr = ctrl.translator();
                    ctrl.push_toast(
                        "error",
                        tr.t_or("toast.start_downloads_failed", "Failed to Start Downloads"),
                        e.to_string(),
                        false,
                        "",
                        "",
                    );
                    if let Some(w) = weak.upgrade() {
                        w.invoke_restore_key_focus();
                    }
                }
            }
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_set_package_folder(move |pkg| {
            let pkg_str = pkg.to_string();
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                if let Some(dir) = rfd::AsyncFileDialog::new()
                    .set_title(format!("Select Folder for Package: {pkg_str}"))
                    .pick_folder()
                    .await
                {
                    let p = dir.path().to_string_lossy().into_owned();
                    c.engine.grabber_set_package_dir(&pkg_str, &p);
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_remove_package(move |pkg| {
            ctrl.engine.grabber_remove_package(pkg.as_str());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_package_context_menu(move |pkg, x, y| {
            if let Some(w) = weak.upgrade() {
                let items = ctrl.state.lock().last_grabber.items.clone();
                let tr = ctrl.translator();
                let menu = build_context_menu_for_package(pkg.as_str(), &items, tr);
                ctrl.state.lock().ctx_target = Some(CtxTarget::GrabberPackage(pkg.to_string()));
                w.invoke_close_titlebar_menus();
                w.set_telemetry_popover(SharedString::from("none"));
                w.set_context_menu_items(ModelRc::new(VecModel::from(menu)));
                w.set_context_menu_x(x);
                w.set_context_menu_y(y);
                w.set_context_menu_open(true);
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_toggle_item_select(move |id, val| {
            ctrl.engine.grabber_toggle_select(id.as_str(), val);
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_rename_item(move |id, name| {
            ctrl.engine.grabber_rename(id.as_str(), name.as_str());
            let snap = ctrl.engine.grabber_snapshot();
            ctrl.state.lock().last_grabber = snap;
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_grabber_view(&w);
            }
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_select_format(move |id, fmt| {
            ctrl.engine.grabber_set_format(id.as_str(), fmt.as_str());
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_select_container(move |id, cont| {
            ctrl.engine.grabber_set_container(id.as_str(), cont.as_str());
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_select_codec(move |id, codec| {
            ctrl.engine.grabber_set_codec(id.as_str(), codec.as_str());
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_toggle_live_from_start(move |id, val| {
            ctrl.engine.grabber_toggle_live_from_start(id.as_str(), val);
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_start_item(move |id| {
            match ctrl.engine.grabber_start_item(id.as_str()) {
                Ok(started) => {
                    if let Some(w) = weak.upgrade() {
                        if started > 0 {
                            ctrl.switch_view(&w, "downloads");
                        } else {
                            w.invoke_restore_key_focus();
                        }
                    }
                }
                Err(e) => {
                    let tr = ctrl.translator();
                    ctrl.push_toast(
                        "error",
                        tr.t_or("toast.start_downloads_failed", "Failed to Start Downloads"),
                        e.to_string(),
                        false,
                        "",
                        "",
                    );
                    if let Some(w) = weak.upgrade() {
                        w.invoke_restore_key_focus();
                    }
                }
            }
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_set_item_folder(move |id| {
            let id_str = id.to_string();
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                if let Some(dir) = rfd::AsyncFileDialog::new()
                    .set_title("Select Download Folder")
                    .pick_folder()
                    .await
                {
                    let p = dir.path().to_string_lossy().into_owned();
                    c.engine.grabber_set_item_dir(&id_str, &p);
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_remove_item(move |id| {
            ctrl.engine.grabber_remove_item(id.as_str());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_retry_item(move |id| {
            ctrl.engine.grabber_retry_item(id.as_str());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_verify_in_app(move |id| {
            let id_str = id.to_string();
            let url_opt = ctrl
                .state
                .lock()
                .last_grabber
                .items
                .iter()
                .find(|g| g.id == id_str)
                .map(|g| g.url.clone());
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
            if let Some(url) = url_opt {
                let eng = Arc::clone(&ctrl.engine);
                ctrl.rt.spawn(async move {
                    let _ = eng.open_capture_for_url(&url, None, Some(&id_str)).await;
                });
            }
        });

        let ctrl = Arc::clone(self);
        window.on_grabber_open_in_browser(move |id| {
            let url_opt = ctrl
                .state
                .lock()
                .last_grabber
                .items
                .iter()
                .find(|g| g.id == id.as_str())
                .map(|g| g.url.clone());
            if let Some(url) = url_opt {
                open_external_url(&url);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_grabber_item_context_menu(move |id, x, y| {
            let item_opt = ctrl
                .state
                .lock()
                .last_grabber
                .items
                .iter()
                .find(|g| g.id == id.as_str())
                .cloned();
            if let (Some(item), Some(w)) = (item_opt, weak.upgrade()) {
                let tr = ctrl.translator();
                let menu = build_context_menu_for_grabber_item(&item, tr);
                ctrl.state.lock().ctx_target = Some(CtxTarget::GrabberItem(item.id));
                w.invoke_close_titlebar_menus();
                w.set_telemetry_popover(SharedString::from("none"));
                w.set_context_menu_items(ModelRc::new(VecModel::from(menu)));
                w.set_context_menu_x(x);
                w.set_context_menu_y(y);
                w.set_context_menu_open(true);
                w.invoke_restore_key_focus();
            }
        });
    }

    // ── Callback Wiring: 5. Host Quotas ────────────────────────────────────

    fn wire_quotas(self: &Arc<Self>, window: &AppWindow) {
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_quotas_filter(move |mode| {
            ctrl.state.lock().quota_filter = mode.to_string();
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_quotas_view(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_quotas_search_changed(move |q| {
            ctrl.state.lock().quota_search = q.to_string();
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_quotas_view(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_refresh_quotas(move || {
            let snap = ctrl.engine.snapshot();
            ctrl.state.lock().last_snapshot = snap;
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_quotas_view(&w);
                ctrl.refresh_telemetry_and_sparkline(&w);
            }
        });

        let ctrl = Arc::clone(self);
        window.on_reset_host_quota_counter(move |host| {
            ctrl.engine.reset_host_quota(host.as_str());
        });

        let ctrl = Arc::clone(self);
        window.on_clear_host_quota_cooldown(move |host| {
            ctrl.engine.clear_host_cooldown(host.as_str(), None);
        });
    }

    // ── Callback Wiring: 6. All ~45 Settings Callbacks ─────────────────────

    fn wire_settings(self: &Arc<Self>, window: &AppWindow) {
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_settings_category_changed(move |c| {
            ctrl.state.lock().settings_cat = c.to_string();
            if let Some(w) = weak.upgrade() {
                w.invoke_restore_key_focus();
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_settings_search_changed(move |q| {
            ctrl.state.lock().settings_search = q.to_string();
            let tr = ctrl.translator();
            let m = compute_settings_search_matches(q.as_str(), tr);
            if let Some(w) = weak.upgrade() {
                w.set_settings_match_appearance(m.appearance);
                w.set_settings_match_storage(m.storage);
                w.set_settings_match_speed(m.speed);
                w.set_settings_match_passwords(m.passwords);
                w.set_settings_match_proxies(m.proxies);
                w.set_settings_match_browser(m.browser);
                w.set_settings_match_media(m.media);
                w.set_settings_match_torrent(m.torrent);
                w.set_settings_match_debrid(m.debrid);
                w.set_settings_match_updater(m.updater);
            }
        });

        // Appearance
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_language(move |lang| {
            if let Some(w) = weak.upgrade() {
                ctrl.apply_language_change(&w, lang.as_str());
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_theme(move |theme| {
            if let Some(w) = weak.upgrade() {
                ctrl.apply_theme_change(&w, theme.as_str());
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_glow_intensity(move |g| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.glow_intensity = g.to_string())
                && let Some(w) = weak.upgrade()
            {
                ctrl.apply_theme_to_window(&w, &ns);
                ctrl.sync_settings_to_window(&w, &ns, false);
                ctrl.refresh_telemetry_and_sparkline(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_card_density(move |d| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.card_density = d.to_string())
                && let Some(w) = weak.upgrade()
            {
                ctrl.apply_theme_to_window(&w, &ns);
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_notifications(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.notifications = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_show_speed_graph(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.show_speed_graph = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
                ctrl.refresh_telemetry_and_sparkline(&w);
            }
        });

        // Storage & Speed
        let ctrl = Arc::clone(self);
        window.on_browse_download_dir(move || {
            let c = Arc::clone(&ctrl);
            let cur = PathBuf::from(ctrl.engine.get_settings().download_dir);
            ctrl.rt.spawn(async move {
                let mut dlg = rfd::AsyncFileDialog::new().set_title("Choose Default Download Directory");
                if cur.is_dir() {
                    dlg = dlg.set_directory(&cur);
                }
                if let Some(dir) = dlg.pick_folder().await {
                    let p = dir.path().to_string_lossy().into_owned();
                    if let Ok(ns) = c.engine.update_settings(|s| s.download_dir = p) {
                        let c2 = Arc::clone(&c);
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = c2.window_weak.upgrade() {
                                c2.sync_settings_to_window(&w, &ns, false);
                                c2.refresh_telemetry_and_sparkline(&w);
                            }
                        });
                    }
                }
            });
        });

        // Preserve spaces while typing and never overwrite window.set_settings mid-typing!
        let ctrl = Arc::clone(self);
        window.on_set_download_dir(move |d| {
            if d.is_empty() {
                return;
            }
            let _ = ctrl
                .engine
                .update_settings(|s| s.download_dir = d.to_string());
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_auto_extract(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.auto_extract = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_max_concurrent(move |n| {
            if let Ok(ns) = ctrl
                .engine
                .update_settings(|s| s.max_concurrent = n.clamp(1, 10) as u32)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
                ctrl.refresh_telemetry_and_sparkline(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_chunks_per_download(move |n| {
            if let Ok(ns) = ctrl
                .engine
                .update_settings(|s| s.chunks_per_download = n.clamp(1, 32) as u32)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_speed_limit_kbps(move |k| {
            let val = k.max(0) as u64;
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.speed_limit_kbps = val)
                && let Some(w) = weak.upgrade()
            {
                w.set_speed_limit_input(SharedString::from(ns.speed_limit_kbps.to_string()));
                ctrl.sync_settings_to_window(&w, &ns, false);
                ctrl.refresh_telemetry_and_sparkline(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_speed_limit_text(move |txt| {
            let trimmed = txt.trim();
            let parsed = if trimmed.is_empty() {
                Some(0u64)
            } else {
                trimmed.parse::<u64>().ok()
            };
            if let Some(val) = parsed
                && let Ok(ns) = ctrl.engine.update_settings(|s| s.speed_limit_kbps = val)
                && let Some(w) = weak.upgrade()
            {
                let mut slint_s = w.get_settings();
                slint_s.speed_limit_kbps = ns.speed_limit_kbps.min(i32::MAX as u64) as i32;
                w.set_settings(slint_s);
                ctrl.refresh_telemetry_and_sparkline(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_quota_auto_resume(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.quota_auto_resume = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        // Archive Passwords (multi-line split + dedupe)
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_add_archive_password(move |pw| {
            if pw.trim().is_empty() {
                return;
            }
            if let Ok(ns) = ctrl.engine.update_settings(|s| {
                merge_archive_passwords(&mut s.archive_passwords, pw.as_str());
            }) && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_remove_archive_password(move |pw| {
            if let Ok(ns) = ctrl
                .engine
                .update_settings(|s| s.archive_passwords.retain(|x| x != pw.as_str()))
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_clear_archive_passwords(move || {
            if !ctrl.state.lock().is_armed(ConfirmKey::ClearPasswords, None) {
                ctrl.arm_confirmation(ConfirmKey::ClearPasswords, None);
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                }
            } else {
                ctrl.state.lock().disarm(ConfirmKey::ClearPasswords);
                if let Ok(ns) = ctrl.engine.update_settings(|s| s.archive_passwords.clear())
                    && let Some(w) = weak.upgrade()
                {
                    ctrl.sync_armed_flags(&w);
                    ctrl.sync_settings_to_window(&w, &ns, false);
                }
            }
        });

        // Proxies & IP Rotation
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_proxy_mode(move |m| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.proxy_mode = m.to_string())
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
                ctrl.refresh_proxies_view(&w);
                ctrl.refresh_telemetry_and_sparkline(&w);
            }
        });

        let ctrl = Arc::clone(self);
        window.on_add_proxy_preset(move |preset| {
            let mapped = match preset.as_str() {
                "tor" => "tor_local",
                "socks5" => "socks5_local",
                "mullvad" => "mullvad_wg",
                "clash" => "clash_local",
                "v2ray" => "v2ray_local",
                "warp" => "warp_local",
                other => other,
            };
            match ctrl.engine.add_proxy_preset(mapped) {
                Ok(Some(added)) => {
                    ctrl.push_toast(
                        "success",
                        "Proxy Added",
                        format!("Added {} ({})", added.display_label(), added.redacted_url()),
                        false,
                        "",
                        "",
                    );
                }
                Ok(None) => {
                    ctrl.push_toast(
                        "info",
                        "Proxy Already Present",
                        "That proxy endpoint is already in your pool.",
                        false,
                        "",
                        "",
                    );
                }
                Err(e) => {
                    ctrl.push_toast("error", "Proxy Error", e.to_string(), false, "", "");
                }
            }
        });

        let ctrl = Arc::clone(self);
        window.on_add_bulk_proxies(move |bulk| {
            match ctrl.engine.add_proxies_from_text(bulk.as_str()) {
                Ok(added) if !added.is_empty() => {
                    ctrl.push_toast(
                        "success",
                        "Proxies Added",
                        format!("Added {} proxy endpoint(s) to pool.", added.len()),
                        false,
                        "",
                        "",
                    );
                }
                Ok(_) => {
                    ctrl.push_toast(
                        "warning",
                        "No New Proxies Added",
                        "Check proxy syntax or duplicates (e.g. socks5h://127.0.0.1:9050).",
                        false,
                        "",
                        "",
                    );
                }
                Err(e) => {
                    ctrl.push_toast("error", "Proxy Import Failed", e.to_string(), false, "", "");
                }
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_scan_local_proxies(move || {
            if let Some(w) = weak.upgrade() {
                w.set_proxy_scanning(true);
            }
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let found = c.engine.scan_local_proxies().await;
                let c2 = Arc::clone(&c);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c2.window_weak.upgrade() {
                        w.set_proxy_scanning(false);
                    }
                });
                if found.is_empty() {
                    c.push_toast(
                        "info",
                        "Local Proxy Scan",
                        "No new active local SOCKS5/HTTP listeners found.",
                        false,
                        "",
                        "",
                    );
                } else {
                    c.push_toast(
                        "success",
                        "Local Proxies Discovered",
                        format!("Discovered {} local proxy listener(s).", found.len()),
                        false,
                        "",
                        "",
                    );
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_test_all_proxies(move || {
            {
                let mut st = ctrl.state.lock();
                let ids: Vec<String> = st.last_proxies.iter().map(|p| p.id.clone()).collect();
                for id in ids {
                    st.testing_proxy_ids.insert(id);
                }
            }
            if let Some(w) = weak.upgrade() {
                w.set_proxy_testing_all(true);
                ctrl.refresh_proxies_view(&w);
            }
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let results = c.engine.test_all_proxies().await;
                let ok_cnt = results.iter().filter(|r| r.ok).count();
                let total = results.len();
                c.state.lock().testing_proxy_ids.clear();
                let c2 = Arc::clone(&c);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c2.window_weak.upgrade() {
                        w.set_proxy_testing_all(false);
                        c2.refresh_proxies_view(&w);
                    }
                });
                c.push_toast(
                    if ok_cnt > 0 { "success" } else { "warning" },
                    "Proxy Health Check Complete",
                    format!("{ok_cnt} / {total} proxy endpoint(s) reachable."),
                    false,
                    "",
                    "",
                );
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_clear_all_proxies(move || {
            if !ctrl.state.lock().is_armed(ConfirmKey::ClearProxies, None) {
                ctrl.arm_confirmation(ConfirmKey::ClearProxies, None);
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                }
            } else {
                ctrl.state.lock().disarm(ConfirmKey::ClearProxies);
                let _ = ctrl.engine.clear_all_proxies();
                if let Some(w) = weak.upgrade() {
                    ctrl.sync_armed_flags(&w);
                }
            }
        });

        let ctrl = Arc::clone(self);
        window.on_toggle_proxy_enabled(move |id, enabled| {
            let _ = ctrl.engine.toggle_proxy(id.as_str(), enabled);
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_test_single_proxy(move |id| {
            let id_str = id.to_string();
            ctrl.state.lock().testing_proxy_ids.insert(id_str.clone());
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_proxies_view(&w);
            }
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let res = c.engine.test_single_proxy(&id_str).await;
                c.state.lock().testing_proxy_ids.remove(&id_str);
                let c2 = Arc::clone(&c);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = c2.window_weak.upgrade() {
                        c2.refresh_proxies_view(&w);
                    }
                });
                if res.ok {
                    let lat = res
                        .latency_ms
                        .map(|ms| format!(" ({ms} ms)"))
                        .unwrap_or_default();
                    c.push_toast(
                        "success",
                        "Proxy Reachable",
                        format!("Exit IP: {}{lat}", res.ip),
                        false,
                        "",
                        "",
                    );
                } else {
                    c.push_toast("error", "Proxy Unreachable", res.error, false, "", "");
                }
            });
        });

        let ctrl = Arc::clone(self);
        window.on_remove_proxy(move |id| {
            let _ = ctrl.engine.remove_proxy(id.as_str());
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_proxy_bypass_debrid(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.proxy_bypass_debrid = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_proxy_capture_affinity(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.proxy_capture_affinity = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_capture_auto_advance(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.capture_auto_advance = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_dual_stack_failover(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.dual_stack_failover = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_auto_discover_proxies(move |v| {
            if let Ok(ns) = ctrl
                .engine
                .update_settings(|s| s.auto_discover_local_proxies = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        window.on_set_proxy_hosts_filter(move |f| {
            let _ = ctrl
                .engine
                .update_settings(|s| s.proxy_hosts_filter = f.to_string());
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_reconnect_enabled(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.reconnect_enabled = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_reconnect_wait_active(move |v| {
            if let Ok(ns) = ctrl
                .engine
                .update_settings(|s| s.reconnect_wait_for_active = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        window.on_set_reconnect_command(move |cmd| {
            let _ = ctrl
                .engine
                .update_settings(|s| s.reconnect_command = cmd.to_string());
        });

        let ctrl = Arc::clone(self);
        window.on_test_reconnect_command(move || {
            let c = Arc::clone(&ctrl);
            let tr = ctrl.translator();
            ctrl.push_toast(
                "info",
                tr.t_or("proxy.reconnect.test_btn", "Test Reconnect"),
                "Running configured VPN/router reconnect command…",
                false,
                "",
                "",
            );
            ctrl.rt.spawn(async move {
                let res = c.engine.test_reconnect().await;
                if res.ok {
                    c.push_toast("success", "Reconnect Succeeded", res.message, false, "", "");
                } else {
                    c.push_toast("error", "Reconnect Failed", res.message, false, "", "");
                }
            });
        });

        // Browser Capture & Cookies
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_auto_open_capture(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.auto_open_capture = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_capture_browser(move |b| {
            if let Ok(ns) = ctrl
                .engine
                .update_settings(|s| s.capture_browser = b.to_string())
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
                ctrl.refresh_capture_browser_status(&w);
            }
        });

        let ctrl = Arc::clone(self);
        window.on_clear_capture_session(move || {
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                match c.engine.capture_clear_session().await {
                    Ok(()) => {
                        let tr = c.translator();
                        c.push_toast(
                            "success",
                            tr.t_or("settings.browser.clear_session", "Clear Session"),
                            "Cleared persistent capture cookies and browser profile.",
                            false,
                            "",
                            "",
                        );
                    }
                    Err(e) => {
                        c.push_toast(
                            "error",
                            "Clear Session Failed",
                            e.to_string(),
                            false,
                            "",
                            "",
                        );
                    }
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_cookies_browser(move |b| {
            let mut hid_file_input = false;
            if let Ok(ns) = ctrl.engine.update_settings(|s| {
                hid_file_input = s.cookies_browser == "file" && b.as_str() != "file";
                s.cookies_browser = b.to_string();
            }) && let Some(w) = weak.upgrade()
            {
                w.set_cookies_status_text(SharedString::default());
                ctrl.sync_settings_to_window(&w, &ns, false);
                if hid_file_input {
                    w.invoke_restore_key_focus();
                }
            }
        });

        // Direct typing into cookies.txt path input without resetting focus
        let ctrl = Arc::clone(self);
        window.on_set_cookies_file(move |p| {
            let _ = ctrl
                .engine
                .update_settings(|s| s.cookies_file = p.to_string());
        });

        let ctrl = Arc::clone(self);
        window.on_browse_cookies_file(move || {
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                if let Some(file) = rfd::AsyncFileDialog::new()
                    .set_title("Select Netscape cookies.txt File")
                    .add_filter("Cookies", &["txt"])
                    .pick_file()
                    .await
                {
                    let p = file.path().to_string_lossy().into_owned();
                    if let Ok(ns) = c.engine.update_settings(|s| {
                        s.cookies_browser = "file".into();
                        s.cookies_file = p;
                    }) {
                        let c2 = Arc::clone(&c);
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(w) = c2.window_weak.upgrade() {
                                c2.sync_settings_to_window(&w, &ns, false);
                            }
                        });
                    }
                }
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_test_cookies(move || {
            if let Some(w) = weak.upgrade() {
                w.set_cookies_testing(true);
            }
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let res = c.engine.test_cookies().await;
                let weak2 = c.window_weak.clone();
                let msg = res.message.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = weak2.upgrade() {
                        w.set_cookies_testing(false);
                        w.set_cookies_status_text(SharedString::from(&msg));
                    }
                });
                let tr = c.translator();
                c.push_toast(
                    if res.ok { "success" } else { "warning" },
                    tr.t_or("settings.browser.test_cookies", "Test Cookies"),
                    res.message,
                    false,
                    "",
                    "",
                );
            });
        });

        // LinkGrabber & Media
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_clipboard_monitor(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.clipboard_monitor = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_deep_page_scan(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.deep_page_scan = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_auto_start_direct(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.auto_start_direct = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_default_quality(move |q| {
            let mapped = match q.as_str() {
                "mp3" => "audio_mp3",
                "flac" => "audio_flac",
                other => other,
            };
            if let Ok(ns) = ctrl
                .engine
                .update_settings(|s| s.default_quality = mapped.to_string())
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        // BitTorrent
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_torrent_engine(move |e| {
            let mapped = match e.as_str() {
                "librqbit" | "libtorrent" => "native",
                "aria2" => "aria2c",
                other => other,
            };
            if let Ok(ns) = ctrl
                .engine
                .update_settings(|s| s.torrent_engine = mapped.to_string())
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
                ctrl.refresh_torrent_status(&w);
            }
        });

        let ctrl = Arc::clone(self);
        window.on_set_torrent_upload_limit_text(move |txt| {
            let trimmed = txt.trim();
            let val = if trimmed.is_empty() {
                Some(0u64)
            } else {
                trimmed.parse::<u64>().ok()
            };
            if let Some(v) = val {
                let _ = ctrl
                    .engine
                    .update_settings(|s| s.torrent_upload_limit_kbps = v);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_torrent_seed_ratio(move |r| {
            let ratio = if r.as_str() == "unlimited" {
                999.0
            } else {
                r.trim().parse::<f64>().unwrap_or(0.0).max(0.0)
            };
            if let Ok(ns) = ctrl
                .engine
                .update_settings(|s| s.torrent_seed_ratio = ratio)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        window.on_set_torrent_seed_time_text(move |txt| {
            let trimmed = txt.trim();
            let val = if trimmed.is_empty() {
                Some(0u32)
            } else {
                trimmed.parse::<u32>().ok()
            };
            if let Some(v) = val {
                let _ = ctrl
                    .engine
                    .update_settings(|s| s.torrent_seed_time_mins = v);
            }
        });

        let ctrl = Arc::clone(self);
        window.on_set_torrent_max_peers_text(move |txt| {
            if let Ok(v) = txt.trim().parse::<u32>() {
                let _ = ctrl.engine.update_settings(|s| s.torrent_max_peers = v);
            }
        });

        let ctrl = Arc::clone(self);
        window.on_set_torrent_listen_port_text(move |txt| {
            if let Ok(v) = txt.trim().parse::<u16>() {
                let _ = ctrl.engine.update_settings(|s| s.torrent_listen_port = v);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_torrent_dht(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.torrent_enable_dht = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_torrent_encryption(move |v| {
            if let Ok(ns) = ctrl
                .engine
                .update_settings(|s| s.torrent_require_encryption = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_torrent_sequential(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.torrent_sequential = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });

        // Debrid & Multi-Hoster
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_debrid_provider(move |p| {
            if let Ok(ns) = ctrl
                .engine
                .update_settings(|s| s.debrid_provider = p.to_string())
                && let Some(w) = weak.upgrade()
            {
                w.set_debrid_connected(false);
                w.set_debrid_status_text(SharedString::default());
                ctrl.sync_settings_to_window(&w, &ns, false);
                ctrl.refresh_telemetry_and_sparkline(&w);
                if ns.debrid_provider == "none" {
                    w.invoke_restore_key_focus();
                }
            }
        });

        // Do NOT overwrite window.set_settings mid-typing on Debrid API key!
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_debrid_api_key(move |k| {
            if ctrl
                .engine
                .update_settings(|s| s.debrid_api_key = k.to_string())
                .is_ok()
                && let Some(w) = weak.upgrade()
            {
                w.set_debrid_connected(false);
                ctrl.refresh_telemetry_and_sparkline(&w);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_test_debrid_key(move || {
            if let Some(w) = weak.upgrade() {
                w.set_debrid_testing(true);
            }
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let status = c.engine.test_debrid().await;
                let connected = status.ok;
                let msg = if status.ok {
                    if !status.username.is_empty() {
                        format!("Connected as {} ({})", status.username, status.message)
                    } else {
                        status.message.clone()
                    }
                } else {
                    status.message.clone()
                };
                let weak2 = c.window_weak.clone();
                let msg2 = msg.clone();
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(w) = weak2.upgrade() {
                        w.set_debrid_testing(false);
                        w.set_debrid_connected(connected);
                        w.set_debrid_status_text(SharedString::from(&msg2));
                    }
                });
                let tr = c.translator();
                c.push_toast(
                    if connected { "success" } else { "error" },
                    if connected {
                        tr.t_or("settings.debrid.connected", "Connected")
                    } else {
                        tr.t_or("settings.debrid.title", "Debrid & Multi-Hoster")
                    },
                    msg,
                    false,
                    "",
                    "",
                );
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_set_premium_multi_chunk(move |v| {
            if let Ok(ns) = ctrl.engine.update_settings(|s| s.premium_multi_chunk = v)
                && let Some(w) = weak.upgrade()
            {
                ctrl.sync_settings_to_window(&w, &ns, false);
            }
        });
    }

    // ── Callback Wiring: 7. Overlays, Command Palette, Context Menu & Toasts ─

    fn wire_overlays_and_modals(self: &Arc<Self>, window: &AppWindow) {
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_command_query_changed(move |q| {
            if let Some(w) = weak.upgrade() {
                let s = ctrl.engine.get_settings();
                let tr = Translator::new(&s.language);
                let active_view = ctrl.state.lock().active_view.clone();
                let cmds = build_command_palette_items(q.as_str(), &s, &active_view, tr);
                w.set_command_items(ModelRc::new(VecModel::from(cmds)));
                w.set_command_selected_index(0);
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_run_command(move |cmd_id| {
            if let Some(w) = weak.upgrade() {
                ctrl.execute_command(&w, cmd_id.as_str());
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_batch_pattern_changed(move |pat| {
            if let Some(w) = weak.upgrade() {
                let tr = ctrl.translator();
                let (prev, total, hint) = preview_batch_pattern(pat.as_str(), tr);
                let prev_ss: Vec<SharedString> = prev.into_iter().map(SharedString::from).collect();
                w.set_batch_preview(ModelRc::new(VecModel::from(prev_ss)));
                w.set_batch_total_count(total as i32);
                w.set_batch_hint(SharedString::from(hint));
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_batch_send_grabber(move |pat| {
            let expanded = expand_url_pattern(pat.trim(), BATCH_PATTERN_MAX_ITEMS);
            let joined = expanded.join("\n");
            let count = ctrl.engine.grab_links_from_text(&joined, Some(false));
            if count > 0
                && let Some(w) = weak.upgrade()
            {
                w.set_batch_pattern(SharedString::default());
                ctrl.switch_view(&w, "grabber");
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_batch_download_now(move |pat| {
            let expanded = expand_url_pattern(pat.trim(), BATCH_PATTERN_MAX_ITEMS);
            let joined = expanded.join("\n");
            let count = ctrl.engine.add_direct_urls(&joined, true);
            if count > 0
                && let Some(w) = weak.upgrade()
            {
                w.set_batch_pattern(SharedString::default());
                ctrl.switch_view(&w, "downloads");
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_capture_modal_submit(move |url| {
            let trimmed = url.trim().to_string();
            let tr = ctrl.translator();
            if trimmed.is_empty() {
                if let Some(w) = weak.upgrade() {
                    w.set_capture_modal_hint(SharedString::from(tr.t_or(
                        "modal.capture.empty_url",
                        "Enter an http:// or https:// URL to open in Capture Browser.",
                    )));
                }
                return;
            }
            if let Err(e) = validate_capture_target_url(&trimmed, &trimmed) {
                if let Some(w) = weak.upgrade() {
                    w.set_capture_modal_hint(SharedString::from(e.to_string()));
                }
                return;
            }
            if let Some(w) = weak.upgrade() {
                w.set_capture_modal_hint(SharedString::default());
                w.set_capture_modal_url(SharedString::default());
                w.set_active_modal(SharedString::from("none"));
                w.invoke_restore_key_focus();
            }
            let eng = Arc::clone(&ctrl.engine);
            ctrl.rt.spawn(async move {
                let _ = eng.open_capture_for_url(&trimmed, None, None).await;
            });
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_updater_check_again(move || {
            if let Some(w) = weak.upgrade() {
                ctrl.trigger_update_check(&w);
            }
        });

        let ctrl = Arc::clone(self);
        window.on_updater_install_item(move |name| {
            if name.as_str().eq_ignore_ascii_case("AetherDL") {
                open_external_url(RELEASES_URL);
            } else {
                ctrl.push_toast(
                    "info",
                    format!("Update {name}"),
                    format!("Install or update {name} using your system package manager or GitHub Releases."),
                    false,
                    "",
                    "",
                );
                open_external_url(RELEASES_URL);
            }
        });

        window.on_updater_open_releases(move || {
            open_external_url(RELEASES_URL);
        });

        let ctrl = Arc::clone(self);
        window.on_pw_modal_submit(move |id, pw, save_to_list| {
            let id_str = id.to_string();
            let pw_str = pw.to_string();
            let c = Arc::clone(&ctrl);
            ctrl.rt.spawn(async move {
                let outcome = c
                    .engine
                    .set_archive_password(&id_str, &pw_str, save_to_list)
                    .await;
                if outcome.settings_updated {
                    let ns = c.engine.get_settings();
                    let c2 = Arc::clone(&c);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(w) = c2.window_weak.upgrade() {
                            c2.sync_settings_to_window(&w, &ns, false);
                        }
                    });
                }
                if let Some(err) = outcome.error {
                    c.push_toast("error", "Archive Password Error", err, false, "", "");
                } else if outcome.extracting {
                    c.push_toast(
                        "info",
                        "Extracting Archive",
                        "Password applied — extraction started.",
                        false,
                        "",
                        "",
                    );
                } else {
                    c.push_toast(
                        "success",
                        "Password Saved",
                        "Password will be used automatically when extraction begins.",
                        false,
                        "",
                        "",
                    );
                }
            });
        });

        let ctrl = Arc::clone(self);
        window.on_pw_modal_pause(move |id| {
            ctrl.engine.pause_download(id.as_str());
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_about_open_legal(move |doc| {
            let tr = ctrl.translator();
            let (doc_name, title) = match doc.as_str() {
                "notice" => (
                    "NOTICE",
                    tr.t_or(
                        "legal.notice_title",
                        "Legal Notice & Additional Terms (GPL-3.0 §7)",
                    ),
                ),
                _ => (
                    "LICENSE",
                    tr.t_or("legal.gpl_title", "GNU General Public License v3.0"),
                ),
            };
            let text = ctrl
                .engine
                .get_legal_doc(doc_name)
                .unwrap_or_else(|e| format!("Unable to load {doc_name}: {e}"));
            if let Some(w) = weak.upgrade() {
                w.set_legal_doc_title(SharedString::from(title));
                w.set_legal_doc_text(SharedString::from(text));
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_context_menu_action(move |action| {
            let target = ctrl.state.lock().ctx_target.clone();
            if let (Some(tgt), Some(w)) = (target, weak.upgrade()) {
                ctrl.handle_context_menu_action(&w, tgt, action.as_str());
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_toast_clicked(move |id| {
            let route_opt = {
                let mut st = ctrl.state.lock();
                let found = st
                    .toasts
                    .iter()
                    .find(|t| t.id == id.as_str())
                    .map(|t| t.action_route.clone());
                st.toasts.retain(|t| t.id != id.as_str());
                found
            };
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_toasts(&w);
                if let Some(route) = route_opt {
                    if route == "grabber" || route == "downloads" || route == "quotas" || route == "settings" {
                        ctrl.switch_view(&w, &route);
                    } else if route == "reveal_capture" {
                        let eng = Arc::clone(&ctrl.engine);
                        ctrl.rt.spawn(async move {
                            eng.capture_reveal_browser().await;
                        });
                    } else if let Some(dl_id) = route.strip_prefix("archive_pw:") {
                        w.invoke_open_archive_password_modal(SharedString::from(dl_id));
                    }
                }
            }
        });

        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_toast_dismissed(move |id| {
            ctrl.state.lock().toasts.retain(|t| t.id != id.as_str());
            if let Some(w) = weak.upgrade() {
                ctrl.refresh_toasts(&w);
            }
        });
    }

    fn execute_command(self: &Arc<Self>, window: &AppWindow, cmd_id: &str) {
        match cmd_id {
            // Navigation
            "nav.downloads" => self.switch_view(window, "downloads"),
            "nav.grabber" => self.switch_view(window, "grabber"),
            "nav.history" => self.switch_view(window, "history"),
            "nav.quotas" => self.switch_view(window, "quotas"),
            "nav.settings" => self.switch_view(window, "settings"),

            // Transfers
            "tx.paste_grab" => self.perform_paste_and_grab(),
            "tx.add_links" => {
                if self.state.lock().active_view != "downloads"
                    && self.state.lock().active_view != "grabber"
                {
                    self.switch_view(window, "downloads");
                }
                window.invoke_focus_omnibar();
            }
            "tx.import" => self.perform_import_dialog(),
            "tx.batch" => self.open_modal_by_name(window, "batch"),
            "tx.start_all" => window.invoke_start_all(),
            "tx.pause_all" => window.invoke_pause_all(),
            "tx.clear_done" => {
                let inspected_computing = {
                    let mut st = self.state.lock();
                    st.invalidate_all_sha_jobs();
                    st.is_inspected_sha_computing()
                };
                let _ = self.engine.clear_completed();
                window.set_inspector_sha_computing(inspected_computing);
            }
            "tx.open_dir" => window.invoke_open_download_dir(),

            // Proxies & Capture
            "proxy.mode.auto_rotate" => {
                window.invoke_set_proxy_mode(SharedString::from("auto_rotate"));
            }
            "proxy.mode.always_proxy" => {
                window.invoke_set_proxy_mode(SharedString::from("always_proxy"));
            }
            "proxy.mode.off" => {
                window.invoke_set_proxy_mode(SharedString::from("off"));
            }
            "proxy.configure" => {
                window.set_settings_category(SharedString::from("network"));
                self.state.lock().settings_cat = "network".into();
                self.switch_view(window, "settings");
            }
            "proxy.scan_local" => window.invoke_scan_local_proxies(),
            "proxy.test_all" => window.invoke_test_all_proxies(),
            "cap.open" => self.open_modal_by_name(window, "capture"),

            // Interface & Tools
            "ui.toggle_theme" => window.invoke_toggle_theme(),
            "ui.toggle_clipboard" => {
                let cur = self.engine.get_settings().clipboard_monitor;
                window.invoke_set_clipboard_monitor(!cur);
            }
            "ui.toggle_speed_graph" => {
                let cur = self.engine.get_settings().show_speed_graph;
                window.invoke_set_show_speed_graph(!cur);
            }
            "ui.engines" => self.open_modal_by_name(window, "engines"),
            "ui.updater" => self.open_modal_by_name(window, "updater"),
            "ui.shortcuts" => self.open_modal_by_name(window, "shortcuts"),

            // Language (Auto + all 12 supported locales)
            other if other.starts_with("lang.") => {
                if let Some(code) = other.strip_prefix("lang.") {
                    self.apply_language_change(window, code);
                }
            }
            _ => {}
        }
    }

    fn handle_context_menu_action(
        self: &Arc<Self>,
        window: &AppWindow,
        target: CtxTarget,
        action: &str,
    ) {
        match target {
            CtxTarget::Download { id, is_history } => {
                let sid = SharedString::from(&id);
                match action {
                    "pause" => window.invoke_pause_download(sid),
                    "resume" => window.invoke_resume_download(sid),
                    "retry" => window.invoke_retry_download(sid),
                    "stop_seeding" => window.invoke_stop_seeding(sid),
                    "move_top" => window.invoke_move_download_to_top(sid),
                    "force_start" => window.invoke_force_start_download(sid),
                    "open_file" => window.invoke_open_download_file(sid),
                    "open_extracted" => window.invoke_open_download_extracted(sid),
                    "open_folder" => window.invoke_open_download_folder(sid),
                    "verify" => window.invoke_verify_download_in_app(sid),
                    "archive_password" => window.invoke_open_archive_password_modal(sid),
                    "inspect" => {
                        let is_computing = {
                            let mut st = self.state.lock();
                            let computing = st.is_sha_computing(&id);
                            st.inspected_id = Some(id);
                            st.expected_sha256.clear();
                            st.disarm(ConfirmKey::InspectorDelete);
                            computing
                        };
                        window.set_inspector_expected_sha256(SharedString::default());
                        window.set_inspector_sha_verify_state(SharedString::default());
                        window.set_inspector_sha_computing(is_computing);
                        window.set_inspector_delete_armed(false);
                        window.set_inspector_open(true);
                        self.refresh_downloads_and_history(window);
                    }
                    "copy_url" => window.invoke_copy_download_url(sid),
                    "copy_path" => window.invoke_copy_download_path(sid),
                    "redownload" => window.invoke_redownload_item(sid),
                    "remove" => {
                        if is_history {
                            window.invoke_remove_history_item(sid);
                        } else {
                            window.invoke_cancel_download(sid, false);
                        }
                    }
                    _ => {}
                }
            }
            CtxTarget::Stage => match action {
                "stage_paste_grab" => self.perform_paste_and_grab(),
                "stage_paste_instant" => self.perform_paste_and_download_now(),
                "stage_batch" => self.open_modal_by_name(window, "batch"),
                "stage_import" => self.perform_import_dialog(),
                _ => {}
            },
            CtxTarget::GrabberItem(id) => {
                let sid = SharedString::from(&id);
                match action {
                    "grab_toggle_select" => {
                        let cur = self
                            .state
                            .lock()
                            .last_grabber
                            .items
                            .iter()
                            .find(|g| g.id == id)
                            .map(|g| g.selected)
                            .unwrap_or(false);
                        window.invoke_grabber_toggle_item_select(sid, !cur);
                    }
                    "grab_start" => window.invoke_grabber_start_item(sid),
                    "grab_set_folder" => window.invoke_grabber_set_item_folder(sid),
                    "grab_retry" => window.invoke_grabber_retry_item(sid),
                    "grab_verify" => window.invoke_grabber_verify_in_app(sid),
                    "grab_open_browser" => window.invoke_grabber_open_in_browser(sid),
                    "grab_copy_url" => {
                        let url_opt = self
                            .state
                            .lock()
                            .last_grabber
                            .items
                            .iter()
                            .find(|g| g.id == id)
                            .map(|g| g.url.clone());
                        if let Some(url) = url_opt {
                            let tr = self.translator();
                            self.copy_to_clipboard(
                                url,
                                tr.t_or("toast.url_copied", "URL copied to clipboard"),
                            );
                        }
                    }
                    "grab_remove" => window.invoke_grabber_remove_item(sid),
                    _ => {}
                }
            }
            CtxTarget::GrabberPackage(pkg) => {
                let spkg = SharedString::from(&pkg);
                match action {
                    "pkg_start" => window.invoke_grabber_start_package(spkg),
                    "pkg_set_folder" => window.invoke_grabber_set_package_folder(spkg),
                    "pkg_select_all" => window.invoke_grabber_toggle_package_select(spkg, true),
                    "pkg_deselect_all" => window.invoke_grabber_toggle_package_select(spkg, false),
                    "pkg_remove" => window.invoke_grabber_remove_package(spkg),
                    _ => {}
                }
            }
        }
    }
}

fn enqueue_toast(toasts: &mut Vec<UiToast>, toast: UiToast) -> bool {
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

    // Enforce max 4 ephemeral toasts while preserving persistent ones.
    let mut ephem_count = toasts.iter().filter(|t| !t.persistent).count();
    while ephem_count > MAX_EPHEMERAL_TOASTS {
        if let Some(drop_idx) = toasts.iter().position(|t| !t.persistent) {
            toasts.remove(drop_idx);
            ephem_count -= 1;
        } else {
            break;
        }
    }

    // Enforce overall active toast cap (max 6) so repeated persistent warnings cannot flood.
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
fn format_torrent_engine_status(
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

    let format_ready = |eng: &EngineStatusRow| {
        let ver = if eng.version.is_empty() {
            "built-in"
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

fn f32_eq(a: f32, b: f32) -> bool {
    a == b || (a.is_nan() && b.is_nan())
}

fn model_strings_eq(a: &ModelRc<SharedString>, b: &ModelRc<SharedString>) -> bool {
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

fn chunk_bar_eq(a: &ChunkBarData, b: &ChunkBarData) -> bool {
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

fn model_chunks_eq(a: &ModelRc<ChunkBarData>, b: &ModelRc<ChunkBarData>) -> bool {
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

fn download_row_eq(a: &DownloadRow, b: &DownloadRow) -> bool {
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
        && *confirm_cancel == b.confirm_cancel
        && model_chunks_eq(chunks, &b.chunks)
}

fn quota_row_eq(a: &QuotaRow, b: &QuotaRow) -> bool {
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

fn grabbed_row_eq(a: &GrabbedRow, b: &GrabbedRow) -> bool {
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
/// Preserves surviving widget instances (animations, hover/click states, inline inputs, text
/// selection) across periodic updates.
///
/// Returns `true` when the index-by-index reorder fallback ran (surviving items may have
/// swapped widget slots), or `false` when in-place diff/remove/insert preserved item slots.
fn sync_rows_in_place<T, K, FKey, FEq, FPrep>(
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
        // Check whether surviving existing rows remain in strictly increasing order in `new_rows`.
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
            // 1. Remove deleted rows from back to front so earlier indices stay valid.
            for i in (0..model.row_count()).rev() {
                let keep = model
                    .row_data(i)
                    .is_some_and(|r| new_index_by_key.contains_key(&key_of(&r)));
                if !keep {
                    model.remove(i);
                }
            }

            // 2. Walk `new_rows`, updating only changed rows and inserting newly added rows.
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

    // Fallback (e.g. after sort reorder): update index-by-index in place.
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

/// Update the persistent `VecModel<GrabbedRow>` in place without replacing the `ModelRc`,
/// keeping unchanged `StagedItemCard` instances (active inline renames & open dropdowns) intact.
fn sync_grabbed_rows_in_place(model: &VecModel<GrabbedRow>, new_rows: Vec<GrabbedRow>) -> bool {
    sync_rows_in_place(
        model,
        new_rows,
        |r| (r.id.clone(), r.is_pkg_header),
        grabbed_row_eq,
        |_, _| {},
    )
}

/// Update a persistent `VecModel<DownloadRow>` (Downloads or History) in place without
/// replacing the `ModelRc`, keeping progress bar animations, hover/click states, and error
/// text selection intact across 500ms updates.
fn sync_download_rows_in_place(model: &VecModel<DownloadRow>, new_rows: Vec<DownloadRow>) -> bool {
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

/// Update the persistent `VecModel<QuotaRow>` in place without replacing the `ModelRc`,
/// preserving card identities and hover/click states across 500ms updates.
fn sync_quota_rows_in_place(model: &VecModel<QuotaRow>, new_rows: Vec<QuotaRow>) -> bool {
    sync_rows_in_place(
        model,
        new_rows,
        |r| r.host.clone(),
        quota_row_eq,
        |_, _| {},
    )
}

fn compute_sha_verify_state(actual: &str, expected: &str) -> &'static str {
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
struct Sha256JobSnapshot {
    completed_at: Option<f64>,
    save_dir: String,
    filename: String,
}

impl Sha256JobSnapshot {
    fn from_item(item: &DownloadItem) -> Self {
        Self {
            completed_at: item.completed_at,
            save_dir: item.save_dir.clone(),
            filename: item.filename.clone(),
        }
    }

    fn matches_completed(&self, item: &DownloadItem) -> bool {
        item.status == DownloadStatus::Completed
            && item.completed_at == self.completed_at
            && item.save_dir == self.save_dir
            && item.filename == self.filename
    }
}

/// Decide UI updates when `compute_sha256` finishes for an item:
/// returns `(new_verify_state, show_error_toast)`.
fn resolve_sha256_completion_ui(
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
            (Some(compute_sha_verify_state(digest, expected_sha256)), false)
        } else {
            (None, false)
        }
    } else {
        (None, true)
    }
}

/// Resolve Archive Password modal display & action state strictly from the engine's live
/// status, falling back to `is_completed_hint` ONLY when `live_status` is `None`.
///
/// Returns `(effective_completed, is_extracting, can_pause)`:
/// - Live `DownloadStatus` always takes precedence over a potentially stale `is_completed_hint`
///   so re-downloaded, extracting, paused, or failed items never render stale "completed" actions.
/// - `can_pause` is `true` only for pauseable statuses (`Queued | Downloading | Seeding`),
///   preventing dead "Pause Download" buttons for `Extracting`, `Paused`, `Failed`, or `Completed`.
fn resolve_pw_modal_state(
    live_status: Option<DownloadStatus>,
    is_completed_hint: bool,
) -> (bool, bool, bool) {
    match live_status {
        Some(DownloadStatus::Completed) => (true, false, false),
        Some(DownloadStatus::Extracting) => (false, true, false),
        Some(
            DownloadStatus::Queued | DownloadStatus::Downloading | DownloadStatus::Seeding,
        ) => (false, false, true),
        Some(DownloadStatus::Paused | DownloadStatus::Failed) => (false, false, false),
        None => (is_completed_hint, false, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_toast(id: &str, kind: &str, title: &str, msg: &str, persistent: bool) -> UiToast {
        UiToast {
            id: id.into(),
            kind: kind.into(),
            title: title.into(),
            message: msg.into(),
            persistent,
            action_hint: String::new(),
            action_route: String::new(),
        }
    }

    fn mk_grabbed(id: &str, filename: &str, formats: &[&str]) -> GrabbedRow {
        let fmts: Vec<SharedString> = formats.iter().map(|s| SharedString::from(*s)).collect();
        GrabbedRow {
            id: SharedString::from(id),
            url: SharedString::from(format!("https://example.com/{filename}")),
            filename: SharedString::from(filename),
            package_name: SharedString::from("Pkg"),
            size_text: SharedString::from("10 MB"),
            engine: SharedString::from("http"),
            category: SharedString::from("archive"),
            status: SharedString::from("ready"),
            error: SharedString::default(),
            selected: true,
            is_pkg_header: false,
            pkg_collapsed: false,
            pkg_count: 1,
            pkg_selected_count: 1,
            pkg_size_text: SharedString::default(),
            pkg_summary_text: SharedString::default(),
            speed_tier: SharedString::default(),
            route_label: SharedString::default(),
            is_live: false,
            live_from_start: false,
            meta_text: SharedString::default(),
            custom_dir: SharedString::default(),
            can_open_browser: false,
            formats: ModelRc::new(VecModel::from(fmts)),
            selected_format: SharedString::from("best"),
            containers: ModelRc::default(),
            selected_container: SharedString::default(),
            codecs: ModelRc::default(),
            selected_codec: SharedString::default(),
            has_media_options: !formats.is_empty(),
        }
    }

    #[test]
    fn persistent_toasts_deduplicate_by_kind_and_message() {
        let mut toasts = Vec::new();
        assert!(enqueue_toast(
            &mut toasts,
            mk_toast("1", "warning", "Archive Locked", "file.rar needs password", true)
        ));
        assert!(!enqueue_toast(
            &mut toasts,
            mk_toast("2", "warning", "Archive Locked (Updated)", "file.rar needs password", true)
        ));
        assert_eq!(toasts.len(), 1);
        assert_eq!(toasts[0].id, "1");
        assert_eq!(toasts[0].title, "Archive Locked (Updated)");

        // Different kind with same message is kept separately
        assert!(enqueue_toast(
            &mut toasts,
            mk_toast("3", "error", "Error", "file.rar needs password", true)
        ));
        assert_eq!(toasts.len(), 2);
    }

    #[test]
    fn toast_queue_caps_ephemeral_and_total_active_toasts() {
        let mut toasts = Vec::new();
        for i in 0..8 {
            enqueue_toast(
                &mut toasts,
                mk_toast(&format!("e{i}"), "info", "Info", &format!("ephem {i}"), false),
            );
        }
        assert_eq!(toasts.len(), MAX_EPHEMERAL_TOASTS);
        assert_eq!(toasts[0].id, "e4");
        assert_eq!(toasts[3].id, "e7");

        // Adding 4 persistent toasts evicts older ephemerals first and enforces MAX_ACTIVE_TOASTS
        for i in 0..4 {
            enqueue_toast(
                &mut toasts,
                mk_toast(&format!("p{i}"), "warning", "Warn", &format!("persist {i}"), true),
            );
        }
        assert_eq!(toasts.len(), MAX_ACTIVE_TOASTS);
        assert_eq!(toasts.iter().filter(|t| t.persistent).count(), 4);
        assert_eq!(toasts.iter().filter(|t| !t.persistent).count(), 2);

        // Flooding persistent toasts still caps total active toasts at MAX_ACTIVE_TOASTS
        for i in 4..10 {
            enqueue_toast(
                &mut toasts,
                mk_toast(&format!("p{i}"), "warning", "Warn", &format!("persist {i}"), true),
            );
        }
        assert_eq!(toasts.len(), MAX_ACTIVE_TOASTS);
        assert_eq!(toasts[0].id, "p4");
        assert_eq!(toasts[MAX_ACTIVE_TOASTS - 1].id, "p9");
    }

    #[test]
    fn grabbed_row_eq_compares_nested_model_contents_by_value() {
        let a = mk_grabbed("g1", "video.mkv", &["2160p", "1080p", "720p"]);
        let b = mk_grabbed("g1", "video.mkv", &["2160p", "1080p", "720p"]);
        let c = mk_grabbed("g1", "video.mkv", &["1080p", "720p"]);
        assert!(grabbed_row_eq(&a, &b));
        assert!(!grabbed_row_eq(&a, &c));
    }

    #[test]
    fn sync_grabbed_rows_in_place_handles_update_remove_insert_and_reorder() {
        let model = VecModel::from(vec![
            mk_grabbed("g1", "one.zip", &[]),
            mk_grabbed("g2", "two.mkv", &["1080p", "720p"]),
            mk_grabbed("g3", "three.iso", &[]),
        ]);

        // 1. Update middle item only
        let mut g2_mod = mk_grabbed("g2", "two.mkv", &["1080p", "720p"]);
        g2_mod.selected = false;
        assert!(!sync_grabbed_rows_in_place(
            &model,
            vec![
                mk_grabbed("g1", "one.zip", &[]),
                g2_mod,
                mk_grabbed("g3", "three.iso", &[]),
            ],
        ));
        assert_eq!(model.row_count(), 3);
        assert!(model.row_data(0).unwrap().selected);
        assert!(!model.row_data(1).unwrap().selected);
        assert!(model.row_data(2).unwrap().selected);

        // 2. Remove first item & append new item
        assert!(!sync_grabbed_rows_in_place(
            &model,
            vec![
                mk_grabbed("g2", "two.mkv", &["1080p", "720p"]),
                mk_grabbed("g3", "three.iso", &[]),
                mk_grabbed("g4", "four.tar.gz", &[]),
            ],
        ));
        assert_eq!(model.row_count(), 3);
        assert_eq!(model.row_data(0).unwrap().id.as_str(), "g2");
        assert_eq!(model.row_data(2).unwrap().id.as_str(), "g4");

        // 3. Reorder (e.g. Fastest First) + shrink
        assert!(sync_grabbed_rows_in_place(
            &model,
            vec![
                mk_grabbed("g4", "four.tar.gz", &[]),
                mk_grabbed("g2", "two.mkv", &["1080p", "720p"]),
            ],
        ));
        assert_eq!(model.row_count(), 2);
        assert_eq!(model.row_data(0).unwrap().id.as_str(), "g4");
        assert_eq!(model.row_data(1).unwrap().id.as_str(), "g2");
    }

    #[test]
    fn sha_verify_state_handles_case_whitespace_and_empty() {
        assert_eq!(compute_sha_verify_state("", "abc"), "");
        assert_eq!(compute_sha_verify_state("abc", ""), "");
        assert_eq!(compute_sha_verify_state("ABCDEF", "  abcdef \n"), "match");
        assert_eq!(compute_sha_verify_state("abcdef", "123456"), "mismatch");
    }

    fn sample_torrent_engines() -> Vec<EngineStatusRow> {
        vec![
            EngineStatusRow {
                id: "native".into(),
                name: "Native BitTorrent (librqbit)".into(),
                role: "Built-in".into(),
                available: true,
                version: "librqbit 8.1.1".into(),
                install_hint: "Built-in (always ready)".into(),
            },
            EngineStatusRow {
                id: "qbittorrent".into(),
                name: "qBittorrent (libtorrent-rasterbar)".into(),
                role: "Headless daemon".into(),
                available: false,
                version: "Not installed".into(),
                install_hint: "sudo pacman -S qbittorrent-nox".into(),
            },
            EngineStatusRow {
                id: "transmission".into(),
                name: "Transmission Daemon".into(),
                role: "JSON-RPC daemon".into(),
                available: true,
                version: "4.0.6".into(),
                install_hint: "sudo apt install transmission-daemon".into(),
            },
            EngineStatusRow {
                id: "rtorrent".into(),
                name: "rTorrent (libtorrent-rakshasa)".into(),
                role: "SCGI daemon".into(),
                available: false,
                version: "Not installed".into(),
                install_hint: "sudo apt install rtorrent".into(),
            },
            EngineStatusRow {
                id: "aria2c".into(),
                name: "aria2c RPC".into(),
                role: "aria2c JSON-RPC".into(),
                available: true,
                version: "1.37.0".into(),
                install_hint: "sudo apt install aria2".into(),
            },
        ]
    }

    #[test]
    fn format_torrent_engine_status_matches_selected_and_only_falls_back_in_auto() {
        let tr = Translator::new("en");
        let engines = sample_torrent_engines();

        // 1. "auto" selects first available engine (native) and counts all available engines (3)
        let (badge, sub, ok) = format_torrent_engine_status("auto", &engines, tr);
        assert!(ok);
        assert_eq!(badge, "Native BitTorrent (librqbit) ready");
        assert!(sub.contains("Native BitTorrent (librqbit)"));
        assert!(sub.contains("3 engine(s) installed"));

        // 2. Specific unavailable engine MUST NOT fall back to native!
        let (badge, sub, ok) = format_torrent_engine_status("qbittorrent", &engines, tr);
        assert!(!ok);
        assert_eq!(badge, "Engine missing");
        assert!(sub.contains("qBittorrent"));
        assert!(sub.contains("Not installed"));
        assert!(sub.contains("qbittorrent-nox"));
        assert!(!sub.contains("librqbit"));

        // 3. Specific unavailable rtorrent also reports missing cleanly
        let (badge, sub, ok) = format_torrent_engine_status("rtorrent", &engines, tr);
        assert!(!ok);
        assert_eq!(badge, "Engine missing");
        assert!(sub.contains("rTorrent"));

        // 4. Specific available engine ("transmission") reports ready with its own version
        let (badge, sub, ok) = format_torrent_engine_status("transmission", &engines, tr);
        assert!(ok);
        assert_eq!(badge, "Transmission Daemon ready");
        assert!(sub.contains("4.0.6"));

        // 5. Legacy/alias IDs ("aria2" -> "aria2c", "librqbit" -> "native") match cleanly
        let (badge, sub, ok) = format_torrent_engine_status("aria2", &engines, tr);
        assert!(ok);
        assert_eq!(badge, "aria2c RPC ready");
        assert!(sub.contains("1.37.0"));

        let (badge, _, ok) = format_torrent_engine_status("librqbit", &engines, tr);
        assert!(ok);
        assert_eq!(badge, "Native BitTorrent (librqbit) ready");

        // 6. Auto when NO engines are available returns missing
        let none_avail: Vec<EngineStatusRow> = engines
            .iter()
            .cloned()
            .map(|mut e| {
                e.available = false;
                e
            })
            .collect();
        let (badge, sub, ok) = format_torrent_engine_status("auto", &none_avail, tr);
        assert!(!ok);
        assert_eq!(badge, "Engine missing");
        assert!(sub.contains("No BitTorrent engine found"));

        // 7. Unknown engine name reports unavailable
        let (badge, sub, ok) = format_torrent_engine_status("deluge", &engines, tr);
        assert!(!ok);
        assert_eq!(badge, "Engine missing");
        assert!(sub.contains("deluge"));

        // 8. German localization works for both ready and missing states
        let tr_de = Translator::new("de");
        let (badge_de, _, ok_de) = format_torrent_engine_status("qbittorrent", &engines, tr_de);
        assert!(!ok_de);
        assert_eq!(badge_de, "Keine Engine");
    }

    fn mk_download_row(id: &str, progress: f32, chunks: Vec<ChunkBarData>) -> DownloadRow {
        DownloadRow {
            id: SharedString::from(id),
            filename: SharedString::from(format!("{id}.iso")),
            package_name: SharedString::from("Pkg"),
            url: SharedString::from(format!("https://example.com/{id}.iso")),
            save_dir: SharedString::from("/tmp"),
            dest_path: SharedString::from(format!("/tmp/{id}.iso")),
            engine: SharedString::from("http"),
            engine_label: SharedString::from("Multi-Chunk HTTP"),
            quality_label: SharedString::default(),
            category: SharedString::from("software"),
            status: SharedString::from("downloading"),
            status_label: SharedString::from("Downloading"),
            total_text: SharedString::from("1.0 GB"),
            downloaded_text: SharedString::from("500 MB"),
            size_summary: SharedString::from("500 MB / 1.0 GB"),
            speed_text: SharedString::from("40.0 MB/s"),
            eta_text: SharedString::from("ETA 12s"),
            progress,
            percent_text: SharedString::from(format!("{}%", (progress * 100.0) as i32)),
            error: SharedString::default(),
            route_label: SharedString::default(),
            is_live: false,
            password_protected: false,
            has_extracted_dir: false,
            extracted_dir: SharedString::default(),
            can_verify: false,
            quota_countdown_text: SharedString::default(),
            active_chunks: chunks.len() as i32,
            bitrate_text: SharedString::default(),
            torrent_meta: SharedString::default(),
            sha256: SharedString::default(),
            media_profile: SharedString::default(),
            completed_at_text: SharedString::default(),
            chunks: ModelRc::new(VecModel::from(chunks)),
            is_selected: false,
            confirm_cancel: false,
        }
    }

    fn mk_chunk(id: i32, fill_ratio: f32, percent: i32) -> ChunkBarData {
        ChunkBarData {
            id,
            start_ratio: id as f32 * 0.5,
            width_ratio: 0.5,
            fill_ratio,
            percent,
        }
    }

    fn mk_quota_row(host: &str, percent_used: f32, is_cooling: bool, badge: &str) -> QuotaRow {
        QuotaRow {
            host: SharedString::from(host),
            label: SharedString::from(host),
            used_text: SharedString::from("1.0 GB"),
            limit_text: SharedString::from("5.0 GB"),
            window_text: SharedString::from("6h"),
            percent_used,
            is_global_cap: false,
            is_cooling,
            status_badge: SharedString::from(badge),
            direct_badge: SharedString::from("Direct: Ready"),
            proxy_badge: SharedString::from("2 proxies ready"),
            reason: SharedString::default(),
            note: SharedString::default(),
            tracked_text: SharedString::from("Tracked: 1.0 GB"),
        }
    }

    #[test]
    fn download_row_eq_compares_fields_floats_and_chunks_by_value() {
        let a = mk_download_row("d1", 0.5, vec![mk_chunk(0, 0.5, 50), mk_chunk(1, 0.25, 25)]);
        let b = mk_download_row("d1", 0.5, vec![mk_chunk(0, 0.5, 50), mk_chunk(1, 0.25, 25)]);
        assert!(download_row_eq(&a, &b));

        // Different chunk fill_ratio -> unequal
        let c = mk_download_row("d1", 0.5, vec![mk_chunk(0, 0.55, 55), mk_chunk(1, 0.25, 25)]);
        assert!(!download_row_eq(&a, &c));

        // Different chunk count -> unequal
        let d = mk_download_row("d1", 0.5, vec![mk_chunk(0, 0.5, 50)]);
        assert!(!download_row_eq(&a, &d));

        // Different progress -> unequal
        let e = mk_download_row("d1", 0.6, vec![mk_chunk(0, 0.5, 50), mk_chunk(1, 0.25, 25)]);
        assert!(!download_row_eq(&a, &e));

        // Different selection / confirm_cancel flag -> unequal
        let mut f = b.clone();
        f.is_selected = true;
        assert!(!download_row_eq(&a, &f));

        // NaN progress compares equal to NaN so updates don't churn
        let nan_a = mk_download_row("d1", f32::NAN, vec![]);
        let nan_b = mk_download_row("d1", f32::NAN, vec![]);
        assert!(download_row_eq(&nan_a, &nan_b));
    }

    #[test]
    fn sync_download_rows_in_place_updates_inserts_removes_reorders_and_preserves_unchanged() {
        // Attach a tracked VecModel for chunks on row 0 so we can verify unchanged rows
        // (and unchanged chunk sub-models) are preserved without replacement.
        let tracked_chunks = Rc::new(VecModel::from(vec![mk_chunk(0, 0.4, 40)]));
        let mut d1_init = mk_download_row("d1", 0.4, vec![]);
        d1_init.chunks = ModelRc::from(tracked_chunks.clone());
        d1_init.active_chunks = 1;

        let model = VecModel::from(vec![
            d1_init,
            mk_download_row("d2", 0.2, vec![mk_chunk(0, 0.2, 20)]),
            mk_download_row("d3", 1.0, vec![]),
        ]);

        // 1. Update ONLY d2 progress; d1 is value-equal (with a fresh chunks ModelRc) -> d1 untouched!
        let mut d1_same = mk_download_row("d1", 0.4, vec![mk_chunk(0, 0.4, 40)]);
        d1_same.active_chunks = 1;
        assert!(!sync_download_rows_in_place(
            &model,
            vec![
                d1_same,
                mk_download_row("d2", 0.35, vec![mk_chunk(0, 0.35, 35)]),
                mk_download_row("d3", 1.0, vec![]),
            ],
        ));
        assert_eq!(model.row_count(), 3);
        assert!((model.row_data(1).unwrap().progress - 0.35).abs() < 1e-6);
        assert_eq!(model.row_data(1).unwrap().chunks.row_data(0).unwrap().percent, 35);

        // Mutating tracked_chunks proves row 0 kept its exact original ModelRc (was not replaced).
        tracked_chunks.set_row_data(0, mk_chunk(0, 0.41, 41));
        assert_eq!(model.row_data(0).unwrap().chunks.row_data(0).unwrap().percent, 41);
        tracked_chunks.set_row_data(0, mk_chunk(0, 0.4, 40));

        // 2. Updating a non-chunk field on d1 still preserves tracked_chunks ModelRc identity!
        let mut d1_speed_only = mk_download_row("d1", 0.4, vec![mk_chunk(0, 0.4, 40)]);
        d1_speed_only.active_chunks = 1;
        d1_speed_only.speed_text = SharedString::from("55.0 MB/s");
        assert!(!sync_download_rows_in_place(
            &model,
            vec![
                d1_speed_only,
                mk_download_row("d2", 0.35, vec![mk_chunk(0, 0.35, 35)]),
                mk_download_row("d3", 1.0, vec![]),
            ],
        ));
        assert_eq!(model.row_data(0).unwrap().speed_text.as_str(), "55.0 MB/s");
        tracked_chunks.set_row_data(0, mk_chunk(0, 0.42, 42));
        assert_eq!(model.row_data(0).unwrap().chunks.row_data(0).unwrap().percent, 42);

        // 3. Remove d1, insert d0 at front and d4 at end
        assert!(!sync_download_rows_in_place(
            &model,
            vec![
                mk_download_row("d0", 0.1, vec![]),
                mk_download_row("d2", 0.5, vec![mk_chunk(0, 0.5, 50)]),
                mk_download_row("d3", 1.0, vec![]),
                mk_download_row("d4", 0.0, vec![]),
            ],
        ));
        assert_eq!(model.row_count(), 4);
        assert_eq!(model.row_data(0).unwrap().id.as_str(), "d0");
        assert_eq!(model.row_data(1).unwrap().id.as_str(), "d2");
        assert_eq!(model.row_data(2).unwrap().id.as_str(), "d3");
        assert_eq!(model.row_data(3).unwrap().id.as_str(), "d4");

        // 4. Reorder (e.g. sort switch) + shrink
        assert!(sync_download_rows_in_place(
            &model,
            vec![
                mk_download_row("d3", 1.0, vec![]),
                mk_download_row("d0", 0.1, vec![]),
            ],
        ));
        assert_eq!(model.row_count(), 2);
        assert_eq!(model.row_data(0).unwrap().id.as_str(), "d3");
        assert_eq!(model.row_data(1).unwrap().id.as_str(), "d0");
    }

    #[test]
    fn quota_row_eq_compares_all_fields_including_floats() {
        let a = mk_quota_row("mega", 0.5, true, "Resets in 10:00");
        let b = mk_quota_row("mega", 0.5, true, "Resets in 10:00");
        assert!(quota_row_eq(&a, &b));

        let c = mk_quota_row("mega", 0.5, true, "Resets in 09:59");
        assert!(!quota_row_eq(&a, &c));

        let d = mk_quota_row("mega", 0.75, true, "Resets in 10:00");
        assert!(!quota_row_eq(&a, &d));

        let e = mk_quota_row("mega", 0.5, false, "Resets in 10:00");
        assert!(!quota_row_eq(&a, &e));

        let nan_a = mk_quota_row("mega", f32::NAN, false, "Ready");
        let nan_b = mk_quota_row("mega", f32::NAN, false, "Ready");
        assert!(quota_row_eq(&nan_a, &nan_b));
    }

    #[test]
    fn sync_quota_rows_in_place_updates_inserts_removes_and_reorders() {
        let model = VecModel::from(vec![
            mk_quota_row("mega", 1.0, true, "Resets in 10:00"),
            mk_quota_row("1fichier", 0.5, false, "Ready"),
            mk_quota_row("pixeldrain", 0.2, false, "Ready"),
        ]);

        // 1. Tick cooldown countdown on mega only
        assert!(!sync_quota_rows_in_place(
            &model,
            vec![
                mk_quota_row("mega", 1.0, true, "Resets in 09:59"),
                mk_quota_row("1fichier", 0.5, false, "Ready"),
                mk_quota_row("pixeldrain", 0.2, false, "Ready"),
            ],
        ));
        assert_eq!(model.row_count(), 3);
        assert_eq!(model.row_data(0).unwrap().status_badge.as_str(), "Resets in 09:59");

        // 2. Filter down to cooling-only hosts
        assert!(!sync_quota_rows_in_place(
            &model,
            vec![mk_quota_row("mega", 1.0, true, "Resets in 09:58")],
        ));
        assert_eq!(model.row_count(), 1);
        assert_eq!(model.row_data(0).unwrap().host.as_str(), "mega");

        // 3. Re-expand with new host inserted before mega and after mega
        assert!(!sync_quota_rows_in_place(
            &model,
            vec![
                mk_quota_row("gdrive", 0.3, false, "Ready"),
                mk_quota_row("mega", 1.0, true, "Resets in 09:57"),
                mk_quota_row("pixeldrain", 0.2, false, "Ready"),
            ],
        ));
        assert_eq!(model.row_count(), 3);
        assert_eq!(model.row_data(0).unwrap().host.as_str(), "gdrive");
        assert_eq!(model.row_data(1).unwrap().host.as_str(), "mega");
        assert_eq!(model.row_data(2).unwrap().host.as_str(), "pixeldrain");

        // 4. Reorder fallback
        assert!(sync_quota_rows_in_place(
            &model,
            vec![
                mk_quota_row("pixeldrain", 0.2, false, "Ready"),
                mk_quota_row("gdrive", 0.3, false, "Ready"),
            ],
        ));
        assert_eq!(model.row_count(), 2);
        assert_eq!(model.row_data(0).unwrap().host.as_str(), "pixeldrain");
        assert_eq!(model.row_data(1).unwrap().host.as_str(), "gdrive");
    }

    #[test]
    fn resolve_sha256_completion_ui_guards_stale_digest_and_suppresses_non_completed_toast() {
        let mut item = DownloadItem::new(
            "https://example.com/file.iso".into(),
            "file.iso".into(),
            "/tmp".into(),
        );
        item.status = DownloadStatus::Completed;
        item.completed_at = Some(1_700_000_001.0);
        item.sha256 = "abcd1234".into();
        let orig = Sha256JobSnapshot::from_item(&item);

        // Matching Completed item updates verify state (match / mismatch)
        assert_eq!(
            resolve_sha256_completion_ui(true, true, &orig, Some(&item), "ABCD1234", Some("abcd1234")),
            (Some("match"), false)
        );
        assert_eq!(
            resolve_sha256_completion_ui(true, true, &orig, Some(&item), "ffff0000", Some("abcd1234")),
            (Some("mismatch"), false)
        );
        // Not selected -> no verify update
        assert_eq!(
            resolve_sha256_completion_ui(true, false, &orig, Some(&item), "abcd1234", Some("abcd1234")),
            (None, false)
        );
        // Superseded job (`is_current_job == false`) -> no inspector update and no error toast
        assert_eq!(
            resolve_sha256_completion_ui(false, true, &orig, Some(&item), "abcd1234", Some("abcd1234")),
            (None, false)
        );
        assert_eq!(
            resolve_sha256_completion_ui(false, true, &orig, Some(&item), "abcd1234", None),
            (None, false)
        );
        // Item sha256 changed or cleared -> refuse stale verify update
        item.sha256.clear();
        assert_eq!(
            resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", Some("abcd1234")),
            (None, false)
        );
        // Fast re-download completed (`completed_at = t2 != t1`) -> suppress spurious error toast & overwrite
        item.completed_at = Some(1_700_000_099.0);
        item.sha256 = "abcd1234".into();
        assert_eq!(
            resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", None),
            (None, false)
        );
        assert_eq!(
            resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", Some("abcd1234")),
            (None, false)
        );
        // `filename` or `save_dir` changed -> suppress spurious error toast & overwrite
        item.completed_at = orig.completed_at;
        item.filename = "file_v2.iso".into();
        assert_eq!(
            resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", None),
            (None, false)
        );
        item.filename = orig.filename.clone();
        item.save_dir = "/other".into();
        assert_eq!(
            resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", None),
            (None, false)
        );
        item.save_dir = orig.save_dir.clone();

        // Item no longer Completed -> refuse stale verify update AND suppress error toast
        item.status = DownloadStatus::Downloading;
        item.sha256 = "abcd1234".into();
        assert_eq!(
            resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", Some("abcd1234")),
            (None, false)
        );
        assert_eq!(
            resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", None),
            (None, false)
        );
        // Item deleted -> suppress error toast
        assert_eq!(
            resolve_sha256_completion_ui(true, true, &orig, None, "abcd1234", None),
            (None, false)
        );
        // Genuine error while exact same Completed item is unchanged -> show error toast
        item.status = DownloadStatus::Completed;
        assert_eq!(
            resolve_sha256_completion_ui(true, true, &orig, Some(&item), "abcd1234", None),
            (None, true)
        );
    }

    #[test]
    fn ui_state_active_sha_jobs_tracks_selection_switching_dedup_and_redownload_invalidation() {
        let mut st = UiState::new(
            EngineSnapshot::default(),
            GrabberSnapshot::default(),
            Vec::new(),
            ProxySummary::default(),
        );

        // Select A and start SHA-256 job 1
        st.inspected_id = Some("item-a".into());
        assert!(!st.is_inspected_sha_computing());
        let job1 = st
            .begin_sha_job("item-a")
            .expect("first SHA job for item-a must succeed");
        assert!(st.is_sha_computing("item-a"));
        assert!(st.is_inspected_sha_computing());

        // Switching A -> B -> A preserves computing indicator for A without allowing duplicate jobs
        st.inspected_id = Some("item-b".into());
        assert!(!st.is_inspected_sha_computing());
        st.inspected_id = Some("item-a".into());
        assert!(st.is_inspected_sha_computing());
        assert!(
            st.begin_sha_job("item-a").is_none(),
            "duplicate concurrent SHA job for item-a must be rejected while active"
        );

        // Re-downloading A invalidates job 1 immediately and clears inspector computing indicator
        st.invalidate_sha_job("item-a");
        assert!(!st.is_sha_computing("item-a"));
        assert!(!st.is_inspected_sha_computing());

        // After fast re-download completes, user starts job 2 while stale job 1 is still in flight
        let job2 = st
            .begin_sha_job("item-a")
            .expect("new SHA job after redownload invalidation must succeed");
        assert_ne!(job1, job2);
        assert!(st.is_inspected_sha_computing());

        // Stale job 1 finishes first -> MUST NOT clear job 2 or inspector computing indicator
        assert!(!st.finish_sha_job("item-a", job1));
        assert!(st.is_sha_computing("item-a"));
        assert!(st.is_inspected_sha_computing());

        // Job 2 finishes -> recognized as current job and clears computing indicator
        assert!(st.finish_sha_job("item-a", job2));
        assert!(!st.is_sha_computing("item-a"));
        assert!(!st.is_inspected_sha_computing());

        // Clear completed invalidates all active SHA jobs
        let _job_b = st.begin_sha_job("item-b").unwrap();
        st.inspected_id = Some("item-b".into());
        assert!(st.is_inspected_sha_computing());
        st.invalidate_all_sha_jobs();
        assert!(!st.is_sha_computing("item-b"));
        assert!(!st.is_inspected_sha_computing());
    }

    #[test]
    fn resolve_pw_modal_state_covers_all_statuses_and_completed_hint_precedence() {
        // Completed: always effective_completed, never extracting, never pauseable
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Completed), true),
            (true, false, false)
        );
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Completed), false),
            (true, false, false)
        );

        // Live status strictly overrides stale `is_completed_hint == true`:
        // Extracting: always extracting mode, NO dead Pause button
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Extracting), true),
            (false, true, false)
        );
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Extracting), false),
            (false, true, false)
        );

        // Pauseable statuses: Queued, Downloading, Seeding (even if stale hint is true)
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Downloading), true),
            (false, false, true)
        );
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Downloading), false),
            (false, false, true)
        );
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Queued), true),
            (false, false, true)
        );
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Queued), false),
            (false, false, true)
        );
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Seeding), true),
            (false, false, true)
        );
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Seeding), false),
            (false, false, true)
        );

        // Non-pauseable stopped/failed statuses (even if stale hint is true)
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Paused), true),
            (false, false, false)
        );
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Paused), false),
            (false, false, false)
        );
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Failed), true),
            (false, false, false)
        );
        assert_eq!(
            resolve_pw_modal_state(Some(DownloadStatus::Failed), false),
            (false, false, false)
        );

        // Fallback to `is_completed_hint` ONLY when `live_status` is `None`
        assert_eq!(resolve_pw_modal_state(None, false), (false, false, false));
        assert_eq!(resolve_pw_modal_state(None, true), (true, false, false));
    }
}
