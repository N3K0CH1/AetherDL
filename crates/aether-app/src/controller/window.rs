// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Window lifecycle, frameless drag/resize, persisted geometry restore/debounce,
//! system tray integration, and OS bring-to-front handling.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use aether_core::models::AppSettings;
use slint::winit_030::WinitWindowAccessor;
use slint::{CloseRequestResponse, ComponentHandle, Image, LogicalSize, PhysicalPosition};

use super::{ACTIVE_TRAY, PendingWindowGeometry, UiController};
use crate::{AppTray, AppWindow, Theme};

const MIN_WINDOW_WIDTH: u32 = 860;
const MIN_WINDOW_HEIGHT: u32 = 580;
const MAX_WINDOW_WIDTH: u32 = 7680;
const MAX_WINDOW_HEIGHT: u32 = 4320;
const MAX_WINDOW_COORD: i32 = 16384;
const GEOMETRY_SAVE_DEBOUNCE_MS: u64 = 500;

static RESTORING_GEOMETRY: AtomicBool = AtomicBool::new(false);

struct RestoringGeometryGuard;
impl Drop for RestoringGeometryGuard {
    fn drop(&mut self) {
        RESTORING_GEOMETRY.store(false, Ordering::Release);
    }
}

pub(crate) fn is_restoring_geometry() -> bool {
    RESTORING_GEOMETRY.load(Ordering::Acquire)
}

/// Validated window geometry restored from persisted `AppSettings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestoredGeometry {
    pub width: u32,
    pub height: u32,
    pub position: Option<(i32, i32)>,
    pub maximized: bool,
}

/// Clamp and validate persisted window dimensions/position from `AppSettings`.
/// Returns `None` when no valid size (`0×0`) has been persisted yet.
pub fn clamp_restored_geometry(
    width: u32,
    height: u32,
    x: i32,
    y: i32,
    maximized: bool,
) -> Option<RestoredGeometry> {
    if width == 0 || height == 0 {
        if maximized {
            return Some(RestoredGeometry {
                width: 1280,
                height: 820,
                position: None,
                maximized: true,
            });
        }
        return None;
    }
    let w = width.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH);
    let h = height.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT);
    let position = if x != i32::MIN && y != i32::MIN {
        Some((
            x.clamp(-MAX_WINDOW_COORD, MAX_WINDOW_COORD),
            y.clamp(-MAX_WINDOW_COORD, MAX_WINDOW_COORD),
        ))
    } else {
        None
    };
    Some(RestoredGeometry {
        width: w,
        height: h,
        position,
        maximized,
    })
}

/// Physical monitor origin `(x, y)` and size `(width, height)`.
pub type MonitorRect = ((i32, i32), (u32, u32));

/// Verify that the restored window's top titlebar strip (`phys_width × 48` physical px)
/// overlaps at least one active monitor rectangle by at least `100×24` physical pixels
/// (allowing up to 24px Windows DWM top border overhang such as `-7`/`-8`, while rejecting
/// off-screen titles pushed `-25`px or further above the display).
/// Returns `true` when no valid non-zero monitor rectangles are reported (headless / Wayland).
pub fn position_visible_on_monitors(
    pos: (i32, i32),
    phys_width: u32,
    monitors: &[MonitorRect],
) -> bool {
    let valid_monitors: Vec<MonitorRect> = monitors
        .iter()
        .copied()
        .filter(|&((_, _), (mw, mh))| mw > 0 && mh > 0)
        .collect();
    if valid_monitors.is_empty() {
        return true;
    }
    let win_x0 = pos.0 as i64;
    let win_y0 = pos.1 as i64;
    let win_x1 = win_x0.saturating_add(phys_width.max(100) as i64);
    let win_y1 = win_y0.saturating_add(48);
    valid_monitors.iter().any(|&((mx, my), (mw, mh))| {
        let mon_x0 = mx as i64;
        let mon_y0 = my as i64;
        let mon_x1 = mon_x0.saturating_add(mw as i64);
        let mon_y1 = mon_y0.saturating_add(mh as i64);
        let overlap_w = (win_x1.min(mon_x1) - win_x0.max(mon_x0)).max(0);
        let overlap_h = (win_y1.min(mon_y1) - win_y0.max(mon_y0)).max(0);
        overlap_w >= 100 && overlap_h >= 24
    })
}

/// Apply persisted window geometry to `AppWindow` before entering the event loop.
/// Size is applied synchronously; when persisted coordinates are present, monitor validation,
/// `set_position()`, and (if maximized) `set_maximized(true)` run in order once the native winit
/// window is realized so the window moves onto its target monitor BEFORE maximizing.
pub fn restore_window_geometry(window: &AppWindow, settings: &AppSettings) {
    let Some(geom) = clamp_restored_geometry(
        settings.window_width,
        settings.window_height,
        settings.window_x,
        settings.window_y,
        settings.window_maximized,
    ) else {
        return;
    };

    window
        .window()
        .set_size(LogicalSize::new(geom.width as f32, geom.height as f32));

    if geom.maximized && geom.position.is_none() {
        window.window().set_maximized(true);
        window.global::<Theme>().set_is_maximized(true);
    }

    if let Some((px, py)) = geom.position {
        let weak = window.as_weak();
        let geom_w = geom.width;
        let should_maximize = geom.maximized;
        if should_maximize {
            window.global::<Theme>().set_is_maximized(true);
        }
        RESTORING_GEOMETRY.store(true, Ordering::Release);
        let _ = slint::spawn_local(async move {
            let _restore_guard = RestoringGeometryGuard;
            let Some(w) = weak.upgrade() else {
                return;
            };
            let Ok(ww) = w.window().winit_window().await else {
                if should_maximize {
                    w.window().set_maximized(true);
                    w.global::<Theme>().set_is_maximized(true);
                }
                return;
            };
            let should_position = if ww.outer_position().is_err() {
                // Wayland does not expose or allow absolute window positioning.
                false
            } else {
                // Use the target monitor's scale factor on mixed-DPI multi-monitor setups.
                // Probe `(px + 24, py + 24)` inside the window interior so Windows DWM's
                // invisible `-8px` resize-frame overhang never misidentifies a neighbor monitor.
                let probe_x = px.saturating_add(24);
                let probe_y = py.saturating_add(24);
                let mut target_scale = ww.scale_factor().max(0.5);
                let mut monitors: Vec<MonitorRect> = Vec::new();
                for m in ww.available_monitors() {
                    let mp = m.position();
                    let ms = m.size();
                    if probe_x >= mp.x
                        && probe_x < mp.x.saturating_add(ms.width as i32)
                        && probe_y >= mp.y
                        && probe_y < mp.y.saturating_add(ms.height as i32)
                    {
                        target_scale = m.scale_factor().max(0.5);
                    }
                    monitors.push(((mp.x, mp.y), (ms.width, ms.height)));
                }
                let phys_w = (geom_w as f64 * target_scale).round() as u32;
                position_visible_on_monitors((px, py), phys_w, &monitors)
            };
            // Drop Arc<winit::window::Window> immediately so native window teardown is never pinned.
            drop(ww);
            if should_position {
                w.window().set_position(PhysicalPosition::new(px, py));
            }
            if should_maximize {
                w.window().set_maximized(true);
                w.global::<Theme>().set_is_maximized(true);
            }
        });
    }
}

fn focus_winit_window(ww: &slint::winit_030::winit::window::Window) {
    ww.set_minimized(false);
    ww.focus_window();
    #[cfg(windows)]
    {
        use slint::winit_030::winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
        if let Ok(handle) = ww.window_handle()
            && let RawWindowHandle::Win32(win32) = handle.as_raw()
        {
            aether_core::platform::bring_hwnd_to_foreground(win32.hwnd.get());
        }
    }
}

/// Live OpenGL FBO texture descriptors snapped from `GpuSharedState` when restoring from tray
/// while the GL context remained alive (`active_gpu == true`, e.g. Windows, X11, macOS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct GpuRestoreTextures {
    pub(super) core: Option<crate::gpu_renderer::GpuTexDesc>,
    pub(super) waveform: Option<crate::gpu_renderer::GpuTexDesc>,
    pub(super) starmap: Option<crate::gpu_renderer::GpuTexDesc>,
}

/// Clear `bound_starmap_tex_id` and bump `gl_epoch` before hiding the window to tray so that
/// platforms keeping the GL context alive across `hide()` (Windows, X11, macOS) still force
/// `start_motion_timer` to invalidate its local texture cache and rebind after restore.
pub(super) fn mark_gpu_hidden_for_tray(g: &mut crate::gpu_renderer::GpuSharedState) {
    g.bound_starmap_tex_id = 0;
    g.gl_epoch = g.gl_epoch.wrapping_add(1);
}

/// Snapshot live GPU FBO textures for synchronous rebind on tray restore when `active_gpu == true`
/// (i.e., GL context stayed alive across `hide()` without `RenderingTeardown`), restoring
/// `bound_starmap_tex_id` when a valid non-zero Star Map texture handle is present.
/// Returns `None` when software rendering is active or GL was torn down.
pub(super) fn prepare_gpu_restore_rebind(
    g: &mut crate::gpu_renderer::GpuSharedState,
) -> Option<GpuRestoreTextures> {
    if !g.active_gpu {
        return None;
    }
    if let Some((tex_id, _, _)) = g.starmap_tex
        && tex_id != 0
    {
        g.bound_starmap_tex_id = tex_id;
    }
    Some(GpuRestoreTextures {
        core: g.core_tex,
        waveform: g.waveform_tex,
        starmap: g.starmap_tex,
    })
}

/// Explicitly hide and drop any active `AppTray` on the UI thread (prevents lingering ghost
/// tray icons on Windows after event loop exit).
pub fn cleanup_tray() {
    ACTIVE_TRAY.with(|cell| {
        if let Some(t) = cell.borrow_mut().take() {
            let _ = t.hide();
        }
    });
}

impl UiController {
    /// Record latest window geometry from winit resize/move events and schedule a
    /// 500ms debounced persistence write off the UI thread.
    pub fn schedule_geometry_save(
        self: &Arc<Self>,
        logical_w: u32,
        logical_h: u32,
        pos_x: Option<i32>,
        pos_y: Option<i32>,
        maximized: bool,
    ) {
        if !self.window_visible.load(Ordering::Acquire) {
            return;
        }
        {
            let mut st = self.state.lock();
            let prev = st.pending_geometry;
            // When maximized, preserve the previous unmaximized size/position if known so
            // un-maximizing later restores the user's normal window bounds (even if the user
            // dragged to a new monitor and clicked Maximize within the 500ms debounce window).
            let next = if maximized {
                if let Some(p) = prev {
                    PendingWindowGeometry {
                        width: p.width,
                        height: p.height,
                        x: p.x,
                        y: p.y,
                        maximized: true,
                        has_unmaximized_bounds: p.has_unmaximized_bounds,
                    }
                } else {
                    PendingWindowGeometry {
                        width: logical_w.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH),
                        height: logical_h.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT),
                        x: pos_x,
                        y: pos_y,
                        maximized: true,
                        has_unmaximized_bounds: false,
                    }
                }
            } else {
                let eff_w = logical_w.clamp(MIN_WINDOW_WIDTH, MAX_WINDOW_WIDTH);
                let eff_h = logical_h.clamp(MIN_WINDOW_HEIGHT, MAX_WINDOW_HEIGHT);
                PendingWindowGeometry {
                    width: eff_w,
                    height: eff_h,
                    x: pos_x.or_else(|| prev.and_then(|p| p.x)),
                    y: pos_y.or_else(|| prev.and_then(|p| p.y)),
                    maximized: false,
                    has_unmaximized_bounds: true,
                }
            };
            if prev == Some(next) {
                return;
            }
            st.pending_geometry = Some(next);
        }

        let generation = self.geometry_save_gen.fetch_add(1, Ordering::SeqCst) + 1;
        let ctrl = Arc::clone(self);
        let gen_counter = Arc::clone(&self.geometry_save_gen);
        self.rt.spawn(async move {
            tokio::time::sleep(Duration::from_millis(GEOMETRY_SAVE_DEBOUNCE_MS)).await;
            if gen_counter.load(Ordering::SeqCst) != generation {
                return;
            }
            ctrl.flush_pending_geometry();
        });
    }

    pub(crate) fn flush_pending_geometry(&self) {
        let geom_opt = self.state.lock().pending_geometry.take();
        let Some(g) = geom_opt else {
            return;
        };
        self.run_bg_db(move |eng| {
            let cur = eng.get_settings();
            let (w, h, x, y) = if !g.maximized || g.has_unmaximized_bounds || cur.window_width == 0
            {
                let (nx, ny) = match (g.x, g.y) {
                    (Some(px), Some(py)) => (px, py),
                    _ => (cur.window_x, cur.window_y),
                };
                (g.width, g.height, nx, ny)
            } else {
                (
                    cur.window_width,
                    cur.window_height,
                    cur.window_x,
                    cur.window_y,
                )
            };
            let _ = eng.save_window_geometry(x, y, w, h, g.maximized);
        });
    }

    /// Bring the main window to the foreground (e.g. from tray click or single-instance IPC).
    pub fn show_and_focus_window(self: &Arc<Self>) {
        let ctrl = Arc::clone(self);
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(w) = ctrl.window_weak.upgrade() {
                crate::taskbar::reset_taskbar_dedup();
                w.window().with_winit_window(|ww| {
                    ww.set_minimized(false);
                });
                let _ = w.show();
                let realized = w.window().with_winit_window(focus_winit_window);
                let was_minimized = ctrl.window_minimized.swap(false, Ordering::AcqRel);
                let was_hidden = !ctrl.window_visible.swap(true, Ordering::AcqRel);
                if was_hidden {
                    ctrl.refresh_all_views(&w);
                    let gpu_rebind = {
                        let mut g = ctrl.gpu_shared.lock();
                        prepare_gpu_restore_rebind(&mut g)
                    };
                    if let Some(textures) = gpu_rebind {
                        if let Some(ci) = textures
                            .core
                            .and_then(crate::gpu_renderer::borrowed_gl_image)
                        {
                            w.set_core_image(ci);
                        }
                        if let Some(wi) = textures
                            .waveform
                            .and_then(crate::gpu_renderer::borrowed_gl_image)
                        {
                            w.set_sparkline_image(wi);
                        }
                        if let Some(si) = textures
                            .starmap
                            .and_then(crate::gpu_renderer::borrowed_gl_image)
                        {
                            w.set_starmap_image(si);
                        }
                    } else {
                        let scene_now = ctrl.motion.lock().scene.clone();
                        let scale = w.window().scale_factor().max(0.5);
                        let (sw_w, sw_h) = super::software_starmap_dims(
                            (w.get_starmap_logical_w() * scale).round() as u32,
                            (w.get_starmap_logical_h() * scale).round() as u32,
                        );
                        w.set_core_image(crate::software_canvas::render_core_software(
                            &scene_now, 256,
                        ));
                        w.set_starmap_image(crate::software_canvas::render_starmap_software(
                            &scene_now, sw_w, sw_h,
                        ));
                    }
                } else if realized.is_some() {
                    ctrl.refresh_telemetry_and_sparkline(&w);
                }
                if was_hidden || was_minimized {
                    ctrl.motion.lock().wake();
                    ctrl.wake_motion_timer();
                    w.window().request_redraw();
                }
                if realized.is_none() {
                    // On Wayland after hide_to_tray(), the native winit window is realized
                    // asynchronously; wait for it, then unminimize, focus, refresh title &
                    // taskbar, and immediately drop the Arc<winit::window::Window>.
                    let weak = w.as_weak();
                    let ctrl_deferred = Arc::clone(&ctrl);
                    let _ = slint::spawn_local(async move {
                        let Some(w_live) = weak.upgrade() else {
                            return;
                        };
                        let Ok(ww) = w_live.window().winit_window().await else {
                            return;
                        };
                        let still_visible = ctrl_deferred.window_visible.load(Ordering::Acquire);
                        if still_visible {
                            focus_winit_window(&ww);
                        }
                        drop(ww);
                        if still_visible {
                            crate::taskbar::reset_taskbar_dedup();
                            ctrl_deferred.refresh_telemetry_and_sparkline(&w_live);
                            ctrl_deferred.motion.lock().wake();
                            ctrl_deferred.wake_motion_timer();
                            w_live.window().request_redraw();
                        }
                    });
                }
            }
        });
    }

    /// Hide the main window cleanly into the system tray.
    pub(crate) fn hide_to_tray(&self, window: &AppWindow) {
        self.flush_pending_geometry();
        self.window_visible.store(false, Ordering::Release);
        Self::stop_motion_timer_on_ui_thread();
        // Clear borrowed OpenGL texture handles BEFORE `window.hide()` triggers RenderingTeardown
        // and bump `gl_epoch` so platforms keeping the GL context alive still resync on restore.
        {
            let mut g = self.gpu_shared.lock();
            mark_gpu_hidden_for_tray(&mut g);
        }
        self.state.lock().last_sparkline_key = None;
        window.set_core_image(Image::default());
        window.set_sparkline_image(Image::default());
        window.set_starmap_image(Image::default());
        let _ = window.hide();
    }

    /// Trigger clean quit from any thread (flushes geometry, hides tray & exits Slint event loop).
    pub fn request_quit(self: &Arc<Self>) {
        if self.shutdown_requested.swap(true, Ordering::SeqCst) {
            return;
        }
        self.state.lock().quitting = true;
        self.window_visible.store(false, Ordering::Release);

        // Route any buffered window geometry through the serialized FIFO `db_tx` worker so
        // `flush_db_worker()` during shutdown waits for it before SQLite WAL checkpointing.
        self.flush_pending_geometry();

        let weak = self.window_weak.clone();
        let _ = slint::invoke_from_event_loop(move || {
            cleanup_tray();
            crate::taskbar::cleanup_taskbar();
            if let Some(w) = weak.upgrade() {
                let _ = w.hide();
            }
            let _ = slint::quit_event_loop();
        });
    }

    // ── Callback Wiring: Window Controls & System Tray ─────────────────────

    pub(super) fn wire_window_management(self: &Arc<Self>, window: &AppWindow) {
        let ctrl = Arc::clone(self);
        let weak = window.as_weak();
        window.on_minimize_window(move || {
            let has_tray = ctrl.state.lock().has_tray;
            let minimize_to_tray = ctrl.engine.get_settings().minimize_to_tray;
            if let Some(w) = weak.upgrade() {
                if has_tray && minimize_to_tray {
                    ctrl.hide_to_tray(&w);
                } else {
                    w.window().with_winit_window(|ww| {
                        ww.set_minimized(true);
                    });
                }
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
            let close_to_tray = ctrl.engine.get_settings().close_to_tray;
            if has_tray && close_to_tray {
                if let Some(w) = weak.upgrade() {
                    ctrl.hide_to_tray(&w);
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
            let close_to_tray = ctrl.engine.get_settings().close_to_tray;
            if has_tray && close_to_tray && !quitting {
                if let Some(w) = weak.upgrade() {
                    ctrl.hide_to_tray(&w);
                }
                CloseRequestResponse::KeepWindowShown
            } else {
                ctrl.request_quit();
                CloseRequestResponse::HideWindow
            }
        });
    }

    pub(super) fn wire_tray(self: &Arc<Self>, tray: &AppTray) {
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
            ctrl.run_bg_db(|eng| {
                let _ = eng.start_all();
            });
        });

        let ctrl = Arc::clone(self);
        tray.on_pause_all(move || {
            ctrl.run_bg_db(|eng| {
                let _ = eng.pause_all();
            });
        });

        let ctrl = Arc::clone(self);
        tray.on_quit_app(move || {
            ctrl.request_quit();
        });
    }
}
