// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]
#![deny(clippy::significant_drop_in_scrutinee)]

//! AetherDL native Rust desktop shell built on Slint 1.19 Optical Kinetic Glass & `AetherEngine`.

pub use aether_app::*;

mod clipboard;
mod controller;
mod models_bridge;
mod taskbar;

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aether_core::platform::{SingleInstanceGuard, normalize_cli_target, register_windows_aumid};
use aether_core::{APP_ID, APP_NAME, APP_VERSION};
use aether_engine::AetherEngine;
use aether_engine::extract_urls;
use aether_i18n::Translator;
use clap::Parser;
use parking_lot::Mutex;
use slint::ComponentHandle;
use slint::winit_030::{EventResult, WinitWindowAccessor, winit::event::WindowEvent};
use tracing::{error, info, warn};

use crate::clipboard::{ClipboardActor, ClipboardRunner};
use crate::controller::{UiController, cleanup_tray, restore_window_geometry};
use crate::taskbar::cleanup_taskbar;

/// Maximum byte size accepted when importing a dropped/CLI/dialog file (32 MiB + 1 byte sentinel).
pub(crate) const MAX_IMPORT_READ_BYTES: u64 = 32 * 1024 * 1024 + 1;

#[derive(Debug, Parser)]
#[command(
    name = "aether-dl",
    about = concat!(
        "AetherDL ",
        env!("CARGO_PKG_VERSION"),
        " — Universal Download Manager (GNU GPL v3.0; source GPL-3.0-or-later, N3K0CH1)"
    ),
    disable_version_flag = true
)]
struct CliOpts {
    /// Print version information and exit
    #[arg(short = 'V', long = "version")]
    version: bool,

    /// HTTP/HTTPS/FTP URLs, magnet: links, .torrent files, or .txt link lists
    #[arg(value_name = "URLS_OR_FILES")]
    targets: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    ShowVersion,
    ShowHelp(String),
    Launch(Vec<String>),
}

/// Parse CLI flags (`--version`/`-V`, `--help`/`-h`) with `--` end-of-options delimiter via `clap`.
fn parse_cli_args<I, S>(args: I) -> Result<CliAction, clap::Error>
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString> + Clone,
{
    let argv = std::iter::once(std::ffi::OsString::from("aether-dl"))
        .chain(args.into_iter().map(Into::into));
    match CliOpts::try_parse_from(argv) {
        Ok(opts) => {
            if opts.version {
                Ok(CliAction::ShowVersion)
            } else {
                Ok(CliAction::Launch(
                    opts.targets
                        .into_iter()
                        .filter(|s| !s.trim().is_empty())
                        .collect(),
                ))
            }
        }
        Err(err) if err.kind() == clap::error::ErrorKind::DisplayHelp => {
            Ok(CliAction::ShowHelp(err.to_string()))
        }
        Err(err) => Err(err),
    }
}

/// On Windows GUI builds (`windows_subsystem = "windows"`), attach to the parent console
/// whenever ANY CLI arguments are passed (so `--help`, `--version`, AND `clap` invalid-flag
/// errors are visible) ONLY if stdout is not already redirected to a valid pipe, file, or console.
#[cfg(target_os = "windows")]
fn attach_parent_console_if_cli_query(args: &[String]) {
    if args.is_empty() {
        return;
    }

    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_TYPE_CHAR, FILE_TYPE_DISK, FILE_TYPE_PIPE, GetFileType,
    };
    use windows_sys::Win32::System::Console::{
        ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_OUTPUT_HANDLE,
    };

    unsafe {
        let stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);
        let has_valid_stdout = !stdout_handle.is_null()
            && stdout_handle != INVALID_HANDLE_VALUE
            && matches!(
                GetFileType(stdout_handle),
                FILE_TYPE_PIPE | FILE_TYPE_DISK | FILE_TYPE_CHAR
            );
        if !has_valid_stdout {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn attach_parent_console_if_cli_query(_args: &[String]) {}

/// Select Slint's winit backend cleanly, automatically falling back to the software renderer
/// when GPU / OpenGL initialization fails (e.g., VMs or headless display servers).
fn init_slint_backend() {
    if std::env::var_os("SLINT_BACKEND").is_some() {
        return;
    }
    if let Err(err) = slint::BackendSelector::new()
        .backend_name("winit".into())
        .select()
    {
        warn!(
            "Primary winit GPU backend selection failed ({err}); falling back to software renderer"
        );
        let _ = slint::BackendSelector::new()
            .backend_name("winit".into())
            .renderer_name("software".into())
            .select();
    }
}

struct RemoteArgsSlot {
    controller: Option<Arc<UiController>>,
    pending: Vec<Vec<String>>,
}

/// Read up to `max_bytes` from a local regular file without allocating unbounded memory
/// or blocking indefinitely on dropped directories, FIFOs, sockets, or device nodes.
pub(crate) fn read_bounded_file_with_limit(
    path: &Path,
    max_bytes: u64,
) -> std::io::Result<Vec<u8>> {
    let meta = std::fs::metadata(path)?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Path is not a regular file",
        ));
    }
    let file = File::open(path)?;
    let mut limited = file.take(max_bytes);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf)?;
    Ok(buf)
}

/// Read up to 32 MiB + 1 byte from a local file for bounded `.torrent` / link-list import.
pub(crate) fn read_bounded_import_file(path: &Path) -> std::io::Result<Vec<u8>> {
    read_bounded_file_with_limit(path, MAX_IMPORT_READ_BYTES)
}

/// Ingest a list of CLI arguments (URLs, magnet links, `file://` URIs, or `.torrent`/`.txt` paths)
/// into `AetherEngine` and update the UI cleanly.
fn ingest_targets(ctrl: &Arc<UiController>, targets: Vec<String>) {
    if targets.is_empty() {
        return;
    }
    let c = Arc::clone(ctrl);
    ctrl.rt.spawn(async move {
        let mut accepted_total = 0usize;
        let mut url_lines = Vec::new();
        let tr = c.translator();

        for raw in targets {
            let normalized = normalize_cli_target(&raw);
            let trimmed = normalized.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let looks_like_uri = lower.starts_with("http://")
                || lower.starts_with("https://")
                || lower.starts_with("ftp://")
                || lower.starts_with("ftps://")
                || lower.starts_with("magnet:")
                || lower.starts_with("data:")
                || lower.starts_with("hxxp://")
                || lower.starts_with("hxxps://");

            if !looks_like_uri {
                let path = PathBuf::from(trimmed);
                if path.is_file() {
                    let fname = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "import.txt".into());
                    let p_clone = path.clone();
                    match tokio::task::spawn_blocking(move || read_bounded_import_file(&p_clone))
                        .await
                    {
                        Ok(Ok(bytes)) => {
                            let outcome = c.engine.import_file_bytes(&fname, &bytes);
                            if let Some(reason) = outcome.rejected_reason {
                                c.push_toast(
                                    "error",
                                    tr.t_or("toast.import_failed", "Import Failed"),
                                    reason,
                                    false,
                                    "",
                                    "",
                                );
                            } else {
                                accepted_total += outcome.accepted_urls;
                            }
                        }
                        Ok(Err(e)) => {
                            c.push_toast(
                                "error",
                                tr.t_or("toast.file_read_failed", "File Read Failed"),
                                format!("{fname}: {e}"),
                                false,
                                "",
                                "",
                            );
                        }
                        Err(e) => {
                            warn!("File import worker panicked: {e}");
                        }
                    }
                    continue;
                }
            }
            url_lines.push(trimmed.to_string());
        }

        if !url_lines.is_empty() {
            let joined = url_lines.join("\n");
            accepted_total += c.engine.grab_links_from_text(&joined, None);
        }

        if accepted_total > 0 {
            let tr_now = c.translator();
            c.push_toast(
                "info",
                tr_now.t_or("toast.links_staged", "Links Staged"),
                tr_now.fmt_or(
                    "grabber.analyzing_count",
                    "Analyzing {count} link(s)…",
                    &[("count", &accepted_total.to_string())],
                ),
                false,
                tr_now.t_or("toast.hint_open_grabber", "Click to open LinkGrabber →"),
                "grabber",
            );
        }
    });
}

/// Spawn the dedicated persistent clipboard actor thread owning ONE long-lived
/// `arboard::Clipboard` instance, handling serialized copies, reads, zero-idle-wakeup pause,
/// and 750ms polling when enabled.
fn spawn_clipboard_monitor(ctrl: Arc<UiController>, runner: ClipboardRunner) {
    let initial_enabled = ctrl.engine.get_settings().clipboard_monitor;
    let ctrl_sd = Arc::clone(&ctrl);
    let ctrl_cb = Arc::clone(&ctrl);

    runner.spawn(
        initial_enabled,
        move || ctrl_sd.engine.shutting_down.load(Ordering::Acquire),
        move |text| {
            let urls = extract_urls(&text);
            if urls.is_empty() {
                return;
            }
            let c = Arc::clone(&ctrl_cb);
            ctrl_cb.rt.spawn(async move {
                let accepted = c.engine.grab_links_from_text(&text, None);
                if accepted > 0 {
                    let tr: Translator = c.translator();
                    c.push_toast(
                        "info",
                        tr.t_or("toast.clipboard_captured", "Clipboard Link Captured"),
                        tr.fmt_or(
                            "toast.clipboard_captured_msg",
                            "Staged {count} link(s) from clipboard.",
                            &[("count", &accepted.to_string())],
                        ),
                        false,
                        tr.t_or("toast.hint_open_grabber", "Click to open LinkGrabber →"),
                        "grabber",
                    );
                }
            });
        },
    );
}

fn capture_window_geometry(
    slint_win: &slint::Window,
    ctrl: &Arc<UiController>,
    weak: &slint::Weak<AppWindow>,
) {
    if ctrl.is_restoring_geometry() {
        return;
    }
    let geom_opt = slint_win.with_winit_window(|ww| {
        let is_max = ww.is_maximized();
        let is_min = ww.is_minimized().unwrap_or(false);
        let scale = ww.scale_factor().max(0.25);
        let phys = ww.inner_size();
        let logical_w = (phys.width as f64 / scale).round() as u32;
        let logical_h = (phys.height as f64 / scale).round() as u32;
        let pos = ww.outer_position().ok().map(|p| (p.x, p.y));
        (is_max, is_min, logical_w, logical_h, pos)
    });
    if let Some((is_max, is_min, lw, lh, pos)) = geom_opt {
        if let Some(w) = weak.upgrade()
            && w.global::<Theme>().get_is_maximized() != is_max
        {
            w.global::<Theme>().set_is_maximized(is_max);
        }
        let was_min = ctrl.window_minimized.swap(is_min, Ordering::AcqRel);
        if is_min {
            if !was_min
                && ctrl.window_visible.load(Ordering::Acquire)
                && ctrl.has_tray()
                && ctrl.engine.get_settings().minimize_to_tray
                && let Some(w) = weak.upgrade()
            {
                ctrl.hide_to_tray(&w);
            }
        } else {
            if was_min {
                ctrl.motion.lock().wake();
                ctrl.wake_motion_timer();
                if let Some(w) = weak.upgrade() {
                    w.window().request_redraw();
                }
            }
            if lw > 0 && lh > 0 {
                let (px, py) = match pos {
                    Some((x, y)) => (Some(x), Some(y)),
                    None => (None, None),
                };
                ctrl.schedule_geometry_save(lw, lh, px, py, is_max);
            }
        }
    }
}

fn register_winit_window_events(window: &AppWindow, ctrl: &Arc<UiController>) {
    let weak = window.as_weak();
    let c_ev = Arc::clone(ctrl);

    window.window().on_winit_window_event(move |slint_win, event| {
        match event {
            WindowEvent::Resized(_)
            | WindowEvent::Moved(_)
            | WindowEvent::Occluded(_)
            | WindowEvent::ScaleFactorChanged { .. } => {
                capture_window_geometry(slint_win, &c_ev, &weak);
                if c_ev.window_visible.load(Ordering::Acquire)
                    && !c_ev.window_minimized.load(Ordering::Acquire)
                {
                    c_ev.wake_motion_timer();
                }
            }
            WindowEvent::CursorMoved { position, .. } => {
                if let Some((w_px, h_px)) = slint_win.with_winit_window(|ww| {
                    let s = ww.inner_size();
                    (s.width.max(1) as f32, s.height.max(1) as f32)
                }) {
                    let nx = (position.x as f32 / w_px).clamp(0.0, 1.0);
                    let ny = (position.y as f32 / h_px).clamp(0.0, 1.0);
                    let wake_for_parallax = {
                        let mut m = c_ev.motion.lock();
                        m.set_cursor(nx, ny);
                        m.scene.effects_tier > 0 && !m.scene.high_contrast
                    };
                    if wake_for_parallax {
                        c_ev.wake_motion_timer();
                    }
                }
            }
            WindowEvent::Focused(true) => {
                capture_window_geometry(slint_win, &c_ev, &weak);
                c_ev.wake_motion_timer();
                c_ev.refresh_clipboard_host_hint();
            }
            WindowEvent::Focused(false) | WindowEvent::CursorLeft { .. } => {
                c_ev.motion.lock().set_cursor_left();
                if let Some(w) = weak.upgrade() {
                    w.global::<TooltipState>().invoke_hide();
                }
            }
            WindowEvent::HoveredFile(_) => {
                c_ev.motion.lock().set_dragging(true);
                c_ev.wake_motion_timer();
                if let Some(w) = weak.upgrade() {
                    w.set_is_dragging_files(true);
                }
            }
            WindowEvent::HoveredFileCancelled => {
                c_ev.motion.lock().set_dragging(false);
                c_ev.wake_motion_timer();
                if let Some(w) = weak.upgrade() {
                    w.set_is_dragging_files(false);
                }
            }
            WindowEvent::DroppedFile(path) => {
                c_ev.motion.lock().set_dragging(false);
                c_ev.wake_motion_timer();
                if let Some(w) = weak.upgrade() {
                    w.set_is_dragging_files(false);
                }
                let path_buf = path.clone();
                let c = Arc::clone(&c_ev);
                let w_weak = weak.clone();
                c_ev.rt.spawn(async move {
                    let fname = path_buf
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "dropped_file".into());
                    let pb = path_buf.clone();
                    match tokio::task::spawn_blocking(move || read_bounded_import_file(&pb)).await {
                        Ok(Ok(bytes)) => {
                            let outcome = c.engine.import_file_bytes(&fname, &bytes);
                            let tr = c.translator();
                            if let Some(reason) = outcome.rejected_reason {
                                c.push_toast(
                                    "error",
                                    tr.t_or("drop.unsupported_title", "Unsupported File Drop"),
                                    reason,
                                    false,
                                    "",
                                    "",
                                );
                            } else if outcome.accepted_urls > 0 {
                                c.push_toast(
                                    "success",
                                    tr.t_or("toast.dropped_file_imported", "Dropped File Imported"),
                                    tr.fmt_or(
                                        "toast.dropped_file_imported_msg",
                                        "Queued {count} link(s) from {name} for LinkGrabber analysis.",
                                        &[
                                            ("count", &outcome.accepted_urls.to_string()),
                                            ("name", &fname),
                                        ],
                                    ),
                                    false,
                                    tr.t_or("toast.hint_open_grabber", "Click to open LinkGrabber →"),
                                    "grabber",
                                );
                                let _ = slint::invoke_from_event_loop(move || {
                                    if let Some(w) = w_weak.upgrade() {
                                        w.invoke_select_view(slint::SharedString::from("grabber"));
                                    }
                                });
                            } else {
                                c.push_toast(
                                    "warning",
                                    tr.t_or("drop.no_links_title", "No Links Found"),
                                    tr.t_or(
                                        "drop.no_links_msg",
                                        "The dropped text file contains no http(s)://, ftp://, magnet: or mega: links.",
                                    ),
                                    false,
                                    "",
                                    "",
                                );
                            }
                        }
                        Ok(Err(e)) => {
                            let tr = c.translator();
                            c.push_toast(
                                "error",
                                tr.t_or("toast.drop_read_failed", "Drop Read Failed"),
                                format!("{fname}: {e}"),
                                false,
                                "",
                                "",
                            );
                        }
                        Err(e) => {
                            warn!("Dropped file import task failed: {e}");
                        }
                    }
                });
            }
            _ => {}
        }
        EventResult::Propagate
    });
}

/// Format a panic payload and append a redacted entry to `crash_log_path`.
fn write_panic_crash_log(crash_log_path: &Path, message: &str, location: &str) {
    use std::io::Write as _;
    let safe_msg = aether_core::security::redact_proxy_secrets(message, &[]);
    let safe_loc = aether_core::security::redact_proxy_secrets(location, &[]);
    let ts = aether_core::models::unix_now_f64();
    if let Some(parent) = crash_log_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(crash_log_path)
    {
        let _ = writeln!(
            f,
            "[{ts:.3}] {APP_NAME} {APP_VERSION} PANIC at {safe_loc}: {safe_msg}"
        );
    }
}

/// Install a process-wide panic hook that logs redacted crash diagnostics via `tracing`
/// and persists them to `<app_data_dir>/crash.log` (essential on Windows `windows_subsystem`
/// builds where stderr is detached).
fn install_panic_hook() {
    let crash_log_path = aether_core::platform::app_data_dir().join("crash.log");
    let prev_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_string()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_string()
        };
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown>".to_string());
        error!("Unhandled panic at {location}: {payload}");
        write_panic_crash_log(&crash_log_path, &payload, &location);
        prev_hook(info);
    }));
}

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    attach_parent_console_if_cli_query(&raw_args);

    let positional_args = match parse_cli_args(&raw_args) {
        Ok(CliAction::ShowVersion) => {
            println!("{APP_NAME} {APP_VERSION}");
            return;
        }
        Ok(CliAction::ShowHelp(help)) => {
            print!("{help}");
            return;
        }
        Ok(CliAction::Launch(args)) => args,
        Err(err) => err.exit(),
    };

    // Register Windows Application User Model ID for taskbar pinning & toast notifications
    register_windows_aumid();

    // Initialize structured logging (honors RUST_LOG; defaults to info for aether crates)
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("aether=info,warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .try_init();

    install_panic_hook();

    // Acquire single-instance lock (or forward CLI args + caller cwd to running instance and exit 0)
    let remote_slot = Arc::new(Mutex::new(RemoteArgsSlot {
        controller: None,
        pending: Vec::new(),
    }));
    let remote_slot_cb = Arc::clone(&remote_slot);

    let instance_guard =
        match SingleInstanceGuard::acquire_or_forward(&positional_args, move |forwarded_args| {
            let ctrl_opt = {
                let mut slot = remote_slot_cb.lock();
                if let Some(ref c) = slot.controller {
                    Some(Arc::clone(c))
                } else {
                    slot.pending.push(forwarded_args.clone());
                    None
                }
            };
            if let Some(ctrl) = ctrl_opt {
                ctrl.show_and_focus_window();
                ingest_targets(&ctrl, forwarded_args);
            }
        }) {
            Ok(Some(guard)) => guard,
            Ok(None) => {
                info!("Forwarded launch arguments to existing {APP_NAME} instance; exiting.");
                return;
            }
            Err(e) => {
                error!("Failed to initialize single-instance lock: {e}");
                std::process::exit(1);
            }
        };

    // Build multi-threaded Tokio runtime and start AetherEngine
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("aether-rt")
        .build()
        .expect("Failed to create Tokio runtime");

    let engine = match AetherEngine::new_default() {
        Ok(e) => e,
        Err(err) => {
            error!("Failed to initialize AetherEngine: {err}");
            drop(instance_guard);
            std::process::exit(1);
        }
    };
    engine.set_runtime_handle(rt.handle().clone());
    {
        let _guard = rt.enter();
        engine.start_background_tasks();
    }

    // Initialize Slint winit backend (with automatic software fallback)
    init_slint_backend();

    // Set XDG app ID before window creation so Wayland/X11 docks match dev.n3k0ch1.AetherDL.desktop
    let xdg_id_set = slint::set_xdg_app_id(APP_ID).is_ok();

    let window = match AppWindow::new() {
        Ok(w) => w,
        Err(err) => {
            error!("Failed to create AetherDL window: {err}");
            instance_guard.stop_ipc();
            rt.block_on(engine.shutdown());
            drop(rt);
            drop(instance_guard);
            std::process::exit(1);
        }
    };

    if !xdg_id_set {
        let _ = slint::set_xdg_app_id(APP_ID);
    }

    // Embedded SIL OFL JetBrains Mono, Inter & Space Grotesk are loaded directly by ui/theme.slint.
    // Attach the 3-layer OpenGL pipeline (BeforeRendering atmosphere, BorrowedOpenGLTexture FBOs,
    // AfterRendering GPU particle overlay). Falls back transparently to tiny-skia on software renderer.
    let gpu_shared = Arc::new(Mutex::new(gpu_renderer::GpuSharedState::default()));
    if let Err(err) = gpu_renderer::attach_gpu_renderer(window.window(), Arc::clone(&gpu_shared)) {
        info!("OpenGL rendering notifier unavailable ({err:?}); using tiny-skia fallback");
    }

    // Restore persisted window geometry (size, position, maximized state)
    restore_window_geometry(&window, &engine.get_settings());

    // Best-effort native SystemTrayIcon:
    // On Linux, probe D-Bus StatusNotifierWatcher first so trayless desktops (e.g. vanilla GNOME)
    // NEVER trap users by hiding the window on Close with no visible tray icon!
    let tray = {
        #[cfg(target_os = "linux")]
        let tray_supported = aether_core::platform::has_linux_status_notifier_tray();
        #[cfg(not(target_os = "linux"))]
        let tray_supported = true;

        if !tray_supported {
            info!("No Linux StatusNotifierWatcher tray detected; disabling hide-to-tray safely");
            None
        } else {
            match AppTray::new() {
                Ok(t) => Some(t),
                Err(err) => {
                    warn!("Native SystemTrayIcon unavailable ({err}); continuing without tray");
                    None
                }
            }
        }
    };

    let (clipboard_handle, clipboard_runner) = ClipboardActor::channel();
    let controller = UiController::attach(
        Arc::clone(&engine),
        rt.handle().clone(),
        clipboard_handle.clone(),
        &window,
        tray,
        Arc::clone(&gpu_shared),
    );

    // 60Hz kinetic motion & GPU texture pump (automatically idles at 0 redraws when settled >3s)
    let _motion_timer = controller.start_motion_timer(&window);

    // Wire native winit window events (maximize/geometry persistence + drag-and-drop file import)
    register_winit_window_events(&window, &controller);

    // Connect single-instance IPC receiver to live UiController & drain any early forwarded args
    let early_forwarded = {
        let mut slot = remote_slot.lock();
        slot.controller = Some(Arc::clone(&controller));
        std::mem::take(&mut slot.pending)
    };
    if !positional_args.is_empty() {
        ingest_targets(&controller, positional_args);
    }
    for batch in early_forwarded {
        ingest_targets(&controller, batch);
    }

    // Start dedicated persistent clipboard actor (zero-idle-wakeup when disabled + 750ms polling)
    spawn_clipboard_monitor(Arc::clone(&controller), clipboard_runner);

    // Register SIGTERM / SIGINT handlers synchronously before entering the event loop so
    // installer upgrades and desktop logouts always flush geometry & SQLite, stop workers/Chromium
    // cleanly, and release instance.lock without racing runtime worker scheduling.
    #[cfg(unix)]
    let signal_task = {
        use tokio::signal::unix::{SignalKind, signal};
        let (mut sigterm, mut sigint) = {
            let _guard = rt.enter();
            (
                signal(SignalKind::terminate()).ok(),
                signal(SignalKind::interrupt()).ok(),
            )
        };
        let ctrl_sig = Arc::clone(&controller);
        rt.spawn(async move {
            tokio::select! {
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    info!("Received SIGTERM; shutting down cleanly.");
                }
                _ = async {
                    if let Some(ref mut s) = sigint {
                        s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    info!("Received SIGINT; shutting down cleanly.");
                }
            }
            ctrl_sig.request_quit();
        })
    };

    info!("{APP_NAME} {APP_VERSION} UI ready.");
    if let Err(err) = window.run() {
        error!("Slint event loop exited with error: {err}");
    }

    #[cfg(unix)]
    signal_task.abort();

    // Detach the single-instance IPC callback AND stop accepting new IPC handoffs immediately
    // while retaining the kernel lock until teardown finishes, so relaunches during shutdown wait
    // cleanly instead of receiving an ACK and silently losing their forwarded URLs/args.
    instance_guard.stop_ipc();
    remote_slot.lock().controller = None;

    // Explicitly hide and drop any live SystemTrayIcon and Windows COM taskbar handle
    // immediately upon event-loop exit on the UI thread.
    cleanup_tray();
    cleanup_taskbar();

    // Clean shutdown sequence:
    // 1. Stop and join persistent clipboard actor thread cleanly before engine/runtime teardown
    // 2. Flush any pending window geometry and await every queued FIFO DB/settings job on `db_tx`
    // 3. Shut down AetherEngine (workers, capture browser, BitTorrent, SQLite WAL checkpoint)
    // 4. Shut down Tokio runtime cleanly
    // 5. Drop SingleInstanceGuard ONLY AFTER engine.shutdown().await completes!
    clipboard_handle.shutdown_and_join();
    controller.flush_pending_geometry();
    rt.block_on(controller.flush_db_worker());
    rt.block_on(engine.shutdown());
    rt.block_on(taskbar::flush_linux_taskbar_clear());
    rt.shutdown_timeout(Duration::from_secs(3));
    drop(instance_guard);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parser_handles_version_help_and_end_of_options() {
        assert_eq!(
            parse_cli_args(["--version"]).unwrap(),
            CliAction::ShowVersion
        );
        assert_eq!(parse_cli_args(["-V"]).unwrap(), CliAction::ShowVersion);
        assert!(matches!(
            parse_cli_args(["--help"]).unwrap(),
            CliAction::ShowHelp(_)
        ));
        assert!(matches!(
            parse_cli_args(["-h"]).unwrap(),
            CliAction::ShowHelp(_)
        ));

        // `--` stops option parsing so `--version` after `--` is treated as a positional file/arg
        assert_eq!(
            parse_cli_args(["--", "--version", "https://example.com/a.zip"]).unwrap(),
            CliAction::Launch(vec!["--version".into(), "https://example.com/a.zip".into()])
        );

        assert_eq!(
            parse_cli_args(["https://example.com/1.iso", "magnet:?xt=urn:btih:abc"]).unwrap(),
            CliAction::Launch(vec![
                "https://example.com/1.iso".into(),
                "magnet:?xt=urn:btih:abc".into(),
            ])
        );
    }

    #[test]
    fn bounded_import_file_reads_exact_and_caps_oversized_files() {
        let dir = std::env::temp_dir().join(format!(
            "aether_dl_bounded_import_test_{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);

        let small_path = dir.join("small.txt");
        let small_data = b"https://example.com/file.zip\n";
        std::fs::write(&small_path, small_data).unwrap();
        assert_eq!(read_bounded_import_file(&small_path).unwrap(), small_data);
        assert_eq!(
            read_bounded_file_with_limit(&small_path, 1024).unwrap(),
            small_data
        );

        let large_path = dir.join("large.txt");
        let large_data = vec![b'x'; 256];
        std::fs::write(&large_path, &large_data).unwrap();
        let capped = read_bounded_file_with_limit(&large_path, 65).unwrap();
        assert_eq!(capped.len(), 65);
        assert!(capped.iter().all(|&b| b == b'x'));

        let missing_path = dir.join("does_not_exist.txt");
        assert!(read_bounded_import_file(&missing_path).is_err());

        // Directories (and non-regular files like FIFOs) must be rejected BEFORE File::open
        let dir_err = read_bounded_file_with_limit(&dir, 1024)
            .expect_err("directories must be rejected cleanly");
        assert_eq!(dir_err.kind(), std::io::ErrorKind::InvalidInput);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn panic_crash_log_writes_redacted_entry() {
        let dir =
            std::env::temp_dir().join(format!("aether_panic_log_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let log_path = dir.join("crash.log");
        write_panic_crash_log(
            &log_path,
            "boom via socks5h://alice:supersecret@proxy.example:1080",
            "src/main.rs:42:5",
        );
        let text = std::fs::read_to_string(&log_path).expect("crash.log must exist");
        assert!(text.contains("PANIC at src/main.rs:42:5"));
        assert!(
            !text.contains("supersecret"),
            "secrets must be redacted from crash.log"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn frameless_window_drag_and_edge_clicks_never_wedge_input() {
        use slint::platform::software_renderer::{
            MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType,
        };
        use slint::platform::{
            Platform, PointerEventButton, WindowAdapter, WindowEvent as SlintEvent,
        };
        use slint::{LogicalPosition, PhysicalSize};
        use std::cell::{Cell, RefCell};
        use std::rc::Rc;

        struct HeadlessTestPlatform {
            window: Rc<MinimalSoftwareWindow>,
        }
        impl Platform for HeadlessTestPlatform {
            fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
                Ok(self.window.clone())
            }
        }

        let sw = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        slint::platform::set_platform(Box::new(HeadlessTestPlatform { window: sw.clone() }))
            .expect("set_platform must succeed once in aether-app tests");

        let app = AppWindow::new().expect("AppWindow must instantiate headlessly");
        app.global::<Theme>().set_glow_intensity("none".into());
        sw.set_size(PhysicalSize::new(1280, 820));
        app.show().expect("headless show");
        slint::platform::update_timers_and_animations();
        let mut frame = vec![PremultipliedRgbaColor::default(); 1280 * 820];
        sw.request_redraw();
        sw.draw_if_needed(|r| {
            r.render(&mut frame, 1280);
        });

        let theme_clicks = Rc::new(Cell::new(0u32));
        let max_toggles = Rc::new(Cell::new(0u32));
        let selected_view = Rc::new(RefCell::new(String::from("downloads")));

        {
            let c = Rc::clone(&theme_clicks);
            app.on_toggle_theme(move || c.set(c.get() + 1));
        }
        {
            let c = Rc::clone(&max_toggles);
            app.on_toggle_maximize(move || c.set(c.get() + 1));
        }
        {
            let v = Rc::clone(&selected_view);
            let weak = app.as_weak();
            app.on_select_view(move |next| {
                *v.borrow_mut() = next.to_string();
                if let Some(w) = weak.upgrade() {
                    w.set_active_view(next);
                }
            });
        }

        let click = |x: f32, y: f32| {
            let p = LogicalPosition::new(x, y);
            sw.dispatch_event(SlintEvent::PointerMoved { position: p });
            sw.dispatch_event(SlintEvent::PointerPressed {
                position: p,
                button: PointerEventButton::Left,
            });
            sw.dispatch_event(SlintEvent::PointerReleased {
                position: p,
                button: PointerEventButton::Left,
            });
        };

        // Drag past WindowMoveArea's threshold WITHOUT PointerReleased — replicating
        // Wayland xdg_toplevel.move / X11 _NET_WM_MOVERESIZE / Win32 WM_NCLBUTTONDOWN,
        // where the compositor consumes the release and never sends MouseInput(Released).
        let drag_without_release = |x0: f32, y0: f32, x1: f32, y1: f32| {
            let p0 = LogicalPosition::new(x0, y0);
            sw.dispatch_event(SlintEvent::PointerMoved { position: p0 });
            sw.dispatch_event(SlintEvent::PointerPressed {
                position: p0,
                button: PointerEventButton::Left,
            });
            for step in 1..=8 {
                let t = step as f32 / 8.0;
                sw.dispatch_event(SlintEvent::PointerMoved {
                    position: LogicalPosition::new(x0 + (x1 - x0) * t, y0 + (y1 - y0) * t),
                });
            }
        };

        // 1. Plain single click on TitleBar spacer must not wedge subsequent clicks
        click(640.0, 30.0);
        click(1138.0, 32.0);
        assert_eq!(
            theme_clicks.get(),
            1,
            "Theme toggle must fire after TitleBar click"
        );

        // 2. Plain single click on Brand logo must not wedge subsequent clicks
        click(60.0, 30.0);
        click(1138.0, 32.0);
        assert_eq!(
            theme_clicks.get(),
            2,
            "Theme toggle must fire after Brand click"
        );

        // 3. TitleBar spacer drag without PointerReleased must NOT leave any TouchArea grabbing!
        drag_without_release(640.0, 30.0, 700.0, 54.0);
        click(1138.0, 32.0);
        assert_eq!(
            theme_clicks.get(),
            3,
            "Theme toggle must fire immediately after compositor-consumed TitleBar drag"
        );

        // 4. Brand logo drag without PointerReleased must NOT leave any TouchArea grabbing!
        drag_without_release(60.0, 30.0, 120.0, 54.0);
        click(44.0, 152.0);
        assert_eq!(
            selected_view.borrow().as_str(),
            "grabber",
            "Sidebar navigation must fire immediately after compositor-consumed Brand drag"
        );

        // 5. Double-clicking TitleBar spacer must invoke toggle-maximize
        click(640.0, 30.0);
        click(640.0, 30.0);
        assert_eq!(
            max_toggles.get(),
            1,
            "Double-clicking TitleBar spacer must toggle maximize"
        );

        // 6. Clicking the 6px East border must not wedge input (handled natively by Window.resize-border-width)
        sw.dispatch_event(SlintEvent::PointerMoved {
            position: LogicalPosition::new(1278.0, 410.0),
        });
        sw.dispatch_event(SlintEvent::PointerPressed {
            position: LogicalPosition::new(1278.0, 410.0),
            button: PointerEventButton::Left,
        });
        click(1138.0, 32.0);
        assert_eq!(
            theme_clicks.get(),
            4,
            "Theme toggle must fire after border press"
        );

        // 7. Focus Mode header drag without PointerReleased must NOT wedge Focus Mode buttons!
        app.set_focus_mode(true);
        slint::platform::update_timers_and_animations();
        sw.request_redraw();
        sw.draw_if_needed(|r| {
            r.render(&mut frame, 1280);
        });
        drag_without_release(640.0, 36.0, 700.0, 60.0);
        // Click Focus Mode theme button (top-right before Exit & window controls)
        click(1110.0, 36.0);
        assert!(
            !app.get_focus_mode() || theme_clicks.get() == 5,
            "Focus Mode top controls must remain clickable after header drag"
        );
    }
}
