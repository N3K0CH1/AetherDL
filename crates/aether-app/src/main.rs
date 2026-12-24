// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

//! AetherDL 2.0 native Rust desktop shell built on Slint 1.19 Liquid Glass & `AetherEngine`.

mod clipboard;
mod controller;
mod i18n_sync;
mod models_bridge;
mod sparkline;

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use aether_core::platform::SingleInstanceGuard;
use aether_core::{APP_ID, APP_NAME, APP_VERSION};
use aether_engine::AetherEngine;
use aether_i18n::Translator;
use aether_resolvers::extract_urls;
use clap::Parser;
use parking_lot::Mutex;
use slint::winit_030::{winit::event::WindowEvent, EventResult, WinitWindowAccessor};
use slint::ComponentHandle;
use tracing::{error, info, warn};

use crate::clipboard::{ClipboardActor, ClipboardRunner};
use crate::controller::UiController;

slint::include_modules!();

/// Maximum byte size accepted when importing a dropped/CLI/dialog file (32 MiB + 1 byte sentinel).
pub(crate) const MAX_IMPORT_READ_BYTES: u64 = 32 * 1024 * 1024 + 1;

#[derive(Debug, Parser)]
#[command(
    name = "aether-dl",
    about = "AetherDL 2.0.0 — Universal Download Manager (GNU GPL v3.0; source GPL-3.0-or-later, N3K0CH1)",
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
/// when `--version`/`-V`/`--help`/`-h` is passed before `--` ONLY if stdout is not already
/// redirected to a valid pipe, file, or character device.
#[cfg(target_os = "windows")]
fn attach_parent_console_if_cli_query(args: &[String]) {
    let mut wants_console = false;
    for a in args {
        if a == "--" {
            break;
        }
        if matches!(a.as_str(), "--version" | "-V" | "--help" | "-h") {
            wants_console = true;
            break;
        }
    }
    if !wants_console {
        return;
    }

    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileType, FILE_TYPE_CHAR, FILE_TYPE_DISK, FILE_TYPE_PIPE,
    };
    use windows_sys::Win32::System::Console::{
        AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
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
        warn!("Primary winit GPU backend selection failed ({err}); falling back to software renderer");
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

/// Read up to `max_bytes` from a local file without allocating unbounded memory.
pub(crate) fn read_bounded_file_with_limit(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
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

/// Ingest a list of CLI arguments (URLs, magnet links, or `.torrent`/`.txt` file paths)
/// into `AetherEngine` and update the UI cleanly.
fn ingest_targets(ctrl: &Arc<UiController>, targets: Vec<String>) {
    if targets.is_empty() {
        return;
    }
    let c = Arc::clone(ctrl);
    ctrl.rt.spawn(async move {
        let mut accepted_total = 0usize;
        let mut url_lines = Vec::new();

        for raw in targets {
            let trimmed = raw.trim();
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
                                c.push_toast("error", "Import Failed", reason, false, "", "");
                            } else {
                                accepted_total += outcome.accepted_urls;
                            }
                        }
                        Ok(Err(e)) => {
                            c.push_toast(
                                "error",
                                "File Read Failed",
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
            let tr = c.translator();
            c.push_toast(
                "info",
                "Links Staged",
                format!("Analyzing {accepted_total} link(s) in LinkGrabber…"),
                false,
                tr.t_or("toast.hint_open_grabber", "Click to open LinkGrabber →"),
                "grabber",
            );
        }
    });
}

/// Spawn the dedicated persistent clipboard actor thread owning ONE long-lived
/// `arboard::Clipboard` instance, handling serialized copies, reads, and 750ms polling.
fn spawn_clipboard_monitor(ctrl: Arc<UiController>, runner: ClipboardRunner) {
    let ctrl_en = Arc::clone(&ctrl);
    let ctrl_sd = Arc::clone(&ctrl);
    let ctrl_cb = Arc::clone(&ctrl);

    runner.spawn(
        move || ctrl_en.engine.get_settings().clipboard_monitor,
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
                        "Clipboard Link Captured",
                        format!("Staged {accepted} link(s) from clipboard."),
                        false,
                        tr.t_or("toast.hint_open_grabber", "Click to open LinkGrabber →"),
                        "grabber",
                    );
                }
            });
        },
    );
}

fn register_winit_window_events(window: &AppWindow, ctrl: &Arc<UiController>) {
    let weak = window.as_weak();
    let c_drop = Arc::clone(ctrl);

    window.window().on_winit_window_event(move |slint_win, event| {
        match event {
            WindowEvent::Resized(_) => {
                if let Some(is_max) = slint_win.with_winit_window(|ww| ww.is_maximized())
                    && let Some(w) = weak.upgrade()
                    && w.global::<Theme>().get_is_maximized() != is_max
                {
                    w.global::<Theme>().set_is_maximized(is_max);
                }
            }
            WindowEvent::HoveredFile(_) => {
                if let Some(w) = weak.upgrade() {
                    w.set_is_dragging_files(true);
                }
            }
            WindowEvent::HoveredFileCancelled => {
                if let Some(w) = weak.upgrade() {
                    w.set_is_dragging_files(false);
                }
            }
            WindowEvent::DroppedFile(path) => {
                if let Some(w) = weak.upgrade() {
                    w.set_is_dragging_files(false);
                }
                let path_buf = path.clone();
                let c = Arc::clone(&c_drop);
                let w_weak = weak.clone();
                c_drop.rt.spawn(async move {
                    let fname = path_buf
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "dropped_file".into());
                    let pb = path_buf.clone();
                    match tokio::task::spawn_blocking(move || read_bounded_import_file(&pb)).await {
                        Ok(Ok(bytes)) => {
                            let outcome = c.engine.import_file_bytes(&fname, &bytes);
                            if let Some(reason) = outcome.rejected_reason {
                                let tr = c.translator();
                                c.push_toast(
                                    "error",
                                    tr.t_or("drop.unsupported_title", "Unsupported File Drop"),
                                    reason,
                                    false,
                                    "",
                                    "",
                                );
                            } else if outcome.accepted_urls > 0 {
                                let tr = c.translator();
                                c.push_toast(
                                    "success",
                                    "Dropped File Imported",
                                    format!(
                                        "Queued {} link(s) from {fname} for LinkGrabber analysis.",
                                        outcome.accepted_urls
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
                                let tr = c.translator();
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
                            c.push_toast(
                                "error",
                                "Drop Read Failed",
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

    // Initialize structured logging (honors RUST_LOG; defaults to info for aether crates)
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("aether=info,warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .try_init();

    // Acquire single-instance lock (or forward CLI args + caller cwd to running instance and exit 0)
    let remote_slot = Arc::new(Mutex::new(RemoteArgsSlot {
        controller: None,
        pending: Vec::new(),
    }));
    let remote_slot_cb = Arc::clone(&remote_slot);

    let instance_guard = match SingleInstanceGuard::acquire_or_forward(
        &positional_args,
        move |forwarded_args| {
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
        },
    ) {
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
            rt.block_on(engine.shutdown());
            drop(rt);
            drop(instance_guard);
            std::process::exit(1);
        }
    };

    if !xdg_id_set {
        let _ = slint::set_xdg_app_id(APP_ID);
    }

    // Best-effort native SystemTrayIcon (continues cleanly on headless/D-Bus-free environments)
    let tray = match AppTray::new() {
        Ok(t) => Some(t),
        Err(err) => {
            warn!("Native SystemTrayIcon unavailable ({err}); continuing without tray");
            None
        }
    };

    let (clipboard_handle, clipboard_runner) = ClipboardActor::channel();
    let controller = UiController::attach(
        Arc::clone(&engine),
        rt.handle().clone(),
        clipboard_handle.clone(),
        &window,
        tray,
    );

    // Wire native winit window events (maximize sync + drag-and-drop file import)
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

    // Start dedicated persistent clipboard actor (serialized copies/reads + 750ms polling)
    spawn_clipboard_monitor(Arc::clone(&controller), clipboard_runner);

    info!("{APP_NAME} {APP_VERSION} UI ready.");
    if let Err(err) = window.run() {
        error!("Slint event loop exited with error: {err}");
    }

    // Clean shutdown sequence:
    // 1. Stop and join persistent clipboard actor thread cleanly before engine/runtime teardown
    // 2. Shut down AetherEngine (workers, capture browser, BitTorrent, SQLite WAL checkpoint)
    // 3. Shut down Tokio runtime cleanly
    // 4. Drop SingleInstanceGuard ONLY AFTER engine.shutdown().await completes!
    clipboard_handle.shutdown_and_join();
    rt.block_on(engine.shutdown());
    rt.shutdown_timeout(Duration::from_secs(3));
    drop(instance_guard);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parser_handles_version_help_and_end_of_options() {
        assert_eq!(parse_cli_args(["--version"]).unwrap(), CliAction::ShowVersion);
        assert_eq!(parse_cli_args(["-V"]).unwrap(), CliAction::ShowVersion);
        assert!(matches!(parse_cli_args(["--help"]).unwrap(), CliAction::ShowHelp(_)));
        assert!(matches!(parse_cli_args(["-h"]).unwrap(), CliAction::ShowHelp(_)));

        // `--` stops option parsing so `--version` after `--` is treated as a positional file/arg
        assert_eq!(
            parse_cli_args(["--", "--version", "https://example.com/a.zip"]).unwrap(),
            CliAction::Launch(vec![
                "--version".into(),
                "https://example.com/a.zip".into()
            ])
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

        let _ = std::fs::remove_dir_all(&dir);
    }
}
