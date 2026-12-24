// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Cross-platform OS paths, binary lookup, shell opening, PE version reading,
//! desktop notifications, and single-instance IPC handoff.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::fs_io::{enforce_private_permissions, strip_win_long_prefix, win_long_fs_path};
#[cfg(unix)]
use crate::APP_NAME;
use crate::APP_ID;

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
pub const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

/// Apply hidden/detached child process creation flags (`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` on Windows).
pub fn configure_background_command(cmd: &mut Command) {
    cmd.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
}

/// Apply hidden/detached child process creation flags to a `tokio::process::Command`.
pub fn configure_async_background_command(cmd: &mut tokio::process::Command) {
    cmd.stdin(Stdio::null());
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
}

/// Spawn a `std::process::Command`, briefly retrying transient Linux `ETXTBSY`
/// (`ErrorKind::ExecutableFileBusy`) errors that can occur when another thread
/// forks while a newly created executable/script file is closing.
pub fn spawn_command_retry_busy(cmd: &mut Command) -> std::io::Result<std::process::Child> {
    for attempt in 0..8u8 {
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 7 => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
    cmd.spawn()
}

/// Async counterpart of [`spawn_command_retry_busy`] for `tokio::process::Command`.
pub async fn spawn_async_command_retry_busy(
    cmd: &mut tokio::process::Command,
) -> std::io::Result<tokio::process::Child> {
    for attempt in 0..8u8 {
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy && attempt < 7 => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => return Err(e),
        }
    }
    cmd.spawn()
}

/// Return the canonical data root (`~/.local/share/aether-dl` on Linux, `%LOCALAPPDATA%\aether-dl` on Windows).
pub fn app_data_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            let p = PathBuf::from(local.trim());
            if p.is_absolute() {
                return p.join("aether-dl");
            }
        }
        if let Ok(prof) = env::var("USERPROFILE") {
            let p = PathBuf::from(prof.trim());
            if p.is_absolute() {
                return p.join("AppData").join("Local").join("aether-dl");
            }
        }
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = env::var("XDG_DATA_HOME") {
            let p = PathBuf::from(xdg.trim());
            if p.is_absolute() {
                return p.join("aether-dl");
            }
        }
    }
    if let Some(dirs) = directories::BaseDirs::new() {
        return dirs.data_local_dir().join("aether-dl");
    }
    PathBuf::from(".").join(".aether-dl")
}

/// Return the canonical cache directory.
pub fn app_cache_dir() -> PathBuf {
    #[cfg(windows)]
    {
        app_data_dir().join("cache")
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = env::var("XDG_CACHE_HOME") {
            let p = PathBuf::from(xdg.trim());
            if p.is_absolute() {
                return p.join("aether-dl");
            }
        }
        if let Some(dirs) = directories::BaseDirs::new() {
            return dirs.cache_dir().join("aether-dl");
        }
        app_data_dir().join("cache")
    }
}

/// Return the user's Downloads directory (XDG on Linux, `SHGetKnownFolderPath` on Windows).
pub fn default_download_dir() -> PathBuf {
    #[cfg(not(windows))]
    {
        if let Ok(env_dl) = env::var("XDG_DOWNLOAD_DIR") {
            let p = PathBuf::from(env_dl.trim());
            if p.is_absolute() {
                return p;
            }
        }
    }
    if let Some(user_dirs) = directories::UserDirs::new() {
        if let Some(dl) = user_dirs.download_dir() {
            return dl.to_path_buf();
        }
        return user_dirs.home_dir().join("Downloads");
    }
    if let Some(base) = directories::BaseDirs::new() {
        return base.home_dir().join("Downloads");
    }
    PathBuf::from(".")
}

/// Locate an external binary safely across Linux and Windows.
/// On Windows, avoids CWD hijacking by checking standard/bundled locations and absolute `PATH` entries only.
pub fn find_binary(name: &str) -> Option<PathBuf> {
    let exe_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let bin_dir = app_data_dir().join("bin");

    #[allow(unused_mut)]
    let mut candidates_names = vec![name.to_string()];
    #[cfg(windows)]
    if !name.to_ascii_lowercase().ends_with(".exe") {
        candidates_names.insert(0, format!("{name}.exe"));
    }

    // 1. Sibling binary / app data bin dir
    for base in [
        exe_dir.as_deref(),
        exe_dir.as_deref().map(|d| d.join("bin")).as_deref(),
        Some(bin_dir.as_path()),
    ]
    .into_iter()
    .flatten()
    {
        for cname in &candidates_names {
            let p = base.join(cname);
            if is_executable_file(&p) {
                return Some(p);
            }
        }
    }

    // 2. Standard system/homebrew/user dirs
    let mut search_dirs: Vec<PathBuf> = Vec::new();
    #[cfg(windows)]
    {
        for env_key in ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"] {
            if let Ok(val) = env::var(env_key) {
                let root = PathBuf::from(val);
                if root.is_absolute() {
                    search_dirs.push(root.join("7-Zip"));
                    search_dirs.push(root.join("WinRAR"));
                    search_dirs.push(root.join("qBittorrent"));
                    search_dirs.push(root.join("Transmission"));
                    search_dirs.push(root.join("aria2"));
                    search_dirs.push(root.join("ffmpeg").join("bin"));
                    search_dirs.push(root.join("Microsoft").join("WinGet").join("Links"));
                }
            }
        }
        if let Ok(sysroot) = env::var("SystemRoot") {
            search_dirs.push(PathBuf::from(sysroot).join("System32"));
        }
        if let Ok(prof) = env::var("USERPROFILE") {
            let p = PathBuf::from(prof);
            search_dirs.push(p.join(".deno").join("bin"));
            search_dirs.push(p.join("scoop").join("shims"));
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(base) = directories::BaseDirs::new() {
            let home = base.home_dir();
            search_dirs.push(home.join(".local").join("bin"));
            search_dirs.push(home.join(".deno").join("bin"));
        }
        search_dirs.push(PathBuf::from("/usr/local/bin"));
        search_dirs.push(PathBuf::from("/usr/bin"));
        search_dirs.push(PathBuf::from("/bin"));
        search_dirs.push(PathBuf::from("/home/linuxbrew/.linuxbrew/bin"));
        search_dirs.push(PathBuf::from("/opt/homebrew/bin"));
        search_dirs.push(PathBuf::from("/snap/bin"));
    }

    // 3. Explicit absolute PATH entries (never `.` on Windows!)
    if let Ok(path_env) = env::var("PATH") {
        for dir in env::split_paths(&path_env) {
            if dir.is_absolute() && !search_dirs.contains(&dir) {
                search_dirs.push(dir);
            }
        }
    }

    for dir in search_dirs {
        for cname in &candidates_names {
            let p = dir.join(cname);
            if is_executable_file(&p) {
                return Some(p);
            }
        }
    }
    None
}

pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(win_long_fs_path(path)) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

/// Read the Windows PE `VS_FIXEDFILEINFO` version in-process without spawning the binary.
/// Prevents Windows Qt GUI binaries (like `qbittorrent.exe`) from showing a `--version` error modal!
#[cfg(windows)]
pub fn read_windows_pe_file_version(path: &Path) -> Option<String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    struct VsFixedFileInfo {
        dw_signature: u32,
        dw_struc_version: u32,
        dw_file_version_ms: u32,
        dw_file_version_ls: u32,
        dw_product_version_ms: u32,
        dw_product_version_ls: u32,
        dw_file_flags_mask: u32,
        dw_file_flags: u32,
        dw_file_os: u32,
        dw_file_type: u32,
        dw_file_subtype: u32,
        dw_file_date_ms: u32,
        dw_file_date_ls: u32,
    }

    #[link(name = "version")]
    unsafe extern "system" {
        fn GetFileVersionInfoSizeW(lptstr_filename: *const u16, lpdw_handle: *mut u32) -> u32;
        fn GetFileVersionInfoW(
            lptstr_filename: *const u16,
            dw_handle: u32,
            dw_len: u32,
            lp_data: *mut c_void,
        ) -> i32;
        fn VerQueryValueW(
            p_block: *const c_void,
            lp_sub_block: *const u16,
            lplp_buffer: *mut *mut c_void,
            pu_len: *mut u32,
        ) -> i32;
    }

    let wide: Vec<u16> = win_long_fs_path(path)
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut handle: u32 = 0;
    let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), &mut handle) };
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let ok = unsafe {
        GetFileVersionInfoW(wide.as_ptr(), handle, size, buf.as_mut_ptr() as *mut c_void)
    };
    if ok == 0 {
        return None;
    }
    let sub: [u16; 2] = [b'\\' as u16, 0];
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    let qok = unsafe { VerQueryValueW(buf.as_ptr() as *const c_void, sub.as_ptr(), &mut ptr, &mut len) };
    if qok == 0 || ptr.is_null() || (len as usize) < std::mem::size_of::<VsFixedFileInfo>() {
        return None;
    }
    let info = unsafe { std::ptr::read_unaligned(ptr as *const VsFixedFileInfo) };
    if info.dw_signature != 0xFEEF_04BD {
        return None;
    }
    let major = (info.dw_file_version_ms >> 16) & 0xFFFF;
    let minor = info.dw_file_version_ms & 0xFFFF;
    let patch = (info.dw_file_version_ls >> 16) & 0xFFFF;
    let build = info.dw_file_version_ls & 0xFFFF;
    if build > 0 {
        Some(format!("{major}.{minor}.{patch}.{build}"))
    } else {
        Some(format!("{major}.{minor}.{patch}"))
    }
}

#[cfg(not(windows))]
pub fn read_windows_pe_file_version(_path: &Path) -> Option<String> {
    None
}

/// Open a local file or directory with the OS default handler.
pub fn open_path(path: &Path) -> bool {
    let clean = strip_win_long_prefix(path);
    open::that_detached(&clean).is_ok()
}

/// Reveal and highlight a file or folder inside the system file manager.
pub fn reveal_in_file_manager(path: &Path) -> bool {
    let clean = strip_win_long_prefix(path);
    let exists = win_long_fs_path(&clean).exists();
    if !exists {
        if let Some(parent) = clean.parent()
            && win_long_fs_path(parent).exists() {
                return open_path(parent);
            }
        return false;
    }

    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use windows_sys::Win32::Foundation::RPC_E_CHANGED_MODE;
        use windows_sys::Win32::System::Com::{
            CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
        };

        #[link(name = "shell32")]
        unsafe extern "system" {
            fn ILCreateFromPathW(psz_path: *const u16) -> *mut c_void;
            fn ILFree(pidl: *const c_void);
            fn SHOpenFolderAndSelectItems(
                pidl_folder: *const c_void,
                cidl: u32,
                apidl: *const *const c_void,
                dw_flags: u32,
            ) -> i32;
        }

        let target = clean.to_string_lossy().replace('/', r"\");
        let wide: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
        let selected = unsafe {
            let hr_com = CoInitializeEx(
                std::ptr::null(),
                (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
            );
            let com_needs_uninit = hr_com >= 0;
            let ok = if hr_com >= 0 || hr_com == RPC_E_CHANGED_MODE {
                let pidl = ILCreateFromPathW(wide.as_ptr());
                if !pidl.is_null() {
                    let hr_open = SHOpenFolderAndSelectItems(pidl, 0, std::ptr::null(), 0);
                    ILFree(pidl);
                    hr_open >= 0
                } else {
                    false
                }
            } else {
                false
            };
            if com_needs_uninit {
                CoUninitialize();
            }
            ok
        };
        if selected {
            true
        } else if win_long_fs_path(&clean).is_dir() {
            open_path(&clean)
        } else if let Some(parent) = clean.parent() {
            open_path(parent)
        } else {
            false
        }
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("open").arg("-R").arg(&clean).spawn().is_ok()
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        // Prefer org.freedesktop.FileManager1.ShowItems via dbus-send / gdbus, then parent open
        if let Ok(abs) = fs::canonicalize(&clean)
            && let Ok(file_uri) = Url::from_file_path(&abs) {
                let mut gdbus = Command::new("gdbus");
                gdbus.args([
                    "call",
                    "--session",
                    "--dest",
                    "org.freedesktop.FileManager1",
                    "--object-path",
                    "/org/freedesktop/FileManager1",
                    "--method",
                    "org.freedesktop.FileManager1.ShowItems",
                    &format!("['{}']", file_uri.as_str().replace('\'', "\\'")),
                    "",
                ]);
                configure_background_command(&mut gdbus);
                gdbus.stdout(Stdio::null()).stderr(Stdio::null());
                if gdbus.status().map(|s| s.success()).unwrap_or(false) {
                    return true;
                }
            }
        if clean.is_dir() {
            open_path(&clean)
        } else if let Some(parent) = clean.parent() {
            open_path(parent)
        } else {
            false
        }
    }
}

/// Open an external `http://` or `https://` URL in the system browser (rejects `file:`, `javascript:`, etc.).
pub fn open_external_url(raw_url: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    open::that_detached(parsed.as_str()).is_ok()
}

#[cfg(any(windows, test))]
const WINDOWS_TOAST_SCRIPT: &str = "\
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; \
$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
$txt = $xml.GetElementsByTagName('text'); \
$txt.Item(0).AppendChild($xml.CreateTextNode($env:AETHER_TOAST_TITLE)) | Out-Null; \
$txt.Item(1).AppendChild($xml.CreateTextNode($env:AETHER_TOAST_BODY)) | Out-Null; \
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:AETHER_TOAST_APP_ID).Show([Windows.UI.Notifications.ToastNotification]::new($xml))";

#[cfg(any(windows, test))]
fn sanitize_toast_env_value(raw: &str) -> String {
    raw.replace('\0', "")
}

/// Send a native desktop notification (best-effort, non-blocking).
pub fn send_desktop_notification(title: &str, body: &str) {
    let title = title.to_string();
    let body = body.to_string();
    std::thread::spawn(move || {
        #[cfg(unix)]
        {
            let _ = notify_rust::Notification::new()
                .appname(APP_NAME)
                .summary(&title)
                .body(&body)
                .icon(APP_ID)
                .timeout(notify_rust::Timeout::Milliseconds(5000))
                .show();
        }
        #[cfg(windows)]
        {
            // Lightweight WinRT toast via PowerShell hidden process (zero string interpolation;
            // user-controlled title/body are passed strictly via environment variables).
            let safe_t = sanitize_toast_env_value(&title);
            let safe_b = sanitize_toast_env_value(&body);
            let sysroot = env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            let ps = PathBuf::from(sysroot)
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe");
            let mut cmd = Command::new(ps);
            cmd.env("AETHER_TOAST_TITLE", &safe_t)
                .env("AETHER_TOAST_BODY", &safe_b)
                .env("AETHER_TOAST_APP_ID", APP_ID)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    WINDOWS_TOAST_SCRIPT,
                ]);
            configure_background_command(&mut cmd);
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
            let _ = cmd.status();
        }
    });
}

/// Kill a spawned child process and its descendant process group safely across Linux & Windows.
pub fn kill_process_tree(pid: u32) {
    if pid == 0 {
        return;
    }
    #[cfg(windows)]
    {
        let sysroot = env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let taskkill = PathBuf::from(sysroot).join("System32").join("taskkill.exe");
        let mut cmd = Command::new(taskkill);
        cmd.args(["/F", "/T", "/PID", &pid.to_string()]);
        configure_background_command(&mut cmd);
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        let _ = cmd.status();
    }
    #[cfg(unix)]
    {
        unsafe {
            let pgid = -(pid as libc::pid_t);
            let _ = libc::kill(pgid, libc::SIGTERM);
            let _ = libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        std::thread::sleep(Duration::from_millis(120));
        unsafe {
            let pgid = -(pid as libc::pid_t);
            let _ = libc::kill(pgid, libc::SIGKILL);
            let _ = libc::kill(pid as libc::pid_t, libc::SIGKILL);
        }
    }
}

/// Single-instance IPC metadata stored at `<data_home>/aether-dl/instance.json` (0o600).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstanceMeta {
    pid: u32,
    port: u16,
    token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleInstancePayload {
    pub token: String,
    pub args: Vec<String>,
    pub cwd: String,
}

const IPC_MAX_CONCURRENT_HANDLERS: usize = 4;
const IPC_MAX_PAYLOAD_BYTES: usize = 512 * 1024;
const IPC_TOTAL_READ_DEADLINE: Duration = Duration::from_millis(500);

struct ActiveIpcGuard(Arc<AtomicUsize>);

impl Drop for ActiveIpcGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_ipc_slot(active: &Arc<AtomicUsize>) -> Option<ActiveIpcGuard> {
    let mut cur = active.load(Ordering::Acquire);
    loop {
        if cur >= IPC_MAX_CONCURRENT_HANDLERS {
            return None;
        }
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Some(ActiveIpcGuard(active.clone())),
            Err(actual) => cur = actual,
        }
    }
}

fn read_ipc_payload_bounded(
    stream: &mut TcpStream,
    max_bytes: usize,
    total_deadline: Duration,
) -> std::io::Result<Vec<u8>> {
    let deadline = Instant::now() + total_deadline;
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "IPC read exceeded total wall-clock deadline",
            ));
        };
        if remaining.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "IPC read exceeded total wall-clock deadline",
            ));
        }
        stream.set_read_timeout(Some(remaining))?;
        let budget = max_bytes.saturating_sub(buf.len());
        if budget == 0 {
            let mut probe = [0u8; 1];
            match stream.read(&mut probe) {
                Ok(0) => return Ok(buf),
                Ok(_) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "IPC payload exceeded size limit",
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        let read_len = tmp.len().min(budget);
        match stream.read(&mut tmp[..read_len]) {
            Ok(0) => return Ok(buf),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn handle_ipc_connection(
    mut stream: TcpStream,
    token: &str,
    cb: &(dyn Fn(Vec<String>) + Send + Sync),
) {
    if let Ok(buf) =
        read_ipc_payload_bounded(&mut stream, IPC_MAX_PAYLOAD_BYTES, IPC_TOTAL_READ_DEADLINE)
        && let Ok(payload) = serde_json::from_slice::<SingleInstancePayload>(&buf)
        && payload.token == token
    {
        let _ = stream.write_all(b"OK");
        let resolved = resolve_forwarded_args(&payload.args, &payload.cwd);
        cb(resolved);
    }
}

fn spawn_ipc_listener<F>(
    listener: TcpListener,
    token: String,
    stop_flag: Arc<AtomicBool>,
    on_remote_args: F,
) -> std::io::Result<()>
where
    F: Fn(Vec<String>) + Send + Sync + 'static,
{
    let cb: Arc<dyn Fn(Vec<String>) + Send + Sync> = Arc::new(on_remote_args);
    let active_handlers = Arc::new(AtomicUsize::new(0));
    let _ = listener.set_nonblocking(true);

    std::thread::Builder::new()
        .name("aether-ipc".into())
        .spawn(move || {
            while !stop_flag.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        // Accepted sockets inherit non-blocking mode on Windows/macOS; restore blocking immediately.
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let Some(slot_guard) = try_acquire_ipc_slot(&active_handlers) else {
                            drop(stream);
                            continue;
                        };
                        let tok = token.clone();
                        let cb = cb.clone();
                        let _ = std::thread::Builder::new()
                            .name("aether-ipc-conn".into())
                            .spawn(move || {
                                let _guard = slot_guard;
                                handle_ipc_connection(stream, &tok, &*cb);
                            });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(80));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(120));
                    }
                }
            }
        })?;
    Ok(())
}

/// Holds the single-instance lock (including Windows named mutex `dev.n3k0ch1.AetherDL.Mutex`)
/// and local authenticated loopback IPC listener for handing off URLs/`.torrent` args.
pub struct SingleInstanceGuard {
    meta_path: PathBuf,
    stop_flag: Arc<AtomicBool>,
    #[cfg(windows)]
    mutex_handle: isize,
}

impl SingleInstanceGuard {
    /// Attempt to become the primary instance. If another instance is already running,
    /// forwards `args` + caller `cwd` to it and returns `Ok(None)`.
    pub fn acquire_or_forward<F>(args: &[String], on_remote_args: F) -> std::io::Result<Option<Self>>
    where
        F: Fn(Vec<String>) + Send + Sync + 'static,
    {
        let data_dir = app_data_dir();
        fs::create_dir_all(win_long_fs_path(&data_dir))?;
        enforce_private_permissions(&data_dir, true);
        let meta_path = data_dir.join("instance.json");

        // Try handing off to an existing live instance first
        if let Ok(raw) = fs::read_to_string(win_long_fs_path(&meta_path))
            && let Ok(meta) = serde_json::from_str::<InstanceMeta>(&raw)
                && try_forward_to_instance(&meta, args) {
                    return Ok(None);
                }

        // Acquire Win32 Inno Setup mutex (`dev.n3k0ch1.AetherDL.Mutex`) on Windows
        #[cfg(windows)]
        let mutex_handle = acquire_windows_app_mutex();

        // Bind authenticated loopback listener on an ephemeral port
        let listener = bind_exclusive_loopback()?;
        let port = listener.local_addr()?.port();
        let token = uuid::Uuid::new_v4().simple().to_string();
        let meta = InstanceMeta {
            pid: std::process::id(),
            port,
            token: token.clone(),
        };

        // Atomic write with 0o600 permissions
        let tmp = data_dir.join(format!(".instance.{}.tmp", std::process::id()));
        let bytes = serde_json::to_vec(&meta).unwrap_or_default();
        fs::write(win_long_fs_path(&tmp), &bytes)?;
        enforce_private_permissions(&tmp, false);
        let _ = fs::rename(win_long_fs_path(&tmp), win_long_fs_path(&meta_path));
        enforce_private_permissions(&meta_path, false);

        let stop_flag = Arc::new(AtomicBool::new(false));
        spawn_ipc_listener(listener, token, stop_flag.clone(), on_remote_args)?;

        Ok(Some(Self {
            meta_path,
            stop_flag,
            #[cfg(windows)]
            mutex_handle,
        }))
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.stop_flag
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = fs::remove_file(win_long_fs_path(&self.meta_path));
        #[cfg(windows)]
        if self.mutex_handle != 0 {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(
                    self.mutex_handle as windows_sys::Win32::Foundation::HANDLE,
                );
            }
        }
    }
}

#[cfg(windows)]
fn acquire_windows_app_mutex() -> isize {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let wide: Vec<u16> = OsStr::new(crate::WIN32_APP_MUTEX)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe { CreateMutexW(std::ptr::null(), 0, wide.as_ptr()) as isize }
}

/// Bind `127.0.0.1:0` with `SO_EXCLUSIVEADDRUSE` on Windows and never `SO_REUSEADDR`.
pub fn bind_exclusive_loopback() -> std::io::Result<TcpListener> {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        let opt: i32 = 1;
        // SO_EXCLUSIVEADDRUSE = !SO_REUSEADDR = -5
        unsafe {
            windows_sys::Win32::Networking::WinSock::setsockopt(
                sock.as_raw_socket() as usize,
                0xFFFF,
                !0x0004,
                &opt as *const i32 as *const u8,
                std::mem::size_of::<i32>() as i32,
            );
        }
    }
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    sock.bind(&addr.into())?;
    sock.listen(16)?;
    Ok(sock.into())
}

fn try_forward_to_instance(meta: &InstanceMeta, args: &[String]) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, meta.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(600)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let cwd = env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let payload = SingleInstancePayload {
        token: meta.token.clone(),
        args: args.to_vec(),
        cwd,
    };
    let Ok(bytes) = serde_json::to_vec(&payload) else {
        return false;
    };
    if stream.write_all(&bytes).is_err() {
        return false;
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut ack = [0u8; 8];
    matches!(stream.read(&mut ack), Ok(n) if n >= 2 && &ack[..2] == b"OK")
}

fn resolve_forwarded_args(args: &[String], caller_cwd: &str) -> Vec<String> {
    let cwd_path = PathBuf::from(caller_cwd);
    args.iter()
        .map(|a| {
            let trimmed = a.trim();
            if trimmed.contains("://") || trimmed.starts_with("magnet:") || trimmed.starts_with("data:") {
                return trimmed.to_string();
            }
            let p = Path::new(trimmed);
            if !p.is_absolute() && !caller_cwd.is_empty() {
                let joined = cwd_path.join(p);
                if win_long_fs_path(&joined).exists() {
                    return joined.to_string_lossy().into_owned();
                }
            }
            trimmed.to_string()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_toast_script_uses_static_env_vars_and_strips_nul() {
        assert!(WINDOWS_TOAST_SCRIPT.contains("$env:AETHER_TOAST_TITLE"));
        assert!(WINDOWS_TOAST_SCRIPT.contains("$env:AETHER_TOAST_BODY"));
        assert!(WINDOWS_TOAST_SCRIPT.contains("$env:AETHER_TOAST_APP_ID"));
        assert!(!WINDOWS_TOAST_SCRIPT.contains("{safe_t}"));
        assert!(!WINDOWS_TOAST_SCRIPT.contains("{safe_b}"));

        // Unicode smart quotes (U+2018..=U+201B) remain inert data in env vars, NULs stripped
        let malicious = "hello\0\u{2018}); calc.exe; #\u{2019}\u{201A}\u{201B}";
        let sanitized = sanitize_toast_env_value(malicious);
        assert!(!sanitized.contains('\0'));
        assert_eq!(sanitized, "hello\u{2018}); calc.exe; #\u{2019}\u{201A}\u{201B}");
    }

    #[test]
    fn ipc_listener_resists_slowloris_enforces_total_deadline_and_caps_concurrency() {
        let listener = bind_exclusive_loopback().unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = "test-ipc-token-123".to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new(parking_lot::Mutex::new(Vec::<Vec<String>>::new()));
        let rec_cb = received.clone();

        spawn_ipc_listener(listener, token.clone(), stop.clone(), move |args| {
            rec_cb.lock().push(args);
        })
        .unwrap();

        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

        // 1. Open 2 slowloris clients that trickle 1 byte every 80ms without closing.
        let mut slow_handles = Vec::new();
        for _ in 0..2 {
            let h = std::thread::spawn(move || {
                let mut s = TcpStream::connect(addr).unwrap();
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let start = Instant::now();
                let mut eof_or_err = false;
                for _ in 0..20 {
                    if s.write_all(b"{").is_err() {
                        eof_or_err = true;
                        break;
                    }
                    // Check if server closed its side after the 500ms wall-clock deadline
                    let _ = s.set_nonblocking(true);
                    let mut b = [0u8; 1];
                    match s.read(&mut b) {
                        Ok(0) => {
                            eof_or_err = true;
                            break;
                        }
                        Err(e) if e.kind() != std::io::ErrorKind::WouldBlock => {
                            eof_or_err = true;
                            break;
                        }
                        _ => {}
                    }
                    let _ = s.set_nonblocking(false);
                    std::thread::sleep(Duration::from_millis(80));
                }
                (eof_or_err, start.elapsed())
            });
            slow_handles.push(h);
        }

        std::thread::sleep(Duration::from_millis(120));

        // 2. Legitimate handoff MUST succeed immediately while slowloris connections are active!
        let meta = InstanceMeta {
            pid: std::process::id(),
            port,
            token: token.clone(),
        };
        let t0 = Instant::now();
        assert!(
            try_forward_to_instance(&meta, &["https://example.com/file.zip".into()]),
            "legitimate IPC handoff must not be stalled by slowloris peers"
        );
        assert!(
            t0.elapsed() < Duration::from_millis(400),
            "legitimate handoff took too long: {:?}",
            t0.elapsed()
        );
        // Wait briefly for callback delivery
        for _ in 0..20 {
            if !received.lock().is_empty() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            received.lock().as_slice(),
            &[vec!["https://example.com/file.zip".to_string()]]
        );

        // 3. Slowloris tricklers MUST be terminated by the 500ms total wall-clock deadline!
        for h in slow_handles {
            let (closed, elapsed) = h.join().unwrap();
            assert!(closed, "slowloris connection must be closed by total wall-clock deadline");
            assert!(
                elapsed < Duration::from_millis(1500),
                "slowloris connection lingered too long: {elapsed:?}"
            );
        }

        // 4. Saturate all 4 handler slots, verify a 5th connection is dropped cleanly, then recover after deadline.
        let mut saturators = Vec::new();
        for _ in 0..IPC_MAX_CONCURRENT_HANDLERS {
            saturators.push(TcpStream::connect(addr).unwrap());
        }
        std::thread::sleep(Duration::from_millis(180));
        let mut fifth = TcpStream::connect(addr).unwrap();
        let _ = fifth.set_read_timeout(Some(Duration::from_millis(400)));
        let mut probe = [0u8; 4];
        // Either closed immediately (Ok(0)) or connection reset when pool is at capacity
        let fifth_res = fifth.read(&mut probe);
        assert!(
            matches!(fifth_res, Ok(0))
                || matches!(
                    &fifth_res,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset
                ),
            "expected 5th connection dropped at capacity, got: {fifth_res:?}"
        );
        drop(fifth);

        // Wait past the 500ms deadline so saturators are evicted even while still held open
        std::thread::sleep(Duration::from_millis(600));
        assert!(
            try_forward_to_instance(&meta, &["https://example.com/recovered.bin".into()]),
            "IPC listener must recover after slowloris slots expire"
        );
        drop(saturators);
        stop.store(true, Ordering::Relaxed);
    }
}
