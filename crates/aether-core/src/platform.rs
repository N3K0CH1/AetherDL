// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

//! Cross-platform OS paths, binary lookup, shell opening, PE version reading,
//! coalesced desktop notifications, D-Bus 5 desktop integration, sleep inhibition,
//! system monospace font detection, and hardened single-instance IPC handoff.

use std::env;
use std::fmt;
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::fs_io::{
    enforce_private_permissions, safe_replace, strip_win_long_prefix, win_long_fs_path,
};
use crate::security::constant_time_eq;
#[cfg(windows)]
use crate::{APP_ID, APP_NAME};

#[cfg(windows)]
pub const CREATE_NO_WINDOW: u32 = windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
#[cfg(windows)]
pub const CREATE_NEW_PROCESS_GROUP: u32 =
    windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP;

/// Apply hidden/detached child process creation flags (`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`
/// on Windows, `process_group(0)` on Unix so `kill_process_tree` terminates grandchildren cleanly
/// without sharing the parent's process group).
pub fn configure_background_command(cmd: &mut Command) {
    cmd.stdin(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
}

/// Apply hidden/detached child process creation flags to a `tokio::process::Command`
/// (`CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP` on Windows, `process_group(0)` on Unix).
pub fn configure_async_background_command(cmd: &mut tokio::process::Command) {
    cmd.stdin(Stdio::null());
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }
}

/// Assign a spawned child process (by PID) to a process-wide Win32 Job Object configured with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, ensuring Windows automatically terminates the child
/// and all of its descendants if AetherDL exits or crashes.
///
/// Unlike Linux `PR_SET_PDEATHSIG`, Win32 Job Objects are process-scoped and unaffected by
/// worker-thread teardown in Tokio thread pools. No-op returning `false` on non-Windows.
pub fn attach_child_to_kill_on_close_job(pid: u32) -> bool {
    attach_child_to_kill_on_close_job_from_handle(pid, None)
}

#[cfg(windows)]
fn attach_child_to_kill_on_close_job_from_handle(pid: u32, raw_proc_handle: Option<isize>) -> bool {
    if !is_safe_kill_target_pid(pid) {
        return false;
    }
    use parking_lot::Mutex;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    static KILL_ON_CLOSE_JOB: Mutex<Option<isize>> = Mutex::new(None);
    let job_raw = {
        let mut guard = KILL_ON_CLOSE_JOB.lock();
        if let Some(existing) = *guard {
            existing
        } else {
            // SAFETY: creates an anonymous Win32 Job Object kept open for the lifetime of this
            // process so closing the handle on process exit/crash kills all assigned children.
            // Cached only on success so a transient failure never permanently disables fallback.
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return false;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = unsafe {
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const std::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            };
            if ok == 0 {
                unsafe {
                    CloseHandle(job);
                }
                return false;
            }
            let raw = job as isize;
            *guard = Some(raw);
            raw
        }
    };
    // SAFETY: `pid` has been validated by `is_safe_kill_target_pid`; borrowed handles are never
    // closed, and any fallback `OpenProcess` handle is closed immediately after assignment.
    unsafe {
        if let Some(raw) = raw_proc_handle
            && raw != 0
            && raw != -1
            && AssignProcessToJobObject(job_raw as HANDLE, raw as HANDLE) != 0
        {
            return true;
        }
        let proc_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
        if proc_handle.is_null() {
            return false;
        }
        let ok = AssignProcessToJobObject(job_raw as HANDLE, proc_handle);
        CloseHandle(proc_handle);
        ok != 0
    }
}

#[cfg(not(windows))]
fn attach_child_to_kill_on_close_job_from_handle(
    pid: u32,
    _raw_proc_handle: Option<isize>,
) -> bool {
    let _ = pid;
    false
}

/// RAII process-tree lifetime guard for spawned background child processes.
///
/// On Windows, allocates a dedicated per-child Win32 Job Object with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (falling back to the process-wide job if nested job
/// creation is unavailable). Terminating or dropping the guard reliably reaps the child and
/// EVERY descendant grandchild — even if the direct child already exited and its PID was freed.
/// On Unix, pairs with `process_group(0)` so `kill_process_tree` kills the child's entire PGID.
pub struct ChildProcessTreeGuard {
    pid: u32,
    disarmed: bool,
    #[cfg(unix)]
    pgid_only: bool,
    #[cfg(windows)]
    job: Option<isize>,
    #[cfg(windows)]
    global_job_attached: bool,
}

#[cfg(windows)]
fn assign_per_child_job_from_handle(
    pid: u32,
    raw_proc_handle: Option<isize>,
) -> (Option<isize>, bool) {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    let mut per_child_job: Option<isize> = None;
    unsafe {
        let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if !h.is_null() {
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if SetInformationJobObject(
                h,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const std::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            ) != 0
            {
                let mut assigned = false;
                if let Some(raw) = raw_proc_handle
                    && raw != 0
                    && raw != -1
                    && AssignProcessToJobObject(h, raw as HANDLE) != 0
                {
                    assigned = true;
                }
                if !assigned {
                    let proc_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
                    if !proc_handle.is_null() {
                        assigned = AssignProcessToJobObject(h, proc_handle) != 0;
                        CloseHandle(proc_handle);
                    }
                }
                if assigned {
                    per_child_job = Some(h as isize);
                }
            }
            if per_child_job.is_none() {
                CloseHandle(h);
            }
        }
    }
    let global_job_attached = if per_child_job.is_none() {
        attach_child_to_kill_on_close_job_from_handle(pid, raw_proc_handle)
    } else {
        false
    };
    (per_child_job, global_job_attached)
}

impl ChildProcessTreeGuard {
    /// Attach to a spawned child process PID (`0` or unsafe PID creates an inert guard).
    pub fn attach(pid: u32) -> Self {
        if !is_safe_kill_target_pid(pid) {
            return Self {
                pid: 0,
                disarmed: true,
                #[cfg(unix)]
                pgid_only: false,
                #[cfg(windows)]
                job: None,
                #[cfg(windows)]
                global_job_attached: false,
            };
        }
        #[cfg(windows)]
        let (job, global_job_attached) = assign_per_child_job_from_handle(pid, None);
        Self {
            pid,
            disarmed: false,
            #[cfg(unix)]
            pgid_only: false,
            #[cfg(windows)]
            job,
            #[cfg(windows)]
            global_job_attached,
        }
    }

    /// Attach to a spawned Windows child using its live process `HANDLE` (e.g.
    /// `PROCESS_INFORMATION.hProcess` before `ResumeThread` or `Child::as_raw_handle()`),
    /// eliminating `OpenProcess` races/failures when assigning the per-child Job Object.
    /// Does not take ownership of `raw_proc_handle`.
    #[cfg(windows)]
    pub fn attach_windows_handle(pid: u32, raw_proc_handle: isize) -> Self {
        if !is_safe_kill_target_pid(pid) {
            return Self {
                pid: 0,
                disarmed: true,
                job: None,
                global_job_attached: false,
            };
        }
        let (job, global_job_attached) =
            assign_per_child_job_from_handle(pid, Some(raw_proc_handle));
        Self {
            pid,
            disarmed: false,
            job,
            global_job_attached,
        }
    }

    /// Returns `true` when this Windows guard owns a dedicated per-child Job Object.
    #[cfg(windows)]
    pub fn has_per_child_job(&self) -> bool {
        self.job.is_some()
    }

    /// Returns `true` when per-child Job creation failed and the child was attached to the
    /// process-wide `KILL_ON_JOB_CLOSE` fallback Job Object instead.
    #[cfg(windows)]
    pub fn has_global_job_fallback(&self) -> bool {
        self.global_job_attached
    }

    pub fn pid(&self) -> u32 {
        #[cfg(unix)]
        if self.pgid_only {
            return 0;
        }
        self.pid
    }

    /// Clear the tracked direct-child PID after the direct child process has already been
    /// reaped (e.g. a launcher stub like Windows Opera `launcher.exe` or a Unix wrapper script
    /// exiting 0), while preserving safe descendant teardown without risking PID-reuse kills:
    /// - On Windows, zeroes `self.pid` and keeps any attached per-child Win32 Job Object active
    ///   (never retaining a reaped wrapper PID for `taskkill /PID`).
    /// - On Unix, switches to PGID-only signaling (`kill(-pgid, ...)`) so surviving descendants
    ///   in the child's process group are still terminated without signaling the reaped leader PID.
    pub fn clear_pid_keep_job(&mut self) {
        #[cfg(windows)]
        {
            self.pid = 0;
        }
        #[cfg(unix)]
        {
            if self.pid != 0 {
                self.pgid_only = true;
            }
        }
    }

    /// Synchronously terminate the child and all of its descendants.
    /// Strictly idempotent: safe to call multiple times without ever re-signaling a freed PID.
    pub fn terminate(&mut self) {
        self.disarmed = true;
        let pid = std::mem::take(&mut self.pid);
        #[cfg(windows)]
        {
            if let Some(raw) = self.job.take() {
                use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
                use windows_sys::Win32::System::JobObjects::TerminateJobObject;
                unsafe {
                    let _ = TerminateJobObject(raw as HANDLE, 1);
                    CloseHandle(raw as HANDLE);
                }
                return;
            }
        }
        #[cfg(unix)]
        {
            let pgid_only = std::mem::take(&mut self.pgid_only);
            if pid != 0 {
                if pgid_only {
                    kill_process_group_only(pid);
                } else {
                    kill_process_tree(pid);
                }
            }
        }
        #[cfg(not(unix))]
        if pid != 0 {
            kill_process_tree(pid);
        }
    }

    /// Asynchronously terminate the child and all of its descendants without blocking Tokio.
    /// Strictly idempotent: safe to call multiple times without ever re-signaling a freed PID.
    pub async fn terminate_async(&mut self) {
        self.disarmed = true;
        let pid = std::mem::take(&mut self.pid);
        #[cfg(windows)]
        {
            if let Some(raw) = self.job.take() {
                use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
                use windows_sys::Win32::System::JobObjects::TerminateJobObject;
                unsafe {
                    let _ = TerminateJobObject(raw as HANDLE, 1);
                    CloseHandle(raw as HANDLE);
                }
                return;
            }
        }
        #[cfg(unix)]
        {
            let pgid_only = std::mem::take(&mut self.pgid_only);
            if pid != 0 {
                if pgid_only {
                    kill_process_group_only_async(pid).await;
                } else {
                    kill_process_tree_async(pid).await;
                }
            }
        }
        #[cfg(not(unix))]
        if pid != 0 {
            kill_process_tree_async(pid).await;
        }
    }

    /// Mark the child as cleanly exited and drained so `Drop` will not signal its PGID on Unix.
    /// On Windows, the per-child Job Object handle is closed on `Drop`, reaping any stray
    /// grandchildren that survived child exit.
    pub fn disarm(&mut self) {
        self.disarmed = true;
    }
}

impl Drop for ChildProcessTreeGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if let Some(raw) = self.job.take() {
                use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
                use windows_sys::Win32::System::JobObjects::TerminateJobObject;
                unsafe {
                    if !self.disarmed {
                        let _ = TerminateJobObject(raw as HANDLE, 1);
                    }
                    // Closing a KILL_ON_JOB_CLOSE handle also reaps any surviving grandchildren.
                    CloseHandle(raw as HANDLE);
                }
                return;
            }
        }
        if !self.disarmed && self.pid != 0 {
            #[cfg(unix)]
            if self.pgid_only {
                kill_process_group_only(self.pid);
                return;
            }
            kill_process_tree(self.pid);
        }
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

#[cfg(any(windows, test))]
fn windows_binary_candidate_names(name: &str) -> Vec<String> {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase());
    match ext.as_deref() {
        None => vec![format!("{name}.exe")],
        Some("exe" | "com") => vec![name.to_string()],
        Some(_) => vec![format!("{name}.exe"), name.to_string()],
    }
}

#[cfg(any(windows, test))]
fn has_windows_executable_ext(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe") || ext.eq_ignore_ascii_case("com"))
}

/// Locate an external binary safely across Linux and Windows.
/// On Windows, avoids CWD hijacking by checking standard/bundled locations and absolute `PATH` entries only,
/// and searches only `format!("{name}.exe")` when `name` has no extension so POSIX scripts never match.
pub fn find_binary(name: &str) -> Option<PathBuf> {
    let exe_dir = env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let bin_dir = app_data_dir().join("bin");

    #[cfg(windows)]
    let candidates_names = windows_binary_candidate_names(name);
    #[cfg(not(windows))]
    let candidates_names = vec![name.to_string()];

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
    #[cfg(windows)]
    {
        meta.is_file() && has_windows_executable_ext(path)
    }
    #[cfg(all(not(unix), not(windows)))]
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
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FFI_SIGNATURE, VS_FIXEDFILEINFO,
        VerQueryValueW,
    };

    let wide: Vec<u16> = win_long_fs_path(path)
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut handle: u32 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16 and `handle` is a valid out-pointer.
    let size = unsafe { GetFileVersionInfoSizeW(wide.as_ptr(), &mut handle) };
    if size == 0 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    // SAFETY: `buf` is allocated with `size` bytes as reported by `GetFileVersionInfoSizeW`.
    let ok = unsafe {
        GetFileVersionInfoW(wide.as_ptr(), handle, size, buf.as_mut_ptr() as *mut c_void)
    };
    if ok == 0 {
        return None;
    }
    let sub: [u16; 2] = [b'\\' as u16, 0];
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    // SAFETY: `buf` contains the version resource block and `sub` is NUL-terminated `"\\"`.
    let qok = unsafe {
        VerQueryValueW(
            buf.as_ptr() as *const c_void,
            sub.as_ptr(),
            &mut ptr,
            &mut len,
        )
    };
    if qok == 0 || ptr.is_null() || (len as usize) < std::mem::size_of::<VS_FIXEDFILEINFO>() {
        return None;
    }
    // SAFETY: `VerQueryValueW` succeeded and verified `len >= size_of::<VS_FIXEDFILEINFO>()` inside `buf`.
    let info = unsafe { std::ptr::read_unaligned(ptr as *const VS_FIXEDFILEINFO) };
    if info.dwSignature != VS_FFI_SIGNATURE as u32 {
        return None;
    }
    let major = (info.dwFileVersionMS >> 16) & 0xFFFF;
    let minor = info.dwFileVersionMS & 0xFFFF;
    let patch = (info.dwFileVersionLS >> 16) & 0xFFFF;
    let build = info.dwFileVersionLS & 0xFFFF;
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

// ── Linux D-Bus 5 Actor (Notifications, Tray Detection, FileManager1, Sleep Inhibit) ──────

#[cfg(target_os = "linux")]
mod linux_dbus {
    use std::collections::HashMap;
    use std::future::Future;
    use std::sync::{OnceLock, mpsc as std_mpsc};
    use std::time::{Duration, Instant};

    use tokio::sync::mpsc;
    use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

    use crate::{APP_ID, APP_NAME};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) enum LinuxInhibitHandle {
        ScreenSaver(u32),
        Portal(OwnedObjectPath),
    }

    enum DbusRequest {
        Notify {
            title: String,
            body: String,
        },
        HasStatusNotifierTray {
            deadline: Instant,
            reply: std_mpsc::SyncSender<bool>,
        },
        ShowItems {
            uri: String,
            deadline: Instant,
            reply: std_mpsc::SyncSender<bool>,
        },
        InhibitSleep {
            reason: String,
            deadline: Instant,
            reply: std_mpsc::SyncSender<Option<LinuxInhibitHandle>>,
        },
        UninhibitSleep {
            handle: LinuxInhibitHandle,
        },
    }

    static DBUS_TX: OnceLock<Option<mpsc::UnboundedSender<DbusRequest>>> = OnceLock::new();

    fn sender() -> Option<&'static mpsc::UnboundedSender<DbusRequest>> {
        DBUS_TX
            .get_or_init(|| {
                let (tx, rx) = mpsc::unbounded_channel::<DbusRequest>();
                let spawned = std::thread::Builder::new()
                    .name("aether-dbus".into())
                    .spawn(move || run_dbus_actor(rx));
                if spawned.is_ok() { Some(tx) } else { None }
            })
            .as_ref()
    }

    async fn ensure_session_conn(
        slot: &mut Option<zbus::Connection>,
        timeout: Duration,
    ) -> Option<zbus::Connection> {
        if let Some(ref conn) = *slot {
            if !conn.is_closed() {
                return Some(conn.clone());
            }
            *slot = None;
        }
        let built = tokio::time::timeout(timeout, async {
            let builder = zbus::connection::Builder::session().ok()?;
            builder.build().await.ok()
        })
        .await
        .ok()
        .flatten();
        if let Some(conn) = built {
            *slot = Some(conn.clone());
            Some(conn)
        } else {
            None
        }
    }

    async fn uninhibit_on_conn(conn: &zbus::Connection, handle: LinuxInhibitHandle) {
        match handle {
            LinuxInhibitHandle::ScreenSaver(cookie) => {
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    conn.call_method(
                        Some("org.freedesktop.ScreenSaver"),
                        "/org/freedesktop/ScreenSaver",
                        Some("org.freedesktop.ScreenSaver"),
                        "UnInhibit",
                        &(cookie,),
                    ),
                )
                .await;
            }
            LinuxInhibitHandle::Portal(path) => {
                let _ = tokio::time::timeout(
                    Duration::from_secs(1),
                    conn.call_method(
                        Some("org.freedesktop.portal.Desktop"),
                        path.as_str(),
                        Some("org.freedesktop.portal.Request"),
                        "Close",
                        &(),
                    ),
                )
                .await;
            }
        }
    }

    pub(super) async fn deliver_inhibit_reply<F, Fut>(
        reply: std_mpsc::SyncSender<Option<LinuxInhibitHandle>>,
        handle: Option<LinuxInhibitHandle>,
        on_leaked: F,
    ) where
        F: FnOnce(LinuxInhibitHandle) -> Fut,
        Fut: Future<Output = ()>,
    {
        if let Err(std_mpsc::SendError(Some(leaked))) = reply.send(handle) {
            on_leaked(leaked).await;
        }
    }

    fn run_dbus_actor(mut rx: mpsc::UnboundedReceiver<DbusRequest>) {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
        else {
            return;
        };

        rt.block_on(async move {
            let mut conn_slot: Option<zbus::Connection> = None;
            while let Some(req) = rx.recv().await {
                match req {
                    DbusRequest::Notify { title, body } => {
                        let Some(conn) =
                            ensure_session_conn(&mut conn_slot, Duration::from_secs(2)).await
                        else {
                            continue;
                        };
                        tokio::spawn(async move {
                            let mut hints: HashMap<&str, Value<'_>> = HashMap::new();
                            hints.insert("desktop-entry", Value::from(APP_ID));
                            let actions: &[&str] = &[];
                            let res = tokio::time::timeout(
                                Duration::from_secs(3),
                                conn.call_method(
                                    Some("org.freedesktop.Notifications"),
                                    "/org/freedesktop/Notifications",
                                    Some("org.freedesktop.Notifications"),
                                    "Notify",
                                    &(
                                        APP_NAME,
                                        0u32,
                                        APP_ID,
                                        title.as_str(),
                                        body.as_str(),
                                        actions,
                                        hints,
                                        5000i32,
                                    ),
                                ),
                            )
                            .await;
                            if matches!(res, Ok(Err(zbus::Error::InputOutput(_)))) {
                                let _ = conn.close().await;
                            }
                        });
                    }
                    DbusRequest::HasStatusNotifierTray { deadline, reply } => {
                        let Some(remaining) = deadline.checked_duration_since(Instant::now())
                        else {
                            let _ = reply.send(false);
                            continue;
                        };
                        let Some(conn) = ensure_session_conn(
                            &mut conn_slot,
                            remaining.min(Duration::from_millis(450)),
                        )
                        .await
                        else {
                            let _ = reply.send(false);
                            continue;
                        };
                        tokio::spawn(async move {
                            let tokio_deadline = tokio::time::Instant::from_std(deadline);
                            let mut io_err = false;
                            let ok = tokio::time::timeout_at(tokio_deadline, async {
                                let has_owner_msg = match conn
                                    .call_method(
                                        Some("org.freedesktop.DBus"),
                                        "/org/freedesktop/DBus",
                                        Some("org.freedesktop.DBus"),
                                        "NameHasOwner",
                                        &("org.kde.StatusNotifierWatcher",),
                                    )
                                    .await
                                {
                                    Ok(msg) => msg,
                                    Err(zbus::Error::InputOutput(_)) => {
                                        io_err = true;
                                        return None;
                                    }
                                    Err(_) => return None,
                                };
                                let has_owner: bool = has_owner_msg.body().deserialize().ok()?;
                                if !has_owner {
                                    return Some(false);
                                }
                                let prop_msg = match conn
                                    .call_method(
                                        Some("org.kde.StatusNotifierWatcher"),
                                        "/StatusNotifierWatcher",
                                        Some("org.freedesktop.DBus.Properties"),
                                        "Get",
                                        &(
                                            "org.kde.StatusNotifierWatcher",
                                            "IsStatusNotifierHostRegistered",
                                        ),
                                    )
                                    .await
                                {
                                    Ok(msg) => msg,
                                    Err(zbus::Error::InputOutput(_)) => {
                                        io_err = true;
                                        return None;
                                    }
                                    Err(_) => return None,
                                };
                                let val: OwnedValue = prop_msg.body().deserialize().ok()?;
                                bool::try_from(val).ok()
                            })
                            .await
                            .ok()
                            .flatten()
                            .unwrap_or(false);
                            if io_err {
                                let _ = conn.close().await;
                            }
                            let _ = reply.send(ok);
                        });
                    }
                    DbusRequest::ShowItems {
                        uri,
                        deadline,
                        reply,
                    } => {
                        let Some(remaining) = deadline.checked_duration_since(Instant::now())
                        else {
                            let _ = reply.send(false);
                            continue;
                        };
                        let Some(conn) = ensure_session_conn(
                            &mut conn_slot,
                            remaining.min(Duration::from_secs(2)),
                        )
                        .await
                        else {
                            let _ = reply.send(false);
                            continue;
                        };
                        tokio::spawn(async move {
                            let tokio_deadline = tokio::time::Instant::from_std(deadline);
                            let res = tokio::time::timeout_at(tokio_deadline, async {
                                let uris = [uri.as_str()];
                                conn.call_method(
                                    Some("org.freedesktop.FileManager1"),
                                    "/org/freedesktop/FileManager1",
                                    Some("org.freedesktop.FileManager1"),
                                    "ShowItems",
                                    &(&uris[..], ""),
                                )
                                .await
                            })
                            .await;
                            if matches!(res, Ok(Err(zbus::Error::InputOutput(_)))) {
                                let _ = conn.close().await;
                            }
                            let _ = reply.send(matches!(res, Ok(Ok(_))));
                        });
                    }
                    DbusRequest::InhibitSleep {
                        reason,
                        deadline,
                        reply,
                    } => {
                        let Some(remaining) = deadline.checked_duration_since(Instant::now())
                        else {
                            let _ = reply.send(None);
                            continue;
                        };
                        let Some(conn) = ensure_session_conn(
                            &mut conn_slot,
                            remaining.min(Duration::from_millis(400)),
                        )
                        .await
                        else {
                            let _ = reply.send(None);
                            continue;
                        };
                        if Instant::now() >= deadline {
                            let _ = reply.send(None);
                            continue;
                        }
                        tokio::spawn(async move {
                            let mut handle: Option<LinuxInhibitHandle> = None;
                            let mut io_err = false;
                            // Primary: org.freedesktop.ScreenSaver.Inhibit
                            // Allow up to 2s for an already-sent call to complete so a late
                            // cookie is cleaned up via `uninhibit_on_conn` instead of leaking.
                            if Instant::now() < deadline {
                                match tokio::time::timeout(
                                    Duration::from_secs(2),
                                    conn.call_method(
                                        Some("org.freedesktop.ScreenSaver"),
                                        "/org/freedesktop/ScreenSaver",
                                        Some("org.freedesktop.ScreenSaver"),
                                        "Inhibit",
                                        &(APP_NAME, reason.as_str()),
                                    ),
                                )
                                .await
                                {
                                    Ok(Ok(msg)) => {
                                        if let Ok(cookie) = msg.body().deserialize::<u32>() {
                                            handle = Some(LinuxInhibitHandle::ScreenSaver(cookie));
                                        }
                                    }
                                    Ok(Err(zbus::Error::InputOutput(_))) => {
                                        io_err = true;
                                    }
                                    _ => {}
                                }
                            }
                            // Fallback: org.freedesktop.portal.Inhibit (flag 4 = Suspend)
                            if handle.is_none() && !io_err && Instant::now() < deadline {
                                let mut options: HashMap<&str, Value<'_>> = HashMap::new();
                                options.insert("reason", Value::from(reason.as_str()));
                                match tokio::time::timeout(
                                    Duration::from_secs(2),
                                    conn.call_method(
                                        Some("org.freedesktop.portal.Desktop"),
                                        "/org/freedesktop/portal/desktop",
                                        Some("org.freedesktop.portal.Inhibit"),
                                        "Inhibit",
                                        &("", 4u32, options),
                                    ),
                                )
                                .await
                                {
                                    Ok(Ok(msg)) => {
                                        if let Ok(path) =
                                            msg.body().deserialize::<OwnedObjectPath>()
                                        {
                                            handle = Some(LinuxInhibitHandle::Portal(path));
                                        }
                                    }
                                    Ok(Err(zbus::Error::InputOutput(_))) => {
                                        io_err = true;
                                    }
                                    _ => {}
                                }
                            }
                            if io_err {
                                let _ = conn.close().await;
                                let _ = reply.send(None);
                            } else {
                                deliver_inhibit_reply(reply, handle, |leaked| {
                                    uninhibit_on_conn(&conn, leaked)
                                })
                                .await;
                            }
                        });
                    }
                    DbusRequest::UninhibitSleep { handle } => {
                        let Some(conn) = conn_slot.as_ref().cloned() else {
                            continue;
                        };
                        if conn.is_closed() {
                            conn_slot = None;
                            continue;
                        }
                        tokio::spawn(async move {
                            uninhibit_on_conn(&conn, handle).await;
                        });
                    }
                }
            }
        });
    }

    pub(super) fn send_notification(title: String, body: String) {
        if let Some(tx) = sender() {
            let _ = tx.send(DbusRequest::Notify { title, body });
        }
    }

    pub(super) fn has_status_notifier_tray() -> bool {
        let Some(tx) = sender() else {
            return false;
        };
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        let deadline = Instant::now() + Duration::from_millis(500);
        if tx
            .send(DbusRequest::HasStatusNotifierTray {
                deadline,
                reply: reply_tx,
            })
            .is_err()
        {
            return false;
        }
        reply_rx
            .recv_timeout(Duration::from_millis(600))
            .unwrap_or(false)
    }

    pub(super) fn show_items_in_file_manager(uri: String) -> bool {
        let Some(tx) = sender() else {
            return false;
        };
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        let deadline = Instant::now() + Duration::from_secs(5);
        if tx
            .send(DbusRequest::ShowItems {
                uri,
                deadline,
                reply: reply_tx,
            })
            .is_err()
        {
            return false;
        }
        reply_rx
            .recv_timeout(Duration::from_millis(5200))
            .unwrap_or(false)
    }

    pub(super) fn inhibit_sleep(reason: String) -> Option<LinuxInhibitHandle> {
        let tx = sender()?;
        let (reply_tx, reply_rx) = std_mpsc::sync_channel(1);
        let deadline = Instant::now() + Duration::from_millis(500);
        tx.send(DbusRequest::InhibitSleep {
            reason,
            deadline,
            reply: reply_tx,
        })
        .ok()?;
        reply_rx
            .recv_timeout(Duration::from_millis(600))
            .ok()
            .flatten()
    }

    pub(super) fn uninhibit_sleep(handle: LinuxInhibitHandle) {
        if let Some(tx) = sender() {
            let _ = tx.send(DbusRequest::UninhibitSleep { handle });
        }
    }
}

/// Probe `org.kde.StatusNotifierWatcher` on Linux D-Bus (`NameHasOwner` + `IsStatusNotifierHostRegistered`)
/// with a strict 500ms timeout. Returns `false` on trayless environments (e.g. vanilla GNOME without
/// AppIndicator) or on non-Linux platforms.
pub fn has_linux_status_notifier_tray() -> bool {
    #[cfg(target_os = "linux")]
    {
        linux_dbus::has_status_notifier_tray()
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

fn resolve_existing_open_target(path: &Path) -> Option<PathBuf> {
    if path.as_os_str().is_empty() {
        return None;
    }
    let clean = strip_win_long_prefix(path);
    let abs = if clean.is_absolute() {
        clean
    } else {
        env::current_dir().ok()?.join(&clean)
    };
    let long_abs = win_long_fs_path(&abs);
    if !long_abs.exists() {
        return None;
    }
    let canonical = fs::canonicalize(&long_abs).unwrap_or(abs);
    Some(strip_win_long_prefix(&canonical))
}

/// Open a local file or directory with the OS default handler.
/// Verifies the target exists on disk and resolves relative paths to an absolute path
/// before invoking the OS shell handler.
pub fn open_path(path: &Path) -> bool {
    let Some(target) = resolve_existing_open_target(path) else {
        return false;
    };
    open::that_detached(&target).is_ok()
}

/// Reveal and highlight a file or folder inside the system file manager.
pub fn reveal_in_file_manager(path: &Path) -> bool {
    let clean = strip_win_long_prefix(path);
    let exists = win_long_fs_path(&clean).exists();
    if !exists {
        if let Some(parent) = clean.parent()
            && win_long_fs_path(parent).exists()
        {
            return open_path(parent);
        }
        return false;
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::RPC_E_CHANGED_MODE;
        use windows_sys::Win32::System::Com::{
            COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx, CoUninitialize,
        };
        use windows_sys::Win32::UI::Shell::{
            ILCreateFromPathW, ILFree, SHOpenFolderAndSelectItems,
        };

        let target = clean.to_string_lossy().replace('/', r"\");
        let wide: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide` is NUL-terminated UTF-16; COM is initialized and uninitialized symmetrically
        // on this thread, and the PIDL allocated by `ILCreateFromPathW` is freed via `ILFree`.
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

    #[cfg(target_os = "linux")]
    {
        // Prefer org.freedesktop.FileManager1.ShowItems via zbus 5 with a strict 5s timeout,
        // falling back to opening the folder via the desktop handler.
        if let Ok(abs) = fs::canonicalize(&clean)
            && let Ok(file_uri) = Url::from_file_path(&abs)
            && linux_dbus::show_items_in_file_manager(file_uri.into())
        {
            return true;
        }
        if clean.is_dir() {
            open_path(&clean)
        } else if let Some(parent) = clean.parent() {
            open_path(parent)
        } else {
            false
        }
    }

    #[cfg(all(unix, not(target_os = "macos"), not(target_os = "linux")))]
    {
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

// ── Windows AUMID Registration & Coalesced Desktop Notifications ──────────────────────────

#[cfg(any(windows, test))]
fn find_windows_aumid_icon(exe_path: &Path) -> Option<PathBuf> {
    exe_path.parent().and_then(|dir| {
        ["aether-dl.ico", "aether-dl.png", "icon.ico", "icon.png"]
            .into_iter()
            .map(|name| dir.join(name))
            .find(|p| p.is_file())
    })
}

/// Register the explicit Win32 AppUserModelID (`dev.n3k0ch1.AetherDL`) for the current process
/// and write `HKCU\Software\Classes\AppUserModelId\dev.n3k0ch1.AetherDL` (`DisplayName`, plus
/// `IconUri` only when a dedicated `.ico`/`.png` image exists beside the executable)
/// so Windows Toast notifications display the AetherDL brand name and Start Menu shortcuts
/// keep their embedded PE icon. No-op on non-Windows platforms.
pub fn register_windows_aumid() {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::ERROR_SUCCESS;
        use windows_sys::Win32::System::Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
            RegCreateKeyExW, RegDeleteValueW, RegSetValueExW,
        };
        use windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;

        let wide_aumid: Vec<u16> = APP_ID.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: `wide_aumid` is a NUL-terminated UTF-16 AppUserModelID string.
        let _ = unsafe { SetCurrentProcessExplicitAppUserModelID(wide_aumid.as_ptr()) };

        let subkey = format!(r"Software\Classes\AppUserModelId\{APP_ID}");
        let wide_subkey: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: `wide_subkey` is NUL-terminated UTF-16 and `hkey` receives the opened registry key.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                wide_subkey.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                std::ptr::null_mut(),
            )
        };
        if status == ERROR_SUCCESS && !hkey.is_null() {
            let set_reg_sz = |name: &str, value: &str| {
                let wname: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
                let wval: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
                let byte_len = (wval.len() * std::mem::size_of::<u16>()) as u32;
                // SAFETY: `hkey` is open for `KEY_WRITE`, `wname` and `wval` are NUL-terminated UTF-16.
                unsafe {
                    let _ = RegSetValueExW(
                        hkey,
                        wname.as_ptr(),
                        0,
                        REG_SZ,
                        wval.as_ptr() as *const u8,
                        byte_len,
                    );
                }
            };
            set_reg_sz("DisplayName", APP_NAME);

            let wicon_name: Vec<u16> = "IconUri".encode_utf16().chain(std::iter::once(0)).collect();
            let icon_candidate = env::current_exe()
                .ok()
                .and_then(|exe_path| find_windows_aumid_icon(&exe_path));
            if let Some(icon_path) = icon_candidate {
                let clean_icon = strip_win_long_prefix(&icon_path);
                let wide_icon: Vec<u16> = clean_icon
                    .as_os_str()
                    .encode_wide()
                    .chain(std::iter::once(0))
                    .collect();
                let byte_len = (wide_icon.len() * std::mem::size_of::<u16>()) as u32;
                // SAFETY: `hkey` is open for `KEY_WRITE`, `wicon_name` and `wide_icon` are NUL-terminated UTF-16.
                unsafe {
                    let _ = RegSetValueExW(
                        hkey,
                        wicon_name.as_ptr(),
                        0,
                        REG_SZ,
                        wide_icon.as_ptr() as *const u8,
                        byte_len,
                    );
                }
            } else {
                // Never point `IconUri` at `AetherDL.exe` (and clear any stale value from older
                // releases) so Start Menu shortcuts keep their embedded PE icon.
                // SAFETY: `hkey` is open for `KEY_WRITE` (`KEY_SET_VALUE`) and `wicon_name` is NUL-terminated UTF-16.
                unsafe {
                    let _ = RegDeleteValueW(hkey, wicon_name.as_ptr());
                }
            }
            // SAFETY: `hkey` was successfully opened by `RegCreateKeyExW`.
            unsafe {
                let _ = RegCloseKey(hkey);
            }
        }
    }
}

#[cfg(any(windows, test))]
const WINDOWS_TOAST_SCRIPT: &str = "\
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; \
$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02); \
$txt = $xml.GetElementsByTagName('text'); \
$txt.Item(0).AppendChild($xml.CreateTextNode($env:AETHER_TOAST_TITLE)) | Out-Null; \
$txt.Item(1).AppendChild($xml.CreateTextNode($env:AETHER_TOAST_BODY)) | Out-Null; \
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:AETHER_TOAST_APP_ID).Show([Windows.UI.Notifications.ToastNotification]::new($xml))";

#[cfg(any(windows, target_os = "macos", test))]
const MAX_TOAST_TITLE_CHARS: usize = 256;
#[cfg(any(windows, target_os = "macos", test))]
const MAX_TOAST_BODY_CHARS: usize = 512;
#[cfg(any(windows, target_os = "macos", test))]
const TOAST_PROCESS_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(any(windows, target_os = "macos", test))]
fn sanitize_toast_env_value_max(raw: &str, max_chars: usize) -> String {
    raw.chars().filter(|&c| c != '\0').take(max_chars).collect()
}

#[cfg(test)]
fn sanitize_toast_env_value(raw: &str) -> String {
    sanitize_toast_env_value_max(raw, MAX_TOAST_BODY_CHARS)
}

#[cfg(any(windows, target_os = "macos", test))]
fn wait_child_bounded(child: &mut std::process::Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_process_tree(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                    return false;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingNotification {
    title: String,
    body: String,
    extra_count: usize,
}

fn coalesce_notification(slot: &mut Option<PendingNotification>, title: String, body: String) {
    match slot {
        Some(existing) => {
            existing.extra_count = existing.extra_count.saturating_add(1);
        }
        None => {
            *slot = Some(PendingNotification {
                title,
                body,
                extra_count: 0,
            });
        }
    }
}

fn format_coalesced_notification(pending: PendingNotification) -> (String, String) {
    if pending.extra_count == 0 {
        return (pending.title, pending.body);
    }
    let body = if pending.body.trim().is_empty() {
        format!("(+{} more)", pending.extra_count)
    } else {
        format!("{} (+{} more)", pending.body, pending.extra_count)
    };
    (pending.title, body)
}

struct NotificationQueue {
    pending: Mutex<Option<PendingNotification>>,
    cv: Condvar,
}

static NOTIFY_QUEUE: OnceLock<Arc<NotificationQueue>> = OnceLock::new();
const NOTIFY_COALESCE_WINDOW: Duration = Duration::from_millis(120);

fn notification_queue() -> &'static Arc<NotificationQueue> {
    NOTIFY_QUEUE.get_or_init(|| {
        let queue = Arc::new(NotificationQueue {
            pending: Mutex::new(None),
            cv: Condvar::new(),
        });
        let worker_q = Arc::clone(&queue);
        let _ = std::thread::Builder::new()
            .name("aether-notify".into())
            .spawn(move || notification_worker_loop(&worker_q));
        queue
    })
}

fn notification_worker_loop(queue: &NotificationQueue) {
    loop {
        let pending = {
            let mut guard = queue.pending.lock().unwrap_or_else(|e| e.into_inner());
            while guard.is_none() {
                guard = queue.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
            }
            // Brief coalescing window so simultaneous bursts (e.g. 10 completed downloads)
            // collapse into a single `(+N more)` toast instead of spamming notifications or processes.
            let deadline = Instant::now() + NOTIFY_COALESCE_WINDOW;
            while let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                if rem.is_zero() {
                    break;
                }
                let (g, res) = queue
                    .cv
                    .wait_timeout(guard, rem)
                    .unwrap_or_else(|e| e.into_inner());
                guard = g;
                if res.timed_out() {
                    break;
                }
            }
            guard.take()
        };
        if let Some(p) = pending {
            let (title, body) = format_coalesced_notification(p);
            deliver_desktop_notification(title, body);
        }
    }
}

fn deliver_desktop_notification(title: String, body: String) {
    #[cfg(target_os = "linux")]
    {
        linux_dbus::send_notification(title, body);
    }
    #[cfg(windows)]
    {
        // Serialized WinRT toast via single-worker PowerShell hidden process (zero string
        // interpolation; user-controlled title/body are clamped and passed strictly via env vars,
        // with a bounded 5s wait/kill guard so a hung PowerShell process cannot wedge notifications).
        let safe_t = sanitize_toast_env_value_max(&title, MAX_TOAST_TITLE_CHARS);
        let safe_b = sanitize_toast_env_value_max(&body, MAX_TOAST_BODY_CHARS);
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
        if let Ok(mut child) = cmd.spawn() {
            let _ = wait_child_bounded(&mut child, TOAST_PROCESS_TIMEOUT);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let safe_t = sanitize_toast_env_value_max(&title, MAX_TOAST_TITLE_CHARS);
        let safe_b = sanitize_toast_env_value_max(&body, MAX_TOAST_BODY_CHARS);
        let mut cmd = Command::new("osascript");
        cmd.env("AETHER_TOAST_TITLE", &safe_t)
            .env("AETHER_TOAST_BODY", &safe_b)
            .args([
                "-e",
                r#"display notification (system attribute "AETHER_TOAST_BODY") with title (system attribute "AETHER_TOAST_TITLE")"#,
            ]);
        configure_background_command(&mut cmd);
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        if let Ok(mut child) = cmd.spawn() {
            let _ = wait_child_bounded(&mut child, TOAST_PROCESS_TIMEOUT);
        }
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        let _ = (title, body);
    }
}

/// Send a native desktop notification (best-effort, non-blocking, burst-coalesced).
pub fn send_desktop_notification(title: &str, body: &str) {
    let queue = notification_queue();
    let mut guard = queue.pending.lock().unwrap_or_else(|e| e.into_inner());
    coalesce_notification(&mut guard, title.to_string(), body.to_string());
    queue.cv.notify_one();
}

// ── OS Sleep / Suspend Inhibition ─────────────────────────────────────────────────────────

#[cfg(windows)]
mod win_sleep {
    use std::sync::{Condvar, Mutex, OnceLock};
    use windows_sys::Win32::System::Power::{
        ES_CONTINUOUS, ES_SYSTEM_REQUIRED, SetThreadExecutionState,
    };

    struct PowerThreadState {
        refcount: Mutex<usize>,
        cv: Condvar,
    }

    static POWER_STATE: OnceLock<PowerThreadState> = OnceLock::new();

    fn state() -> &'static PowerThreadState {
        POWER_STATE.get_or_init(|| {
            let st = PowerThreadState {
                refcount: Mutex::new(0),
                cv: Condvar::new(),
            };
            let _ = std::thread::Builder::new()
                .name("aether-power".into())
                .spawn(move || {
                    let st = POWER_STATE.wait();
                    let mut inhibited = false;
                    loop {
                        let count = {
                            let mut guard = st.refcount.lock().unwrap_or_else(|e| e.into_inner());
                            while (*guard > 0) == inhibited {
                                guard = st.cv.wait(guard).unwrap_or_else(|e| e.into_inner());
                            }
                            *guard
                        };
                        let want = count > 0;
                        // SAFETY: `SetThreadExecutionState` is always called on this single pinned
                        // OS thread so `ES_CONTINUOUS | ES_SYSTEM_REQUIRED` and its clearing
                        // `ES_CONTINUOUS` always match the exact same Win32 thread.
                        unsafe {
                            if want {
                                SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED);
                            } else {
                                SetThreadExecutionState(ES_CONTINUOUS);
                            }
                        }
                        inhibited = want;
                    }
                });
            st
        })
    }

    pub(super) fn acquire() {
        let st = state();
        let mut guard = st.refcount.lock().unwrap_or_else(|e| e.into_inner());
        *guard = guard.saturating_add(1);
        if *guard == 1 {
            st.cv.notify_one();
        }
    }

    pub(super) fn release() {
        let st = state();
        let mut guard = st.refcount.lock().unwrap_or_else(|e| e.into_inner());
        *guard = guard.saturating_sub(1);
        if *guard == 0 {
            st.cv.notify_one();
        }
    }
}

/// RAII guard preventing OS idle sleep/suspend while active downloads are running.
/// Safe to send across threads (e.g. Tokio workers) and supports overlapping guards cleanly.
pub struct SleepInhibitor {
    #[cfg(target_os = "linux")]
    handle: Option<linux_dbus::LinuxInhibitHandle>,
    #[cfg(target_os = "macos")]
    child: Option<std::process::Child>,
    #[cfg(windows)]
    _active: bool,
}

impl SleepInhibitor {
    /// Acquire a system sleep/suspend inhibition lock for `reason`.
    /// Best-effort: never panics or stalls if the OS power service is unavailable.
    pub fn acquire(reason: &str) -> Self {
        #[cfg(windows)]
        {
            let _ = reason;
            win_sleep::acquire();
            Self { _active: true }
        }
        #[cfg(target_os = "linux")]
        {
            let handle = linux_dbus::inhibit_sleep(reason.to_string());
            Self { handle }
        }
        #[cfg(target_os = "macos")]
        {
            let _ = reason;
            let mut cmd = Command::new("caffeinate");
            cmd.args(["-i", "-w", &std::process::id().to_string()]);
            configure_background_command(&mut cmd);
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
            let child = cmd.spawn().ok();
            Self { child }
        }
        #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
        {
            let _ = reason;
            Self {}
        }
    }
}

impl Drop for SleepInhibitor {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if self._active {
                win_sleep::release();
            }
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(handle) = self.handle.take() {
                linux_dbus::uninhibit_sleep(handle);
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(ref mut child) = self.child {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

// ── System Monospace Font Detection ───────────────────────────────────────────────────────

/// Detect the platform's preferred crisp monospace font family.
/// - Windows: `"Cascadia Mono"` if `%SystemRoot%\Fonts\CascadiaMono.ttf` exists, else `"Consolas"`.
/// - macOS: `"Menlo"`.
/// - Linux/Unix: `fc-match -f %{family[0]} monospace` (bounded 500ms timeout), fallback `"DejaVu Sans Mono"`.
pub fn detect_system_monospace_font() -> String {
    #[cfg(windows)]
    {
        let sysroot = env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let sys_cascadia = PathBuf::from(sysroot)
            .join("Fonts")
            .join("CascadiaMono.ttf");
        if sys_cascadia.is_file() {
            return "Cascadia Mono".into();
        }
        if let Ok(local) = env::var("LOCALAPPDATA") {
            let user_cascadia = PathBuf::from(local)
                .join("Microsoft")
                .join("Windows")
                .join("Fonts")
                .join("CascadiaMono.ttf");
            if user_cascadia.is_file() {
                return "Cascadia Mono".into();
            }
        }
        "Consolas".into()
    }
    #[cfg(target_os = "macos")]
    {
        "Menlo".into()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut cmd = Command::new("fc-match");
        cmd.args(["-f", "%{family[0]}", "monospace"]);
        configure_background_command(&mut cmd);
        cmd.stdout(Stdio::piped()).stderr(Stdio::null());
        if let Ok(mut child) = cmd.spawn() {
            let deadline = Instant::now() + Duration::from_millis(500);
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if status.success()
                            && let Some(mut stdout) = child.stdout.take()
                        {
                            let mut out = String::new();
                            if stdout.read_to_string(&mut out).is_ok() {
                                let family = out.trim();
                                if !family.is_empty() {
                                    return family.to_string();
                                }
                            }
                        }
                        break;
                    }
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        }
        "DejaVu Sans Mono".into()
    }
}

// ── Process Tree Termination ──────────────────────────────────────────────────────────────

/// Return true when `pid` is safe to target with `kill_process_tree` / Win32 Job assignment:
/// rejects PID 0, PID 1, signed-`pid_t` overflow, our own PID, and (on Unix) our own process group ID.
pub fn is_safe_kill_target_pid(pid: u32) -> bool {
    if pid <= 1 || pid > i32::MAX as u32 || pid == std::process::id() {
        return false;
    }
    #[cfg(unix)]
    {
        // SAFETY: `getpgrp()` is always safe and returns the caller's process group ID.
        let self_pgid = unsafe { libc::getpgrp() };
        if self_pgid > 0 && pid == self_pgid as u32 {
            return false;
        }
    }
    true
}

#[cfg(unix)]
fn unix_pid_or_group_alive(raw_pid: libc::pid_t) -> bool {
    let self_alive = unsafe { libc::kill(raw_pid, 0) == 0 };
    #[cfg(target_os = "linux")]
    let self_alive = self_alive && !is_linux_zombie_pid(raw_pid);
    if self_alive {
        return true;
    }
    let pgid_alive = unsafe { libc::kill(-raw_pid, 0) == 0 };
    #[cfg(target_os = "linux")]
    if pgid_alive && is_linux_zombie_pid(raw_pid) {
        return has_live_linux_pgid_member(raw_pid);
    }
    pgid_alive
}

#[cfg(target_os = "linux")]
fn is_linux_zombie_pid(raw_pid: libc::pid_t) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{raw_pid}/stat")) else {
        return false;
    };
    let Some(after_comm) = stat.rsplit_once(')').map(|(_, rest)| rest.trim_start()) else {
        return false;
    };
    after_comm.starts_with('Z') || after_comm.starts_with('X')
}

#[cfg(target_os = "linux")]
fn has_live_linux_pgid_member(target_pgid: libc::pid_t) -> bool {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return true;
    };
    let pgid_str = target_pgid.to_string();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some(after_comm) = stat.rsplit_once(')').map(|(_, rest)| rest.trim_start()) else {
            continue;
        };
        let mut fields = after_comm.split_whitespace();
        let state = fields.next().unwrap_or("");
        let _ppid = fields.next();
        let pgrp = fields.next().unwrap_or("");
        if pgrp == pgid_str && state != "Z" && state != "X" {
            return true;
        }
    }
    false
}

#[cfg(unix)]
fn unix_group_alive(raw_pgid: libc::pid_t) -> bool {
    let pgid_alive = unsafe { libc::kill(-raw_pgid, 0) == 0 };
    #[cfg(target_os = "linux")]
    if pgid_alive {
        return has_live_linux_pgid_member(raw_pgid);
    }
    pgid_alive
}

/// Signal ONLY the Unix process group `-pgid` (never `+pgid`), safe after a group-leader
/// wrapper process has exited and been reaped while descendants still occupy that PGID.
#[cfg(unix)]
fn kill_process_group_only(pgid: u32) {
    if !is_safe_kill_target_pid(pgid) {
        return;
    }
    let raw_pgid = pgid as libc::pid_t;
    unsafe {
        let _ = libc::kill(-raw_pgid, libc::SIGTERM);
    }
    for _ in 0..12 {
        if !unix_group_alive(raw_pgid) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    unsafe {
        let _ = libc::kill(-raw_pgid, libc::SIGKILL);
    }
}

/// Async counterpart of [`kill_process_group_only`].
#[cfg(unix)]
async fn kill_process_group_only_async(pgid: u32) {
    if !is_safe_kill_target_pid(pgid) {
        return;
    }
    let raw_pgid = pgid as libc::pid_t;
    unsafe {
        let _ = libc::kill(-raw_pgid, libc::SIGTERM);
    }
    for _ in 0..12 {
        if !unix_group_alive(raw_pgid) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    unsafe {
        let _ = libc::kill(-raw_pgid, libc::SIGKILL);
    }
}

/// Kill a spawned child process and its descendant process group safely across Linux & Windows.
/// Guards against `pid <= 1`, signed overflow (`pid > i32::MAX`), and self-termination.
pub fn kill_process_tree(pid: u32) {
    if !is_safe_kill_target_pid(pid) {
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
        let raw_pid = pid as libc::pid_t;
        // SAFETY: `pid` is verified to be in `2..=i32::MAX` and != current process PID,
        // so `-raw_pid` can never be `0` or `-1`.
        unsafe {
            let pgid = -raw_pid;
            let _ = libc::kill(pgid, libc::SIGTERM);
            let _ = libc::kill(raw_pid, libc::SIGTERM);
        }
        // Poll briefly so fast-exiting children return immediately without a fixed 120ms stall
        // or unnecessarily signaling a reused PID.
        for _ in 0..12 {
            if !unix_pid_or_group_alive(raw_pid) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: same validated `raw_pid` / `-raw_pid` range as above.
        unsafe {
            let pgid = -raw_pid;
            let _ = libc::kill(pgid, libc::SIGKILL);
            let _ = libc::kill(raw_pid, libc::SIGKILL);
        }
    }
}

/// Async counterpart of [`kill_process_tree`] that never blocks Tokio worker threads.
pub async fn kill_process_tree_async(pid: u32) {
    if !is_safe_kill_target_pid(pid) {
        return;
    }
    #[cfg(windows)]
    {
        let sysroot = env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let taskkill = PathBuf::from(sysroot).join("System32").join("taskkill.exe");
        let mut cmd = tokio::process::Command::new(taskkill);
        cmd.args(["/F", "/T", "/PID", &pid.to_string()]);
        configure_async_background_command(&mut cmd);
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        let _ = cmd.status().await;
    }
    #[cfg(unix)]
    {
        let raw_pid = pid as libc::pid_t;
        // SAFETY: `pid` is verified to be in `2..=i32::MAX` and != current process PID,
        // so `-raw_pid` can never be `0` or `-1`.
        unsafe {
            let pgid = -raw_pid;
            let _ = libc::kill(pgid, libc::SIGTERM);
            let _ = libc::kill(raw_pid, libc::SIGTERM);
        }
        for _ in 0..12 {
            if !unix_pid_or_group_alive(raw_pid) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // SAFETY: same validated `raw_pid` / `-raw_pid` range as above.
        unsafe {
            let pgid = -raw_pid;
            let _ = libc::kill(pgid, libc::SIGKILL);
            let _ = libc::kill(raw_pid, libc::SIGKILL);
        }
    }
}

// ── Windows Foreground Window Raise ───────────────────────────────────────────────────────

/// Reliably restore and bring a Windows HWND to the foreground (handling minimized state
/// and foreground-lock thread input attachment). No-op on non-Windows platforms.
pub fn bring_hwnd_to_foreground(hwnd: isize) {
    #[cfg(windows)]
    {
        if hwnd == 0 {
            return;
        }
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentThreadId};
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            BringWindowToTop, GetForegroundWindow, GetWindowThreadProcessId, IsIconic, SW_RESTORE,
            SetForegroundWindow, ShowWindow,
        };

        let target = hwnd as HWND;
        // SAFETY: Win32 window-management APIs validate HWNDs internally and return 0 if invalid.
        unsafe {
            if IsIconic(target) != 0 {
                ShowWindow(target, SW_RESTORE);
            }
            let fg = GetForegroundWindow();
            let cur_tid = GetCurrentThreadId();
            let fg_tid = if !fg.is_null() {
                GetWindowThreadProcessId(fg, std::ptr::null_mut())
            } else {
                0
            };
            let attached =
                fg_tid != 0 && fg_tid != cur_tid && AttachThreadInput(fg_tid, cur_tid, 1) != 0;
            let _ = BringWindowToTop(target);
            let _ = SetForegroundWindow(target);
            if attached {
                let _ = AttachThreadInput(fg_tid, cur_tid, 0);
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = hwnd;
    }
}

// ── Single-Instance IPC & CLI Normalization ───────────────────────────────────────────────

/// Normalize a CLI target argument: decodes `file://` URIs into local filesystem paths
/// (e.g. from Linux desktop file managers opening `.torrent` files) while preserving
/// `http://`, `https://`, `ftp://`, `ftps://`, `magnet:`, `data:`, and `torrent-*` URIs untouched.
pub fn normalize_cli_target(arg: &str) -> String {
    let trimmed = arg.trim();
    if trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"file://"))
        && let Ok(parsed) = Url::parse(trimmed)
        && let Ok(path) = parsed.to_file_path()
    {
        return path.to_string_lossy().into_owned();
    }
    trimmed.to_string()
}

/// Single-instance IPC metadata stored at `<data_home>/aether-dl/instance.json` (0o600).
#[derive(Clone, Serialize, Deserialize)]
struct InstanceMeta {
    pid: u32,
    port: u16,
    token: String,
}

impl fmt::Debug for InstanceMeta {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstanceMeta")
            .field("pid", &self.pid)
            .field("port", &self.port)
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SingleInstancePayload {
    pub token: String,
    pub args: Vec<String>,
    pub cwd: String,
    #[serde(default)]
    pub activation_token: Option<String>,
    #[serde(default)]
    pub nonce: String,
}

impl fmt::Debug for SingleInstancePayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let act = self.activation_token.as_ref().map(|_| "<redacted>");
        f.debug_struct("SingleInstancePayload")
            .field("token", &"<redacted>")
            .field("args", &self.args)
            .field("cwd", &self.cwd)
            .field("activation_token", &act)
            .field("nonce", &"<redacted>")
            .finish()
    }
}

fn compute_ipc_ack(token: &str, nonce: &str) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.update(b":");
    hasher.update(nonce.as_bytes());
    format!("OK:{}", hex::encode(hasher.finalize()))
}

static PENDING_ACTIVATION_TOKEN: parking_lot::Mutex<Option<String>> = parking_lot::Mutex::new(None);

/// Retrieve and clear the latest forwarded Wayland `XDG_ACTIVATION_TOKEN`, if any.
pub fn take_pending_activation_token() -> Option<String> {
    PENDING_ACTIVATION_TOKEN.lock().take()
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
    stop_flag: &AtomicBool,
    read_deadline: Duration,
    cb: &(dyn Fn(Vec<String>) + Send + Sync),
) {
    if let Ok(buf) = read_ipc_payload_bounded(&mut stream, IPC_MAX_PAYLOAD_BYTES, read_deadline)
        && let Ok(payload) = serde_json::from_slice::<SingleInstancePayload>(&buf)
        && constant_time_eq(payload.token.as_bytes(), token.as_bytes())
    {
        if stop_flag.load(Ordering::Acquire) {
            return;
        }
        let ack = compute_ipc_ack(token, &payload.nonce);
        let _ = stream.write_all(ack.as_bytes());
        let _ = stream.flush();
        let _ = stream.shutdown(std::net::Shutdown::Write);
        drop(stream);
        if let Some(act_tok) = payload
            .activation_token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            *PENDING_ACTIVATION_TOKEN.lock() = Some(act_tok.to_string());
        }
        let resolved = resolve_forwarded_args(&payload.args, &payload.cwd);
        cb(resolved);
    }
}

fn spawn_ipc_listener_with_deadline<F>(
    listener: TcpListener,
    token: String,
    stop_flag: Arc<AtomicBool>,
    read_deadline: Duration,
    on_remote_args: F,
) -> std::io::Result<std::thread::JoinHandle<()>>
where
    F: Fn(Vec<String>) + Send + Sync + 'static,
{
    let cb: Arc<dyn Fn(Vec<String>) + Send + Sync> = Arc::new(on_remote_args);
    let active_handlers = Arc::new(AtomicUsize::new(0));

    std::thread::Builder::new()
        .name("aether-ipc".into())
        .spawn(move || {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop_flag.load(Ordering::Acquire) {
                            drop(stream);
                            break;
                        }
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let Some(slot_guard) = try_acquire_ipc_slot(&active_handlers) else {
                            drop(stream);
                            continue;
                        };
                        let tok = token.clone();
                        let stop = stop_flag.clone();
                        let cb = cb.clone();
                        let _ = std::thread::Builder::new()
                            .name("aether-ipc-conn".into())
                            .spawn(move || {
                                let _guard = slot_guard;
                                handle_ipc_connection(stream, &tok, &stop, read_deadline, &*cb);
                            });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                        if stop_flag.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    Err(_) => {
                        if stop_flag.load(Ordering::Acquire) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
        })
}

fn wake_ipc_listener_for_shutdown(port: u16, stop_flag: &AtomicBool) {
    stop_flag.store(true, Ordering::Release);
    if port != 0 {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(100));
    }
}

/// Write `instance.json` atomically with `0o600` permissions from creation (no world-readable window).
fn write_instance_meta_atomic(
    data_dir: &Path,
    meta_path: &Path,
    meta: &InstanceMeta,
) -> std::io::Result<()> {
    let tmp = data_dir.join(format!(".instance.{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec(meta)
        .map_err(|e| std::io::Error::other(format!("serialize instance meta: {e}")))?;

    let mut opts = fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(win_long_fs_path(&tmp))?;
    f.write_all(&bytes)?;
    drop(f);
    enforce_private_permissions(&tmp, false);
    safe_replace(&tmp, meta_path)?;
    enforce_private_permissions(meta_path, false);
    Ok(())
}

/// Only remove `meta_path` if it still belongs to `(expected_pid, expected_token)`.
fn remove_instance_meta_if_owned(meta_path: &Path, expected_pid: u32, expected_token: &str) {
    if let Ok(raw) = fs::read_to_string(win_long_fs_path(meta_path))
        && let Ok(meta) = serde_json::from_str::<InstanceMeta>(&raw)
        && meta.pid == expected_pid
        && constant_time_eq(meta.token.as_bytes(), expected_token.as_bytes())
    {
        let _ = fs::remove_file(win_long_fs_path(meta_path));
    }
}

#[cfg(unix)]
fn try_acquire_unix_instance_lock(lock_path: &Path) -> std::io::Result<Option<fs::File>> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;
    enforce_private_permissions(lock_path, false);
    // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Ok(Some(file))
    } else {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::WouldBlock
            || err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
        {
            Ok(None)
        } else {
            Err(err)
        }
    }
}

/// Holds the single-instance lock (Unix `flock` on `instance.lock` / Windows named mutex
/// `dev.n3k0ch1.AetherDL.Mutex`) and local authenticated loopback IPC listener for handing off
/// URLs/`.torrent` args.
pub struct SingleInstanceGuard {
    meta_path: PathBuf,
    pid: u32,
    port: u16,
    token: String,
    stop_flag: Arc<AtomicBool>,
    #[cfg(unix)]
    _lock_file: fs::File,
    #[cfg(windows)]
    _mutex_handle: WinMutexHandle,
}

impl SingleInstanceGuard {
    /// Attempt to become the primary instance. If another instance is already running,
    /// forwards `args` + caller `cwd` to it and returns `Ok(None)`.
    /// Returns `Err(...)` if another instance holds the lock but fails to accept IPC handoff.
    pub fn acquire_or_forward<F>(
        args: &[String],
        on_remote_args: F,
    ) -> std::io::Result<Option<Self>>
    where
        F: Fn(Vec<String>) + Send + Sync + 'static,
    {
        let data_dir = app_data_dir();
        Self::acquire_or_forward_in_dir(&data_dir, args, 20, on_remote_args)
    }

    fn acquire_or_forward_in_dir<F>(
        data_dir: &Path,
        args: &[String],
        max_retries: usize,
        on_remote_args: F,
    ) -> std::io::Result<Option<Self>>
    where
        F: Fn(Vec<String>) + Send + Sync + 'static,
    {
        fs::create_dir_all(win_long_fs_path(data_dir))?;
        enforce_private_permissions(data_dir, true);
        let meta_path = data_dir.join("instance.json");

        // Always acquire the kernel-enforced single-instance lock FIRST so stale `instance.json`
        // metadata pointing to an unrelated/impostor listener cannot hijack or DoS startup.
        // Only forward over IPC when another live instance holds the lock (with 0ms latency on
        // attempt 0 before any retry sleep).
        #[cfg(unix)]
        let lock_file = {
            let lock_path = data_dir.join("instance.lock");
            let mut acquired = try_acquire_unix_instance_lock(&lock_path)?;
            if acquired.is_none() {
                for attempt in 0..=max_retries {
                    if attempt > 0 {
                        std::thread::sleep(Duration::from_millis(40));
                    }
                    if try_forward_from_meta_file(&meta_path, args) {
                        return Ok(None);
                    }
                    if let Some(f) = try_acquire_unix_instance_lock(&lock_path)? {
                        acquired = Some(f);
                        break;
                    }
                }
            }
            match acquired {
                Some(f) => f,
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "single-instance lock is held by another process that did not accept IPC handoff",
                    ));
                }
            }
        };

        #[cfg(windows)]
        let mutex_handle = {
            let mut acquired = match acquire_windows_app_mutex()? {
                WindowsMutexResult::Primary(handle) => Some(handle),
                WindowsMutexResult::AlreadyExists => None,
            };
            if acquired.is_none() {
                // Another instance holds the mutex; attempt immediate IPC handoff on iteration 0,
                // then retry while it finishes binding IPC or exits.
                for attempt in 0..=max_retries {
                    if attempt > 0 {
                        std::thread::sleep(Duration::from_millis(40));
                    }
                    if try_forward_from_meta_file(&meta_path, args) {
                        return Ok(None);
                    }
                    if let WindowsMutexResult::Primary(handle) = acquire_windows_app_mutex()? {
                        acquired = Some(handle);
                        break;
                    }
                }
            }
            match acquired {
                Some(h) => h,
                None => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "single-instance mutex is held by another process that did not accept IPC handoff",
                    ));
                }
            }
        };

        // Bind authenticated loopback listener on an ephemeral port
        let listener = bind_exclusive_loopback()?;
        let port = listener.local_addr()?.port();
        let pid = std::process::id();
        let token = uuid::Uuid::new_v4().simple().to_string();
        let meta = InstanceMeta {
            pid,
            port,
            token: token.clone(),
        };

        write_instance_meta_atomic(data_dir, &meta_path, &meta)?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let _ = spawn_ipc_listener_with_deadline(
            listener,
            token.clone(),
            stop_flag.clone(),
            IPC_TOTAL_READ_DEADLINE,
            on_remote_args,
        )?;

        Ok(Some(Self {
            meta_path,
            pid,
            port,
            token,
            stop_flag,
            #[cfg(unix)]
            _lock_file: lock_file,
            #[cfg(windows)]
            _mutex_handle: mutex_handle,
        }))
    }

    /// Stop accepting single-instance IPC handoffs and remove `instance.json` while keeping
    /// the kernel lock held until `Drop`. Call immediately when UI teardown starts so new
    /// launches wait for shutdown to finish instead of receiving an ACK and losing their args.
    /// Idempotent.
    pub fn stop_ipc(&self) {
        remove_instance_meta_if_owned(&self.meta_path, self.pid, &self.token);
        wake_ipc_listener_for_shutdown(self.port, &self.stop_flag);
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        self.stop_ipc();
        // `_lock_file` (Unix) / `_mutex_handle` (Windows RAII `WinMutexHandle`) drops right after.
    }
}

#[cfg(windows)]
struct WinMutexHandle(isize);

#[cfg(windows)]
impl Drop for WinMutexHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: `self.0` was created by `CreateMutexW` and is owned exclusively by this guard.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(
                    self.0 as windows_sys::Win32::Foundation::HANDLE,
                );
            }
            self.0 = 0;
        }
    }
}

#[cfg(windows)]
const WIN_ERROR_ACCESS_DENIED: u32 = windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
#[cfg(all(not(windows), test))]
const WIN_ERROR_ACCESS_DENIED: u32 = 5;

#[cfg(windows)]
const WIN_ERROR_ALREADY_EXISTS: u32 = windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;
#[cfg(all(not(windows), test))]
const WIN_ERROR_ALREADY_EXISTS: u32 = 183;

#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
enum MutexAcquireOutcome {
    Primary,
    AlreadyExists,
    OsError(i32),
}

#[cfg(any(windows, test))]
fn classify_win_mutex_result(handle_is_null: bool, last_err: u32) -> MutexAcquireOutcome {
    if handle_is_null {
        if last_err == WIN_ERROR_ACCESS_DENIED {
            MutexAcquireOutcome::AlreadyExists
        } else {
            MutexAcquireOutcome::OsError(last_err as i32)
        }
    } else if last_err == WIN_ERROR_ALREADY_EXISTS {
        MutexAcquireOutcome::AlreadyExists
    } else {
        MutexAcquireOutcome::Primary
    }
}

#[cfg(windows)]
enum WindowsMutexResult {
    Primary(WinMutexHandle),
    AlreadyExists,
}

#[cfg(windows)]
fn acquire_windows_app_mutex() -> std::io::Result<WindowsMutexResult> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    let wide: Vec<u16> = OsStr::new(crate::WIN32_APP_MUTEX)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is NUL-terminated UTF-16; immediately captures `GetLastError()` before any
    // intervening Win32 call can clobber the thread-local error code.
    let (handle, last_err) = unsafe {
        let h = CreateMutexW(std::ptr::null(), 0, wide.as_ptr());
        let err = GetLastError();
        (h, err)
    };
    match classify_win_mutex_result(handle.is_null(), last_err) {
        MutexAcquireOutcome::Primary => {
            Ok(WindowsMutexResult::Primary(WinMutexHandle(handle as isize)))
        }
        MutexAcquireOutcome::AlreadyExists => {
            if !handle.is_null() {
                // SAFETY: closing duplicate handle to an already-existing mutex owned by the primary instance.
                unsafe {
                    CloseHandle(handle);
                }
            }
            Ok(WindowsMutexResult::AlreadyExists)
        }
        MutexAcquireOutcome::OsError(code) => Err(std::io::Error::from_raw_os_error(code)),
    }
}

/// Bind `127.0.0.1:0` with `SO_EXCLUSIVEADDRUSE` on Windows and never `SO_REUSEADDR`.
pub fn bind_exclusive_loopback() -> std::io::Result<TcpListener> {
    bind_exclusive_loopback_with_backlog(16)
}

/// Bind an exclusive IPv4 loopback TCP listener with a caller-specified listen backlog
/// (e.g. `256` for `LocalSocksHttpRelay`, `16` for single-instance IPC).
pub fn bind_exclusive_loopback_with_backlog(backlog: i32) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            SO_EXCLUSIVEADDRUSE, SOCKET_ERROR, SOL_SOCKET, setsockopt,
        };
        let opt: i32 = 1;
        // SAFETY: `sock` is a valid WinSock TCP socket and `opt` points to a 4-byte `i32`.
        let rc = unsafe {
            setsockopt(
                sock.as_raw_socket() as usize,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                &opt as *const i32 as *const u8,
                std::mem::size_of::<i32>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            return Err(std::io::Error::last_os_error());
        }
    }
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    sock.bind(&addr.into())?;
    sock.listen(backlog.max(16))?;
    Ok(sock.into())
}

fn try_forward_from_meta_file(meta_path: &Path, args: &[String]) -> bool {
    if let Ok(raw) = fs::read_to_string(win_long_fs_path(meta_path))
        && let Ok(meta) = serde_json::from_str::<InstanceMeta>(&raw)
    {
        return try_forward_to_instance(&meta, args);
    }
    false
}

fn try_forward_to_instance(meta: &InstanceMeta, args: &[String]) -> bool {
    #[cfg(windows)]
    if meta.pid > 0 {
        // SAFETY: grants the existing primary process permission to raise its foreground window.
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(meta.pid);
        }
    }
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, meta.port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(600)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let cwd = env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let activation_token = env::var("XDG_ACTIVATION_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let nonce = uuid::Uuid::new_v4().simple().to_string();
    let expected_ack = compute_ipc_ack(&meta.token, &nonce);
    let payload = SingleInstancePayload {
        token: meta.token.clone(),
        args: args.to_vec(),
        cwd,
        activation_token,
        nonce,
    };
    let Ok(bytes) = serde_json::to_vec(&payload) else {
        return false;
    };
    if stream.write_all(&bytes).is_err() {
        return false;
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let mut ack = vec![0u8; expected_ack.len()];
    stream.read_exact(&mut ack).is_ok() && constant_time_eq(&ack, expected_ack.as_bytes())
}

fn resolve_forwarded_args(args: &[String], caller_cwd: &str) -> Vec<String> {
    let cwd_path = PathBuf::from(caller_cwd);
    args.iter()
        .map(|a| {
            let normalized = normalize_cli_target(a);
            if normalized.contains("://")
                || normalized.starts_with("magnet:")
                || normalized.starts_with("data:")
            {
                return normalized;
            }
            let p = Path::new(&normalized);
            if !p.is_absolute() && !caller_cwd.is_empty() {
                let joined = cwd_path.join(p);
                if win_long_fs_path(&joined).exists() {
                    return joined.to_string_lossy().into_owned();
                }
            }
            normalized
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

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
        assert_eq!(
            sanitized,
            "hello\u{2018}); calc.exe; #\u{2019}\u{201A}\u{201B}"
        );
    }

    #[test]
    fn notification_coalescing_collapses_bursts() {
        let mut slot = None;
        coalesce_notification(&mut slot, "Download Complete".into(), "a.zip".into());
        assert_eq!(
            format_coalesced_notification(slot.clone().unwrap()),
            ("Download Complete".into(), "a.zip".into())
        );
        coalesce_notification(&mut slot, "Download Complete".into(), "b.zip".into());
        coalesce_notification(&mut slot, "Download Complete".into(), "c.zip".into());
        assert_eq!(
            format_coalesced_notification(slot.unwrap()),
            ("Download Complete".into(), "a.zip (+2 more)".into())
        );
    }

    #[test]
    fn normalize_cli_target_decodes_file_uris_and_preserves_other_schemes() {
        assert_eq!(
            normalize_cli_target("https://example.com/My%20File.zip"),
            "https://example.com/My%20File.zip"
        );
        assert_eq!(
            normalize_cli_target("ftp://ftp.example.com/pub/a.iso"),
            "ftp://ftp.example.com/pub/a.iso"
        );
        assert_eq!(
            normalize_cli_target("magnet:?xt=urn:btih:0123456789abcdef"),
            "magnet:?xt=urn:btih:0123456789abcdef"
        );
        assert_eq!(
            normalize_cli_target("torrent-b64://AAAA"),
            "torrent-b64://AAAA"
        );
        // Multi-byte UTF-8 paths crossing byte index 7 MUST NOT panic on char-boundary slicing
        assert_eq!(
            normalize_cli_target("/home/ü/test.torrent"),
            "/home/ü/test.torrent"
        );
        assert_eq!(normalize_cli_target("日本語.torrent"), "日本語.torrent");
        assert_eq!(normalize_cli_target("ü"), "ü");

        #[cfg(unix)]
        {
            assert_eq!(
                normalize_cli_target("file:///tmp/My%20Torrent%20%5B1%5D.torrent"),
                "/tmp/My Torrent [1].torrent"
            );
            assert_eq!(
                normalize_cli_target("FILE://localhost/tmp/test%20file.torrent"),
                "/tmp/test file.torrent"
            );
            let resolved = resolve_forwarded_args(
                &[
                    "file:///tmp/foo%20bar.torrent".into(),
                    "https://example.com/a%20b.zip".into(),
                ],
                "/tmp",
            );
            assert_eq!(
                resolved,
                vec![
                    "/tmp/foo bar.torrent".to_string(),
                    "https://example.com/a%20b.zip".to_string()
                ]
            );
        }
    }

    #[test]
    fn kill_process_tree_guards_invalid_and_self_pids() {
        assert!(!is_safe_kill_target_pid(0));
        assert!(!is_safe_kill_target_pid(1));
        assert!(!is_safe_kill_target_pid(u32::MAX));
        assert!(!is_safe_kill_target_pid((i32::MAX as u32) + 1));
        assert!(!is_safe_kill_target_pid(std::process::id()));
        // Calling kill_process_tree on guarded PIDs must be a safe immediate no-op
        kill_process_tree(0);
        kill_process_tree(1);
        kill_process_tree(u32::MAX);
        kill_process_tree(std::process::id());
    }

    #[tokio::test]
    async fn kill_process_tree_async_guards_invalid_and_self_pids() {
        let self_pid = std::process::id();
        for invalid in [0, 1, u32::MAX, self_pid] {
            assert!(!is_safe_kill_target_pid(invalid));
            kill_process_tree_async(invalid).await;
        }
        // Verify guarded no-ops left our own process alive and unharmed
        assert_eq!(std::process::id(), self_pid);
    }

    #[cfg(unix)]
    #[test]
    fn clear_pid_keep_job_unix_preserves_pgid_cleanup_after_wrapper_exits_zero() {
        use std::os::unix::process::CommandExt;

        let dir = tempfile::tempdir().unwrap();
        let pid_file = dir.path().join("grandchild.pid");
        let script = format!(
            "sleep 30 </dev/null >/dev/null 2>&1 & echo $! > '{}' && exit 0",
            pid_file.display()
        );
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", &script]).process_group(0);
        let mut child = cmd.spawn().expect("spawn unix wrapper");
        let wrapper_pid = child.id();
        let mut guard = ChildProcessTreeGuard::attach(wrapper_pid);

        // Wait for the wrapper to exit 0 and be reaped while its `sleep 30` descendant survives
        let status = child.wait().expect("reap wrapper");
        assert!(status.success());

        // Wait briefly for the grandchild PID file to appear
        let mut gc_pid = 0u32;
        for _ in 0..40 {
            if let Ok(txt) = std::fs::read_to_string(&pid_file)
                && let Ok(p) = txt.trim().parse::<u32>()
                && p > 1
            {
                gc_pid = p;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(gc_pid > 1, "expected grandchild sleep PID in pid file");
        assert!(
            unix_group_alive(wrapper_pid as libc::pid_t),
            "grandchild must still be alive in wrapper PGID before terminate()"
        );

        // Clearing raw PID on Unix must keep PGID-only teardown active
        guard.clear_pid_keep_job();
        assert_eq!(
            guard.pid(),
            0,
            "pid() must report 0 after clear_pid_keep_job()"
        );
        guard.terminate();

        assert!(
            !unix_group_alive(wrapper_pid as libc::pid_t),
            "PGID-only terminate() must kill surviving grandchild after wrapper exited 0"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_attach_handle_keeps_per_child_job_after_clear_pid_and_terminates_child() {
        use std::io::Read;
        use std::os::windows::io::AsRawHandle;

        // Pipe stdout so the spawned `ping` grandchild inherits the write end: EOF on `stdout`
        // proves BOTH the `cmd` child AND the `ping` grandchild were terminated.
        let mut cmd = Command::new("cmd");
        cmd.args(["/C", "ping -n 30 127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        configure_background_command(&mut cmd);
        let mut child = cmd.spawn().expect("spawn windows child");
        let mut stdout = child.stdout.take().expect("piped stdout");
        let pid = child.id();
        let mut guard =
            ChildProcessTreeGuard::attach_windows_handle(pid, child.as_raw_handle() as isize);
        if guard.has_per_child_job() {
            // Clearing raw PID preserves the per-child Job Object and terminates child + grandchild.
            assert!(!guard.has_global_job_fallback());
            guard.clear_pid_keep_job();
            assert_eq!(guard.pid(), 0);
            assert!(guard.has_per_child_job());
            guard.terminate();
        } else {
            // Outer sandbox forbids nested Job Objects: terminate kills child + grandchild via /T.
            guard.terminate();
        }

        let status = child.wait().expect("reap terminated windows child");
        assert!(!status.success());

        let (eof_tx, eof_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut sink = Vec::new();
            let _ = stdout.read_to_end(&mut sink);
            let _ = eof_tx.send(());
        });
        assert!(
            eof_rx.recv_timeout(Duration::from_secs(5)).is_ok(),
            "grandchild `ping` must exit promptly and close inherited stdout pipe"
        );

        // Bogus handle (-1 / INVALID_HANDLE_VALUE) falls back cleanly to OpenProcess on a live child
        let mut cmd2 = Command::new("cmd");
        cmd2.args(["/C", "ping -n 30 127.0.0.1 >NUL"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_background_command(&mut cmd2);
        let mut child2 = cmd2.spawn().expect("spawn second windows child");
        let mut guard2 = ChildProcessTreeGuard::attach_windows_handle(child2.id(), -1);
        guard2.terminate();
        let _ = child2.wait();

        // Simulated fallback guard without per-child job clears PID safely without touching global job
        let mut fallback_guard = ChildProcessTreeGuard {
            pid: 999_999,
            disarmed: false,
            job: None,
            global_job_attached: true,
        };
        fallback_guard.clear_pid_keep_job();
        assert_eq!(fallback_guard.pid(), 0);
        assert!(!fallback_guard.has_per_child_job());
        assert!(fallback_guard.has_global_job_fallback());
        fallback_guard.terminate();
    }

    #[test]
    fn ipc_types_redact_tokens_in_debug() {
        let meta = InstanceMeta {
            pid: 42,
            port: 12345,
            token: "super-secret-ipc-token".into(),
        };
        let dbg_meta = format!("{meta:?}");
        assert!(!dbg_meta.contains("super-secret-ipc-token"));
        assert!(dbg_meta.contains("<redacted>"));

        let payload = SingleInstancePayload {
            token: "super-secret-ipc-token".into(),
            args: vec!["https://example.com/a.zip".into()],
            cwd: "/tmp".into(),
            activation_token: Some("wayland-act-secret-999".into()),
            nonce: "client-nonce-secret-777".into(),
        };
        let dbg_payload = format!("{payload:?}");
        assert!(!dbg_payload.contains("super-secret-ipc-token"));
        assert!(!dbg_payload.contains("wayland-act-secret-999"));
        assert!(!dbg_payload.contains("client-nonce-secret-777"));
        assert!(dbg_payload.contains("<redacted>"));
    }

    #[test]
    fn detect_system_monospace_font_returns_non_empty() {
        let font = detect_system_monospace_font();
        assert!(!font.trim().is_empty());
    }

    #[tokio::test]
    async fn sleep_inhibitor_is_safe_inside_tokio_runtime() {
        let guard = SleepInhibitor::acquire("unit-test");
        drop(guard);
    }

    #[test]
    fn instance_meta_atomic_write_and_ownership_guarded_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let meta_path = dir.path().join("instance.json");
        let meta = InstanceMeta {
            pid: std::process::id(),
            port: 54321,
            token: "tok-owner-1".into(),
        };
        write_instance_meta_atomic(dir.path(), &meta_path, &meta).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&meta_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "instance.json must be created with 0o600");
        }

        // Wrong token or wrong PID MUST NOT delete someone else's instance.json
        remove_instance_meta_if_owned(&meta_path, std::process::id(), "wrong-token");
        assert!(meta_path.exists());
        remove_instance_meta_if_owned(
            &meta_path,
            std::process::id().wrapping_add(1),
            "tok-owner-1",
        );
        assert!(meta_path.exists());

        // Matching (pid, token) removes it cleanly
        remove_instance_meta_if_owned(&meta_path, std::process::id(), "tok-owner-1");
        assert!(!meta_path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn unix_instance_flock_is_exclusive_across_open_fds() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("instance.lock");
        let first = try_acquire_unix_instance_lock(&lock_path)
            .unwrap()
            .expect("first flock must succeed");
        assert!(
            try_acquire_unix_instance_lock(&lock_path)
                .unwrap()
                .is_none(),
            "second flock on another fd must observe WouldBlock"
        );
        drop(first);
        assert!(
            try_acquire_unix_instance_lock(&lock_path)
                .unwrap()
                .is_some(),
            "flock must succeed again after first guard drops"
        );
    }

    #[test]
    fn ipc_listener_resists_slowloris_enforces_total_deadline_and_caps_concurrency() {
        let listener = bind_exclusive_loopback().unwrap();
        let port = listener.local_addr().unwrap().port();
        let token = "test-ipc-token-123".to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new((Mutex::new(Vec::<Vec<String>>::new()), Condvar::new()));
        let rec_cb = received.clone();
        let test_deadline = Duration::from_millis(120);

        let listener_thread = spawn_ipc_listener_with_deadline(
            listener,
            token.clone(),
            stop.clone(),
            test_deadline,
            move |args| {
                let (lock, cv) = &*rec_cb;
                lock.lock().unwrap().push(args);
                cv.notify_all();
            },
        )
        .unwrap();

        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));

        // 1. Open 2 slowloris clients that trickle 1 byte every 25ms without closing.
        let connected_barrier = Arc::new(Barrier::new(3));
        let mut slow_handles = Vec::new();
        for _ in 0..2 {
            let b = connected_barrier.clone();
            let h = std::thread::spawn(move || {
                let mut s = TcpStream::connect(addr).unwrap();
                let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                let _ = s.write_all(b"{");
                b.wait();
                let start = Instant::now();
                let mut eof_or_err = false;
                for _ in 0..25 {
                    if s.write_all(b" ").is_err() {
                        eof_or_err = true;
                        break;
                    }
                    let _ = s.set_nonblocking(true);
                    let mut byte = [0u8; 1];
                    match s.read(&mut byte) {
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
                    std::thread::sleep(Duration::from_millis(25));
                }
                (eof_or_err, start.elapsed())
            });
            slow_handles.push(h);
        }
        connected_barrier.wait();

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
        {
            let (lock, cv) = &*received;
            let mut guard = lock.lock().unwrap();
            let (g, _) = cv
                .wait_timeout_while(guard, Duration::from_millis(500), |v| v.is_empty())
                .unwrap();
            guard = g;
            assert_eq!(
                guard.as_slice(),
                &[vec!["https://example.com/file.zip".to_string()]]
            );
        }

        // 3. Slowloris tricklers MUST be terminated by the total wall-clock deadline!
        for h in slow_handles {
            let (closed, elapsed) = h.join().unwrap();
            assert!(
                closed,
                "slowloris connection must be closed by total wall-clock deadline"
            );
            assert!(
                elapsed < Duration::from_millis(800),
                "slowloris connection lingered too long: {elapsed:?}"
            );
        }

        // 4. Saturate all 4 handler slots, verify a 5th connection is dropped cleanly, then recover.
        let mut saturators = Vec::new();
        for _ in 0..IPC_MAX_CONCURRENT_HANDLERS {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.write_all(b"{");
            saturators.push(s);
        }
        // Poll briefly until listener has accepted all 4 saturators (5th gets immediate EOF/Reset)
        let mut fifth_dropped = false;
        let sat_deadline = Instant::now() + Duration::from_millis(100);
        while Instant::now() < sat_deadline {
            let mut fifth = TcpStream::connect(addr).unwrap();
            let _ = fifth.set_read_timeout(Some(Duration::from_millis(30)));
            let mut probe = [0u8; 4];
            let res = fifth.read(&mut probe);
            if matches!(res, Ok(0))
                || matches!(&res, Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset)
            {
                fifth_dropped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(fifth_dropped, "expected 5th connection dropped at capacity");

        // Wait until first saturator observes server close after `test_deadline`
        let _ = saturators[0].set_read_timeout(Some(Duration::from_millis(500)));
        let mut eof_buf = [0u8; 1];
        let _ = saturators[0].read(&mut eof_buf);
        // Ensure all 4 slots have released, then verify immediate recovery
        let rec_deadline = Instant::now() + Duration::from_millis(400);
        let mut recovered = false;
        while Instant::now() < rec_deadline {
            if try_forward_to_instance(&meta, &["https://example.com/recovered.bin".into()]) {
                recovered = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            recovered,
            "IPC listener must recover after slowloris slots expire"
        );
        drop(saturators);

        // Blocking accept listener MUST wake and exit cleanly via self-connect shutdown sentinel
        wake_ipc_listener_for_shutdown(port, &stop);
        listener_thread
            .join()
            .expect("IPC listener thread must exit cleanly on shutdown");
    }

    #[test]
    fn windows_mutex_classification_handles_null_and_access_denied() {
        // NULL handle + ERROR_ACCESS_DENIED (5) must NEVER become Primary(0)
        assert_eq!(
            classify_win_mutex_result(true, WIN_ERROR_ACCESS_DENIED),
            MutexAcquireOutcome::AlreadyExists
        );
        // NULL handle + any other Win32 error must propagate as OsError
        assert_eq!(
            classify_win_mutex_result(true, 87),
            MutexAcquireOutcome::OsError(87)
        );
        // Non-NULL handle + ERROR_ALREADY_EXISTS (183) -> AlreadyExists
        assert_eq!(
            classify_win_mutex_result(false, WIN_ERROR_ALREADY_EXISTS),
            MutexAcquireOutcome::AlreadyExists
        );
        // Non-NULL handle + ERROR_SUCCESS (0) -> Primary
        assert_eq!(
            classify_win_mutex_result(false, 0),
            MutexAcquireOutcome::Primary
        );
    }

    #[test]
    fn windows_aumid_icon_never_falls_back_to_exe() {
        let dir = tempfile::tempdir().unwrap();
        let fake_exe = dir.path().join("AetherDL.exe");
        fs::write(&fake_exe, b"MZ").unwrap();

        // With only AetherDL.exe present, must return None (never write .exe to IconUri)
        assert_eq!(find_windows_aumid_icon(&fake_exe), None);

        // Once a dedicated .ico/.png exists alongside the exe, return that image
        let icon_png = dir.path().join("icon.png");
        fs::write(&icon_png, b"PNG").unwrap();
        assert_eq!(find_windows_aumid_icon(&fake_exe), Some(icon_png));

        let preferred_ico = dir.path().join("aether-dl.ico");
        fs::write(&preferred_ico, b"ICO").unwrap();
        assert_eq!(find_windows_aumid_icon(&fake_exe), Some(preferred_ico));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_inhibit_reply_cleans_up_leaked_handle_when_caller_timed_out() {
        use std::sync::mpsc as std_mpsc;

        // Happy path: receiver alive receives handle; cleanup is NOT called
        let (tx, rx) = std_mpsc::sync_channel(1);
        let cleaned = Arc::new(Mutex::new(Vec::<linux_dbus::LinuxInhibitHandle>::new()));
        let cleaned_cb = cleaned.clone();
        linux_dbus::deliver_inhibit_reply(
            tx,
            Some(linux_dbus::LinuxInhibitHandle::ScreenSaver(42)),
            move |h| {
                let cleaned_cb = cleaned_cb.clone();
                async move {
                    cleaned_cb.lock().unwrap().push(h);
                }
            },
        )
        .await;
        assert_eq!(
            rx.recv().unwrap(),
            Some(linux_dbus::LinuxInhibitHandle::ScreenSaver(42))
        );
        assert!(cleaned.lock().unwrap().is_empty());

        // Timeout path: receiver dropped before reply arrives -> cleanup MUST run with leaked handle
        let (tx2, rx2) = std_mpsc::sync_channel(1);
        drop(rx2);
        let cleaned_cb2 = cleaned.clone();
        linux_dbus::deliver_inhibit_reply(
            tx2,
            Some(linux_dbus::LinuxInhibitHandle::ScreenSaver(99)),
            move |h| {
                let cleaned_cb2 = cleaned_cb2.clone();
                async move {
                    cleaned_cb2.lock().unwrap().push(h);
                }
            },
        )
        .await;
        assert_eq!(
            cleaned.lock().unwrap().as_slice(),
            &[linux_dbus::LinuxInhibitHandle::ScreenSaver(99)]
        );

        // Dropped receiver with None handle -> cleanup NOT called
        let (tx3, rx3) = std_mpsc::sync_channel(1);
        drop(rx3);
        let cleaned_cb3 = cleaned.clone();
        linux_dbus::deliver_inhibit_reply(tx3, None, move |h| {
            let cleaned_cb3 = cleaned_cb3.clone();
            async move {
                cleaned_cb3.lock().unwrap().push(h);
            }
        })
        .await;
        assert_eq!(cleaned.lock().unwrap().len(), 1);
    }

    #[test]
    fn windows_find_binary_candidates_and_ext_reject_extensionless_scripts() {
        // Extensionless name searches ONLY `.exe` on Windows so POSIX scripts never match
        assert_eq!(windows_binary_candidate_names("ffmpeg"), vec!["ffmpeg.exe"]);
        assert_eq!(windows_binary_candidate_names("yt-dlp"), vec!["yt-dlp.exe"]);
        assert_eq!(windows_binary_candidate_names("7z.exe"), vec!["7z.exe"]);
        assert_eq!(windows_binary_candidate_names("tool.com"), vec!["tool.com"]);

        assert!(has_windows_executable_ext(Path::new("C:/bin/ffmpeg.exe")));
        assert!(has_windows_executable_ext(Path::new("C:/bin/TOOL.COM")));
        assert!(!has_windows_executable_ext(Path::new(
            "C:/msys64/usr/bin/ffmpeg"
        )));
        assert!(!has_windows_executable_ext(Path::new("C:/bin/script.sh")));
        assert!(!has_windows_executable_ext(Path::new("C:/bin/wrapper.bat")));
    }

    #[test]
    fn kill_target_pid_rejects_self_pgid_and_background_cmd_isolates_pgid() {
        #[cfg(unix)]
        {
            let self_pgid = unsafe { libc::getpgrp() };
            assert!(self_pgid > 0);
            assert!(
                !is_safe_kill_target_pid(self_pgid as u32),
                "is_safe_kill_target_pid must reject our own PGID ({self_pgid})"
            );
            // Calling kill_process_tree with self PGID must be a safe no-op
            kill_process_tree(self_pgid as u32);

            // Spawned background child must run in its own isolated process group (pgid == child.id())
            let mut cmd = Command::new("sh");
            cmd.args(["-c", "sleep 5"]);
            configure_background_command(&mut cmd);
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
            let mut child = cmd.spawn().unwrap();
            let child_pid = child.id() as libc::pid_t;
            let child_pgid = unsafe { libc::getpgid(child_pid) };
            assert_eq!(
                child_pgid, child_pid,
                "configure_background_command must isolate child into its own process group"
            );
            kill_process_tree(child.id());
            let _ = child.wait();
        }
        // Job-object helper safely rejects invalid/self PIDs everywhere
        assert!(!attach_child_to_kill_on_close_job(0));
        assert!(!attach_child_to_kill_on_close_job(std::process::id()));
    }

    #[test]
    fn open_path_resolution_requires_existing_file_and_absolutizes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample.txt");
        fs::write(&file, b"hello").unwrap();

        assert!(resolve_existing_open_target(Path::new("")).is_none());
        assert!(resolve_existing_open_target(Path::new("https://example.com")).is_none());
        assert!(resolve_existing_open_target(&dir.path().join("does-not-exist.bin")).is_none());
        assert!(!open_path(&dir.path().join("does-not-exist.bin")));

        let resolved = resolve_existing_open_target(&file).unwrap();
        assert!(resolved.is_absolute());
        assert!(resolved.exists());
    }

    #[test]
    fn toast_clamping_and_bounded_child_wait() {
        assert_eq!(TOAST_PROCESS_TIMEOUT, Duration::from_secs(5));
        let long_title = format!("{}\0{}", "T".repeat(300), "X".repeat(100));
        let clamped_t = sanitize_toast_env_value_max(&long_title, MAX_TOAST_TITLE_CHARS);
        assert_eq!(clamped_t.chars().count(), MAX_TOAST_TITLE_CHARS);
        assert!(!clamped_t.contains('\0'));

        let long_body = "B".repeat(900);
        let clamped_b = sanitize_toast_env_value(&long_body);
        assert_eq!(clamped_b.chars().count(), MAX_TOAST_BODY_CHARS);

        #[cfg(unix)]
        {
            let mut cmd = Command::new("sh");
            cmd.args(["-c", "sleep 10"]);
            configure_background_command(&mut cmd);
            let mut child = cmd.spawn().unwrap();
            let t0 = Instant::now();
            let exited_in_time = wait_child_bounded(&mut child, Duration::from_millis(80));
            assert!(!exited_in_time, "hung child should be killed on timeout");
            assert!(t0.elapsed() < Duration::from_secs(2));
        }
    }

    #[cfg(unix)]
    #[test]
    fn single_instance_guard_returns_err_on_retry_exhaustion_without_handoff() {
        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("instance.lock");
        // Hold exclusive flock without running an IPC server (simulating a hung primary instance)
        let _held = try_acquire_unix_instance_lock(&lock_path)
            .unwrap()
            .expect("must acquire lock");

        let res = SingleInstanceGuard::acquire_or_forward_in_dir(
            dir.path(),
            &["https://example.com/a.zip".into()],
            2,
            |_| {},
        );
        let err = match res {
            Err(e) => e,
            Ok(Some(_)) => panic!("expected Err on lock contention, got Ok(Some)"),
            Ok(None) => panic!("expected Err on failed handoff, got Ok(None)"),
        };
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[cfg(unix)]
    #[test]
    fn single_instance_ignores_stale_meta_impostor_when_lock_is_free() {
        let dir = tempfile::tempdir().unwrap();
        let meta_path = dir.path().join("instance.json");

        // Start an impostor TCP listener on loopback returning naive `b"OK"`
        let impostor_listener = bind_exclusive_loopback().unwrap();
        let impostor_port = impostor_listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let contacted = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let contacted_bg = contacted.clone();
        let impostor_thread = std::thread::spawn(move || {
            while let Ok((mut s, _)) = impostor_listener.accept() {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                contacted_bg.store(true, Ordering::Release);
                let mut sink = Vec::new();
                let _ = s.read_to_end(&mut sink);
                let _ = s.write_all(b"OK");
            }
        });

        // Write a stale `instance.json` pointing to the impostor while NO primary holds the flock
        let stale_meta = InstanceMeta {
            pid: 999_999,
            port: impostor_port,
            token: "stale-hijack-token".into(),
        };
        write_instance_meta_atomic(dir.path(), &meta_path, &stale_meta).unwrap();

        // Must acquire the lock directly and ignore/overwrite the stale metadata without
        // forwarding or leaking anything to the impostor.
        let received = Arc::new((Mutex::new(Vec::<Vec<String>>::new()), Condvar::new()));
        let rec_cb = received.clone();
        let guard = SingleInstanceGuard::acquire_or_forward_in_dir(
            dir.path(),
            &["https://example.com/primary.zip".into()],
            2,
            move |args| {
                let (lock, cv) = &*rec_cb;
                lock.lock().unwrap().push(args);
                cv.notify_all();
            },
        )
        .unwrap()
        .expect("must become primary when no process holds instance.lock");

        assert!(
            !contacted.load(Ordering::Acquire),
            "must NOT connect to stale instance.json impostor when lock is free"
        );
        let written: InstanceMeta =
            serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
        assert_ne!(written.port, impostor_port);
        assert_ne!(written.token, "stale-hijack-token");
        assert_eq!(written.port, guard.port);

        // Live handoff while primary holds the lock must succeed immediately on attempt 0
        let t0 = Instant::now();
        let secondary = SingleInstanceGuard::acquire_or_forward_in_dir(
            dir.path(),
            &["https://example.com/handed-off.zip".into()],
            2,
            |_| {},
        )
        .unwrap();
        assert!(
            secondary.is_none(),
            "second instance must forward to live primary"
        );
        assert!(
            t0.elapsed() < Duration::from_millis(250),
            "live handoff should succeed immediately without retry sleep"
        );
        {
            let (lock, cv) = &*received;
            let guard_vec = lock.lock().unwrap();
            let (guard_vec, _) = cv
                .wait_timeout_while(guard_vec, Duration::from_millis(500), |v| v.is_empty())
                .unwrap();
            assert_eq!(
                guard_vec.as_slice(),
                &[vec!["https://example.com/handed-off.zip".to_string()]]
            );
        }

        drop(guard);
        wake_ipc_listener_for_shutdown(impostor_port, &stop);
        impostor_thread.join().unwrap();
    }

    #[test]
    fn ipc_forwarding_rejects_unauthenticated_ok_and_accepts_authenticated_ack() {
        // 1. Impostor returning unauthenticated `b"OK"` MUST be rejected
        let fake_listener = bind_exclusive_loopback().unwrap();
        let fake_port = fake_listener.local_addr().unwrap().port();
        let fake_thread = std::thread::spawn(move || {
            // Serve two forged replies: bare `b"OK"` and wrong-digest 67-byte `OK:<zeros>`
            for reply in [
                b"OK".as_slice(),
                format!("OK:{}", "0".repeat(64)).as_bytes(),
            ] {
                if let Ok((mut s, _)) = fake_listener.accept() {
                    let mut req = Vec::new();
                    let _ = s.read_to_end(&mut req);
                    let _ = s.write_all(reply);
                }
            }
        });

        let fake_meta = InstanceMeta {
            pid: std::process::id(),
            port: fake_port,
            token: "expected-secret-token".into(),
        };
        assert!(
            !try_forward_to_instance(&fake_meta, &["https://example.com/a.zip".into()]),
            "client must reject bare unauthenticated b\"OK\" response"
        );
        assert!(
            !try_forward_to_instance(&fake_meta, &["https://example.com/b.zip".into()]),
            "client must reject forged OK:<wrong-digest> response"
        );
        fake_thread.join().unwrap();

        // 2. Real IPC listener returning authenticated `OK:<hex(SHA256(token || ":" || nonce))>` MUST succeed
        let real_listener = bind_exclusive_loopback().unwrap();
        let real_port = real_listener.local_addr().unwrap().port();
        let real_token = "real-secret-token-xyz".to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new((Mutex::new(Vec::<Vec<String>>::new()), Condvar::new()));
        let rec_cb = received.clone();
        let real_thread = spawn_ipc_listener_with_deadline(
            real_listener,
            real_token.clone(),
            stop.clone(),
            IPC_TOTAL_READ_DEADLINE,
            move |args| {
                let (lock, cv) = &*rec_cb;
                lock.lock().unwrap().push(args);
                cv.notify_all();
            },
        )
        .unwrap();

        let real_meta = InstanceMeta {
            pid: std::process::id(),
            port: real_port,
            token: real_token,
        };
        assert!(
            try_forward_to_instance(&real_meta, &["https://example.com/verified.zip".into()]),
            "client must accept real authenticated IPC ACK"
        );
        {
            let (lock, cv) = &*received;
            let guard = lock.lock().unwrap();
            let (guard, _) = cv
                .wait_timeout_while(guard, Duration::from_millis(500), |v| v.is_empty())
                .unwrap();
            assert_eq!(
                guard.as_slice(),
                &[vec!["https://example.com/verified.zip".to_string()]]
            );
        }

        wake_ipc_listener_for_shutdown(real_port, &stop);
        real_thread.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn single_instance_stop_ipc_rejects_handoffs_while_holding_lock_until_drop() {
        let dir = tempfile::tempdir().unwrap();
        let meta_path = dir.path().join("instance.json");
        let guard = SingleInstanceGuard::acquire_or_forward_in_dir(dir.path(), &[], 1, |_| {})
            .unwrap()
            .expect("must become primary");
        assert!(meta_path.exists());

        // Stopping IPC removes instance.json and shuts down listener while lock stays held
        guard.stop_ipc();
        assert!(!meta_path.exists(), "stop_ipc must remove instance.json");
        let stale_meta = InstanceMeta {
            pid: guard.pid,
            port: guard.port,
            token: guard.token.clone(),
        };
        assert!(
            !try_forward_to_instance(&stale_meta, &["https://example.com/during-shutdown".into()]),
            "stopped IPC listener must NOT ACK forwarded args during teardown"
        );
        // Kernel lock is still held until `drop(guard)` -> second acquire fails with TimedOut (no silent drop!)
        let second = SingleInstanceGuard::acquire_or_forward_in_dir(
            dir.path(),
            &["https://example.com/wait".into()],
            1,
            |_| {},
        );
        assert!(matches!(second, Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut));

        drop(guard);
        // Once dropped, a new primary acquires cleanly!
        let next =
            SingleInstanceGuard::acquire_or_forward_in_dir(dir.path(), &[], 1, |_| {}).unwrap();
        assert!(next.is_some());
    }
}
