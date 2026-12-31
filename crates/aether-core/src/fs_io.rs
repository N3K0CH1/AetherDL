// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 N3K0CH1
// Portions contributed by flychscake under the MIT License — see LICENSE and NOTICE.
// Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply to N3K0CH1's work — see NOTICE.

//! Cross-platform parallel random-access disk I/O, preallocation, Windows long paths,
//! AV-lock retry helpers, disk-space checks, and SHA-256 verification.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::thread;
use std::time::Duration;

use sha2::{Digest, Sha256};

use crate::models::new_short_id;
use crate::security::{extract_compound_ext, sanitize_filename};

pub const DISK_HEADROOM_BYTES: u64 = 64 * 1024 * 1024;
const WIN_LOCK_RETRIES_MS: &[u64] = &[20, 40, 80, 150, 250];

/// Marker error wrapped inside an [`io::Error`] when [`open_regular_file_nofollow`] or
/// multi-volume inspection rejects a symlink or non-regular file (FIFO, device, socket, dir).
#[derive(Debug)]
pub struct UnsafeFileError(pub String);

impl std::fmt::Display for UnsafeFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UnsafeFileError {}

/// Return `true` when `err` (or any source in its error chain) carries an [`UnsafeFileError`].
pub fn is_unsafe_file_io_err(err: &io::Error) -> bool {
    let Some(inner) = err.get_ref() else {
        return false;
    };
    if inner.downcast_ref::<UnsafeFileError>().is_some() {
        return true;
    }
    let mut src = inner.source();
    while let Some(s) = src {
        if s.downcast_ref::<UnsafeFileError>().is_some() {
            return true;
        }
        src = s.source();
    }
    false
}

/// Open a regular (non-symlink) file read-only with `O_NOFOLLOW | O_NONBLOCK` on Unix
/// (preventing symlink TOCTOU and FIFO open hangs, clearing `O_NONBLOCK` once verified regular)
/// and pre/post `symlink_metadata` + regular-file verification on Windows/non-Unix targets.
pub fn open_regular_file_nofollow(path: &Path) -> io::Result<File> {
    let long_path = win_long_fs_path(path);
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&long_path)
            .map_err(|e| {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        UnsafeFileError("Refusing to follow symlinked file".into()),
                    )
                } else {
                    e
                }
            })?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                UnsafeFileError("Path is not a regular file".into()),
            ));
        }
        // Clear `O_NONBLOCK` now that the descriptor is verified to be a regular file.
        let fd = file.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 && (flags & libc::O_NONBLOCK) != 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK) };
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let sm = fs::symlink_metadata(&long_path)?;
        if sm.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                UnsafeFileError("Refusing to follow symlinked file".into()),
            ));
        }
        if !sm.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                UnsafeFileError("Path is not a regular file".into()),
            ));
        }
        let file = File::open(&long_path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                UnsafeFileError("Path is not a regular file".into()),
            ));
        }
        let post_sm = fs::symlink_metadata(&long_path)?;
        if post_sm.file_type().is_symlink() || !post_sm.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                UnsafeFileError("Path changed to symlink or non-regular file during open".into()),
            ));
        }
        Ok(file)
    }
}

/// Lexically normalize `.` and `..` components without hitting the filesystem
/// (required before prepending Windows `\\?\` extended-length prefixes, which bypass Win32 normalization).
pub fn lexical_normalize_path(path: &Path) -> PathBuf {
    let mut parts: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => {
                    parts.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                _ => parts.push(comp),
            },
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        PathBuf::from(".")
    } else {
        let mut out = PathBuf::new();
        for p in parts {
            out.push(p.as_os_str());
        }
        out
    }
}

#[cfg(any(windows, test))]
fn win_long_fs_path_with_cwd(path: &Path, cwd: Option<&Path>) -> PathBuf {
    let raw_s = path.to_string_lossy();
    if raw_s.starts_with(r"\\?\") {
        return path.to_path_buf();
    }
    let is_win_abs = path.is_absolute()
        || raw_s.starts_with(r"\\")
        || (raw_s.len() >= 3
            && raw_s.as_bytes()[0].is_ascii_alphabetic()
            && raw_s.as_bytes()[1] == b':'
            && matches!(raw_s.as_bytes()[2], b'\\' | b'/'));
    let abs = if is_win_abs {
        path.to_path_buf()
    } else if let Some(base) = cwd {
        base.join(path)
    } else {
        path.to_path_buf()
    };
    let normalized = lexical_normalize_path(&abs);
    let abs_str = normalized.to_string_lossy().replace('/', r"\");
    if abs_str.starts_with(r"\\?\") {
        return PathBuf::from(abs_str);
    }
    if abs_str.encode_utf16().count() < 235 {
        return path.to_path_buf();
    }
    if let Some(rest) = abs_str.strip_prefix(r"\\") {
        PathBuf::from(format!(r"\\?\UNC\{rest}"))
    } else if abs_str.len() >= 3
        && abs_str.as_bytes()[0].is_ascii_alphabetic()
        && abs_str.as_bytes()[1] == b':'
        && abs_str.as_bytes()[2] == b'\\'
    {
        PathBuf::from(format!(r"\\?\{abs_str}"))
    } else {
        path.to_path_buf()
    }
}

/// Convert a path to Windows extended-length `\\?\` form when its resolved absolute
/// UTF-16 code-unit length is `>= 235`.
#[cfg(windows)]
pub fn win_long_fs_path(path: &Path) -> PathBuf {
    let cwd = std::env::current_dir().ok();
    win_long_fs_path_with_cwd(path, cwd.as_deref())
}

#[cfg(not(windows))]
pub fn win_long_fs_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

/// Strip `\\?\` / `\\?\UNC\` prefix before passing paths to Windows Shell APIs (`explorer.exe`).
pub fn strip_win_long_prefix(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

/// Write `buf` completely at `offset` without mutating the file cursor (safe for parallel chunks!).
#[optimize(speed)]
pub fn pwrite_all(file: &File, mut offset: u64, mut buf: &[u8]) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        while !buf.is_empty() {
            match file.write_at(buf, offset) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short 0-byte pwrite",
                    ));
                }
                Ok(n) => {
                    offset += n as u64;
                    buf = &buf[n..];
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        while !buf.is_empty() {
            match file.seek_write(buf, offset) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "short 0-byte seek_write",
                    ));
                }
                Ok(n) => {
                    offset += n as u64;
                    buf = &buf[n..];
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// Read up to `buf.len()` bytes at `offset` without mutating the file cursor.
pub fn pread_at(file: &File, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        loop {
            match file.read_at(buf, offset) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileExt;
        loop {
            match file.seek_read(buf, offset) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }
}

/// Fast OS-assisted preallocation:
/// - Linux: `fallocate(FALLOC_FL_KEEP_SIZE)` for single-stream or `mode=0` for multi-chunk
/// - macOS: `fcntl(F_PREALLOCATE)` (contiguous first, fallback non-contiguous)
/// - Windows NTFS: marks sparse (`FSCTL_SET_SPARSE`) before `set_len` to avoid VDL zero-fill stalls
pub fn fast_preallocate(file: &File, size: u64, keep_size: bool) -> io::Result<()> {
    if size == 0 {
        if !keep_size && file.metadata().map(|m| m.len() > 0).unwrap_or(false) {
            file.set_len(0)?;
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        let mode = if keep_size {
            libc::FALLOC_FL_KEEP_SIZE
        } else {
            0
        };
        if let Ok(len64) = libc::off64_t::try_from(size) {
            // SAFETY: `file.as_raw_fd()` is an open writable file descriptor.
            let rc = unsafe { libc::fallocate64(file.as_raw_fd(), mode, 0, len64) };
            if rc == 0 {
                if !keep_size && file.metadata().map(|m| m.len() > size).unwrap_or(false) {
                    file.set_len(size)?;
                }
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOSPC) {
                return Err(err);
            }
        }
        if !keep_size {
            file.set_len(size)?;
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::io::AsRawFd;
        let current_len = file.metadata().map(|m| m.len()).unwrap_or(0);
        let delta = size.saturating_sub(current_len);
        if delta > 0
            && let Ok(len64) = libc::off_t::try_from(delta)
        {
            let mut store = libc::fstore_t {
                fst_flags: libc::F_ALLOCATECONTIG,
                fst_posmode: libc::F_PEOFPOSMODE,
                fst_offset: 0,
                fst_length: len64,
                fst_bytesalloc: 0,
            };
            // SAFETY: `file.as_raw_fd()` is open and `store` is a valid initialized `libc::fstore_t`.
            let mut rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) };
            if rc == -1 {
                store.fst_flags = libc::F_ALLOCATEALL;
                // SAFETY: same as above, retrying non-contiguous preallocation.
                rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) };
            }
            if rc == -1 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOSPC) {
                    return Err(err);
                }
            }
        }
        if !keep_size {
            file.set_len(size)?;
        }
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "linux"), not(target_os = "macos")))]
    {
        if !keep_size {
            file.set_len(size)?;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::IO::DeviceIoControl;
        use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;

        let handle = file.as_raw_handle() as HANDLE;
        let mut bytes_ret: u32 = 0;
        unsafe {
            let _ = DeviceIoControl(
                handle,
                FSCTL_SET_SPARSE,
                std::ptr::null(),
                0,
                std::ptr::null_mut(),
                0,
                &mut bytes_ret,
                std::ptr::null_mut(),
            );
        }
        if !keep_size {
            file.set_len(size)?;
        }
        Ok(())
    }
}

/// Return true if an `io::Error` represents insufficient disk space (`ENOSPC` / `ERROR_DISK_FULL`).
pub fn is_enospc(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::StorageFull {
        return true;
    }
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::ENOSPC) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(112) | Some(39)) {
        return true;
    }
    false
}

/// Query free and total bytes on the filesystem containing `dir` (walking up to nearest existing ancestor).
pub fn disk_usage(dir: &Path) -> io::Result<(u64, u64)> {
    let mut probe = dir.to_path_buf();
    while !win_long_fs_path(&probe).exists() {
        if !probe.pop() {
            break;
        }
    }
    if probe.as_os_str().is_empty() {
        probe = PathBuf::from(".");
    }
    let probe_path = win_long_fs_path(&probe);

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let cstr = CString::new(probe_path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
        let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(cstr.as_ptr(), &mut stat) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        let frsize = if stat.f_frsize > 0 {
            stat.f_frsize as u64
        } else {
            stat.f_bsize as u64
        };
        let free = (stat.f_bavail as u64).saturating_mul(frsize);
        let total = (stat.f_blocks as u64).saturating_mul(frsize);
        Ok((free, total))
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

        let wide: Vec<u16> = probe_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut free_avail: u64 = 0;
        let mut total_bytes: u64 = 0;
        let mut total_free: u64 = 0;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_avail,
                &mut total_bytes,
                &mut total_free,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((free_avail, total_bytes))
    }
}

/// Real on-disk allocated bytes for an existing file (accounts for sparse/preallocated files).
pub fn allocated_bytes(path: &Path) -> u64 {
    let p = win_long_fs_path(path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&p)
            .map(|m| m.blocks().saturating_mul(512))
            .unwrap_or(0)
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{GetLastError, NO_ERROR, SetLastError};
        use windows_sys::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};
        let wide: Vec<u16> = p
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut high: u32 = 0;
        let (low, err) = unsafe {
            SetLastError(NO_ERROR);
            let low = GetCompressedFileSizeW(wide.as_ptr(), &mut high);
            let err = GetLastError();
            (low, err)
        };
        if low == INVALID_FILE_SIZE && err != NO_ERROR {
            fs::metadata(&p).map(|m| m.len()).unwrap_or(0)
        } else {
            ((high as u64) << 32) | (low as u64)
        }
    }
}

/// Ensure the filesystem containing `dir` has enough free space (`needed - already_alloc + 64 MiB`).
pub fn ensure_disk_space(
    dir: &Path,
    needed_bytes: u64,
    existing_part: Option<&Path>,
) -> Result<(), String> {
    if needed_bytes == 0 {
        return Ok(());
    }
    let already = existing_part.map(allocated_bytes).unwrap_or(0);
    let net_needed = needed_bytes
        .saturating_sub(already)
        .saturating_add(DISK_HEADROOM_BYTES);
    if let Ok((free, _)) = disk_usage(dir)
        && free < net_needed
    {
        return Err(format!(
            "Insufficient disk space: need {} more, only {} free",
            format_bytes(net_needed),
            format_bytes(free)
        ));
    }
    Ok(())
}

/// Open a file with Windows Defender / sharing-violation retries.
pub fn open_with_retry(path: &Path, opts: &OpenOptions) -> io::Result<File> {
    let p = win_long_fs_path(path);
    let mut last_err = None;
    for (idx, delay) in std::iter::once(&0u64)
        .chain(WIN_LOCK_RETRIES_MS.iter())
        .enumerate()
    {
        if idx > 0 {
            thread::sleep(Duration::from_millis(*delay));
        }
        match opts.open(&p) {
            Ok(f) => return Ok(f),
            Err(e) if is_transient_win_lock(&e) => last_err = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("failed to open file")))
}

/// Atomically replace `dst` with `src`, retrying transient Windows AV locks.
pub fn safe_replace(src: &Path, dst: &Path) -> io::Result<()> {
    let s = win_long_fs_path(src);
    let d = win_long_fs_path(dst);
    let mut last_err = None;
    for (idx, delay) in std::iter::once(&0u64)
        .chain(WIN_LOCK_RETRIES_MS.iter())
        .enumerate()
    {
        if idx > 0 {
            thread::sleep(Duration::from_millis(*delay));
        }
        match fs::rename(&s, &d) {
            Ok(()) => return Ok(()),
            Err(e) if is_transient_win_lock(&e) => {
                // Never unlink `dst` here — if `src` is locked by AV, unlinking `dst`
                // would destroy an existing destination file. Clearing read-only on `dst`
                // is non-destructive while `fs::rename` (MoveFileExW REPLACE_EXISTING) retries.
                let _ = clear_readonly(&d);
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("failed to replace file")))
}

/// Return true when `meta` describes a Windows directory symlink or NTFS junction
/// (name-surrogate directory reparse point), which requires `RemoveDirectoryW`
/// (`fs::remove_dir`) rather than `DeleteFileW` (`fs::remove_file`).
///
/// Rust's `FileType::is_symlink()` checks `IsReparseTagNameSurrogate`, returning `true` for
/// both directory symlinks and NTFS junctions while returning `false` for real directories
/// (including Windows OneDrive / Cloud Files / ProjFS non-surrogate reparse directories).
#[cfg(windows)]
fn is_win_dir_reparse_link(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    (meta.file_attributes() & FILE_ATTRIBUTE_DIRECTORY) != 0 && meta.file_type().is_symlink()
}

/// Remove a file or symlink/junction if it exists, retrying transient Windows AV locks.
///
/// On Windows, directory symlinks and NTFS junctions carry `FILE_ATTRIBUTE_DIRECTORY`
/// and must be removed via `fs::remove_dir` (`RemoveDirectoryW`) rather than
/// `fs::remove_file` (`DeleteFileW`); real non-reparse directories are never removed
/// via `fs::remove_dir`.
pub fn safe_unlink(path: &Path) -> io::Result<()> {
    let p = win_long_fs_path(path);
    let mut last_err = None;
    for (idx, delay) in std::iter::once(&0u64)
        .chain(WIN_LOCK_RETRIES_MS.iter())
        .enumerate()
    {
        if idx > 0 {
            thread::sleep(Duration::from_millis(*delay));
        }
        #[cfg(windows)]
        let res = match fs::symlink_metadata(&p) {
            Ok(meta) if is_win_dir_reparse_link(&meta) => fs::remove_dir(&p),
            Ok(meta) if meta.is_dir() => {
                return match fs::remove_file(&p) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                    other => other,
                };
            }
            Ok(_) => fs::remove_file(&p),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(_) => fs::remove_file(&p),
        };
        #[cfg(not(windows))]
        let res = fs::remove_file(&p);

        match res {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) if is_transient_win_lock(&e) => {
                let _ = clear_readonly(&p);
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("failed to unlink file")))
}

/// Recursively remove a directory tree without following symlinks and clearing read-only bits.
pub fn safe_rmtree(path: &Path) -> io::Result<()> {
    let p = win_long_fs_path(path);
    let meta = match fs::symlink_metadata(&p) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || meta.is_file() {
        return safe_unlink(&p);
    }
    make_tree_writable_no_follow(&p);
    let mut last_err = None;
    for (idx, delay) in std::iter::once(&0u64)
        .chain(WIN_LOCK_RETRIES_MS.iter())
        .enumerate()
    {
        if idx > 0 {
            thread::sleep(Duration::from_millis(*delay));
        }
        match fs::remove_dir_all(&p) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) if is_transient_win_lock(&e) || e.kind() == io::ErrorKind::PermissionDenied => {
                make_tree_writable_no_follow(&p);
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("failed to remove directory")))
}

/// Async counterpart of [`fast_preallocate`] running on Tokio's blocking pool so
/// preallocation never stalls async executor worker threads.
pub async fn fast_preallocate_async(file: &File, size: u64, keep_size: bool) -> io::Result<()> {
    let dup = file.try_clone()?;
    tokio::task::spawn_blocking(move || fast_preallocate(&dup, size, keep_size))
        .await
        .map_err(|e| io::Error::other(format!("fast_preallocate_async join error: {e}")))?
}

/// Async counterpart of [`safe_replace`] running on Tokio's blocking pool so Windows AV-lock
/// retry sleeps never stall async executor worker threads.
pub async fn safe_replace_async(src: &Path, dst: &Path) -> io::Result<()> {
    let src = src.to_path_buf();
    let dst = dst.to_path_buf();
    tokio::task::spawn_blocking(move || safe_replace(&src, &dst))
        .await
        .map_err(|e| io::Error::other(format!("safe_replace_async join error: {e}")))?
}

/// Async counterpart of [`safe_unlink`] running on Tokio's blocking pool.
pub async fn safe_unlink_async(path: &Path) -> io::Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || safe_unlink(&path))
        .await
        .map_err(|e| io::Error::other(format!("safe_unlink_async join error: {e}")))?
}

/// Async counterpart of [`safe_rmtree`] running on Tokio's blocking pool.
pub async fn safe_rmtree_async(path: &Path) -> io::Result<()> {
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || safe_rmtree(&path))
        .await
        .map_err(|e| io::Error::other(format!("safe_rmtree_async join error: {e}")))?
}

fn make_tree_writable_no_follow(dir: &Path) {
    let mut worklist = vec![win_long_fs_path(dir)];
    while let Some(current) = worklist.pop() {
        let _ = clear_readonly(&current);
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let ep = win_long_fs_path(&entry.path());
            let Ok(meta) = fs::symlink_metadata(&ep) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                let _ = safe_unlink(&ep);
            } else if meta.is_dir() {
                worklist.push(ep);
            } else {
                let _ = clear_readonly(&ep);
            }
        }
    }
}

fn clear_readonly(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    let mut perms = meta.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = perms.mode();
        let add = if meta.is_dir() { 0o700 } else { 0o600 };
        perms.set_mode(mode | add);
    }
    #[cfg(not(unix))]
    {
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
    }
    fs::set_permissions(path, perms)
}

fn is_transient_win_lock(err: &io::Error) -> bool {
    #[cfg(windows)]
    {
        matches!(err.raw_os_error(), Some(5) | Some(32) | Some(33))
            || err.kind() == io::ErrorKind::PermissionDenied
    }
    #[cfg(not(windows))]
    {
        let _ = err;
        false
    }
}

/// Set restrictive `0o600` (file) or `0o700` (dir) permissions on POSIX.
pub fn enforce_private_permissions(path: &Path, is_dir: bool) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if is_dir { 0o700 } else { 0o600 };
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, is_dir);
    }
}

fn reserved_target_slots() -> &'static parking_lot::Mutex<std::collections::HashSet<PathBuf>> {
    static SLOTS: std::sync::OnceLock<parking_lot::Mutex<std::collections::HashSet<PathBuf>>> =
        std::sync::OnceLock::new();
    SLOTS.get_or_init(|| parking_lot::Mutex::new(std::collections::HashSet::new()))
}

fn target_reservation_key(p: &Path) -> PathBuf {
    let stripped = strip_win_long_prefix(p);
    let norm = lexical_normalize_path(&stripped);
    #[cfg(windows)]
    {
        PathBuf::from(norm.to_string_lossy().to_ascii_lowercase())
    }
    #[cfg(not(windows))]
    {
        norm
    }
}

/// RAII guard releasing an in-process filename reservation created by
/// [`reserve_unique_target_filename`]. Prevents concurrent same-name downloads from racing
/// onto the same `.aetherpart` before either opens the file on disk.
#[derive(Debug)]
pub struct ReservedTargetGuard {
    key: Option<PathBuf>,
}

impl Drop for ReservedTargetGuard {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            reserved_target_slots().lock().remove(&key);
        }
    }
}

fn is_target_slot_free_locked(p: &Path, reserved: &std::collections::HashSet<PathBuf>) -> bool {
    !reserved.contains(&target_reservation_key(p))
        && fs::symlink_metadata(win_long_fs_path(p)).is_err()
        && fs::symlink_metadata(win_long_fs_path(&part_path(p))).is_err()
}

fn format_suffixed_filename(stem: &str, suffix: &str) -> String {
    let max_stem = 215usize.saturating_sub(suffix.len());
    let mut end = max_stem.min(stem.len());
    while end > 0 && !stem.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{suffix}", &stem[..end])
}

fn unique_target_filename_inner(
    dir: &Path,
    desired: &str,
    max_numeric: u32,
    reserve: bool,
) -> (String, ReservedTargetGuard) {
    let mut slots = reserved_target_slots().lock();
    let base = sanitize_filename(desired);
    let candidate = dir.join(&base);
    let chosen = if is_target_slot_free_locked(&candidate, &slots) {
        base
    } else {
        let ext = extract_compound_ext(&base);
        let stem = &base[..base.len() - ext.len()];
        let mut found = None;
        for n in 1u32..max_numeric {
            let suffix = format!(" ({n}){ext}");
            let name = format_suffixed_filename(stem, &suffix);
            let p = dir.join(&name);
            if is_target_slot_free_locked(&p, &slots) {
                found = Some(name);
                break;
            }
        }
        if found.is_none() {
            for _ in 0..16 {
                let suffix = format!(" ({}){ext}", new_short_id());
                let name = format_suffixed_filename(stem, &suffix);
                let p = dir.join(&name);
                if is_target_slot_free_locked(&p, &slots) {
                    found = Some(name);
                    break;
                }
            }
        }
        found.unwrap_or_else(|| {
            let suffix = format!(" ({}){ext}", new_short_id());
            format_suffixed_filename(stem, &suffix)
        })
    };
    let guard = if reserve {
        let key = target_reservation_key(&dir.join(&chosen));
        slots.insert(key.clone());
        ReservedTargetGuard { key: Some(key) }
    } else {
        ReservedTargetGuard { key: None }
    };
    (chosen, guard)
}

#[cfg(test)]
fn unique_target_filename_with_limit(dir: &Path, desired: &str, max_numeric: u32) -> String {
    unique_target_filename_inner(dir, desired, max_numeric, false).0
}

/// Choose a unique target filename in `dir` that collides neither with an existing entry
/// (including dangling symlinks), its `.aetherpart` companion, nor an active in-process
/// reservation held by [`reserve_unique_target_filename`].
pub fn unique_target_filename(dir: &Path, desired: &str) -> String {
    unique_target_filename_inner(dir, desired, 10_000, false).0
}

/// Atomically choose and reserve a unique target filename in `dir` until the returned
/// [`ReservedTargetGuard`] is dropped (typically after `.aetherpart` or the final file is
/// created on disk). Eliminates TOCTOU `.aetherpart` collisions between concurrent same-name
/// downloads.
pub fn reserve_unique_target_filename(dir: &Path, desired: &str) -> (String, ReservedTargetGuard) {
    unique_target_filename_inner(dir, desired, 10_000, true)
}

/// Return the `.aetherpart` companion path for a target file.
pub fn part_path(target: &Path) -> PathBuf {
    let mut os = target.as_os_str().to_os_string();
    os.push(".aetherpart");
    PathBuf::from(os)
}

/// Compute lowercase hex SHA-256 of a regular (non-symlink) file using streaming 1 MiB reads.
pub fn compute_file_sha256(path: &Path) -> io::Result<String> {
    let mut file = open_regular_file_nofollow(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Human-friendly binary byte formatting matching AetherDL UI (`1.8 GB`, `40.5 MB`, `0 B`).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KB", "MB", "GB", "TB", "PB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx + 1 < UNITS.len() {
        val /= 1024.0;
        idx += 1;
    }
    if val >= 100.0 {
        format!("{val:.0} {}", UNITS[idx])
    } else if val >= 10.0 {
        format!("{val:.1} {}", UNITS[idx])
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

pub fn format_speed(bps: f64) -> String {
    if !bps.is_finite() || bps <= 0.0 {
        return "0 B/s".into();
    }
    format!("{}/s", format_bytes(bps as u64))
}

pub fn format_eta(seconds: u64) -> String {
    if seconds == 0 {
        return String::new();
    }
    let h = seconds / 3600;
    let m = (seconds % 3600) / 60;
    let s = seconds % 60;
    if h > 0 {
        format!("{h}h {m:02}m")
    } else if m > 0 {
        format!("{m}m {s:02}s")
    } else {
        format!("{s}s")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn pwrite_and_pread_random_offsets() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("chunk.bin");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&p)
            .unwrap();
        fast_preallocate(&file, 65536, false).unwrap();
        pwrite_all(&file, 4096, b"AetherDL-2.0").unwrap();
        pwrite_all(&file, 0, b"HEAD").unwrap();
        let mut buf = [0u8; 12];
        assert_eq!(pread_at(&file, 4096, &mut buf).unwrap(), 12);
        assert_eq!(&buf, b"AetherDL-2.0");
        let hash = compute_file_sha256(&p).unwrap();
        assert_eq!(hash.len(), 64);
    }

    #[test]
    fn fast_preallocate_truncates_oversized_file_and_respects_keep_size() {
        let dir = tempdir().unwrap();

        // 1. Pre-existing 64 KiB file shrunk to 16 KiB with keep_size = false
        let p = dir.path().join("oversized.bin");
        fs::write(&p, vec![0xABu8; 64 * 1024]).unwrap();
        let file = OpenOptions::new().read(true).write(true).open(&p).unwrap();
        fast_preallocate(&file, 16 * 1024, false).unwrap();
        assert_eq!(
            file.metadata().unwrap().len(),
            16 * 1024,
            "fast_preallocate(..., false) must shrink oversized files to exact target size"
        );

        // 2. Growing 16 KiB -> 48 KiB with keep_size = false sets exact length
        fast_preallocate(&file, 48 * 1024, false).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 48 * 1024);

        // 3. keep_size = true must neither shrink an existing 48 KiB file nor grow a 0-byte file
        fast_preallocate(&file, 16 * 1024, true).unwrap();
        assert_eq!(
            file.metadata().unwrap().len(),
            48 * 1024,
            "fast_preallocate(..., true) must not shrink reported file length"
        );

        // 4. Shrinking to 0 with keep_size = false truncates cleanly
        fast_preallocate(&file, 0, false).unwrap();
        assert_eq!(file.metadata().unwrap().len(), 0);

        let empty_p = dir.path().join("keep_size_empty.bin");
        let empty_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&empty_p)
            .unwrap();
        fast_preallocate(&empty_file, 16 * 1024, true).unwrap();
        assert_eq!(
            empty_file.metadata().unwrap().len(),
            0,
            "fast_preallocate(..., true) on empty file must preserve 0 logical length"
        );
    }

    #[test]
    fn safe_rmtree_removes_readonly_and_symlinks_without_following() {
        let dir = tempdir().unwrap();
        let victim = dir.path().join("outside.txt");
        fs::write(&victim, b"keep-me").unwrap();
        let target = dir.path().join("tree");
        fs::create_dir_all(&target).unwrap();
        let ro = target.join("ro.txt");
        fs::write(&ro, b"readonly").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::{PermissionsExt, symlink};
            symlink(&victim, target.join("link")).unwrap();
            fs::set_permissions(&ro, fs::Permissions::from_mode(0o400)).unwrap();
        }
        safe_rmtree(&target).unwrap();
        assert!(!target.exists());
        assert!(victim.exists(), "outside symlink target must survive");
    }

    #[test]
    fn lexical_normalize_collapses_dot_and_dotdot() {
        assert_eq!(
            lexical_normalize_path(Path::new("/a/b/./c/../d")),
            PathBuf::from("/a/b/d")
        );
        assert_eq!(
            lexical_normalize_path(Path::new("/../../x/./y")),
            PathBuf::from("/x/y")
        );
        assert_eq!(
            lexical_normalize_path(Path::new("foo/bar/../baz")),
            PathBuf::from("foo/baz")
        );
    }

    #[test]
    fn disk_usage_handles_empty_and_nonexistent_relative_paths() {
        let (_free_empty, total_empty) = disk_usage(Path::new("")).unwrap();
        assert!(total_empty > 0, "expected total > 0 for empty path");
        let (_free_rel, total_rel) = disk_usage(Path::new("nonexistent_relative_dir_xyz")).unwrap();
        assert!(
            total_rel > 0,
            "expected total > 0 for nonexistent relative path"
        );
    }

    #[test]
    fn safe_unlink_refuses_real_directory_and_removes_directory_symlinks_safely() {
        let dir = tempdir().unwrap();
        let real_dir = dir.path().join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let keep = real_dir.join("keep.txt");
        fs::write(&keep, b"must-survive").unwrap();

        // Real non-reparse directories MUST NOT be removed by safe_unlink
        assert!(safe_unlink(&real_dir).is_err());
        assert!(real_dir.is_dir());
        assert!(keep.is_file());

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let dir_link = dir.path().join("dir_link");
            symlink(&real_dir, &dir_link).unwrap();
            safe_unlink(&dir_link).unwrap();
            assert!(fs::symlink_metadata(&dir_link).is_err());
            assert!(
                keep.is_file(),
                "directory symlink target must survive safe_unlink"
            );

            let tree = dir.path().join("tree_with_dir_link");
            fs::create_dir_all(&tree).unwrap();
            symlink(&real_dir, tree.join("nested_dir_link")).unwrap();
            safe_rmtree(&tree).unwrap();
            assert!(!tree.exists());
            assert!(
                keep.is_file(),
                "directory symlink target must survive safe_rmtree"
            );
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::symlink_dir;
            let dir_link = dir.path().join("dir_link");
            if symlink_dir(&real_dir, &dir_link).is_ok() {
                safe_unlink(&dir_link).unwrap();
                assert!(fs::symlink_metadata(&dir_link).is_err());
                assert!(
                    keep.is_file(),
                    "directory symlink target must survive safe_unlink"
                );

                let tree = dir.path().join("tree_with_dir_link");
                fs::create_dir_all(&tree).unwrap();
                if symlink_dir(&real_dir, tree.join("nested_dir_link")).is_ok() {
                    safe_rmtree(&tree).unwrap();
                    assert!(!tree.exists());
                    assert!(
                        keep.is_file(),
                        "directory symlink target must survive safe_rmtree"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn async_fs_io_helpers_preallocate_replace_unlink_and_rmtree() {
        let dir = tempdir().unwrap();
        let src = dir.path().join("src.bin");
        let dst = dir.path().join("dst.bin");
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(true)
            .open(&src)
            .unwrap();
        fast_preallocate_async(&f, 8192, false).await.unwrap();
        assert_eq!(f.metadata().unwrap().len(), 8192);
        drop(f);

        safe_replace_async(&src, &dst).await.unwrap();
        assert!(!src.exists());
        assert_eq!(fs::metadata(&dst).unwrap().len(), 8192);

        safe_unlink_async(&dst).await.unwrap();
        assert!(!dst.exists());

        let nested = dir.path().join("sub").join("deep");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("leaf.txt"), b"ok").unwrap();
        safe_rmtree_async(&dir.path().join("sub")).await.unwrap();
        assert!(!dir.path().join("sub").exists());
    }

    #[test]
    fn unique_target_filename_skips_dangling_symlinks_and_falls_back_to_uuid() {
        let dir = tempdir().unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Dangling symlink at target path MUST NOT be chosen
            symlink(
                dir.path().join("nonexistent_1"),
                dir.path().join("report.tar.gz"),
            )
            .unwrap();
            // Dangling symlink at `.aetherpart` of "(1)" MUST ALSO be skipped
            symlink(
                dir.path().join("nonexistent_2"),
                dir.path().join("report (1).tar.gz.aetherpart"),
            )
            .unwrap();

            let picked = unique_target_filename(dir.path(), "report.tar.gz");
            assert_eq!(picked, "report (2).tar.gz");
        }

        // Exhaust numeric suffix budget and verify UUID fallback never overwrites base
        fs::write(dir.path().join("item.zip"), b"0").unwrap();
        fs::write(dir.path().join("item (1).zip"), b"1").unwrap();
        fs::write(dir.path().join("item (2).zip"), b"2").unwrap();
        let fallback = unique_target_filename_with_limit(dir.path(), "item.zip", 3);
        assert_ne!(fallback, "item.zip");
        assert!(fallback.starts_with("item ("));
        assert!(fallback.ends_with(").zip"));
        assert!(fallback.len() <= 215);
    }

    #[test]
    fn win_long_fs_path_resolves_relative_paths_and_uses_utf16_length() {
        let long_cwd = PathBuf::from(format!("C:/{}", "d".repeat(210)));
        let short_rel = Path::new("sub/archive_with_long_enough_name_30.zip");
        let resolved = win_long_fs_path_with_cwd(short_rel, Some(&long_cwd));
        let resolved_s = resolved.to_string_lossy();
        assert!(
            resolved_s.starts_with(r"\\?\C:\"),
            "relative path exceeding 235 UTF-16 code units against CWD must get extended prefix, got: {resolved_s}"
        );
        assert!(resolved_s.ends_with(r"\sub\archive_with_long_enough_name_30.zip"));

        // Short relative path against short CWD stays unprefixed
        let short_cwd = Path::new("C:/work");
        let kept = win_long_fs_path_with_cwd(Path::new("sub/file.bin"), Some(short_cwd));
        assert_eq!(kept, PathBuf::from("sub/file.bin"));

        // Multibyte UTF-8 whose byte length >= 235 but UTF-16 length < 235 stays unprefixed
        let jp_path = PathBuf::from(format!("C:/{}", "あ".repeat(100)));
        assert!(jp_path.to_string_lossy().len() >= 300);
        assert!(jp_path.to_string_lossy().encode_utf16().count() < 235);
        assert_eq!(
            win_long_fs_path_with_cwd(&jp_path, Some(short_cwd)),
            jp_path
        );

        // UNC path >= 235 UTF-16 code units gets \\?\UNC\
        let unc = PathBuf::from(format!(r"\\server\share\{}", "x".repeat(230)));
        let unc_long = win_long_fs_path_with_cwd(&unc, None);
        assert!(
            unc_long
                .to_string_lossy()
                .starts_with(r"\\?\UNC\server\share\")
        );
    }

    #[test]
    fn safe_rmtree_iterative_handles_deep_readonly_tree() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("deep_tree");
        let mut cur = root.clone();
        for i in 0..48 {
            cur = cur.join(format!("lvl_{i}"));
        }
        fs::create_dir_all(&cur).unwrap();
        let leaf = cur.join("secret.bin");
        fs::write(&leaf, b"payload").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&leaf, fs::Permissions::from_mode(0o400)).unwrap();
            fs::set_permissions(&cur, fs::Permissions::from_mode(0o500)).unwrap();
        }
        safe_rmtree(&root).unwrap();
        assert!(!root.exists());
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_file_nofollow_and_sha256_reject_symlinks_and_fifos_nonblocking() {
        use std::ffi::CString;

        let dir = tempdir().unwrap();
        let real = dir.path().join("real.bin");
        fs::write(&real, b"hello").unwrap();

        let link = dir.path().join("link.bin");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err_link = open_regular_file_nofollow(&link).unwrap_err();
        assert!(is_unsafe_file_io_err(&err_link));
        let err_sha = compute_file_sha256(&link).unwrap_err();
        assert!(is_unsafe_file_io_err(&err_sha));

        // Opening an unattached Unix FIFO must fail immediately without blocking!
        let fifo = dir.path().join("named.fifo");
        let c_fifo = CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0, "mkfifo must succeed");
        let err_fifo = open_regular_file_nofollow(&fifo).unwrap_err();
        assert!(is_unsafe_file_io_err(&err_fifo));
    }

    #[test]
    fn reserve_unique_target_filename_prevents_concurrent_collision_and_releases_on_drop() {
        let dir = tempdir().unwrap();
        let (name1, guard1) = reserve_unique_target_filename(dir.path(), "archive.zip");
        let (name2, guard2) = reserve_unique_target_filename(dir.path(), "archive.zip");
        assert_eq!(name1, "archive.zip");
        assert_eq!(name2, "archive (1).zip");
        drop(guard1);
        let (name3, guard3) = reserve_unique_target_filename(dir.path(), "archive.zip");
        assert_eq!(
            name3, "archive.zip",
            "dropped guard must release its reservation slot"
        );
        drop(guard2);
        drop(guard3);
    }

    #[test]
    fn target_reservation_key_strips_win_long_prefix() {
        let plain = Path::new("/tmp/aether_dl_test/file.bin");
        let prefixed = Path::new(r"\\?\tmp/aether_dl_test/file.bin");
        // On all platforms strip_win_long_prefix must normalize a leading `\\?\` when present.
        assert!(
            !target_reservation_key(prefixed)
                .to_string_lossy()
                .starts_with(r"\\?\")
        );
        let win_plain = Path::new(r"C:\Downloads\file.bin");
        let win_long = Path::new(r"\\?\C:\Downloads\file.bin");
        assert_eq!(
            target_reservation_key(win_plain),
            target_reservation_key(win_long),
            "target_reservation_key must match with and without \\\\?\\ prefix"
        );
        let unc_plain = Path::new(r"\\server\share\file.bin");
        let unc_long = Path::new(r"\\?\UNC\server\share\file.bin");
        assert_eq!(
            target_reservation_key(unc_plain),
            target_reservation_key(unc_long),
            "target_reservation_key must normalize \\\\?\\UNC\\ to \\\\"
        );
        let _ = plain;
    }
}
