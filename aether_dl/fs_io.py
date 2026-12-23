# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 N3K0CH1
# Additional terms under GNU GPL v3.0 Section 7(b)/(c) apply — see LICENSE and NOTICE.

"""Shared cross-platform filesystem, Win32 OVERLAPPED / POSIX pwrite I/O, preallocation, and path helpers."""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import hashlib
import ntpath
import os
import re
import shutil
import signal
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path, PosixPath
from typing import Any, Callable

from .net_utils import sanitize_filename

DISK_HEADROOM_BYTES = 64 * 1024 * 1024  # 64 MiB safety margin

_O_BINARY: int = getattr(os, "O_BINARY", 0)
_WIN_CREATE_NO_WINDOW: int = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
_WIN_CREATE_NEW_PROCESS_GROUP: int = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
_WIN_LOCK_RETRY_DELAYS: tuple[float, ...] = (0.02, 0.04, 0.08, 0.15, 0.25)
_FALLBACK_IO_LOCK = threading.Lock()


_FACADE_TO_PACKAGE: dict[str, str] = {
    "aether_dl.downloader": "aether_dl.engine",
    "aether_dl.torrent_engine": "aether_dl.torrents",
    "aether_dl.host_resolvers": "aether_dl.resolvers",
    "aether_dl.web_capture": "aether_dl.capture",
    "aether_dl.bridge": "aether_dl.bridge_pkg",
}


def _is_attr_overridden(val: Any, orig_val: Any) -> bool:
    if isinstance(orig_val, (int, float, str, bytes, tuple, frozenset)):
        return type(val) is not type(orig_val) or val != orig_val
    return val is not orig_val


def _resolve_facade_attr(
    facade_module: str,
    attr_name: str,
    local_val: Any,
    orig_val: Any,
    source_module: Any = None,
) -> Any:
    """Return a test-patched attribute from the caller module, `facade_module`, package `__init__`, or `source_module`."""
    if _is_attr_overridden(local_val, orig_val):
        return local_val
    mod = sys.modules.get(facade_module)
    if mod is not None:
        facade_val = getattr(mod, attr_name, orig_val)
        if _is_attr_overridden(facade_val, orig_val):
            return facade_val

    pkg_mod_name = _FACADE_TO_PACKAGE.get(facade_module)
    if pkg_mod_name:
        pkg_mod = sys.modules.get(pkg_mod_name)
        if pkg_mod is not None:
            pkg_val = getattr(pkg_mod, attr_name, orig_val)
            if _is_attr_overridden(pkg_val, orig_val):
                return pkg_val

    candidates: list[tuple[Any, str]] = []
    if source_module is not None:
        if isinstance(source_module, (list, tuple)):
            for entry in source_module:
                if isinstance(entry, str) and ":" in entry:
                    m_name, _, a_name = entry.partition(":")
                    candidates.append((m_name, a_name or attr_name))
                else:
                    candidates.append((entry, attr_name))
        elif isinstance(source_module, str) and ":" in source_module:
            m_name, _, a_name = source_module.partition(":")
            candidates.append((m_name, a_name or attr_name))
        else:
            candidates.append((source_module, attr_name))

    orig_mod_name = getattr(orig_val, "__module__", None)
    if isinstance(orig_mod_name, str) and orig_mod_name.startswith("aether_dl."):
        orig_attr_name = getattr(orig_val, "__name__", None) or attr_name
        parts = orig_mod_name.split(".")
        if len(parts) >= 3:
            candidates.append((".".join(parts[:2]), orig_attr_name))
        candidates.append((orig_mod_name, orig_attr_name))

    for mod_spec, target_attr in candidates:
        src_mod = sys.modules.get(mod_spec) if isinstance(mod_spec, str) else mod_spec
        if src_mod is not None:
            src_val = getattr(src_mod, target_attr, orig_val)
            if _is_attr_overridden(src_val, orig_val):
                return src_val
    return local_val


class _InsufficientDiskSpaceError(RuntimeError):
    """Raised when the target filesystem lacks free space; must fail fast without retrying."""

    no_retry = True


class _DownloadPaused(Exception):
    """Internal control-flow signal when a user pauses an active download."""


class _DownloadCancelled(Exception):
    """Internal control-flow signal when a user removes an active download."""


class _WinOverlapped(ctypes.Structure):
    """Process-wide Win32 OVERLAPPED struct shared by `WriteFile`/`ReadFile` random-offset I/O."""

    _fields_ = [
        ("Internal", ctypes.c_size_t),
        ("InternalHigh", ctypes.c_size_t),
        ("Offset", ctypes.c_uint32),
        ("OffsetHigh", ctypes.c_uint32),
        ("hEvent", ctypes.c_void_p),
    ]


_CFUNC_PTR_TYPE: Any = getattr(ctypes, "_CFuncPtr", ())
_WIN_IO_ARGTYPES: tuple[Any, ...] = (
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_uint32),
    ctypes.POINTER(_WinOverlapped),
)
_WIN_GET_OV_ARGTYPES: tuple[Any, ...] = (
    ctypes.c_void_p,
    ctypes.POINTER(_WinOverlapped),
    ctypes.POINTER(ctypes.c_uint32),
    ctypes.c_int,
)


def _bind_win32(fn: Any, argtypes: list[Any], restype: Any) -> Any:
    """Assign explicit 64-bit-safe `.argtypes` and `.restype` onto a Win32 ctypes callable (mock-safe)."""
    try:
        fn.argtypes = argtypes
        fn.restype = restype
    except (AttributeError, TypeError):
        pass
    return fn


_WIN_IO_LOCK = threading.Lock()
_WIN_KERNEL32_IO: Any = None


def _get_win32_io_kernel32() -> tuple[Any, bool]:
    """Return `(kernel32, use_ctypes_last_error)` using a private `WinDLL(..., use_last_error=True)` on real Windows."""
    global _WIN_KERNEL32_IO
    windll_obj = getattr(ctypes, "windll", None)
    win_dll_cls = getattr(ctypes, "WinDLL", None)
    lib_loader_cls = getattr(ctypes, "LibraryLoader", None)
    if (
        sys.platform == "win32"
        and callable(win_dll_cls)
        and lib_loader_cls is not None
        and isinstance(windll_obj, lib_loader_cls)
    ):
        if _WIN_KERNEL32_IO is None:
            with _WIN_IO_LOCK:
                if _WIN_KERNEL32_IO is None:
                    k32 = win_dll_cls("kernel32", use_last_error=True)
                    _bind_win32(k32.WriteFile, list(_WIN_IO_ARGTYPES), ctypes.c_int)
                    _bind_win32(k32.ReadFile, list(_WIN_IO_ARGTYPES), ctypes.c_int)
                    _bind_win32(k32.GetOverlappedResult, list(_WIN_GET_OV_ARGTYPES), ctypes.c_int)
                    _WIN_KERNEL32_IO = k32
        return _WIN_KERNEL32_IO, True
    kernel32 = getattr(windll_obj, "kernel32", None) if windll_obj is not None else None
    return kernel32, False


def _win32_last_error(kernel32: Any, *, use_ctypes_last_error: bool = False) -> int:
    get_ct_err = getattr(ctypes, "get_last_error", None)
    if use_ctypes_last_error and callable(get_ct_err):
        ct_val = int(get_ct_err() or 0)
        if ct_val:
            return ct_val
    get_err = getattr(kernel32, "GetLastError", None)
    if callable(get_err):
        if isinstance(get_err, _CFUNC_PTR_TYPE) and getattr(get_err, "argtypes", None) is None:
            with _WIN_IO_LOCK:
                if getattr(get_err, "argtypes", None) is None:
                    get_err.argtypes = []
                    get_err.restype = ctypes.c_uint32
        err_val = int(get_err() or 0)
        if err_val:
            return err_val
    return int((get_ct_err() if callable(get_ct_err) else 0) or 0)


def _raise_win32_io_error(win_err: int, msg: str) -> None:
    if win_err == 112:  # ERROR_DISK_FULL
        raise OSError(errno.ENOSPC, "No space left on device")
    if sys.platform == "win32" and win_err:
        raise OSError(None, msg, None, win_err)
    raise OSError(errno.EIO, msg)


def _is_transient_win_lock_error(exc: OSError) -> bool:
    if isinstance(exc, PermissionError):
        return True
    winerr = getattr(exc, "winerror", None)
    if winerr in (5, 32, 33):
        return True
    return os.name == "nt" and exc.errno in (errno.EACCES, errno.EBUSY)


def _host_path(raw: str | os.PathLike[str]) -> Path:
    """Instantiate a concrete Path safely even when `os.name == 'nt'` is simulated on POSIX."""
    if "nt" not in sys.builtin_module_names:
        return PosixPath(os.fspath(raw))
    return Path(raw)


def _safe_host_path(*parts: str | os.PathLike[str]) -> Path:
    """Construct a host-compatible Path across variadic path segments under simulated `os.name == 'nt'`."""
    str_parts = [os.fspath(p) for p in parts]
    if "nt" not in sys.builtin_module_names:
        return PosixPath(*str_parts)
    return Path(*str_parts)


def _safe_which(cmd: str) -> str | None:
    """Call `shutil.which` safely even when `sys.platform == 'win32'` is simulated on POSIX (`_winapi is None`)."""
    try:
        return shutil.which(cmd)
    except AttributeError:
        for entry in (os.environ.get("PATH") or "").split(os.pathsep):
            if not entry:
                continue
            cand = os.path.join(entry, cmd)
            if os.path.isfile(cand) and (
                cmd.lower().endswith((".exe", ".cmd", ".bat", ".com")) or os.access(cand, os.X_OK)
            ):
                return cand
        return None


def _popen_session_kwargs() -> dict[str, Any]:
    """Return OS-appropriate Popen kwargs for isolated, windowless background child processes."""
    if os.name == "nt":
        return {"creationflags": _WIN_CREATE_NO_WINDOW | _WIN_CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _open_with_win_lock_retry(opener: Callable[[], Any]) -> Any:
    """Retry opening a newly-promoted file if Windows Defender/SmartScreen holds a brief sharing lock."""
    for delay in (*_WIN_LOCK_RETRY_DELAYS, None):
        try:
            return opener()
        except OSError as exc:
            if delay is None or not _is_transient_win_lock_error(exc):
                raise
            time.sleep(delay)


def _win_long_fs_path(path_obj: Path | str, *, force: bool = False) -> str | Path:
    """Enable `\\\\?\\` extended-length Win32 filesystem access when paths approach MAX_PATH."""
    if os.name != "nt" or "nt" not in sys.builtin_module_names:
        return path_obj
    raw = ntpath.abspath(os.fspath(path_obj))
    if (not force and len(raw) < 235) or raw.startswith("\\\\?\\"):
        return path_obj
    if raw.startswith("\\\\"):
        return "\\\\?\\UNC\\" + raw[2:]
    return "\\\\?\\" + raw


def _fs_exists(path: Path | str) -> bool:
    """Long-path-safe `exists()` wrapper supporting Windows >= 260-char paths via `\\\\?\\`."""
    try:
        return os.path.exists(_win_long_fs_path(path))
    except OSError:
        return False


def _fs_is_file(path: Path | str) -> bool:
    """Long-path-safe `is_file()` wrapper supporting Windows >= 260-char paths via `\\\\?\\`."""
    try:
        return os.path.isfile(_win_long_fs_path(path))
    except OSError:
        return False


def _fs_is_dir(path: Path | str) -> bool:
    """Long-path-safe `is_dir()` wrapper supporting Windows >= 260-char paths via `\\\\?\\`."""
    try:
        return os.path.isdir(_win_long_fs_path(path))
    except OSError:
        return False


def _fs_is_symlink(path: Path | str) -> bool:
    """Long-path-safe `is_symlink()` wrapper supporting Windows >= 260-char paths via `\\\\?\\`."""
    try:
        return os.path.islink(_win_long_fs_path(path))
    except OSError:
        return False


def _fs_stat(path: Path | str) -> os.stat_result:
    """Long-path-safe `os.stat()` wrapper supporting Windows >= 260-char paths via `\\\\?\\`."""
    return os.stat(_win_long_fs_path(path))


def _fs_mkdir(path: Path | str, *, parents: bool = True, exist_ok: bool = True) -> None:
    """Long-path-safe directory creation supporting Windows >= 260-char paths via `\\\\?\\`."""
    target = _win_long_fs_path(path)
    if parents:
        os.makedirs(target, exist_ok=exist_ok)
    else:
        try:
            os.mkdir(target)
        except FileExistsError:
            if not exist_ok or not os.path.isdir(target):
                raise


def _norm_cli_path(path_obj: Path | str) -> str:
    """Normalize a local filesystem path for external CLI tools (7z, UnRAR, bsdtar, yt-dlp) on Windows & POSIX."""
    raw = os.fspath(path_obj)
    is_win_drive_or_unc = bool(re.match(r"^[A-Za-z]:[\\/]", raw) or raw.startswith("\\\\") or raw.startswith("\\\\?\\"))
    if os.name == "nt" and "nt" not in sys.builtin_module_names and is_win_drive_or_unc:
        if raw.startswith("\\\\?\\UNC\\"):
            raw = "\\\\" + raw[8:]
        elif raw.startswith("\\\\?\\"):
            raw = raw[4:]
        return ntpath.normpath(raw)
    host_p = PosixPath(raw) if "nt" not in sys.builtin_module_names else Path(raw)
    resolved = os.fspath(host_p.expanduser().resolve())
    if os.name == "nt":
        if resolved.startswith("\\\\?\\UNC\\"):
            resolved = "\\\\" + resolved[8:]
        elif resolved.startswith("\\\\?\\"):
            resolved = resolved[4:]
        if is_win_drive_or_unc or "nt" in sys.builtin_module_names:
            resolved = ntpath.normpath(resolved)
    return resolved


def _safe_replace(src: Path | str, dst: Path | str) -> None:
    """Atomically promote `src -> dst`, retrying transient Windows Defender / file-sharing locks."""
    for delay in (*_WIN_LOCK_RETRY_DELAYS, None):
        try:
            os.replace(_win_long_fs_path(src), _win_long_fs_path(dst))  # type: ignore[arg-type]
            return
        except OSError as exc:
            if delay is None or not _is_transient_win_lock_error(exc):
                raise
            time.sleep(delay)


def _safe_unlink(path: Path | str, *, missing_ok: bool = True) -> None:
    """Unlink `path`, retrying transient Windows Defender / file-sharing locks."""
    target: Path = path if isinstance(path, Path) else _host_path(path)
    long_target = _win_long_fs_path(target)
    if long_target is not target:
        target = Path(long_target)
    for delay in (*_WIN_LOCK_RETRY_DELAYS, None):
        try:
            target.unlink(missing_ok=missing_ok)
            return
        except OSError as exc:
            if delay is None or not _is_transient_win_lock_error(exc):
                raise
            time.sleep(delay)


def _safe_rmtree(path: Path | str, *, retries: int = 6, delay: float = 0.04) -> None:
    """Remove a directory tree, clearing read-only bits and retrying transient Windows locks."""
    if not path:
        return
    target = path if isinstance(path, Path) else _safe_host_path(path)
    long_target = _win_long_fs_path(target)
    if long_target is not target:
        target = Path(long_target)
    if target.is_symlink():
        _safe_unlink(target)
        return

    def _clear_readonly(func: Callable[..., Any], failed_path: str, _exc: Any) -> None:
        try:
            # On POSIX, removing a file inside a 0o500/0o555 dir requires +wx on the parent dir,
            # and descending/removing a read-only dir requires +rwx (0o700, not 0o600).
            if func in (os.unlink, os.remove, os.rmdir):
                parent = os.path.dirname(failed_path)
                if parent and not os.path.islink(parent):
                    try:
                        os.chmod(parent, stat.S_IRWXU)
                    except OSError:
                        pass
            if not os.path.islink(failed_path):
                mode = stat.S_IRWXU if os.path.isdir(failed_path) else (stat.S_IWUSR | stat.S_IRUSR)
                os.chmod(failed_path, mode)
            func(failed_path)
        except OSError:
            pass

    attempts = max(1, int(retries))
    for attempt in range(attempts):
        if not target.exists() and not target.is_symlink():
            return
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(target, onexc=_clear_readonly)
            else:
                shutil.rmtree(target, onerror=_clear_readonly)
            return
        except FileNotFoundError:
            return
        except (PermissionError, OSError):
            if attempt + 1 < attempts:
                time.sleep(delay)
            else:
                shutil.rmtree(target, ignore_errors=True)


def _init_linux_fallocate() -> Any:
    """Resolve Linux fallocate(2) directly via CDLL(None) (zero subprocesses, glibc+musl+Flatpak+NixOS)."""
    if sys.platform != "linux" or sys.maxsize <= (1 << 32):
        return None
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fn = getattr(libc, "fallocate64", None) or getattr(libc, "fallocate", None)
        if fn is None:
            libc_name = ctypes.util.find_library("c")
            if not libc_name:
                return None
            libc = ctypes.CDLL(libc_name, use_errno=True)
            fn = getattr(libc, "fallocate64", None) or getattr(libc, "fallocate", None)
        if fn is None:
            return None
        fn.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]
        fn.restype = ctypes.c_int
        return fn
    except Exception:
        return None


_ORIG_LINUX_FALLOCATE = _init_linux_fallocate()
_LINUX_FALLOCATE = _ORIG_LINUX_FALLOCATE
_FSCTL_SET_SPARSE = 0x000900C4


def _is_disk_full_error(exc: BaseException) -> bool:
    """Return True when an OSError represents ENOSPC / Windows ERROR_DISK_FULL (112)."""
    return isinstance(exc, OSError) and (
        exc.errno == errno.ENOSPC or getattr(exc, "winerror", None) == 112
    )


def _mark_windows_sparse(fd: int) -> None:
    """Mark an NTFS file sparse via FSCTL_SET_SPARSE so high-offset multi-chunk writes never trigger synchronous VDL zero-fills."""
    if sys.platform != "win32":
        return
    try:
        msvcrt_mod = sys.modules.get("msvcrt")
        if msvcrt_mod is None:
            import msvcrt as msvcrt_mod  # type: ignore[import-not-found]
        get_osf = getattr(msvcrt_mod, "get_osfhandle", None)
        if not callable(get_osf):
            return
        os_handle = get_osf(fd)
        if not isinstance(os_handle, int) or os_handle in (0, -1):
            return
        k32, _ = _get_win32_io_kernel32()
        dev_io = getattr(k32, "DeviceIoControl", None) if k32 is not None else None
        if callable(dev_io):
            if isinstance(dev_io, _CFUNC_PTR_TYPE) and getattr(dev_io, "argtypes", None) is None:
                with _WIN_IO_LOCK:
                    if getattr(dev_io, "argtypes", None) is None:
                        dev_io.argtypes = [
                            ctypes.c_void_p,
                            ctypes.c_uint32,
                            ctypes.c_void_p,
                            ctypes.c_uint32,
                            ctypes.c_void_p,
                            ctypes.c_uint32,
                            ctypes.POINTER(ctypes.c_uint32),
                            ctypes.c_void_p,
                        ]
                        dev_io.restype = ctypes.c_int
            bytes_ret = ctypes.c_uint32(0)
            dev_io(os_handle, _FSCTL_SET_SPARSE, None, 0, None, 0, ctypes.byref(bytes_ret), None)
    except Exception:
        pass


def _fast_preallocate(
    fd: int,
    total_bytes: int,
    *,
    keep_size: bool = False,
    io_lock: threading.Lock | None = None,
) -> None:
    """Reserve extents instantly (Linux fallocate, Windows NTFS FSCTL_SET_SPARSE + ftruncate, macOS F_PREALLOCATE).

    When `keep_size=True`, allocates contiguous physical blocks on Linux via `FALLOC_FL_KEEP_SIZE` (mode=1)
    without inflating `st_size` — 100% crash-safe for unchunked single-stream HTTP and FTP resume!
    """
    if total_bytes <= 0:
        return
    try:
        cur_size = os.fstat(fd).st_size
    except OSError:
        cur_size = 0
    falloc_fn = _resolve_facade_attr(
        "aether_dl.downloader",
        "_LINUX_FALLOCATE",
        _LINUX_FALLOCATE,
        _ORIG_LINUX_FALLOCATE,
    )
    if falloc_fn is not None and cur_size < total_bytes:
        mode = 1 if keep_size else 0  # FALLOC_FL_KEEP_SIZE = 0x01 on Linux
        while True:
            ctypes.set_errno(0)
            rc = falloc_fn(fd, mode, 0, int(total_bytes))
            if rc == 0:
                return
            err = ctypes.get_errno()
            if err == errno.EINTR:
                continue
            break
        if err == errno.ENOSPC:
            raise _InsufficientDiskSpaceError(
                f"Not enough disk space to preallocate {total_bytes / (1024 * 1024):.1f} MB"
            )
        if keep_size:
            # Filesystems without FALLOC_FL_KEEP_SIZE (exFAT/FAT32/FUSE): never inflate st_size for keep_size callers
            return
        # EOPNOTSUPP / EINVAL / ENOSYS on exFAT, FAT32, FUSE, tmpfs -> instant fallback to ftruncate
    if sys.platform == "darwin" and cur_size < total_bytes:
        try:
            import fcntl
            import struct

            f_preallocate = getattr(fcntl, "F_PREALLOCATE", 42)
            # F_PREALLOCATE reserves extents without inflating st_size (safe for both keep_size=True and False)
            fstore = struct.pack("Iiqqq", 0x00000002, 3, 0, int(total_bytes - cur_size), 0)
            try:
                fcntl.fcntl(fd, f_preallocate, fstore)
            except OSError:
                fstore_all = struct.pack("Iiqqq", 0x00000004, 3, 0, int(total_bytes - cur_size), 0)
                fcntl.fcntl(fd, f_preallocate, fstore_all)
        except Exception:
            pass
    if keep_size:
        return
    if sys.platform == "win32" or os.name == "nt":
        if io_lock is not None:
            with io_lock:
                try:
                    cur_size = os.fstat(fd).st_size
                except OSError:
                    cur_size = 0
                if cur_size < total_bytes:
                    _mark_windows_sparse(fd)
                if cur_size != total_bytes:
                    try:
                        os.ftruncate(fd, total_bytes)
                    except OSError as exc:
                        if _is_disk_full_error(exc):
                            raise _InsufficientDiskSpaceError(
                                f"Not enough disk space to allocate {total_bytes / (1024 * 1024):.1f} MB"
                            ) from exc
                        raise
            return
        if cur_size < total_bytes:
            _mark_windows_sparse(fd)
    if cur_size != total_bytes:
        try:
            os.ftruncate(fd, total_bytes)
        except OSError as exc:
            if _is_disk_full_error(exc):
                raise _InsufficientDiskSpaceError(
                    f"Not enough disk space to allocate {total_bytes / (1024 * 1024):.1f} MB"
                ) from exc
            raise


def _allocated_disk_bytes(path: Path) -> int:
    """Return real on-disk allocated bytes (avoiding sparse-file st_size over-reporting)."""
    try:
        st = _fs_stat(path)
    except OSError:
        return 0
    st_blocks = getattr(st, "st_blocks", 0)
    if st_blocks > 0:
        return min(int(st.st_size), int(st_blocks) * 512)
    if sys.platform == "win32" and int(st.st_size) > 0:
        return _win_allocated_disk_bytes(path, int(st.st_size))
    return 0


def _win_allocated_disk_bytes(path: Path, st_size: int) -> int:
    """Return NTFS on-disk bytes via `GetCompressedFileSizeW` (sparse/compressed aware), clamped to `st_size`."""
    try:
        k32, _ = _get_win32_io_kernel32()
        if k32 is None:
            win_dll_cls = getattr(ctypes, "WinDLL", None)
            if not callable(win_dll_cls):
                return 0
            k32 = win_dll_cls("kernel32", use_last_error=True)
        get_size = getattr(k32, "GetCompressedFileSizeW", None)
        if not callable(get_size):
            return 0
        _bind_win32(get_size, [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)], ctypes.c_uint32)
        high = ctypes.c_uint32(0)
        set_ct_err = getattr(ctypes, "set_last_error", None)
        if callable(set_ct_err):
            set_ct_err(0)
        low = int(get_size(os.fspath(_win_long_fs_path(path, force=True)), ctypes.byref(high)))
        if low == 0xFFFFFFFF:
            get_ct_err = getattr(ctypes, "get_last_error", None)
            if callable(get_ct_err) and int(get_ct_err() or 0) != 0:  # INVALID_FILE_SIZE + real error
                return 0
        allocated = (int(high.value) << 32) | low
    except Exception:
        return 0
    return max(0, min(int(st_size), allocated))


def _ensure_disk_space(target_dir: Path, needed_bytes: int, already_allocated: int = 0) -> None:
    """Verify sufficient free disk space before starting a large transfer or extraction."""
    extra_needed = max(0, int(needed_bytes) - max(0, int(already_allocated)))
    if extra_needed <= 0:
        return
    try:
        probe_dir = target_dir if _fs_exists(target_dir) else target_dir.parent
        while not _fs_exists(probe_dir) and probe_dir != probe_dir.parent:
            probe_dir = probe_dir.parent
        free_bytes = shutil.disk_usage(_win_long_fs_path(probe_dir)).free
    except OSError:
        return
    if free_bytes < extra_needed + DISK_HEADROOM_BYTES:
        need_mb = extra_needed / (1024 * 1024)
        free_mb = free_bytes / (1024 * 1024)
        raise _InsufficientDiskSpaceError(
            f"Not enough disk space in {target_dir} (need ~{need_mb:.1f} MB, only {free_mb:.1f} MB free)"
        )


def _pwrite_all(
    fd: int,
    data: bytes | bytearray | memoryview,
    offset: int,
    fallback_lock: threading.Lock | None = None,
) -> int:
    """Write all bytes at `offset` cleanly across POSIX (`pwrite`) and Windows (`WriteFile` OVERLAPPED)."""
    view = memoryview(data)
    chunk_arg: Any = None
    try:
        total = len(view)
        if total == 0:
            return 0
        written = 0
        pwrite_fn = getattr(os, "pwrite", None) if os.name != "nt" else None
        if callable(pwrite_fn):
            while written < total:
                n = pwrite_fn(fd, view[written:], offset + written)
                if n <= 0:
                    raise OSError("Short pwrite returned 0 bytes")
                written += n
            return written

        if os.name == "nt":
            msvcrt_mod = sys.modules.get("msvcrt")
            if msvcrt_mod is None:
                try:
                    import msvcrt as msvcrt_mod  # type: ignore[import-not-found]
                except ImportError:
                    msvcrt_mod = None
            kernel32, use_ct_err = _get_win32_io_kernel32()
            get_osf = getattr(msvcrt_mod, "get_osfhandle", None) if msvcrt_mod is not None else None
            write_file = getattr(kernel32, "WriteFile", None) if kernel32 is not None else None
            if callable(get_osf) and callable(write_file):
                os_handle: Any = None
                try:
                    os_handle = get_osf(fd)
                except (OSError, ValueError, TypeError):
                    os_handle = None
                ptr_bits = ctypes.sizeof(ctypes.c_void_p) * 8
                ptr_mask = (1 << ptr_bits) - 1
                handle_val = (os_handle & ptr_mask) if (isinstance(os_handle, int) and not isinstance(os_handle, bool)) else 0
                if handle_val not in (0, ptr_mask):
                    if not use_ct_err and isinstance(write_file, _CFUNC_PTR_TYPE) and tuple(getattr(write_file, "argtypes", ()) or ()) != _WIN_IO_ARGTYPES:
                        with _WIN_IO_LOCK:
                            if tuple(getattr(write_file, "argtypes", ()) or ()) != _WIN_IO_ARGTYPES:
                                write_file.argtypes = list(_WIN_IO_ARGTYPES)
                                write_file.restype = ctypes.c_int
                    use_fallback = False
                    eff_win_lock = fallback_lock if fallback_lock is not None else _FALLBACK_IO_LOCK
                    while written < total:
                        cur_off = offset + written
                        step = min(total - written, 0x40000000)
                        if isinstance(data, bytes) and written == 0 and step == total:
                            chunk_arg = data
                        elif use_ct_err and not view.readonly:
                            chunk_arg = ctypes.byref(ctypes.c_char.from_buffer(view, written))
                        else:
                            chunk_arg = bytes(view[written : written + step])
                        ov = _WinOverlapped()
                        ov.Offset = cur_off & 0xFFFFFFFF
                        ov.OffsetHigh = (cur_off >> 32) & 0xFFFFFFFF
                        n_written = ctypes.c_uint32(0)
                        ptr_fn = ctypes.byref if use_ct_err else ctypes.pointer
                        # Serialize synchronous handles (hEvent is None) so concurrent threads never race on the handle event.
                        with eff_win_lock:
                            ok = write_file(
                                handle_val,
                                chunk_arg,
                                step,
                                ptr_fn(n_written),
                                ptr_fn(ov),
                            )
                            if not ok:
                                win_err = _win32_last_error(kernel32, use_ctypes_last_error=use_ct_err)
                                if win_err == 997:  # ERROR_IO_PENDING
                                    get_ov = getattr(kernel32, "GetOverlappedResult", None)
                                    if callable(get_ov):
                                        if not use_ct_err and isinstance(get_ov, _CFUNC_PTR_TYPE) and tuple(getattr(get_ov, "argtypes", ()) or ()) != _WIN_GET_OV_ARGTYPES:
                                            with _WIN_IO_LOCK:
                                                if tuple(getattr(get_ov, "argtypes", ()) or ()) != _WIN_GET_OV_ARGTYPES:
                                                    get_ov.argtypes = list(_WIN_GET_OV_ARGTYPES)
                                                    get_ov.restype = ctypes.c_int
                                        ok = get_ov(handle_val, ptr_fn(ov), ptr_fn(n_written), 1)
                                        if not ok:
                                            win_err = _win32_last_error(kernel32, use_ctypes_last_error=use_ct_err)
                        if not ok:
                            if written == 0 and win_err == 6:  # ERROR_INVALID_HANDLE -> mocked/non-OS fd fallback
                                use_fallback = True
                                break
                            _raise_win32_io_error(
                                win_err,
                                f"Win32 WriteFile failed at offset {cur_off} (WinError {win_err})",
                            )
                        step_n = int(n_written.value)
                        if step_n <= 0:
                            raise OSError("Short Win32 WriteFile returned 0 bytes")
                        written += step_n
                    if not use_fallback:
                        return written

        eff_lock = fallback_lock if fallback_lock is not None else _FALLBACK_IO_LOCK
        with eff_lock:
            os.lseek(fd, offset, os.SEEK_SET)
            while written < total:
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("Short write returned 0 bytes")
                written += n
        return written
    finally:
        # Drop ctypes `from_buffer` exports and release the view so a traceback retaining this frame
        # (e.g. on ENOSPC) never pins buffer exports on the caller's bytearray (BufferError on clear()).
        chunk_arg = None
        try:
            view.release()
        except BufferError:
            pass


def _pread_bytes(
    fd: int,
    size: int,
    offset: int,
    fallback_lock: threading.Lock | None = None,
) -> bytes:
    """Read up to `size` bytes at `offset` cleanly across POSIX (`pread`) and Windows (`ReadFile` OVERLAPPED)."""
    if size <= 0:
        return b""
    pread_fn = getattr(os, "pread", None) if os.name != "nt" else None
    if callable(pread_fn):
        out = bytearray()
        while len(out) < size:
            chunk = pread_fn(fd, size - len(out), offset + len(out))
            if not chunk:
                break
            out.extend(chunk)
        return bytes(out)

    if os.name == "nt":
        msvcrt_mod = None
        try:
            import msvcrt as msvcrt_mod  # type: ignore[import-not-found]
        except ImportError:
            msvcrt_mod = None
        kernel32, use_ct_err = _get_win32_io_kernel32()
        get_osf = getattr(msvcrt_mod, "get_osfhandle", None) if msvcrt_mod is not None else None
        read_file = getattr(kernel32, "ReadFile", None) if kernel32 is not None else None
        if callable(get_osf) and callable(read_file):
            os_handle: Any = None
            try:
                os_handle = get_osf(fd)
            except (OSError, ValueError, TypeError):
                os_handle = None
            ptr_bits = ctypes.sizeof(ctypes.c_void_p) * 8
            ptr_mask = (1 << ptr_bits) - 1
            handle_val = (os_handle & ptr_mask) if (isinstance(os_handle, int) and not isinstance(os_handle, bool)) else 0
            if handle_val not in (0, ptr_mask):
                if not use_ct_err and isinstance(read_file, _CFUNC_PTR_TYPE) and tuple(getattr(read_file, "argtypes", ()) or ()) != _WIN_IO_ARGTYPES:
                    with _WIN_IO_LOCK:
                        if tuple(getattr(read_file, "argtypes", ()) or ()) != _WIN_IO_ARGTYPES:
                            read_file.argtypes = list(_WIN_IO_ARGTYPES)
                            read_file.restype = ctypes.c_int
                use_fallback = False
                eff_win_lock = fallback_lock if fallback_lock is not None else _FALLBACK_IO_LOCK
                out = bytearray()
                while len(out) < size:
                    cur_off = offset + len(out)
                    step = min(size - len(out), 0x40000000)
                    raw_buf = ctypes.create_string_buffer(step)
                    ov = _WinOverlapped()
                    ov.Offset = cur_off & 0xFFFFFFFF
                    ov.OffsetHigh = (cur_off >> 32) & 0xFFFFFFFF
                    n_read = ctypes.c_uint32(0)
                    # Serialize synchronous handles (hEvent is None) so concurrent threads never race on the handle event.
                    with eff_win_lock:
                        ok = read_file(handle_val, raw_buf, step, ctypes.pointer(n_read), ctypes.pointer(ov))
                        if not ok:
                            win_err = _win32_last_error(kernel32, use_ctypes_last_error=use_ct_err)
                            if win_err == 997:  # ERROR_IO_PENDING
                                get_ov = getattr(kernel32, "GetOverlappedResult", None)
                                if callable(get_ov):
                                    if not use_ct_err and isinstance(get_ov, _CFUNC_PTR_TYPE) and tuple(getattr(get_ov, "argtypes", ()) or ()) != _WIN_GET_OV_ARGTYPES:
                                        with _WIN_IO_LOCK:
                                            if tuple(getattr(get_ov, "argtypes", ()) or ()) != _WIN_GET_OV_ARGTYPES:
                                                get_ov.argtypes = list(_WIN_GET_OV_ARGTYPES)
                                                get_ov.restype = ctypes.c_int
                                    ok = get_ov(handle_val, ctypes.pointer(ov), ctypes.pointer(n_read), 1)
                                    if not ok:
                                        win_err = _win32_last_error(kernel32, use_ctypes_last_error=use_ct_err)
                    if not ok:
                        if win_err == 38:  # ERROR_HANDLE_EOF
                            break
                        if len(out) == 0 and win_err == 6:  # ERROR_INVALID_HANDLE -> mocked/non-OS fd fallback
                            use_fallback = True
                            break
                        _raise_win32_io_error(
                            win_err,
                            f"Win32 ReadFile failed at offset {cur_off} (WinError {win_err})",
                        )
                    step_n = int(n_read.value)
                    if step_n <= 0:
                        break
                    out.extend(raw_buf.raw[:step_n])
                if not use_fallback:
                    return bytes(out)

    eff_lock = fallback_lock if fallback_lock is not None else _FALLBACK_IO_LOCK
    with eff_lock:
        os.lseek(fd, offset, os.SEEK_SET)
        out = bytearray()
        while len(out) < size:
            chunk = os.read(fd, size - len(out))
            if not chunk:
                break
            out.extend(chunk)
        return bytes(out)


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    """Truncate `text` on a valid UTF-8 codepoint boundary so its UTF-8 encoding is <= `max_bytes`."""
    if max_bytes <= 0:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    return raw[:max_bytes].decode("utf-8", errors="ignore").rstrip(" .")


def _unique_target_path(
    save_dir: Path,
    filename: str,
    reserved: set[str] | None = None,
) -> Path:
    """Return a non-colliding file path in `save_dir` guaranteed to leave headroom for `.aetherpart` (<= 255 UTF-8 bytes)."""
    _fs_mkdir(save_dir, parents=True, exist_ok=True)
    safe_name = sanitize_filename(filename, "download", unquote_name=False)
    max_name_bytes = 255 - len(".aetherpart")
    res_low = reserved or set()

    lower = safe_name.lower()
    stem = safe_name
    suffix = ""
    for multi_ext in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst"):
        if lower.endswith(multi_ext):
            stem = safe_name[: -len(multi_ext)]
            suffix = safe_name[-len(multi_ext) :]
            break
    else:
        stem, suffix = os.path.splitext(safe_name)

    if len(suffix.encode("utf-8")) > 40:
        suffix = _truncate_utf8_bytes(suffix, 40)
    if len(f"{stem}{suffix}".encode("utf-8")) > max_name_bytes:
        stem = _truncate_utf8_bytes(stem, max(1, max_name_bytes - len(suffix.encode("utf-8")))) or "download"
        safe_name = f"{stem}{suffix}"

    def _is_free(path: Path) -> bool:
        return (
            path.name.lower() not in res_low
            and not _fs_exists(path)
            and not _fs_exists(Path(f"{path}.aetherpart"))
        )

    candidate = save_dir / safe_name
    if _is_free(candidate):
        return candidate

    counter = 1
    while True:
        tag_suf = f" ({counter}){suffix}"
        max_stem_bytes = max(1, max_name_bytes - len(tag_suf.encode("utf-8")))
        trimmed_stem = _truncate_utf8_bytes(stem, max_stem_bytes) or "download"
        alt = save_dir / f"{trimmed_stem}{tag_suf}"
        if _is_free(alt):
            return alt
        counter += 1


def compute_file_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest using C-accelerated `hashlib.file_digest` when available."""
    with open(_win_long_fs_path(file_path), "rb") as fp:
        if hasattr(hashlib, "file_digest"):
            return hashlib.file_digest(fp, "sha256").hexdigest()
        digest = hashlib.sha256()
        while True:
            block = fp.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
        return digest.hexdigest()


def _signal_process_group(proc: Any, sig: int) -> bool:
    """Signal the whole process group of a `start_new_session=True` child; False if unsupported."""
    if os.name == "nt" or sys.platform == "win32" or not hasattr(os, "killpg"):
        return False
    pid = getattr(proc, "pid", None)
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    try:
        os.killpg(pid, sig)
        return True
    except ProcessLookupError:
        try:
            return proc.poll() is not None
        except Exception:
            return False
    except OSError:
        return False


def _kill_process_tree(
    proc: Any,
    *,
    term_timeout: float = 2.0,
    kill_timeout: float = 1.0,
    force_windows: bool = False,
) -> None:
    """Terminate a child process tree cleanly on Windows (`taskkill /F /T /PID`) and POSIX (`killpg`)."""
    if proc is None:
        return
    try:
        try:
            alive = proc.poll() is None
        except Exception:
            alive = False
        if not alive:
            return

        if force_windows or os.name == "nt" or sys.platform == "win32":
            pid = getattr(proc, "pid", None)
            if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(pid)],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                        timeout=max(1.0, term_timeout + kill_timeout),
                        check=False,
                        creationflags=_WIN_CREATE_NO_WINDOW,
                    )
                except Exception:
                    pass
                try:
                    still_alive = proc.poll() is None
                except Exception:
                    still_alive = False
                if still_alive:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            else:
                try:
                    proc.terminate()
                except Exception:
                    pass
            try:
                proc.wait(timeout=max(0.2, kill_timeout))
            except Exception:
                pass
            return

        sig_term = getattr(signal, "SIGTERM", 15)
        sig_kill = getattr(signal, "SIGKILL", getattr(signal, "SIGTERM", 9))
        if not _signal_process_group(proc, sig_term):
            try:
                proc.terminate()
            except Exception:
                pass
        try:
            proc.wait(timeout=max(0.2, term_timeout))
        except Exception:
            if not _signal_process_group(proc, sig_kill):
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.wait(timeout=max(0.2, kill_timeout))
            except Exception:
                pass
        _signal_process_group(proc, sig_kill)
    finally:
        for sname in ("stdout", "stderr", "stdin"):
            stream = getattr(proc, sname, None)
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass
